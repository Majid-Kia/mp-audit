-- Removing old events. See HLD 10.4 and 10.5.

-- What legal holds keep of a month that is gone. A table here takes the place of the whole month in mpaudit.events, so
-- every query still finds it.
CREATE SCHEMA mpaudit_held;

-- The months of each retention class that have ended, and what became of them. This is the record of every removal and is
-- never deleted. "period" is the one in force when the month was closed. "holds" are the legal holds that were asked, with
-- how many events each keeps; one with "ended" kept events before and does not any more. When holds end later, what they
-- kept goes in another round.
CREATE TABLE mpaudit.removals (
    retention_class text NOT NULL,
    month date NOT NULL,
    round integer NOT NULL DEFAULT 1,
    period text NOT NULL,
    state text NOT NULL DEFAULT 'closed' CHECK (state IN ('closed', 'hold-checked', 'authorized', 'removed')),
    events bigint,
    held bigint,
    holds jsonb,
    closed_at timestamptz NOT NULL DEFAULT now(),
    checked_at timestamptz,
    authorized_at timestamptz,
    removed_at timestamptz,
    identities_until timestamptz,
    PRIMARY KEY (retention_class, month, round),
    CHECK (state = 'closed' OR (events IS NOT NULL AND held BETWEEN 0 AND events AND holds IS NOT NULL)),
    CHECK ((state = 'removed') = (removed_at IS NOT NULL))
);
CREATE UNIQUE INDEX removals_open ON mpaudit.removals (retention_class, month) WHERE state <> 'removed';

-- Which events of a month which hold covers. Filled by a hold check, and empty again after the removal.
CREATE TABLE mpaudit.held_events (
    retention_class text NOT NULL,
    month date NOT NULL,
    source text NOT NULL,
    event_id uuid NOT NULL,
    hold_id uuid NOT NULL,
    PRIMARY KEY (retention_class, month, source, event_id, hold_id)
);

-- Identities are written almost in the order of their time, so this small index finds those of one day.
CREATE INDEX identities_time ON mpaudit.identities USING brin (event_time) WITH (autosummarize = on);

-- The table that now holds the events of a class and month.
CREATE VIEW mpaudit.months AS
    SELECT substr(parent.relname, 8) AS retention_class, to_date(right(part.relname, 6), 'YYYYMM') AS month, part.oid::regclass AS part
    FROM pg_class parent JOIN pg_inherits ON inhparent = parent.oid JOIN pg_class part ON part.oid = inhrelid
    WHERE parent.relnamespace = 'mpaudit'::regnamespace AND parent.relkind = 'p' AND parent.relname LIKE 'events\_%';

-- As in 001, and an event of a month that was removed is refused.
CREATE OR REPLACE FUNCTION mpaudit.ensure_partition(class text, at timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    first timestamp := date_trunc('month', at AT TIME ZONE 'UTC');
    class_table text := 'events_' || class;
    month_table text := class_table || '_' || to_char(first, 'YYYYMM');
BEGIN
    -- The usual case, and the cheap one. An answer that is out of date only leads to the check below.
    IF to_regclass(format('mpaudit.%I', month_table)) IS NOT NULL THEN
        RETURN;
    END IF;
    IF class !~ '^[a-z][a-z0-9-]{0,39}$' THEN
        RAISE EXCEPTION 'not a retention class: %', class USING ERRCODE = 'invalid_parameter_value';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended('mpaudit.ensure_partition', 0));
    -- Another session may have made it while this one waited. to_regclass would answer from the cache of this
    -- session, which waiting for an advisory lock does not refresh; a query of pg_class sees what is committed.
    IF EXISTS (SELECT FROM pg_class WHERE relnamespace = 'mpaudit'::regnamespace AND relname = month_table) THEN
        RETURN;
    END IF;
    -- After the look for the table: a removal takes the table away and records it in one transaction.
    IF EXISTS (SELECT FROM mpaudit.removals WHERE retention_class = class AND month = first::date AND state = 'removed') THEN
        RAISE EXCEPTION 'the events of % in % were removed', class, to_char(first, 'YYYY-MM') USING ERRCODE = '22MP1';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'mpaudit'::regnamespace AND relname = class_table) THEN
        EXECUTE format('CREATE TABLE mpaudit.%I (LIKE mpaudit.events INCLUDING ALL) PARTITION BY RANGE (event_time)', class_table);
        EXECUTE format('ALTER TABLE mpaudit.events ATTACH PARTITION mpaudit.%I FOR VALUES IN (%L)', class_table, class);
    END IF;
    EXECUTE format('CREATE TABLE mpaudit.%I (LIKE mpaudit.events INCLUDING ALL)', month_table);
    EXECUTE format('ALTER TABLE mpaudit.%I ATTACH PARTITION mpaudit.%I FOR VALUES FROM (%L) TO (%L)', class_table, month_table,
        first AT TIME ZONE 'UTC', (first + interval '1 month') AT TIME ZONE 'UTC');
END $$;

-- The functions below run with the rights of their owner. The user of the removal may call them and cannot otherwise
-- change or delete an event. They act on a month only in the order closed, hold-checked, authorized, removed.

-- Closes the months that have ended, and returns those whose period has passed. The longer one counts, of the period
-- when the month was closed and the period now.
CREATE FUNCTION mpaudit.close_months(classes text[], periods text[]) RETURNS TABLE (retention_class text, month date)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
BEGIN
    INSERT INTO mpaudit.removals (retention_class, month, period)
    SELECT m.retention_class, m.month, given.period
    FROM mpaudit.months m JOIN unnest(classes, periods) given (class, period) ON given.class = m.retention_class
    WHERE (m.month + interval '1 month') AT TIME ZONE 'UTC' <= now()
        AND NOT EXISTS (SELECT FROM mpaudit.removals r WHERE r.retention_class = m.retention_class AND r.month = m.month);
    RETURN QUERY
        SELECT m.retention_class, m.month
        FROM mpaudit.months m JOIN unnest(classes, periods) given (class, period) ON given.class = m.retention_class
            JOIN mpaudit.removals r ON r.retention_class = m.retention_class AND r.month = m.month AND r.round = 1
        WHERE greatest(m.month + interval '1 month' + given.period::interval, m.month + interval '1 month' + r.period::interval) AT TIME ZONE 'UTC' <= now()
        ORDER BY m.month, m.retention_class;
END $$;

-- The holds that keep events: those in force, and those released so shortly ago that the release may be a mistake. A
-- state that is not known counts as in force.
CREATE FUNCTION mpaudit.keeping_holds(grace interval) RETURNS TABLE (id uuid, scope text, version integer, selector text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT h.id, h.scope, h.version, h.selector::text FROM mpaudit.legal_holds h
    WHERE h.state NOT IN ('requested', 'rejected', 'released') OR (h.state = 'released' AND h.released_at > now() - grace)
    ORDER BY h.id
$$;

-- Records a hold check, whose matches are in mpaudit.held_events. The caller did all of it on one snapshot. "removable"
-- is false when nothing may go: the holds cover every event, or they cover one and the whole month is to stay.
CREATE FUNCTION mpaudit.record_hold_check(class text, first date, asked jsonb, whole_month boolean, OUT removable boolean, OUT changed boolean, OUT holds jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    source_table regclass := (SELECT m.part FROM mpaudit.months m WHERE m.retention_class = class AND m.month = first);
    latest mpaudit.removals := (SELECT r FROM mpaudit.removals r WHERE r.retention_class = class AND r.month = first ORDER BY r.round DESC LIMIT 1);
    total bigint;
    kept bigint;
BEGIN
    IF source_table IS NULL OR latest IS NULL THEN
        RAISE EXCEPTION 'the month % of % is not closed', first, class;
    END IF;
    EXECUTE format('SELECT count(*) FROM %s', source_table) INTO total;
    SELECT count(*) INTO kept FROM (SELECT DISTINCT e.source, e.event_id FROM mpaudit.held_events e WHERE e.retention_class = class AND e.month = first) covered;
    removable := kept = 0 OR (kept < total AND NOT whole_month);

    WITH now_kept AS (
        SELECT h.id, h.scope, h.version, coalesce(e.events, 0) AS events
        FROM jsonb_to_recordset(asked) h (id uuid, scope text, version integer)
            LEFT JOIN (SELECT m.hold_id, count(*) AS events FROM mpaudit.held_events m WHERE m.retention_class = class AND m.month = first GROUP BY m.hold_id) e ON e.hold_id = h.id),
    before AS (
        SELECT h.* FROM jsonb_to_recordset(latest.holds) h (id uuid, scope text, version integer, events bigint, ended boolean)
        WHERE h.events > 0 AND NOT (latest.state = 'removed' AND coalesce(h.ended, false)))
    SELECT coalesce(jsonb_agg(line ORDER BY line ->> 'id'), '[]') INTO holds FROM (
        SELECT jsonb_build_object('id', id, 'scope', scope, 'version', version, 'events', events) AS line FROM now_kept
        UNION ALL
        SELECT jsonb_build_object('id', id, 'scope', scope, 'version', version, 'events', events, 'ended', true) FROM before
        WHERE id NOT IN (SELECT id FROM now_kept)) lines;

    changed := latest.holds IS DISTINCT FROM holds;
    IF latest.state <> 'removed' THEN
        UPDATE mpaudit.removals r SET state = 'hold-checked', events = total, held = kept, holds = record_hold_check.holds, checked_at = now(), authorized_at = NULL
        WHERE r.retention_class = class AND r.month = first AND r.round = latest.round;
    ELSIF removable THEN
        INSERT INTO mpaudit.removals (retention_class, month, round, period, state, events, held, holds, checked_at)
        VALUES (class, first, latest.round + 1, latest.period, 'hold-checked', total, kept, record_hold_check.holds, now());
    ELSE
        -- What is left of a removed month stays as it is.
        changed := false;
    END IF;
END $$;

-- Copies what the holds cover, compares the copy with the original, and allows the removal.
CREATE FUNCTION mpaudit.authorize_removal(class text, first date) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    source_table regclass := (SELECT m.part FROM mpaudit.months m WHERE m.retention_class = class AND m.month = first);
    copy_table text := format('mpaudit_held.%I', 'events_' || class || '_' || to_char(first, 'YYYYMM') || '_next');
    current mpaudit.removals;
    same bigint;
BEGIN
    SELECT r.* INTO current FROM mpaudit.removals r WHERE r.retention_class = class AND r.month = first AND r.state = 'hold-checked' FOR UPDATE;
    IF NOT FOUND OR source_table IS NULL THEN
        RAISE EXCEPTION 'the month % of % has no hold check', first, class;
    END IF;

    EXECUTE format('DROP TABLE IF EXISTS %s', copy_table);
    IF current.held > 0 THEN
        -- Both tables have just been filled. Without this PostgreSQL takes them for empty, and looks through the month once
        -- for each event under a hold.
        ANALYZE mpaudit.held_events;
        EXECUTE format('CREATE TABLE %s (LIKE mpaudit.events INCLUDING ALL)', copy_table);
        -- With this PostgreSQL does not have to read the table again when it takes the place of the month.
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT month CHECK (retention_class = %L AND event_time >= %L AND event_time < %L)', copy_table, class,
            first::timestamp AT TIME ZONE 'UTC', (first + interval '1 month') AT TIME ZONE 'UTC');
        EXECUTE format('INSERT INTO %s SELECT e.* FROM %s e WHERE (e.source, e.event_id) IN (SELECT h.source, h.event_id FROM mpaudit.held_events h WHERE h.retention_class = $1 AND h.month = $2)', copy_table, source_table)
            USING class, first;
        EXECUTE format('ANALYZE %s', copy_table);
        EXECUTE format('SELECT count(*) FROM %s c JOIN %s e USING (retention_class, event_time, source, event_id) WHERE to_jsonb(c) = to_jsonb(e)', copy_table, source_table) INTO same;
        IF same <> current.held THEN
            RAISE EXCEPTION 'legal holds cover % events of % in %, and the copy has % of them', current.held, class, first, same;
        END IF;
    END IF;
    UPDATE mpaudit.removals r SET state = 'authorized', authorized_at = now() WHERE r.retention_class = class AND r.month = first AND r.round = current.round;
END $$;

-- Takes the month away, and puts the copy in its place when there is one. Returns false, and changes nothing but the
-- state, when a hold or the events are not what the check saw. A hold that is approved at this moment waits until this
-- has committed, or this waits for it. The locks are short; one that is not free within two seconds ends the attempt, so
-- that a long export does not make the whole log wait.
CREATE FUNCTION mpaudit.remove_month(class text, first date, grace interval) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET lock_timeout = '2s' AS $$
DECLARE
    source_table regclass := (SELECT m.part FROM mpaudit.months m WHERE m.retention_class = class AND m.month = first);
    month_table text := 'events_' || class || '_' || to_char(first, 'YYYYMM');
    current mpaudit.removals;
    total bigint;
BEGIN
    SELECT r.* INTO current FROM mpaudit.removals r WHERE r.retention_class = class AND r.month = first AND r.state = 'authorized' FOR UPDATE;
    IF NOT FOUND OR source_table IS NULL THEN
        RAISE EXCEPTION 'the removal of % in % is not authorized', class, first;
    END IF;
    IF (first + interval '1 month' + current.period::interval) AT TIME ZONE 'UTC' > now() THEN
        RAISE EXCEPTION 'the period % of % in % has not passed', current.period, class, first;
    END IF;

    LOCK TABLE mpaudit.legal_holds IN SHARE MODE;
    EXECUTE format('LOCK TABLE %s IN SHARE MODE', source_table);
    EXECUTE format('SELECT count(*) FROM %s', source_table) INTO total;
    IF total <> current.events OR EXISTS (
        SELECT FROM mpaudit.keeping_holds(grace) h
        FULL JOIN (SELECT * FROM jsonb_to_recordset(current.holds) j (id uuid, version integer, ended boolean) WHERE ended IS NULL) asked ON asked.id = h.id AND asked.version = h.version
        WHERE h.id IS NULL OR asked.id IS NULL)
    THEN
        UPDATE mpaudit.removals r SET state = 'closed' WHERE r.retention_class = class AND r.month = first AND r.round = current.round;
        RETURN false;
    END IF;

    EXECUTE format('DROP TABLE %s', source_table);
    IF current.held > 0 THEN
        EXECUTE format('ALTER TABLE mpaudit_held.%I RENAME TO %I', month_table || '_next', month_table);
        EXECUTE format('ALTER TABLE mpaudit.%I ATTACH PARTITION mpaudit_held.%I FOR VALUES FROM (%L) TO (%L)', 'events_' || class, month_table,
            first::timestamp AT TIME ZONE 'UTC', (first + interval '1 month') AT TIME ZONE 'UTC');
    END IF;
    DELETE FROM mpaudit.held_events e WHERE e.retention_class = class AND e.month = first;
    UPDATE mpaudit.removals r SET state = 'removed', removed_at = now(), identities_until = now() + interval '30 days'
    WHERE r.retention_class = class AND r.month = first AND r.round = current.round;
    RETURN true;
END $$;

-- The identities of removed events stay for 30 days more, so that a digest which a service repeats still finds them.
-- Forgets those of one day; the last day of the month ends it.
CREATE FUNCTION mpaudit.forget_identities(class text, day date) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    first date := date_trunc('month', day)::date;
    forgotten bigint;
BEGIN
    IF NOT EXISTS (SELECT FROM mpaudit.removals r WHERE r.retention_class = class AND r.month = first AND r.identities_until <= now()) THEN
        RETURN 0;
    END IF;
    DELETE FROM mpaudit.identities i
    WHERE i.retention_class = class AND i.event_time >= day::timestamp AT TIME ZONE 'UTC' AND i.event_time < (day + 1)::timestamp AT TIME ZONE 'UTC'
        AND NOT EXISTS (SELECT FROM mpaudit.events e WHERE e.retention_class = i.retention_class AND e.event_time = i.event_time AND e.source = i.source AND e.event_id = i.event_id);
    GET DIAGNOSTICS forgotten = ROW_COUNT;
    IF day + 1 = (first + interval '1 month')::date THEN
        UPDATE mpaudit.removals r SET identities_until = NULL WHERE r.retention_class = class AND r.month = first AND r.identities_until <= now();
    END IF;
    RETURN forgotten;
END $$;

REVOKE ALL ON FUNCTION mpaudit.close_months(text[], text[]), mpaudit.keeping_holds(interval), mpaudit.record_hold_check(text, date, jsonb, boolean),
    mpaudit.authorize_removal(text, date), mpaudit.remove_month(text, date, interval), mpaudit.forget_identities(text, date) FROM PUBLIC;
