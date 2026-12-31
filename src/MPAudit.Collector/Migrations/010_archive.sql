-- A copy of the sealed events on a server of other administrators. See HLD 10.4 and 12.3. The archive is a database with
-- this same schema, so whatever reads or verifies the log can read and verify the archive.

-- In the log: how far the archive is. No row without an archive. "complete_from" is the last checkpoint with a removal
-- from before the archive: up to there the archive lacks events that were gone already.
CREATE TABLE mpaudit.archiving (
    only_one boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    started_at timestamptz NOT NULL DEFAULT now(),
    complete_from bigint NOT NULL,
    through bigint NOT NULL DEFAULT 0
);

-- From now on nothing leaves the log that is not in the archive.
CREATE FUNCTION mpaudit.start_archiving() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO mpaudit.archiving (complete_from) SELECT coalesce(max(checkpoint), 0) FROM mpaudit.removals WHERE state = 'removed' ON CONFLICT DO NOTHING
$$;

-- Whether the archive has every batch of a month and every removal from it so far. Always true without an archive.
CREATE FUNCTION mpaudit.is_archived(class text, first date) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT NOT EXISTS (
        SELECT FROM mpaudit.archiving a WHERE EXISTS (
            SELECT FROM mpaudit.checkpoints c, jsonb_array_elements(c.content -> 'batches') b
            WHERE c.number > a.through AND b ->> 'retentionClass' = class AND (b ->> 'month')::date = first)
        OR EXISTS (
            SELECT FROM mpaudit.removals r WHERE r.retention_class = class AND r.month = first AND r.state = 'removed' AND (r.checkpoint IS NULL OR r.checkpoint > a.through)))
$$;

-- Holds whoever calls remove_month to it. Its other checks make sure that every event of the month is in a batch.
CREATE FUNCTION mpaudit.require_archived() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT mpaudit.is_archived(NEW.retention_class, NEW.month) THEN
        RAISE EXCEPTION 'the events of % in % are not in the archive yet', NEW.retention_class, NEW.month USING ERRCODE = '22MP2';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER archived BEFORE UPDATE ON mpaudit.removals FOR EACH ROW WHEN (NEW.state = 'removed' AND OLD.state <> 'removed') EXECUTE FUNCTION mpaudit.require_archived();

-- In the archive: how long it keeps each class at least, as its own administrator has said. Empty in the log. Whoever
-- takes over the audit host still cannot empty the archive.
CREATE TABLE mpaudit.archive_periods (
    retention_class text PRIMARY KEY,
    period interval NOT NULL
);

CREATE FUNCTION mpaudit.is_archive() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM mpaudit.archive_periods)
$$;

-- In the archive: does what the log did, with the signed record of it. The events in "kept" are under a legal hold.
CREATE FUNCTION mpaudit.archive_removal(class text, first date, round integer, period text, events bigint, held bigint, removed_at timestamptz, checkpoint bigint, kept_sources text[], kept_ids uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    source_table regclass := (SELECT m.part FROM mpaudit.months m WHERE m.retention_class = class AND m.month = first);
    own interval := (SELECT p.period FROM mpaudit.archive_periods p WHERE p.retention_class = class);
BEGIN
    IF own IS NULL OR greatest(first + interval '1 month' + own, first + interval '1 month' + period::interval) AT TIME ZONE 'UTC' > now() THEN
        RAISE EXCEPTION 'the archive keeps the events of % in % for longer', class, first USING ERRCODE = '22MP3';
    END IF;
    IF source_table IS NOT NULL AND held = 0 THEN
        EXECUTE format('DROP TABLE %s', source_table);
    ELSIF source_table IS NOT NULL THEN
        EXECUTE format('DELETE FROM %s e WHERE NOT EXISTS (SELECT FROM unnest($1, $2) k (source, id) WHERE k.source = e.source AND k.id = e.event_id)', source_table) USING kept_sources, kept_ids;
    END IF;
    IF held = 0 THEN
        DELETE FROM mpaudit.batches b WHERE b.retention_class = class AND b.month = first;
    END IF;
    INSERT INTO mpaudit.removals (retention_class, month, round, period, state, events, held, holds, removed_at, checkpoint)
    VALUES (class, first, round, period, 'removed', events, held, '[]', removed_at, checkpoint);
END $$;

REVOKE ALL ON FUNCTION mpaudit.start_archiving(), mpaudit.require_archived(), mpaudit.archive_removal(text, date, integer, text, bigint, bigint, timestamptz, bigint, text[], uuid[]) FROM PUBLIC;
