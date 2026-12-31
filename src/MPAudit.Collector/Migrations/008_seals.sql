-- Proof that the stored events are the ones that arrived. See HLD 10.4 and 12.3. Used only after start_sealing.

-- The events that are in no batch yet. A trigger writes them in the transaction of the event, so one that commits late is
-- not passed over. "payload_hash" is the one the event arrived with.
CREATE TABLE mpaudit.unsealed (
    retention_class text NOT NULL,
    month date NOT NULL,
    scope text NOT NULL,
    event_id uuid NOT NULL,
    source text NOT NULL,
    payload_hash text NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (retention_class, month, scope, event_id, source)
);

-- A batch names its events and their hashes. The batches of one scope, retention class and month are a chain: "hash"
-- covers the one before. They stay as long as an event of the month does.
CREATE TABLE mpaudit.batches (
    retention_class text NOT NULL,
    month date NOT NULL,
    scope text NOT NULL,
    number bigint NOT NULL CHECK (number > 0),
    previous text CHECK ((previous IS NULL) = (number = 1)),
    hash text NOT NULL,
    sources text[] NOT NULL,
    event_ids uuid[] NOT NULL,
    payload_hashes text[] NOT NULL,
    PRIMARY KEY (retention_class, month, scope, number),
    CHECK (cardinality(sources) > 0 AND cardinality(sources) = cardinality(event_ids) AND cardinality(sources) = cardinality(payload_hashes))
);

-- One signed record for each round of the sealer: the batches it made and the removals since the one before. They are a
-- chain too, over the whole log, and are never deleted.
CREATE TABLE mpaudit.checkpoints (
    number bigint PRIMARY KEY CHECK (number > 0),
    previous text CHECK ((previous IS NULL) = (number = 1)),
    hash text NOT NULL,
    content jsonb NOT NULL,
    key_id text NOT NULL,
    signature bytea NOT NULL
);

-- When the log was verified and what came out. For whoever looks after it; nothing trusts it.
CREATE TABLE mpaudit.verifications (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    finished_at timestamptz NOT NULL DEFAULT now(),
    checkpoint bigint NOT NULL,
    events bigint NOT NULL,
    problems bigint NOT NULL
);

-- The checkpoint that has this removal. 0 for one from before the sealing, which no batch knows of.
ALTER TABLE mpaudit.removals ADD COLUMN checkpoint bigint;

CREATE FUNCTION mpaudit.queue_for_seal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO mpaudit.unsealed (retention_class, month, scope, event_id, source, payload_hash)
    VALUES (NEW.retention_class, date_trunc('month', NEW.event_time AT TIME ZONE 'UTC')::date, NEW.scope, NEW.event_id, NEW.source, NEW.event ->> 'payloadhash');
    RETURN NULL;
END $$;

-- From now on every event is sealed, and so are those that are stored already. Only once; there is no way back that would
-- not look like a loss. Storing waits while this runs.
CREATE FUNCTION mpaudit.start_sealing() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF mpaudit.is_sealing() THEN
        RETURN;
    END IF;
    CREATE TRIGGER queue_for_seal AFTER INSERT ON mpaudit.events FOR EACH ROW EXECUTE FUNCTION mpaudit.queue_for_seal();
    INSERT INTO mpaudit.unsealed (retention_class, month, scope, event_id, source, payload_hash)
    SELECT retention_class, date_trunc('month', event_time AT TIME ZONE 'UTC')::date, scope, event_id, source, event ->> 'payloadhash' FROM mpaudit.events;
    UPDATE mpaudit.removals SET checkpoint = 0 WHERE state = 'removed';
END $$;

CREATE FUNCTION mpaudit.is_sealing() RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM pg_trigger WHERE tgrelid = 'mpaudit.events'::regclass AND tgname = 'queue_for_seal' AND tgenabled <> 'D')
$$;

REVOKE ALL ON FUNCTION mpaudit.queue_for_seal(), mpaudit.start_sealing() FROM PUBLIC;

-- The verification reads the events of every scope, in a transaction that says so.
CREATE POLICY verifier ON mpaudit.events FOR SELECT USING (current_setting('mpaudit.verify', true) = 'on');

-- As in 007. A month also waits until all of its events are sealed, and its batches go when its last event does.
CREATE OR REPLACE FUNCTION mpaudit.remove_month(class text, first date, grace interval) RETURNS boolean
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
    -- After the lock, so every event that is in the month is in the queue of the sealer or in a batch.
    IF total <> current.events OR EXISTS (SELECT FROM mpaudit.unsealed u WHERE u.retention_class = class AND u.month = first) OR EXISTS (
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
    IF current.held = 0 THEN
        -- The checkpoints keep the hash of each batch.
        DELETE FROM mpaudit.batches b WHERE b.retention_class = class AND b.month = first;
    END IF;
    UPDATE mpaudit.removals r SET state = 'removed', removed_at = now(), identities_until = now() + interval '30 days'
    WHERE r.retention_class = class AND r.month = first AND r.round = current.round;
    RETURN true;
END $$;
