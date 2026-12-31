-- One audit log of one product. See HLD 10.

-- An event is accepted once. The registry decides that, because a unique key of a partitioned table must contain
-- the partition key, and so cannot say that an id is unique in the whole log.
CREATE TABLE mpaudit.identities (
    source text NOT NULL,
    event_id uuid NOT NULL,
    payload_hash text NOT NULL,
    retention_class text NOT NULL,
    event_time timestamptz NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, event_id)
);

-- "event" is the event as it was received. The columns repeat what is searched.
CREATE TABLE mpaudit.events (
    source text NOT NULL,
    event_id uuid NOT NULL,
    event_time timestamptz NOT NULL,
    stored_at timestamptz NOT NULL DEFAULT now(),
    producer text NOT NULL,
    scope text NOT NULL CHECK (scope = 'platform' OR scope LIKE 'tenant:_%'),
    retention_class text NOT NULL,
    category text NOT NULL,
    module text NOT NULL,
    action text NOT NULL,
    outcome text NOT NULL,
    actor_kind text NOT NULL,
    actor_subject text,
    actor_client text,
    entity_type text,
    entity_id text,
    entity_version bigint,
    position integer,
    trace_id text,
    event jsonb NOT NULL,
    PRIMARY KEY (retention_class, event_time, source, event_id)
) PARTITION BY LIST (retention_class);

CREATE INDEX events_time ON mpaudit.events (scope, event_time);
CREATE INDEX events_entity ON mpaudit.events (scope, entity_type, entity_id, entity_version);
CREATE INDEX events_actor ON mpaudit.events (scope, actor_subject, event_time);

-- What was received and not accepted, byte for byte. Receiving it again adds nothing.
CREATE TABLE mpaudit.quarantine (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    destination text NOT NULL,
    reason text NOT NULL,
    detail text,
    body bytea NOT NULL,
    body_hash bytea GENERATED ALWAYS AS (sha256(body)) STORED,
    received_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (destination, reason, body_hash)
);

-- Creates the partition of one retention class and month when it is missing. It runs with the rights of its owner,
-- so the collector can store an event of any month without the right to change the schema. A partition is created
-- apart and then attached, because ATTACH lets reads and writes of the log go on and CREATE ... PARTITION OF does not.
CREATE FUNCTION mpaudit.ensure_partition(class text, at timestamptz) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    month timestamp := date_trunc('month', at AT TIME ZONE 'UTC');
    class_table text := 'events_' || class;
    month_table text := class_table || '_' || to_char(month, 'YYYYMM');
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
    IF NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'mpaudit'::regnamespace AND relname = class_table) THEN
        EXECUTE format('CREATE TABLE mpaudit.%I (LIKE mpaudit.events INCLUDING ALL) PARTITION BY RANGE (event_time)', class_table);
        EXECUTE format('ALTER TABLE mpaudit.events ATTACH PARTITION mpaudit.%I FOR VALUES IN (%L)', class_table, class);
    END IF;
    EXECUTE format('CREATE TABLE mpaudit.%I (LIKE mpaudit.events INCLUDING ALL)', month_table);
    EXECUTE format('ALTER TABLE mpaudit.%I ATTACH PARTITION mpaudit.%I FOR VALUES FROM (%L) TO (%L)', class_table, month_table,
        month AT TIME ZONE 'UTC', (month + interval '1 month') AT TIME ZONE 'UTC');
END $$;
REVOKE ALL ON FUNCTION mpaudit.ensure_partition(text, timestamptz) FROM PUBLIC;
