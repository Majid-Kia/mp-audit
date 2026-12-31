-- Whether everything the producers sent has arrived. See HLD 13.3.

-- One row for each registered producer. The rest of the row is written by the check, once in every round.
CREATE TABLE mpaudit.producers (
    source text PRIMARY KEY,
    registered_at timestamptz NOT NULL DEFAULT now(),
    -- Every digest up to this number was received, or is in missing_digests.
    received_through bigint NOT NULL DEFAULT 0,
    last_digest_at timestamptz,
    missing_events bigint NOT NULL DEFAULT 0,
    missing_digests bigint NOT NULL DEFAULT 0,
    silent boolean NOT NULL DEFAULT false,
    checked_at timestamptz,
    -- After this time the row says nothing about today: the check has stopped.
    valid_until timestamptz
);

-- The digests that are not finished. One is removed when its events are all stored and no number before it is open.
-- The identity and not the number is the key: a service whose database was restored uses numbers again.
CREATE TABLE mpaudit.digests (
    source text NOT NULL,
    id uuid NOT NULL,
    number bigint NOT NULL CHECK (number > 0),
    sent_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    event_ids uuid[] NOT NULL,
    payload_hashes text[] NOT NULL CHECK (cardinality(payload_hashes) = cardinality(event_ids)),
    -- The events that were not in the log at the last check. Null before the first.
    missing uuid[],
    overdue boolean NOT NULL DEFAULT false,
    checked_at timestamptz,
    PRIMARY KEY (source, id)
);
CREATE INDEX digests_number ON mpaudit.digests (source, number);

-- Digests that should exist, because a later one does. What they reported is not known.
CREATE TABLE mpaudit.missing_digests (
    source text NOT NULL,
    number bigint NOT NULL,
    noticed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source, number)
);
