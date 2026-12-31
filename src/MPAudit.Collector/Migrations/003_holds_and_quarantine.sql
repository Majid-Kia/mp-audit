-- Reading what was refused, and legal holds. See HLD 10.5 and 12.5.

-- The quarantine may hold data of any tenant. A reader sees it only in a transaction that says so, for the same reason
-- as the scopes of 002: a query that is wrong returns nothing.
ALTER TABLE mpaudit.quarantine ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON mpaudit.quarantine FOR SELECT USING (current_setting('mpaudit.quarantine', true) = 'on');
CREATE POLICY collector ON mpaudit.quarantine FOR INSERT WITH CHECK (true);

-- A hold names events by what they are, so it also covers those that arrive later. "selector" is what is in force, or
-- what was asked for while nothing is. "version" counts the steps.
CREATE TABLE mpaudit.legal_holds (
    id uuid PRIMARY KEY,
    scope text NOT NULL CHECK (scope = 'platform' OR scope LIKE 'tenant:_%'),
    state text NOT NULL CHECK (state IN ('requested', 'active', 'rejected', 'change-requested', 'release-requested', 'released')),
    version integer NOT NULL DEFAULT 1,
    selector jsonb NOT NULL,
    case_reference text NOT NULL,
    reason text NOT NULL,
    authority text NOT NULL,
    review_date date,
    document_reference text,
    created_at timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz,
    CHECK ((state = 'released') = (released_at IS NOT NULL))
);
CREATE INDEX legal_holds_scope ON mpaudit.legal_holds (scope, id);

-- What was asked and what was decided. One person asks and another decides: the table refuses anything else.
CREATE TABLE mpaudit.legal_hold_requests (
    id uuid PRIMARY KEY,
    hold_id uuid NOT NULL REFERENCES mpaudit.legal_holds,
    kind text NOT NULL CHECK (kind IN ('activate', 'change', 'release')),
    selector jsonb CHECK ((selector IS NULL) = (kind = 'release')),
    reason text NOT NULL,
    closing_reference text CHECK ((closing_reference IS NOT NULL) = (kind = 'release')),
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now(),
    decision text CHECK (decision IN ('approved', 'rejected', 'replaced')),
    decided_by text,
    decided_at timestamptz,
    note text,
    CHECK ((decision IS NULL) = (decided_by IS NULL) AND (decision IS NULL) = (decided_at IS NULL)),
    CHECK (decision IS NULL OR decision = 'replaced' OR decided_by <> requested_by)
);
CREATE UNIQUE INDEX legal_hold_requests_open ON mpaudit.legal_hold_requests (hold_id) WHERE decision IS NULL;
CREATE INDEX legal_hold_requests_hold ON mpaudit.legal_hold_requests (hold_id, id);

ALTER TABLE mpaudit.legal_holds ENABLE ROW LEVEL SECURITY;
CREATE POLICY keeper ON mpaudit.legal_holds USING (scope = ANY (nullif(current_setting('mpaudit.scopes', true), '')::text[]));
ALTER TABLE mpaudit.legal_hold_requests ENABLE ROW LEVEL SECURITY;
-- The subquery sees only the holds of the policy above.
CREATE POLICY keeper ON mpaudit.legal_hold_requests USING (hold_id IN (SELECT id FROM mpaudit.legal_holds));
