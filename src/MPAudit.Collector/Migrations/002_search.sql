-- Reading the log. See HLD 12.1.

-- A reader sees the scopes it names in the setting mpaudit.scopes, a text[] such as {tenant:a,platform}, and nothing
-- without it. So a query that forgets its tenant returns no rows. This guards against a mistake in a query. It does not
-- guard against code that holds the credentials of the reader, which can name any scope.
ALTER TABLE mpaudit.events ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON mpaudit.events FOR SELECT
    USING (scope = ANY (nullif(current_setting('mpaudit.scopes', true), '')::text[]));
CREATE POLICY collector ON mpaudit.events FOR INSERT WITH CHECK (true);

-- Everything one request did, in every service.
CREATE INDEX events_trace ON mpaudit.events (scope, trace_id) WHERE trace_id IS NOT NULL;
