-- What the services run with, and telling somebody that something is wrong. See HLD 8.3 and 14.3.

-- What a digest says about the service that sent it, by the names the settings have in the audit profile.
ALTER TABLE mpaudit.digests ADD COLUMN settings jsonb;
ALTER TABLE mpaudit.producers
    ADD COLUMN settings jsonb,
    -- One sentence for each setting that is not what the profile says.
    ADD COLUMN settings_differ text[] NOT NULL DEFAULT '{}';

-- The review date somebody was last told about.
ALTER TABLE mpaudit.legal_holds ADD COLUMN review_told date;

-- What somebody should know. The same trouble makes one row in an hour and is counted there, so that a thousand refused
-- messages are one alert. Whoever finds the trouble writes the row, in the transaction of what they found.
CREATE TABLE mpaudit.alerts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind text NOT NULL,
    subject text NOT NULL,
    hour timestamptz NOT NULL,
    text text NOT NULL,
    count bigint NOT NULL DEFAULT 1,
    raised_at timestamptz NOT NULL DEFAULT now(),
    last_at timestamptz NOT NULL DEFAULT now(),
    -- Whoever passes it on moves this ahead first, so that it comes again when they do not get to the end.
    try_at timestamptz NOT NULL DEFAULT now(),
    tries integer NOT NULL DEFAULT 0,
    told_at timestamptz,
    UNIQUE (kind, subject, hour)
);
CREATE INDEX alerts_untold ON mpaudit.alerts (try_at) WHERE told_at IS NULL;

CREATE FUNCTION mpaudit.raise_alert(kind text, subject text, words text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO mpaudit.alerts (kind, subject, hour, text) VALUES (kind, subject, date_trunc('hour', now(), 'UTC'), words)
    ON CONFLICT (kind, subject, hour) DO UPDATE SET count = alerts.count + 1, last_at = now()
$$;

CREATE FUNCTION mpaudit.tell_quarantine() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM mpaudit.raise_alert('quarantine', NEW.destination || ' ' || NEW.reason, format('The audit log refused messages from %s: %s. They are in the quarantine.', NEW.destination, NEW.reason));
    RETURN NULL;
END $$;
CREATE TRIGGER tell AFTER INSERT ON mpaudit.quarantine FOR EACH ROW EXECUTE FUNCTION mpaudit.tell_quarantine();

CREATE FUNCTION mpaudit.tell_gap() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM mpaudit.raise_alert('capture-gap', NEW.producer, format('%s saved changes that it could not record. The gaps are in the audit log.', NEW.producer));
    RETURN NULL;
END $$;
CREATE TRIGGER tell_gap AFTER INSERT ON mpaudit.events FOR EACH ROW WHEN (NEW.category = 'gap') EXECUTE FUNCTION mpaudit.tell_gap();

-- The holds in force whose review date has come and of which nobody was told. Each is returned once for each date.
CREATE FUNCTION mpaudit.take_due_reviews() RETURNS TABLE (id uuid, scope text, version integer, review_date date)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE mpaudit.legal_holds h SET review_told = h.review_date
    WHERE h.state IN ('active', 'change-requested', 'release-requested') AND h.review_date <= (now() AT TIME ZONE 'UTC')::date AND h.review_told IS DISTINCT FROM h.review_date
    RETURNING h.id, h.scope, h.version, h.review_date
$$;

REVOKE ALL ON FUNCTION mpaudit.raise_alert(text, text, text), mpaudit.tell_quarantine(), mpaudit.tell_gap(), mpaudit.take_due_reviews() FROM PUBLIC;
