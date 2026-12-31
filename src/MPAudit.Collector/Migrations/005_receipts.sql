-- What the collector has answered to the producers. See HLD 13.3.
ALTER TABLE mpaudit.digests
    -- Whether the producer was told that this digest is complete. False again when it sends the digest once more.
    ADD COLUMN confirmed boolean NOT NULL DEFAULT false,
    -- When the producer was last asked for what is missing.
    ADD COLUMN asked_at timestamptz;
ALTER TABLE mpaudit.missing_digests ADD COLUMN asked_at timestamptz;
