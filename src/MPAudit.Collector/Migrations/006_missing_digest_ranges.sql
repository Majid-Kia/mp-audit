-- A row stands for all numbers from "number" to "through". After a restore of an old backup, or in a new audit database,
-- a service may be millions of digests ahead, and one row for each would be too many to keep.
ALTER TABLE mpaudit.missing_digests ADD COLUMN through bigint;
UPDATE mpaudit.missing_digests SET through = number;
ALTER TABLE mpaudit.missing_digests ALTER COLUMN through SET NOT NULL, ADD CHECK (through >= number);
