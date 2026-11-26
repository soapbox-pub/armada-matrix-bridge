-- What a mirrored rumor is judged by again when the rules move (CORD-03 §1
-- take-backs): its time to the millisecond and its tags. Rows written before
-- this have neither and are never taken back.
ALTER TABLE messages ADD COLUMN rumor_ms BIGINT;
ALTER TABLE messages ADD COLUMN tags JSONB;
ALTER TABLE reactions ADD COLUMN rumor_ms BIGINT;
ALTER TABLE reactions ADD COLUMN tags JSONB;
