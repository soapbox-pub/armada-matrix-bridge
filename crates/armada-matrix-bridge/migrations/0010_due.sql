-- An event goes from Matrix once its message runs out on Armada, or is taken back
-- there. Its record goes with it, so one that couldn't be redacted is due again later.
ALTER TABLE messages ADD COLUMN why TEXT;
ALTER TABLE reactions ADD COLUMN expires_at BIGINT;
ALTER TABLE reactions ADD COLUMN why TEXT;
CREATE INDEX messages_due ON messages (expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX reactions_due ON reactions (expires_at) WHERE expires_at IS NOT NULL;

-- An edit may swap a post's files, add some and take some away. So each event of a post
-- from Armada says what it shows of it: its text, a file by its address, or nothing, as
-- one that an edit put in the place of another. NULL is from before this was recorded.
ALTER TABLE messages ADD COLUMN shows TEXT;
-- When the newest edit applied to a post was made, with the first of its events.
ALTER TABLE messages ADD COLUMN edited_ms BIGINT;

-- Nothing ever used these.
DROP TABLE transactions;
ALTER TABLE puppets DROP COLUMN profile_hash;
