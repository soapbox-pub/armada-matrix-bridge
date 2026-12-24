-- Custom emoji copied across: an image in the media repository, and the emoji it is
-- on Armada. Reactions with one go together only while it keeps the same image.
CREATE TABLE emoji_copies (
    mxc        TEXT PRIMARY KEY,
    -- What tells one emoji from another there: the `ox` of an encrypted one, another's URL.
    source     TEXT NOT NULL,
    -- Its `emoji` tag, and the `imeta` that opens it if it is encrypted.
    tags       JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX emoji_copies_source ON emoji_copies (source);

-- A post's tags are kept with the first of its events alone.
UPDATE messages SET tags = NULL WHERE part > 0 AND tags IS NOT NULL;
