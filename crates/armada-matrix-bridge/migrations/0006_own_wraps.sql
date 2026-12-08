-- Every chat wrap this bridge published, for the bot or a puppet, so that
-- when Armada deletes the Channel it went to, the bridge can delete it from
-- the relays and the files uploaded for it from Blossom (CORD-03 §2). Its
-- owner key derives from the author's key, the address and the rumor
-- (CORD-01 §Deletions), so nothing secret is kept here.
CREATE TABLE own_wraps (
    community_id TEXT NOT NULL REFERENCES communities ON DELETE CASCADE,
    channel_id   TEXT NOT NULL,
    wrap_id      TEXT NOT NULL,
    stream_pk    TEXT NOT NULL,
    author       TEXT NOT NULL,
    rumor_id     TEXT NOT NULL,
    -- The Blossom URLs uploaded for this rumor.
    uploads      TEXT[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (community_id, wrap_id)
);
CREATE INDEX own_wraps_channel ON own_wraps (community_id, channel_id, created_at);
