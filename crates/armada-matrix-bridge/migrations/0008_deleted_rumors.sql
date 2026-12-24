-- What a deletion took back. The post's own row goes with it, so only this
-- keeps a start, which reads the last of the chat again, from posting it anew.
CREATE TABLE deleted_rumors (
    community_id TEXT NOT NULL REFERENCES communities ON DELETE CASCADE,
    rumor_id     TEXT NOT NULL,
    PRIMARY KEY (community_id, rumor_id)
);
