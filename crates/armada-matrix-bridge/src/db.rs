//! Postgres access. Queries are plain runtime-checked SQL; the schema is in
//! `migrations/`.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use tokio_postgres::types::ToSql;
use tokio_postgres::{NoTls, Row};

use crate::keys::KeyRing;
use concord::community::Membership;

/// Schema migrations, applied in order and recorded in `schema_migrations`.
const MIGRATIONS: &[(i32, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_linked_rooms.sql")),
    (3, include_str!("../migrations/0003_bridged_role.sql")),
    (4, include_str!("../migrations/0004_judged_rows.sql")),
    (5, include_str!("../migrations/0005_status_reason.sql")),
    (6, include_str!("../migrations/0006_own_wraps.sql")),
    (7, include_str!("../migrations/0007_held_invites.sql")),
    (8, include_str!("../migrations/0008_deleted_rumors.sql")),
    (9, include_str!("../migrations/0009_emoji_copies.sql")),
    (10, include_str!("../migrations/0010_due.sql")),
];

#[derive(Clone)]
pub struct Db {
    pool: Pool,
    keys: KeyRing,
}

/// What was known of a Direct Invite's wrap when it arrived ([`Db::mark_direct_invite`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteMark {
    New,
    /// Seen, and its channel keys still held for a Grant.
    Held,
    Seen,
}

#[derive(Clone, Debug)]
pub struct CommunityRow {
    pub community_id: String,
    pub membership: Vec<u8>,
    pub status: String,
    pub approval_code: Option<String>,
    pub requested_by: String,
    pub approved_by: Option<String>,
    pub space_room_id: Option<String>,
    pub management_room: Option<String>,
    pub mode: String,
    pub bridged_role: Option<String>,
    /// Why it was revoked.
    pub status_reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PortalRow {
    pub community_id: String,
    pub channel_id: String,
    pub room_id: String,
    pub enabled: bool,
    pub encrypted: bool,
    pub name: String,
}

// Rows mirror their tables whole, read or not.
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct MessageRow {
    pub room_id: String,
    pub event_id: String,
    pub community_id: String,
    pub channel_id: String,
    pub rumor_id: String,
    pub part: i32,
    pub kind: i32,
    pub author: String,
    pub origin: String,
    pub thread_root: Option<String>,
    pub expires_at: Option<i64>,
    /// Why it is to go, if it is.
    pub why: Option<String>,
    /// On the first row of a post: when it was made, and the newest edit applied to it.
    pub rumor_ms: Option<i64>,
    pub edited_ms: Option<i64>,
    /// What the event shows of a post from Armada: "" for nothing of its own, `None` from
    /// before this was recorded.
    pub shows: Option<String>,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ReactionRow {
    pub room_id: String,
    pub event_id: String,
    pub community_id: String,
    pub rumor_id: String,
    pub target_rumor_id: String,
    pub author: String,
    pub key: String,
    pub origin: String,
}

/// Whose a rumor that is on Matrix is, and where on Armada.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mirrored {
    pub author: String,
    pub kind: u16,
    pub channel_id: String,
}

/// A Matrix event that is to go: its message ran out on Armada, or was taken back there.
#[derive(Clone, Debug)]
pub struct Due {
    pub room_id: String,
    pub event_id: String,
    pub author: String,
    /// Sent by its author's ghost, rather than on Matrix.
    pub by_ghost: bool,
    /// Why it was taken back, unless it ran out.
    pub why: Option<String>,
}

/// A chat wrap this bridge published (`own_wraps`).
#[derive(Clone, Debug)]
pub struct OwnWrapRow {
    pub channel_id: String,
    pub wrap_id: String,
    pub stream_pk: String,
    pub author: String,
    pub rumor_id: String,
    pub uploads: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct GhostRow {
    pub pubkey: String,
    pub mxid: String,
    pub registered: bool,
    pub displayname: Option<String>,
    pub avatar_url: Option<String>,
    pub avatar_mxc: Option<String>,
    pub profile_at: i64,
}

impl Db {
    pub async fn connect(url: &str, max: u32, keys: KeyRing) -> Result<Db> {
        let config: tokio_postgres::Config = url.parse().context("parsing database.url")?;
        let manager = Manager::from_config(config, NoTls, ManagerConfig { recycling_method: RecyclingMethod::Fast });
        let pool = Pool::builder(manager).max_size(max as usize).build()?;
        let db = Db { pool, keys };
        db.migrate().await?;
        Ok(db)
    }

    async fn migrate(&self) -> Result<()> {
        let mut client = self.pool.get().await?;
        client.batch_execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INT PRIMARY KEY)").await?;
        for (version, sql) in MIGRATIONS {
            let tx = client.transaction().await?;
            // Serialize concurrent starts.
            tx.batch_execute("LOCK TABLE schema_migrations IN EXCLUSIVE MODE").await?;
            let done = tx.query_opt("SELECT 1 FROM schema_migrations WHERE version = $1", &[version]).await?.is_some();
            if !done {
                tx.batch_execute(sql).await.with_context(|| format!("migration {version}"))?;
                tx.execute("INSERT INTO schema_migrations (version) VALUES ($1)", &[version]).await?;
            }
            tx.commit().await?;
        }
        Ok(())
    }

    async fn exec(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<u64> {
        Ok(self.pool.get().await?.execute(sql, params).await?)
    }

    async fn all(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Vec<Row>> {
        Ok(self.pool.get().await?.query(sql, params).await?)
    }

    async fn one(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Option<Row>> {
        Ok(self.pool.get().await?.query_opt(sql, params).await?)
    }

    // ── Communities ─────────────────────────────────────────────────────────

    pub fn open_membership(&self, row: &CommunityRow) -> Result<Membership> {
        Ok(serde_json::from_slice(&self.keys.unseal(&row.membership)?)?)
    }

    pub async fn communities(&self) -> Result<Vec<CommunityRow>> {
        Ok(self.all(&format!("SELECT {COMMUNITY_COLS} FROM communities"), &[]).await?.iter().map(CommunityRow::from).collect())
    }

    pub async fn community(&self, id: &str) -> Result<Option<CommunityRow>> {
        Ok(self.one(&format!("SELECT {COMMUNITY_COLS} FROM communities WHERE community_id = $1"), &[&id]).await?.as_ref().map(CommunityRow::from))
    }

    pub async fn insert_community(&self, m: &Membership, mode: &str, code: Option<&str>, requested_by: &str, management_room: Option<&str>) -> Result<()> {
        let sealed = self.keys.seal(&serde_json::to_vec(m)?);
        self.exec(
            "INSERT INTO communities (community_id, membership, status, approval_code, requested_by, management_room, mode) VALUES ($1, $2, 'pending', $3, $4, $5, $6)",
            &[&m.community_id, &sealed, &code, &requested_by, &management_room, &mode],
        )
        .await?;
        Ok(())
    }

    pub async fn save_membership(&self, m: &Membership) -> Result<()> {
        let sealed = self.keys.seal(&serde_json::to_vec(m)?);
        self.exec("UPDATE communities SET membership = $2, updated_at = now() WHERE community_id = $1", &[&m.community_id, &sealed]).await?;
        Ok(())
    }

    pub async fn set_status(&self, id: &str, status: &str, approved_by: Option<&str>) -> Result<()> {
        self.exec(
            "UPDATE communities SET status = $2, approved_by = COALESCE($3, approved_by), status_reason = NULL, updated_at = now() WHERE community_id = $1",
            &[&id, &status, &approved_by],
        )
        .await?;
        Ok(())
    }

    pub async fn revoke(&self, id: &str, reason: &str) -> Result<()> {
        self.exec("UPDATE communities SET status = 'revoked', status_reason = $2, updated_at = now() WHERE community_id = $1", &[&id, &reason]).await?;
        Ok(())
    }

    pub async fn set_space(&self, id: &str, space: &str) -> Result<()> {
        self.exec("UPDATE communities SET space_room_id = $2 WHERE community_id = $1", &[&id, &space]).await?;
        Ok(())
    }

    pub async fn set_bridged_role(&self, id: &str, role: Option<&str>) -> Result<()> {
        self.exec("UPDATE communities SET bridged_role = $2, updated_at = now() WHERE community_id = $1", &[&id, &role]).await?;
        Ok(())
    }

    pub async fn pending_count(&self, requested_by: &str) -> Result<i64> {
        let row = self.one("SELECT count(*) FROM communities WHERE status = 'pending' AND requested_by = $1", &[&requested_by]).await?;
        Ok(row.map(|r| r.get(0)).unwrap_or(0))
    }

    /// Pending requests nobody on Armada approved within `days`.
    pub async fn stale_pending(&self, days: i32) -> Result<Vec<String>> {
        let rows = self.all("SELECT community_id FROM communities WHERE status = 'pending' AND created_at < now() - make_interval(days => $1)", &[&days]).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    pub async fn delete_community(&self, id: &str) -> Result<()> {
        self.exec("DELETE FROM communities WHERE community_id = $1", &[&id]).await?;
        Ok(())
    }

    // ── Plane wraps ─────────────────────────────────────────────────────────

    pub async fn store_wrap(&self, cid: &str, plane: &str, event: &nostr::prelude::Event) -> Result<bool> {
        let json: serde_json::Value = serde_json::from_str(&event.as_json())?;
        let n = self
            .exec(
                "INSERT INTO plane_wraps (community_id, plane, wrap_id, stream_pk, created_at, event) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
                &[&cid, &plane, &event.id.to_hex(), &event.pubkey.to_hex(), &(event.created_at.as_secs() as i64), &json],
            )
            .await?;
        Ok(n > 0)
    }

    pub async fn wraps(&self, cid: &str, plane: &str) -> Result<Vec<nostr::prelude::Event>> {
        let rows = self.all("SELECT event FROM plane_wraps WHERE community_id = $1 AND plane = $2 ORDER BY created_at", &[&cid, &plane]).await?;
        Ok(rows.iter().filter_map(|r| nostr::prelude::Event::from_json(r.get::<_, serde_json::Value>(0).to_string()).ok()).collect())
    }

    // ── Own wraps ───────────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn record_own_wrap(&self, cid: &str, channel: &str, wrap_id: &str, stream_pk: &str, author: &str, rumor_id: &str, uploads: &[String]) -> Result<()> {
        self.exec(
            "INSERT INTO own_wraps (community_id, channel_id, wrap_id, stream_pk, author, rumor_id, uploads) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            &[&cid, &channel, &wrap_id, &stream_pk, &author, &rumor_id, &uploads],
        )
        .await?;
        Ok(())
    }

    /// The oldest `limit` wraps this bridge sent to any of `channels`.
    pub async fn own_wraps_in(&self, cid: &str, channels: &[String], limit: i64) -> Result<Vec<OwnWrapRow>> {
        let rows = self
            .all(
                "SELECT channel_id, wrap_id, stream_pk, author, rumor_id, uploads FROM own_wraps WHERE community_id = $1 AND channel_id = ANY($2) ORDER BY created_at LIMIT $3",
                &[&cid, &channels, &limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| OwnWrapRow { channel_id: r.get(0), wrap_id: r.get(1), stream_pk: r.get(2), author: r.get(3), rumor_id: r.get(4), uploads: r.get(5) })
            .collect())
    }

    pub async fn forget_own_wrap(&self, cid: &str, wrap_id: &str) -> Result<()> {
        self.exec("DELETE FROM own_wraps WHERE community_id = $1 AND wrap_id = $2", &[&cid, &wrap_id]).await?;
        Ok(())
    }

    /// Whether a blob uploaded for a rumor in `channel` is named anywhere
    /// else this bridge knows of: another of its own rumors, or a message it
    /// mirrored outside the Channel (a forward carries the `imeta`).
    pub async fn upload_used_elsewhere(&self, cid: &str, channel: &str, url: &str, hash: &str) -> Result<bool> {
        let own = self
            .one("SELECT 1 FROM own_wraps WHERE $3 = ANY(uploads) AND NOT (community_id = $1 AND channel_id = $2) LIMIT 1", &[&cid, &channel, &url])
            .await?
            .is_some();
        if own {
            return Ok(true);
        }
        let pattern = format!("%{hash}%");
        Ok(self
            .one("SELECT 1 FROM messages WHERE tags::text LIKE $3 AND NOT (community_id = $1 AND channel_id = $2) LIMIT 1", &[&cid, &channel, &pattern])
            .await?
            .is_some())
    }

    // ── Portals ─────────────────────────────────────────────────────────────

    pub async fn portals(&self) -> Result<Vec<PortalRow>> {
        let rows = self.all("SELECT community_id, channel_id, room_id, enabled, encrypted, name FROM portals", &[]).await?;
        Ok(rows
            .iter()
            .map(|r| PortalRow { community_id: r.get(0), channel_id: r.get(1), room_id: r.get(2), enabled: r.get(3), encrypted: r.get(4), name: r.get(5) })
            .collect())
    }

    pub async fn insert_portal(&self, cid: &str, channel: &str, room: &str, encrypted: bool, name: &str) -> Result<()> {
        self.exec(
            "INSERT INTO portals (community_id, channel_id, room_id, encrypted, name) VALUES ($1, $2, $3, $4, $5)",
            &[&cid, &channel, &room, &encrypted, &name],
        )
        .await?;
        Ok(())
    }

    pub async fn delete_portal(&self, room: &str) -> Result<()> {
        self.exec("DELETE FROM portals WHERE room_id = $1", &[&room]).await?;
        Ok(())
    }

    pub async fn update_portal(&self, room: &str, enabled: bool, name: &str) -> Result<()> {
        self.exec("UPDATE portals SET enabled = $2, name = $3 WHERE room_id = $1", &[&room, &enabled, &name]).await?;
        Ok(())
    }

    pub async fn set_portal_encrypted(&self, room: &str) -> Result<()> {
        self.exec("UPDATE portals SET encrypted = true WHERE room_id = $1", &[&room]).await?;
        Ok(())
    }

    pub async fn channel_settings(&self, cid: &str) -> Result<Vec<(String, bool)>> {
        let rows = self.all("SELECT channel_id, enabled FROM channel_settings WHERE community_id = $1", &[&cid]).await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    pub async fn set_channel_setting(&self, cid: &str, channel: &str, enabled: bool, by: &str) -> Result<()> {
        self.exec(
            "INSERT INTO channel_settings (community_id, channel_id, enabled, changed_by) VALUES ($1, $2, $3, $4)
             ON CONFLICT (community_id, channel_id) DO UPDATE SET enabled = $3, changed_by = $4",
            &[&cid, &channel, &enabled, &by],
        )
        .await?;
        Ok(())
    }

    // ── Messages ────────────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_message(
        &self,
        room: &str,
        event_id: &str,
        cid: &str,
        channel: &str,
        rumor_id: &str,
        part: i32,
        kind: u16,
        author: &str,
        origin: &str,
        thread_root: Option<&str>,
        expires_at: Option<u64>,
        shows: Option<&str>,
    ) -> Result<()> {
        self.exec(
            "INSERT INTO messages (room_id, event_id, community_id, channel_id, rumor_id, part, kind, author, origin, thread_root, expires_at, shows)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT DO NOTHING",
            &[&room, &event_id, &cid, &channel, &rumor_id, &part, &(kind as i32), &author, &origin, &thread_root, &expires_at.map(|e| e as i64), &shows],
        )
        .await?;
        Ok(())
    }

    pub async fn messages_by_rumor(&self, cid: &str, rumor_id: &str) -> Result<Vec<MessageRow>> {
        let rows = self.all(&format!("SELECT {MESSAGE_COLS} FROM messages WHERE community_id = $1 AND rumor_id = $2 ORDER BY part"), &[&cid, &rumor_id]).await?;
        Ok(rows.iter().map(MessageRow::from).collect())
    }

    /// The tags of an Armada post mirrored to Matrix, as its edits have left them. They
    /// are kept with the first of its events.
    pub async fn rumor_tags(&self, cid: &str, rumor_id: &str) -> Result<Vec<Vec<String>>> {
        let row = self.one("SELECT tags FROM messages WHERE community_id = $1 AND rumor_id = $2 AND part = 0 AND tags IS NOT NULL LIMIT 1", &[&cid, &rumor_id]).await?;
        Ok(row.and_then(|r| serde_json::from_value(r.get(0)).ok()).unwrap_or_default())
    }

    /// Record an event that an edit of `post` is or became: one more of the post's, so that
    /// what takes those back takes it too. It has `shows` in the place of the event `instead`,
    /// or shows it itself.
    pub async fn insert_edit(&self, post: &MessageRow, event_id: &str, instead: Option<&str>, shows: &str) -> Result<()> {
        self.exec(
            // By what is known of the post, whose rows are gone if it ran out meanwhile.
            "WITH edited AS (UPDATE messages SET shows = $3 WHERE room_id = $1 AND event_id = $4)
             INSERT INTO messages (room_id, event_id, community_id, channel_id, rumor_id, part, kind, author, origin, thread_root, expires_at, shows)
             SELECT $1, $2, $5, $6, $7, coalesce(max(part) + 1, 0), $8::int, $9, $10, $11, $12::bigint, CASE WHEN $4::text IS NULL THEN $3 ELSE '' END
               FROM messages WHERE community_id = $5 AND rumor_id = $7
             ON CONFLICT DO NOTHING",
            &[
                &post.room_id,
                &event_id,
                &shows,
                &instead,
                &post.community_id,
                &post.channel_id,
                &post.rumor_id,
                &i32::from(concord::kinds::EDIT),
                &post.author,
                &post.origin,
                &post.thread_root,
                &post.expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// Record that `post` has an edit made at `ms` applied, and the tags it has with it.
    pub async fn note_edited(&self, post: &MessageRow, ms: u64, tags: &[Vec<String>]) -> Result<()> {
        let tags = serde_json::to_value(tags)?;
        self.exec("UPDATE messages SET edited_ms = $3, tags = $4 WHERE room_id = $1 AND event_id = $2", &[&post.room_id, &post.event_id, &(ms as i64), &tags]).await?;
        Ok(())
    }

    /// Record what an event from before shows.
    pub async fn set_shows(&self, row: &MessageRow, shows: &str) -> Result<()> {
        self.exec("UPDATE messages SET shows = $3 WHERE room_id = $1 AND event_id = $2", &[&row.room_id, &row.event_id, &shows]).await?;
        Ok(())
    }

    pub async fn message_by_event(&self, room: &str, event_id: &str) -> Result<Option<MessageRow>> {
        Ok(self.one(&format!("SELECT {MESSAGE_COLS} FROM messages WHERE room_id = $1 AND event_id = $2"), &[&room, &event_id]).await?.as_ref().map(MessageRow::from))
    }

    /// Whether a post is mirrored, or anything was until a deletion took it back. One that
    /// a stop cut short isn't: it is yet to be judged by anything (`note_judged`).
    pub async fn has_rumor(&self, cid: &str, rumor_id: &str) -> Result<bool> {
        let sql = "SELECT 1 FROM messages WHERE community_id = $1 AND rumor_id = $2 AND part = 0 AND (rumor_ms IS NOT NULL OR shows IS NULL)
                   UNION ALL SELECT 1 FROM deleted_rumors WHERE community_id = $1 AND rumor_id = $2 LIMIT 1";
        Ok(self.one(sql, &[&cid, &rumor_id]).await?.is_some())
    }

    /// What is known of a rumor that is on Matrix. A reaction is in the Channel of the
    /// post it is to.
    pub async fn mirrored(&self, cid: &str, rumor_id: &str) -> Result<Option<Mirrored>> {
        let sql = "(SELECT author, kind, channel_id FROM messages WHERE community_id = $1 AND rumor_id = $2 ORDER BY part LIMIT 1)
                   UNION ALL
                   (SELECT r.author, 7, m.channel_id FROM reactions r JOIN messages m ON m.community_id = r.community_id AND m.rumor_id = r.target_rumor_id
                     WHERE r.community_id = $1 AND r.rumor_id = $2 LIMIT 1)
                   LIMIT 1";
        let row = self.one(sql, &[&cid, &rumor_id]).await?;
        Ok(row.map(|r| Mirrored { author: r.get(0), kind: r.get::<_, i32>(1) as u16, channel_id: r.get(2) }))
    }

    /// Remember that a rumor is done with, as one is that a deletion took back: its wrap
    /// may be read again, and is not to be mirrored again.
    pub async fn note_deleted(&self, cid: &str, rumor_id: &str) -> Result<()> {
        self.exec("INSERT INTO deleted_rumors (community_id, rumor_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[&cid, &rumor_id]).await?;
        Ok(())
    }

    pub async fn delete_messages_by_rumor(&self, cid: &str, rumor_id: &str) -> Result<()> {
        self.exec("DELETE FROM messages WHERE community_id = $1 AND rumor_id = $2", &[&cid, &rumor_id]).await?;
        Ok(())
    }

    // ── What goes from Matrix ───────────────────────────────────────────────

    /// Have what a rumor is on Matrix go, for the reason `why` gives.
    pub async fn let_go(&self, cid: &str, rumor_id: &str, why: &str) -> Result<()> {
        for table in ["messages", "reactions"] {
            self.exec(&format!("UPDATE {table} SET expires_at = 0, why = $3 WHERE community_id = $1 AND rumor_id = $2"), &[&cid, &rumor_id, &why]).await?;
        }
        Ok(())
    }

    /// Have one event of a post go, which it goes on without.
    pub async fn let_go_event(&self, row: &MessageRow, why: &str) -> Result<()> {
        self.exec("UPDATE messages SET expires_at = 0, why = $3, shows = '' WHERE room_id = $1 AND event_id = $2", &[&row.room_id, &row.event_id, &why]).await?;
        Ok(())
    }

    /// Have all that these Armada members' rumors became on Matrix go.
    pub async fn let_go_of(&self, cid: &str, authors: &[String], why: &str) -> Result<()> {
        for table in ["messages", "reactions"] {
            let sql = format!("UPDATE {table} SET expires_at = 0, why = $3 WHERE community_id = $1 AND author = ANY($2) AND origin = 'armada'");
            self.exec(&sql, &[&cid, &authors, &why]).await?;
        }
        Ok(())
    }

    /// What is to go by `now`, of one community or of every one, those no longer
    /// bridged included.
    pub async fn due(&self, cid: Option<&str>, now: u64, limit: i64) -> Result<Vec<Due>> {
        let of = |table: &str| {
            format!("SELECT room_id, event_id, author, origin = 'armada', why, expires_at FROM {table} WHERE expires_at <= $1 AND ($2::text IS NULL OR community_id = $2)")
        };
        let sql = format!("{} UNION ALL {} ORDER BY 6 LIMIT $3", of("messages"), of("reactions"));
        let rows = self.all(&sql, &[&(now as i64), &cid, &limit]).await?;
        Ok(rows.iter().map(|r| Due { room_id: r.get(0), event_id: r.get(1), author: r.get(2), by_ghost: r.get(3), why: r.get(4) }).collect())
    }

    /// Whether something that an Armada member's ghost sent to a room is yet to be taken
    /// back there.
    pub async fn is_owed(&self, room: &str, author: &str) -> Result<bool> {
        let of = |table: &str| format!("SELECT 1 FROM {table} WHERE room_id = $1 AND author = $2 AND origin = 'armada' AND why IS NOT NULL");
        let sql = format!("{} UNION ALL {} LIMIT 1", of("messages"), of("reactions"));
        Ok(self.one(&sql, &[&room, &author]).await?.is_some())
    }

    /// Drop the record of an event that went.
    pub async fn gone(&self, due: &Due) -> Result<()> {
        for table in ["messages", "reactions"] {
            self.exec(&format!("DELETE FROM {table} WHERE room_id = $1 AND event_id = $2"), &[&due.room_id, &due.event_id]).await?;
        }
        Ok(())
    }

    /// Leave an event that wouldn't go until `at`.
    pub async fn put_off(&self, due: &Due, at: u64) -> Result<()> {
        for table in ["messages", "reactions"] {
            self.exec(&format!("UPDATE {table} SET expires_at = $3 WHERE room_id = $1 AND event_id = $2"), &[&due.room_id, &due.event_id, &(at as i64)]).await?;
        }
        Ok(())
    }

    /// Record what an Armada rumor mirrored to Matrix is judged by.
    pub async fn note_judged(&self, cid: &str, rumor_id: &str, ms: u64, tags: &[Vec<String>]) -> Result<()> {
        let tags = serde_json::to_value(tags)?;
        for post in ["messages SET rumor_ms = $3, tags = $4 WHERE part = 0 AND", "reactions SET rumor_ms = $3, tags = $4 WHERE"] {
            self.exec(&format!("UPDATE {post} community_id = $1 AND rumor_id = $2"), &[&cid, &rumor_id, &(ms as i64), &tags]).await?;
        }
        Ok(())
    }

    /// The newest Armada rumors mirrored into `room`, by `author` if given,
    /// with what they are judged by: `(rumor id, author, kind, ms, tags)`.
    pub async fn judged_in_room(&self, cid: &str, room: &str, author: Option<&str>, limit: i64) -> Result<Vec<(String, String, u16, u64, Vec<Vec<String>>)>> {
        let rows = self
            .all(
                "SELECT rumor_id, author, kind, rumor_ms, tags FROM messages
                   WHERE community_id = $1 AND room_id = $2 AND origin = 'armada' AND rumor_ms IS NOT NULL AND part = 0 AND ($3::text IS NULL OR author = $3)
                 UNION ALL
                 SELECT rumor_id, author, 7, rumor_ms, tags FROM reactions
                   WHERE community_id = $1 AND room_id = $2 AND origin = 'armada' AND rumor_ms IS NOT NULL AND ($3::text IS NULL OR author = $3)
                 ORDER BY 4 DESC LIMIT $4",
                &[&cid, &room, &author, &limit],
            )
            .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let kind: i32 = r.get(2);
                let ms: i64 = r.get(3);
                let tags: serde_json::Value = r.get(4);
                (r.get(0), r.get(1), kind as u16, ms as u64, serde_json::from_value(tags).unwrap_or_default())
            })
            .collect())
    }

    // ── Reactions ───────────────────────────────────────────────────────────

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_reaction(
        &self,
        room: &str,
        event_id: &str,
        cid: &str,
        rumor_id: &str,
        target: &str,
        author: &str,
        key: &str,
        origin: &str,
        expires_at: Option<u64>,
    ) -> Result<()> {
        self.exec(
            "INSERT INTO reactions (room_id, event_id, community_id, rumor_id, target_rumor_id, author, key, origin, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
            &[&room, &event_id, &cid, &rumor_id, &target, &author, &key, &origin, &expires_at.map(|e| e as i64)],
        )
        .await?;
        Ok(())
    }

    pub async fn reaction_by_rumor(&self, cid: &str, rumor_id: &str) -> Result<Option<ReactionRow>> {
        Ok(self.one(&format!("SELECT {REACTION_COLS} FROM reactions WHERE community_id = $1 AND rumor_id = $2"), &[&cid, &rumor_id]).await?.as_ref().map(ReactionRow::from))
    }

    pub async fn reaction_by_event(&self, room: &str, event_id: &str) -> Result<Option<ReactionRow>> {
        Ok(self.one(&format!("SELECT {REACTION_COLS} FROM reactions WHERE room_id = $1 AND event_id = $2"), &[&room, &event_id]).await?.as_ref().map(ReactionRow::from))
    }

    /// Whether something that Matrix sent, or was sent, is recorded.
    pub async fn has_event(&self, room: &str, event_id: &str) -> Result<bool> {
        let sql = "SELECT 1 FROM messages WHERE room_id = $1 AND event_id = $2 UNION ALL SELECT 1 FROM reactions WHERE room_id = $1 AND event_id = $2 LIMIT 1";
        Ok(self.one(sql, &[&room, &event_id]).await?.is_some())
    }

    pub async fn delete_reaction(&self, room: &str, event_id: &str) -> Result<()> {
        self.exec("DELETE FROM reactions WHERE room_id = $1 AND event_id = $2", &[&room, &event_id]).await?;
        Ok(())
    }

    // ── Custom emoji ────────────────────────────────────────────────────────

    pub async fn insert_emoji_copy(&self, mxc: &str, source: &str, tags: &[Vec<String>]) -> Result<()> {
        let tags = serde_json::to_value(tags)?;
        self.exec("INSERT INTO emoji_copies (mxc, source, tags) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", &[&mxc, &source, &tags]).await?;
        Ok(())
    }

    /// The images of Armada's emoji `sources`, the first there was of each.
    pub async fn emoji_images(&self, sources: &[&str]) -> Result<HashMap<String, String>> {
        let rows = self.all("SELECT DISTINCT ON (source) source, mxc FROM emoji_copies WHERE source = ANY($1) ORDER BY source, created_at", &[&sources]).await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    /// The tags of the emoji on Armada whose images `mxcs` are.
    pub async fn emoji_tags(&self, mxcs: &[&str]) -> Result<HashMap<String, Vec<Vec<String>>>> {
        let rows = self.all("SELECT mxc, tags FROM emoji_copies WHERE mxc = ANY($1)", &[&mxcs]).await?;
        Ok(rows.iter().filter_map(|r| Some((r.get(0), serde_json::from_value(r.get(1)).ok()?))).collect())
    }

    // ── Ghosts and puppets ──────────────────────────────────────────────────

    pub async fn ghost(&self, pubkey: &str) -> Result<Option<GhostRow>> {
        let row = self.one("SELECT pubkey, mxid, registered, displayname, avatar_url, avatar_mxc, profile_at FROM ghosts WHERE pubkey = $1", &[&pubkey]).await?;
        Ok(row.map(|r| GhostRow {
            pubkey: r.get(0),
            mxid: r.get(1),
            registered: r.get(2),
            displayname: r.get(3),
            avatar_url: r.get(4),
            avatar_mxc: r.get(5),
            profile_at: r.get(6),
        }))
    }

    pub async fn upsert_ghost(&self, g: &GhostRow) -> Result<()> {
        self.exec(
            "INSERT INTO ghosts (pubkey, mxid, registered, displayname, avatar_url, avatar_mxc, profile_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (pubkey) DO UPDATE SET registered = $3, displayname = $4, avatar_url = $5, avatar_mxc = $6, profile_at = $7",
            &[&g.pubkey, &g.mxid, &g.registered, &g.displayname, &g.avatar_url, &g.avatar_mxc, &g.profile_at],
        )
        .await?;
        Ok(())
    }

    pub async fn puppet_mxid(&self, pubkey: &str) -> Result<Option<String>> {
        Ok(self.one("SELECT mxid FROM puppets WHERE pubkey = $1", &[&pubkey]).await?.map(|r| r.get(0)))
    }

    /// Those of `pubkeys` that are puppets.
    pub async fn puppets_among(&self, pubkeys: &[String]) -> Result<HashSet<String>> {
        Ok(self.all("SELECT pubkey FROM puppets WHERE pubkey = ANY($1)", &[&pubkeys]).await?.iter().map(|r| r.get(0)).collect())
    }

    /// The Matrix users behind whichever of `pubkeys` are puppets.
    pub async fn puppet_mxids(&self, pubkeys: &[String]) -> Result<Vec<String>> {
        Ok(self.all("SELECT mxid FROM puppets WHERE pubkey = ANY($1)", &[&pubkeys]).await?.iter().map(|r| r.get(0)).collect())
    }

    pub async fn upsert_puppet(&self, pubkey: &str, mxid: &str) -> Result<()> {
        self.exec("INSERT INTO puppets (pubkey, mxid) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[&pubkey, &mxid]).await?;
        Ok(())
    }

    pub async fn puppet_joined(&self, cid: &str, pubkey: &str, epoch: u64) -> Result<bool> {
        Ok(self.one("SELECT 1 FROM puppet_joins WHERE community_id = $1 AND pubkey = $2 AND root_epoch = $3", &[&cid, &pubkey, &(epoch as i64)]).await?.is_some())
    }

    /// Puppets joined at this root epoch.
    pub async fn joined_puppets(&self, cid: &str, epoch: u64) -> Result<Vec<String>> {
        let rows = self.all("SELECT pubkey FROM puppet_joins WHERE community_id = $1 AND root_epoch = $2", &[&cid, &(epoch as i64)]).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    pub async fn set_puppet_joined(&self, cid: &str, pubkey: &str, epoch: u64) -> Result<()> {
        self.exec(
            "INSERT INTO puppet_joins (community_id, pubkey, root_epoch) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            &[&cid, &pubkey, &(epoch as i64)],
        )
        .await?;
        Ok(())
    }

    // ── Room membership cache ───────────────────────────────────────────────

    pub async fn is_room_member(&self, room: &str, mxid: &str) -> Result<bool> {
        Ok(self.one("SELECT 1 FROM room_members WHERE room_id = $1 AND mxid = $2", &[&room, &mxid]).await?.is_some())
    }

    pub async fn room_members(&self, room: &str) -> Result<Vec<String>> {
        Ok(self.all("SELECT mxid FROM room_members WHERE room_id = $1", &[&room]).await?.iter().map(|r| r.get(0)).collect())
    }

    pub async fn set_room_member(&self, room: &str, mxid: &str, joined: bool) -> Result<()> {
        if joined {
            self.exec("INSERT INTO room_members (room_id, mxid) VALUES ($1, $2) ON CONFLICT DO NOTHING", &[&room, &mxid]).await?;
        } else {
            self.exec("DELETE FROM room_members WHERE room_id = $1 AND mxid = $2", &[&room, &mxid]).await?;
        }
        Ok(())
    }

    // ── Cursors, invites, management rooms ──────────────────────────────────

    /// The newest event taken in under `scope`, from any relay. A relay's row
    /// moves only when it delivers something first, so the oldest of them can
    /// be months behind one that is merely slower.
    pub async fn cursor(&self, scope: &str) -> Result<Option<u64>> {
        Ok(self.one("SELECT MAX(newest) FROM cursors WHERE scope = $1", &[&scope]).await?.and_then(|r| r.get::<_, Option<i64>>(0)).map(|n| n as u64))
    }

    pub async fn bump_cursor(&self, scope: &str, relay: &str, newest: u64) -> Result<()> {
        self.exec(
            "INSERT INTO cursors (scope, relay, newest) VALUES ($1, $2, $3) ON CONFLICT (scope, relay) DO UPDATE SET newest = GREATEST(cursors.newest, $3)",
            &[&scope, &relay, &(newest as i64)],
        )
        .await?;
        Ok(())
    }

    /// Note a Direct Invite's wrap as seen, and say what was known of it. A wrap
    /// taken is never forgotten (only one whose join never went through is, by
    /// [`Self::unmark_direct_invite`]), so none seen before reads as new.
    pub async fn mark_direct_invite(&self, wrap_id: &str, cid: Option<&str>, inviter: Option<&str>) -> Result<InviteMark> {
        let n = self
            .exec("INSERT INTO direct_invites (wrap_id, community_id, inviter) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", &[&wrap_id, &cid, &inviter])
            .await?;
        if n > 0 {
            return Ok(InviteMark::New);
        }
        let held = self.one("SELECT held_until > now() FROM direct_invites WHERE wrap_id = $1", &[&wrap_id]).await?;
        Ok(if held.and_then(|row| row.get::<_, Option<bool>>(0)) == Some(true) { InviteMark::Held } else { InviteMark::Seen })
    }

    /// Forget a Direct Invite seen, so a later start takes it again.
    pub async fn unmark_direct_invite(&self, wrap_id: &str) -> Result<()> {
        self.exec("DELETE FROM direct_invites WHERE wrap_id = $1", &[&wrap_id]).await?;
        Ok(())
    }

    /// Hold a Direct Invite's wrap until `until` (unix seconds): a re-delivery, or
    /// a restart's replay of the inbox, takes it to its community again.
    pub async fn hold_direct_invite(&self, wrap_id: &str, until: u64) -> Result<()> {
        self.exec("UPDATE direct_invites SET held_until = to_timestamp($2) WHERE wrap_id = $1", &[&wrap_id, &(until as f64)]).await?;
        Ok(())
    }

    /// Nothing of a Direct Invite's wrap waits any more.
    pub async fn settle_direct_invite(&self, wrap_id: &str) -> Result<()> {
        self.exec("UPDATE direct_invites SET held_until = NULL WHERE wrap_id = $1", &[&wrap_id]).await?;
        Ok(())
    }

    /// Who invited the bot to a room, and whether it is a DM.
    pub async fn management_room(&self, room: &str) -> Result<Option<(String, bool)>> {
        Ok(self.one("SELECT mxid, direct FROM management_rooms WHERE room_id = $1", &[&room]).await?.map(|r| (r.get(0), r.get(1))))
    }

    /// A DM the bot already shares with `mxid`.
    pub async fn direct_room(&self, mxid: &str) -> Result<Option<String>> {
        Ok(self.one("SELECT room_id FROM management_rooms WHERE mxid = $1 AND direct LIMIT 1", &[&mxid]).await?.map(|r| r.get(0)))
    }

    pub async fn set_management_room(&self, room: &str, mxid: &str, direct: bool) -> Result<()> {
        self.exec(
            "INSERT INTO management_rooms (room_id, mxid, direct) VALUES ($1, $2, $3) ON CONFLICT (room_id) DO UPDATE SET mxid = $2, direct = $3",
            &[&room, &mxid, &direct],
        )
        .await?;
        Ok(())
    }

    // ── Link codes ──────────────────────────────────────────────────────────

    /// A fresh code for `room`, replacing any earlier one.
    pub async fn new_link_code(&self, code: &str, room: &str, mxid: &str) -> Result<()> {
        self.exec("DELETE FROM link_codes WHERE room_id = $1 OR created_at < now() - interval '1 day'", &[&room]).await?;
        self.exec("INSERT INTO link_codes (code, room_id, mxid) VALUES ($1, $2, $3)", &[&code, &room, &mxid]).await?;
        Ok(())
    }

    /// Use up a code issued within the last day: (room, who asked for it).
    pub async fn take_link_code(&self, code: &str) -> Result<Option<(String, String)>> {
        let row = self.one("DELETE FROM link_codes WHERE code = $1 RETURNING room_id, mxid, created_at > now() - interval '1 day'", &[&code]).await?;
        Ok(row.filter(|r| r.get::<_, bool>(2)).map(|r| (r.get(0), r.get(1))))
    }
}

const COMMUNITY_COLS: &str = "community_id, membership, status, approval_code, requested_by, approved_by, space_room_id, management_room, mode, bridged_role, status_reason";
const MESSAGE_COLS: &str = "room_id, event_id, community_id, channel_id, rumor_id, part, kind, author, origin, thread_root, expires_at, why, rumor_ms, edited_ms, shows";
const REACTION_COLS: &str = "room_id, event_id, community_id, rumor_id, target_rumor_id, author, key, origin";

impl From<&Row> for CommunityRow {
    fn from(r: &Row) -> Self {
        CommunityRow {
            community_id: r.get(0),
            membership: r.get(1),
            status: r.get(2),
            approval_code: r.get(3),
            requested_by: r.get(4),
            approved_by: r.get(5),
            space_room_id: r.get(6),
            management_room: r.get(7),
            mode: r.get(8),
            bridged_role: r.get(9),
            status_reason: r.get(10),
        }
    }
}

impl From<&Row> for MessageRow {
    fn from(r: &Row) -> Self {
        MessageRow {
            room_id: r.get(0),
            event_id: r.get(1),
            community_id: r.get(2),
            channel_id: r.get(3),
            rumor_id: r.get(4),
            part: r.get(5),
            kind: r.get(6),
            author: r.get(7),
            origin: r.get(8),
            thread_root: r.get(9),
            expires_at: r.get(10),
            why: r.get(11),
            rumor_ms: r.get(12),
            edited_ms: r.get(13),
            shows: r.get(14),
        }
    }
}

impl From<&Row> for ReactionRow {
    fn from(r: &Row) -> Self {
        ReactionRow {
            room_id: r.get(0),
            event_id: r.get(1),
            community_id: r.get(2),
            rumor_id: r.get(3),
            target_rumor_id: r.get(4),
            author: r.get(5),
            key: r.get(6),
            origin: r.get(7),
        }
    }
}
