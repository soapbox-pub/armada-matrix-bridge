//! Ghosts: Armada members as Matrix users. Registered on first use, named and
//! pictured from their kind 0 profile, shown in each portal by their Nickname
//! and picture in its community, and joined to a portal before they speak.

use std::time::Duration;

use anyhow::Result;
use nostr::nips::nip19::ToBech32;
use nostr::prelude::{Filter, Kind, PublicKey};
use serde_json::Value;

use super::Bridge;
use super::community::Community;
use crate::db::GhostRow;
use crate::matrix::As;

const PROFILE_TTL_SECS: i64 = 6 * 60 * 60;

pub struct Profile {
    pub name: Option<String>,
    pub picture: Option<String>,
}

/// The newest kind 0 for `pk` from the bridge's and the community's relays.
pub async fn fetch_profile(b: &Bridge, pk: &PublicKey, extra_relays: &[String]) -> Option<Profile> {
    let mut relays = b.relays();
    relays.extend(extra_relays.iter().cloned());
    relays.dedup();
    // Settled: a profile is cosmetic, and a slow relay mustn't hold up a message.
    let events = b.pool.query_settled(&relays, vec![Filter::new().kind(Kind::Metadata).author(*pk).limit(1)], Duration::from_secs(4), Duration::from_secs(1)).await;
    let newest = events.into_iter().filter(|e| e.verify().is_ok()).max_by_key(|e| e.created_at)?;
    let v: Value = serde_json::from_str(&newest.content).ok()?;
    let pick = |k: &str| v.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    Some(Profile { name: pick("display_name").or_else(|| pick("name")), picture: pick("picture") })
}

fn fallback_name(pk: &PublicKey) -> String {
    let npub = pk.to_bech32().unwrap_or_default();
    format!("{}…", &npub[..12.min(npub.len())])
}

/// Register the ghost if needed and keep its profile fresh. Returns its MXID.
pub async fn ensure(b: &Bridge, pk: &PublicKey, relays: &[String]) -> Result<String> {
    let hex = pk.to_hex();
    let mxid = b.ghost_mxid(pk);
    let mut row = b.db.ghost(&hex).await?.unwrap_or(GhostRow {
        pubkey: hex.clone(),
        mxid: mxid.clone(),
        registered: false,
        displayname: None,
        avatar_url: None,
        avatar_mxc: None,
        profile_at: 0,
    });
    if !row.registered {
        let localpart = mxid.trim_start_matches('@').split(':').next().unwrap_or_default();
        b.mx.register(localpart).await?;
        row.registered = true;
    }
    let now = (super::now_ms() / 1000) as i64;
    if now - row.profile_at > PROFILE_TTL_SECS {
        let profile = fetch_profile(b, pk, relays).await;
        let name = format!("{}{}", profile.as_ref().and_then(|p| p.name.clone()).unwrap_or_else(|| fallback_name(pk)), b.config.bridge.ghost_name_suffix);
        if row.displayname.as_deref() != Some(name.as_str()) {
            b.mx.set_displayname(&mxid, &name).await?;
            row.displayname = Some(name);
        }
        let picture = profile.and_then(|p| p.picture);
        if picture.is_some() && picture != row.avatar_url {
            match super::media::rehost_url(b, picture.as_deref().unwrap()).await {
                Ok(mxc) => {
                    b.mx.set_avatar(&mxid, &mxc).await?;
                    row.avatar_mxc = Some(mxc);
                    row.avatar_url = picture;
                }
                Err(e) => tracing::debug!(%mxid, error = %e, "could not rehost avatar"),
            }
        }
        row.profile_at = now;
    }
    b.db.upsert_ghost(&row).await?;
    Ok(mxid)
}

/// Make sure a bridge-owned user is joined to a room. Portals are invite-only,
/// so the bot invites first; a linked room may not let it, but may be public.
pub async fn ensure_in_room(b: &Bridge, mxid: &str, room: &str) -> Result<()> {
    if b.db.is_room_member(room, mxid).await? {
        return Ok(());
    }
    let invited = b.mx.invite(As::BOT, room, mxid).await;
    if let Err(e) = b.mx.join(mxid, room).await {
        return Err(invited.err().unwrap_or(e));
    }
    b.db.set_room_member(room, mxid, true).await?;
    Ok(())
}

/// Ensure the ghost exists and is in `room`; returns its MXID.
pub async fn ready(c: &Community, pk: &PublicKey, room: &str) -> Result<String> {
    let mxid = ensure(&c.b, pk, &c.relays()).await?;
    let joined = c.b.db.is_room_member(room, &mxid).await?;
    ensure_in_room(&c.b, &mxid, room).await?;
    let hex = pk.to_hex();
    if !joined && (c.nicknames.contains_key(&hex) || c.pictures.contains_key(&hex)) {
        show_nickname(c, pk, room).await;
    }
    Ok(mxid)
}

/// How a ghost is shown in one room: the member's Nickname and picture in
/// this community (CORD-04 §10), else their profile's. A ghost is shared by
/// every community, so these are set per room, never on the profile.
pub async fn show_nickname(c: &Community, pk: &PublicKey, room: &str) {
    let mxid = c.b.ghost_mxid(pk);
    let hex = pk.to_hex();
    let row = c.b.db.ghost(&hex).await.ok().flatten();
    let name = match c.nicknames.get(&hex) {
        Some(nick) => format!("{nick}{}", c.b.config.bridge.ghost_name_suffix),
        None => row.as_ref().and_then(|g| g.displayname.clone()).unwrap_or_else(|| fallback_name(pk)),
    };
    let picture = match c.pictures.get(&hex) {
        Some(picture) => super::media::picture_mxc(&c.b, picture)
            .await
            .inspect_err(|e| tracing::debug!(%mxid, error = %format!("{e:#}"), "couldn't show a member's community picture"))
            .ok(),
        None => None,
    };
    let mut content = serde_json::json!({ "membership": "join", "displayname": name });
    if let Some(mxc) = picture.or_else(|| row.and_then(|g| g.avatar_mxc)) {
        content["avatar_url"] = serde_json::json!(mxc);
    }
    if let Err(e) = c.b.mx.set_state(As::user(&mxid), room, "m.room.member", &mxid, &content).await {
        tracing::debug!(%mxid, %room, error = %e, "couldn't set a ghost's name in a room");
    }
}

/// Kick a ghost out of every portal (a kick or ban on Armada).
pub async fn remove_from_portals(c: &Community, pk: &PublicKey, reason: &str) {
    let mxid = c.b.ghost_mxid(pk);
    for p in c.portals.values() {
        if c.b.db.is_room_member(&p.room_id, &mxid).await.unwrap_or(false) {
            // A linked room may not let the bot kick; the ghost can always leave.
            if c.b.mx.kick(As::BOT, &p.room_id, &mxid, reason).await.is_err() {
                let _ = c.b.mx.leave(&mxid, &p.room_id).await;
            }
            let _ = c.b.db.set_room_member(&p.room_id, &mxid, false).await;
        }
    }
}
