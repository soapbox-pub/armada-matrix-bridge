//! Ghosts: Armada members as Matrix users. Registered on first use, named and
//! pictured from their kind 0 profile, shown in each portal by their Nickname
//! and picture in its community, and joined to a portal before they speak.

use std::time::Duration;

use anyhow::{Result, anyhow};
use nostr::nips::nip19::ToBech32;
use nostr::prelude::{Filter, Kind, PublicKey};
use serde_json::Value;

use super::Bridge;
use super::community::Community;
use crate::db::GhostRow;
use crate::matrix::As;
use crate::net::{DEFAULT_TIMEOUT, Patience};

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
    let events = b.pool.query_settled(&relays, vec![Filter::new().kind(Kind::Metadata).author(*pk).limit(1)], Duration::from_secs(4), Duration::from_secs(1)).await.events;
    let newest = events.into_iter().filter(|e| e.verify().is_ok()).max_by_key(|e| e.created_at)?;
    let v: Value = serde_json::from_str(&newest.content).ok()?;
    let pick = |k: &str| v.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
    let name = |k: &str| pick(k).map(|name| shown_name(&name)).filter(|name| !name.is_empty());
    // The database holds no NUL, nor has an address one.
    let picture = pick("picture").filter(|url| !url.contains(char::is_control));
    Some(Profile { name: name("display_name").or_else(|| name("name")), picture })
}

/// A name as a homeserver takes one: it refuses more than 256 characters, and NUL.
fn shown_name(name: &str) -> String {
    let name: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
    name.trim().to_owned()
}

fn fallback_name(pk: &PublicKey) -> String {
    let npub = pk.to_bech32().unwrap_or_default();
    format!("{}…", &npub[..12.min(npub.len())])
}

/// Register the ghost if needed and keep its profile fresh. Returns its MXID.
async fn ensure(b: &Bridge, patience: &mut Patience, pk: &PublicKey, relays: &[String]) -> Result<String> {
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
        // Relays that are slow with a profile are no reason to take a name away.
        let is_known = profile.is_none() && row.displayname.is_some();
        // Cosmetic, like all of this: what they said goes all the same.
        if !is_known && row.displayname.as_deref() != Some(name.as_str()) {
            match b.mx.set_displayname(&mxid, &name).await {
                Ok(()) => row.displayname = Some(name),
                Err(e) => tracing::warn!(%mxid, error = %format!("{e:#}"), "could not set a ghost's name"),
            }
        }
        if let Some(picture) = profile.and_then(|p| p.picture).filter(|picture| row.avatar_url.as_ref() != Some(picture)) {
            let shown = async {
                let mxc = super::media::rehost_url(b, &picture, DEFAULT_TIMEOUT).await?;
                b.mx.set_avatar(&mxid, &mxc).await?;
                anyhow::Ok(mxc)
            };
            match patience.wait(DEFAULT_TIMEOUT, shown).await.unwrap_or_else(|| Err(anyhow!("timed out"))) {
                Ok(mxc) => {
                    row.avatar_mxc = Some(mxc);
                    row.avatar_url = Some(picture);
                }
                Err(e) => tracing::debug!(%mxid, error = %format!("{e:#}"), "could not set a ghost's avatar"),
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
pub async fn ready(c: &mut Community, pk: &PublicKey, room: &str) -> Result<String> {
    let relays = c.relays();
    let mxid = ensure(&c.b, &mut c.patience, pk, &relays).await?;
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
        Some(picture) => c.member_picture(&hex, picture).await,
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
pub async fn remove_from_portals(c: &Community, pk: &PublicKey, reason: &str) -> bool {
    let mxid = c.b.ghost_mxid(pk);
    let hex = pk.to_hex();
    let mut all = true;
    for p in c.portals.values() {
        if c.b.db.is_room_member(&p.room_id, &mxid).await.unwrap_or(false) {
            // Where the bot may not redact, only the ghost can take back what it said.
            if c.b.db.is_owed(&p.room_id, &hex).await.unwrap_or(false) {
                all = false;
                continue;
            }
            // A linked room may not let the bot kick; the ghost can always leave.
            if c.b.mx.kick(As::BOT, &p.room_id, &mxid, reason).await.is_err() {
                let _ = c.b.mx.leave(&mxid, &p.room_id).await;
            }
            let _ = c.b.db.set_room_member(&p.room_id, &mxid, false).await;
        }
    }
    all
}
