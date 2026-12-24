//! The Matrix side of a community. In space mode: one space, one portal room per
//! bridged channel, and Armada's Control Plane is the authority for names,
//! topics, ordering and which channels exist; this module makes Matrix follow
//! it. In linked mode the rooms belong to their Matrix owners: the bot only
//! links and unlinks them, and changes none of their settings.

use std::collections::HashSet;
use std::time::Duration;

use anyhow::{Context, Result};
use concord::community::ChannelView;
use concord::control::FoldedControl;
use concord::roles::perm;
use serde_json::{Value, json};

use super::community::Community;
use crate::db::PortalRow;
use crate::matrix::As;

fn power_levels(c: &Community) -> Value {
    // The bot creates every room, so it is the creator: room v12 forbids listing
    // creators here, and older versions give them 100 anyway.
    let mut users = serde_json::Map::new();
    if c.requested_by.starts_with('@') {
        users.insert(c.requested_by.clone(), json!(100));
    }
    json!({
        "users": users,
        "events": {
            // Armada owns these; Matrix changes would be overwritten.
            "m.room.name": 100, "m.room.topic": 100, "m.room.avatar": 100,
            "m.space.child": 100, "m.space.parent": 100,
            "m.room.encryption": 50, "m.room.power_levels": 100,
        },
        "invite": 0,
    })
}

async fn space_avatar(c: &Community) -> Option<String> {
    let icon = c.folded.metadata.as_ref()?.icon.as_ref()?;
    let blob = crate::net::safe_fetch(&icon.url, 5 * 1024 * 1024, crate::net::DEFAULT_TIMEOUT).await.ok()?;
    let plain = concord::media::decrypt_pointer(&blob.body, &icon.key, &icon.nonce)?;
    if !concord::media::sha256_hex(&plain).eq_ignore_ascii_case(&icon.hash) {
        return None;
    }
    c.b.mx.upload(As::BOT, plain, "image/png", None).await.ok()
}

async fn ensure_space(c: &mut Community) -> Result<String> {
    if let Some(space) = &c.space {
        return Ok(space.clone());
    }
    let mut initial_state = vec![json!({ "type": "m.room.history_visibility", "state_key": "", "content": { "history_visibility": "shared" } })];
    if let Some(avatar) = space_avatar(c).await {
        initial_state.push(json!({ "type": "m.room.avatar", "state_key": "", "content": { "url": avatar } }));
    }
    let topic = c.folded.metadata.as_ref().and_then(|m| m.description.clone()).unwrap_or_default();
    let space = c
        .b
        .mx
        .create_room(
            As::BOT,
            &json!({
                "name": c.name(),
                "topic": topic,
                "creation_content": { "type": "m.space" },
                "preset": "private_chat",
                "visibility": "private",
                "power_level_content_override": power_levels(c),
                "initial_state": initial_state,
            }),
        )
        .await?;
    c.b.db.set_space(&c.id, &space).await?;
    c.b.register_room(&space, &c.id).await;
    c.space = Some(space.clone());
    if c.requested_by.starts_with('@') {
        c.b.mx.invite(As::BOT, &space, &c.requested_by).await?;
    }
    Ok(space)
}

/// The channels a space holds, in Armada's sidebar order. A voice channel's
/// chat is readable and writable without joining the call (CORD-03 §2), so it
/// gets a room like any other. On the ranked Roster a channel's place is its
/// rank key under its Category's (CORD-03 §2, §4): uncategorized first, then
/// each Category by its rank, unkeyed after keyed, the name's bytes then the
/// id breaking ties. The legacy Roster keeps its `position`.
pub fn space_channels(f: &FoldedControl, channels: &[ChannelView]) -> Vec<ChannelView> {
    let mut out: Vec<ChannelView> = channels.to_vec();
    if f.ranked {
        let live = |id: &Option<String>| id.as_ref().and_then(|id| f.categories.get(id)).filter(|c| !c.deleted);
        out.sort_by(|a, b| {
            let key = |c: &ChannelView| {
                let cat = live(&c.category_id);
                (cat.is_some(), cat.map(|k| k.position.is_none()), cat.and_then(|k| k.position.clone()), cat.map(|k| k.id_hex.clone()), c.rank.is_none(), c.rank.clone(), c.name.clone(), c.id_hex.clone())
            };
            key(a).cmp(&key(b))
        });
    } else {
        out.sort_by(|a, b| a.position.unwrap_or(f64::MAX).total_cmp(&b.position.unwrap_or(f64::MAX)));
    }
    out
}

/// Whether a member holding no Role may read a channel. A channel can be
/// public (keyed from the root) yet closed to `@everyone` by an overwrite on
/// the ranked Roster, open only to a Role: bridging it into a space anyone
/// may join would show it to people Armada doesn't.
pub fn open_to_everyone(f: &FoldedControl, ch: &ChannelView) -> bool {
    if ch.private {
        return false;
    }
    if !f.ranked {
        return true;
    }
    let nobody = "0000000000000000000000000000000000000000000000000000000000000000";
    f.roster.channel_permissions(&f.owner, nobody, &ch.id_hex, false) & perm::VIEW_CHANNEL != 0
}

/// Spaces order children by `order` lexicographically.
fn child_order(index: usize) -> String {
    format!("{index:06}")
}

fn room_topic(c: &Community, ch: &ChannelView) -> String {
    let mut topic = format!("#{} in {} on Armada, bridged.", ch.name, c.name());
    if ch.private {
        topic.push_str(" This is a private channel; its messages are visible to everyone in this room.");
    } else if !open_to_everyone(&c.folded, ch) {
        topic.push_str(" On Armada only some roles can see this channel; its messages are visible to everyone in this room.");
    }
    topic
}

/// Make a Channel's room. Its place in the space is yet to be set.
async fn create_portal(c: &mut Community, space: &str, ch: &ChannelView) -> Result<PortalRow> {
    let server = c.b.config.homeserver.server_name.clone();
    let encrypted = c.b.config.encryption.enabled && c.b.config.encryption.default;
    let mut initial_state = vec![
        json!({ "type": "m.space.parent", "state_key": space, "content": { "via": [server], "canonical": true } }),
        json!({ "type": "m.room.join_rules", "state_key": "", "content": {
            "join_rule": "restricted", "allow": [{ "type": "m.room_membership", "room_id": space }],
        } }),
        json!({ "type": "m.room.history_visibility", "state_key": "", "content": { "history_visibility": "shared" } }),
    ];
    if encrypted {
        initial_state.push(json!({ "type": "m.room.encryption", "state_key": "", "content": { "algorithm": "m.megolm.v1.aes-sha2" } }));
    }
    let room = c
        .b
        .mx
        .create_room(
            As::BOT,
            &json!({
                "name": ch.name,
                "topic": room_topic(c, ch),
                "preset": "private_chat",
                "visibility": "private",
                "power_level_content_override": power_levels(c),
                "initial_state": initial_state,
            }),
        )
        .await?;
    // Recorded before anything else can fail, or the next try would make another.
    c.b.db.insert_portal(&c.id, &ch.id_hex, &room, encrypted, &ch.name).await?;
    let portal = PortalRow { community_id: c.id.clone(), channel_id: ch.id_hex.clone(), room_id: room.clone(), enabled: true, encrypted, name: ch.name.clone() };
    c.portals.insert(ch.id_hex.clone(), portal.clone());
    if encrypted {
        c.b.mark_encrypted(&room).await;
    }
    c.b.db.set_room_member(&room, &c.b.bot_mxid, true).await?;
    c.b.register_room(&room, &c.id).await;
    if c.requested_by.starts_with('@') {
        let _ = c.b.mx.invite(As::BOT, &room, &c.requested_by).await;
    }
    Ok(portal)
}

/// Bring the space and portals in line with the folded Control Plane.
pub async fn reconcile(c: &mut Community) -> Result<()> {
    if c.linked {
        return reconcile_linked(c).await;
    }
    let before: HashSet<String> = c.portals.keys().cloned().collect();
    let done = reconcile_space(c).await;
    // Even if not every room could be made, those that were get their history.
    let created: Vec<String> = c.portals.keys().filter(|id| !before.contains(*id)).cloned().collect();
    for channel in created {
        if let Err(e) = super::to_matrix::backfill(c, &channel).await {
            tracing::warn!(community = %c.id, %channel, error = %e, "backfill failed");
        }
    }
    done
}

async fn reconcile_space(c: &mut Community) -> Result<()> {
    let space = ensure_space(c).await?;

    let meta_key = format!("space-meta:{}:{}", c.name(), c.folded.metadata.as_ref().and_then(|m| m.description.clone()).unwrap_or_default());
    if c.seen.put(meta_key, ()).is_none() {
        let _ = c.b.mx.set_state(As::BOT, &space, "m.room.name", "", &json!({ "name": c.name() })).await;
        if let Some(desc) = c.folded.metadata.as_ref().and_then(|m| m.description.clone()) {
            let _ = c.b.mx.set_state(As::BOT, &space, "m.room.topic", "", &json!({ "topic": desc })).await;
        }
    }

    let channels = space_channels(&c.folded, &c.channels);
    // What keeps one room from being made or placed likely keeps the next from it too, but
    // is no reason to go on bridging one that no longer is to be.
    let (mut making, mut placing) = (true, true);
    let mut failed = Ok(());
    for (index, ch) in channels.iter().enumerate() {
        let enabled = c.channel_enabled(ch);
        let p = match c.portals.get(&ch.id_hex).cloned() {
            Some(p) => p,
            None if enabled && making => match create_portal(c, &space, ch).await {
                Ok(p) => p,
                Err(e) => {
                    making = false;
                    failed = Err(e.context(format!("creating a room for #{}", ch.name)));
                    continue;
                }
            },
            None => continue,
        };
        // New, or reordered or moved between Categories on Armada.
        let order = child_order(index);
        let placed = format!("{}{order}", placed_as(&p.room_id));
        if p.enabled && placing && !c.seen.contains(&placed) {
            let child = json!({ "via": [c.b.config.homeserver.server_name], "order": order });
            match c.b.mx.set_state(As::BOT, &space, "m.space.child", &p.room_id, &child).await {
                Ok(_) => drop(c.seen.put(placed, ())),
                Err(e) => {
                    placing = false;
                    failed = Err(e.context(format!("placing the room of #{} in the space", ch.name)));
                }
            }
        }
        let mut name = ch.name.clone();
        if p.name != name
            && let Err(e) = rename(c, &p.room_id, ch).await
        {
            failed = Err(e.context(format!("renaming the room of #{name}")));
            name.clone_from(&p.name);
        }
        if p.enabled != enabled {
            let note = match (enabled, c.settings.contains_key(&ch.id_hex)) {
                (true, _) => "An Armada admin included this channel; messages are bridged again.",
                (false, true) => "An Armada admin excluded this channel; messages are no longer bridged.",
                (false, false) => "Only some roles can see this channel on Armada now, so it's no longer bridged. An Armada admin can run `/bridge include` in it to bridge it anyway.",
            };
            c.b.notice(&p.room_id, note).await;
        }
        if p.name != name || p.enabled != enabled {
            c.b.db.update_portal(&p.room_id, enabled, &name).await?;
            let entry = c.portals.get_mut(&ch.id_hex).unwrap();
            entry.name = name;
            entry.enabled = enabled;
        }
    }

    // Channels that vanished (deleted, or a private channel whose key we lost).
    let live: HashSet<&str> = channels.iter().map(|c| c.id_hex.as_str()).collect();
    let gone: Vec<PortalRow> = c.portals.values().filter(|p| p.enabled && !live.contains(p.channel_id.as_str())).cloned().collect();
    for p in gone {
        let why = if c.folded.channels.get(&p.channel_id).is_some_and(|f| f.deleted) {
            "This channel was deleted on Armada."
        } else {
            "The bridge can no longer read this channel on Armada."
        };
        c.b.notice(&p.room_id, why).await;
        c.b.db.update_portal(&p.room_id, false, &p.name).await?;
        c.portals.get_mut(&p.channel_id).unwrap().enabled = false;
        let _ = c.b.mx.set_state(As::BOT, &space, "m.space.child", &p.room_id, &json!({})).await;
        // To be placed again, should it be readable again.
        let placed: Vec<String> = c.seen.iter().map(|(key, ())| key).filter(|key| key.starts_with(&placed_as(&p.room_id))).cloned().collect();
        for key in placed {
            c.seen.pop(&key);
        }
    }
    failed
}

/// What `seen` notes a room's place in the space under, before the place itself.
fn placed_as(room: &str) -> String {
    format!("order:{room}:")
}

async fn rename(c: &Community, room: &str, ch: &ChannelView) -> Result<()> {
    c.b.mx.set_state(As::BOT, room, "m.room.name", "", &json!({ "name": ch.name })).await?;
    c.b.mx.set_state(As::BOT, room, "m.room.topic", "", &json!({ "topic": room_topic(c, ch) })).await?;
    Ok(())
}

/// Invite a Matrix user to the space and every portal.
pub async fn invite_user(c: &Community, space: &str, mxid: &str) -> Result<()> {
    c.b.mx.invite(As::BOT, space, mxid).await?;
    for p in c.portals.values().filter(|p| p.enabled) {
        c.b.mx.invite(As::BOT, &p.room_id, mxid).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// Linked mode: follow only whether each linked channel can still be read.
async fn reconcile_linked(c: &mut Community) -> Result<()> {
    let portals: Vec<PortalRow> = c.portals.values().cloned().collect();
    for p in portals {
        let live = c.channel(&p.channel_id).map(|ch| ch.name.clone());
        let enabled = live.is_some();
        let name = live.unwrap_or_else(|| p.name.clone());
        if p.enabled != enabled {
            let note = if enabled {
                "The linked Armada channel is readable again; messages are bridged again."
            } else if c.folded.channels.get(&p.channel_id).is_some_and(|f| f.deleted) {
                "The linked channel was deleted on Armada. Messages are no longer bridged."
            } else {
                "The bridge can no longer read the linked channel on Armada. Messages are no longer bridged."
            };
            c.b.notice(&p.room_id, note).await;
        }
        if p.enabled != enabled || p.name != name {
            c.b.db.update_portal(&p.room_id, enabled, &name).await?;
            let entry = c.portals.get_mut(&p.channel_id).unwrap();
            entry.enabled = enabled;
            entry.name = name;
        }
    }
    Ok(())
}

/// Link an existing Matrix room to a channel.
pub async fn link(c: &mut Community, channel_id: &str, room: &str) -> Result<()> {
    let name = c.channel(channel_id).context("channel is not readable")?.name.clone();
    let encrypted = c.b.mx.get_state(As::BOT, room, "m.room.encryption", "").await?.is_some();
    c.b.db.insert_portal(&c.id, channel_id, room, encrypted, &name).await?;
    if encrypted {
        c.b.mark_encrypted(room).await;
    }
    c.b.db.set_room_member(room, &c.b.bot_mxid, true).await?;
    c.b.register_room(room, &c.id).await;
    c.portals.insert(
        channel_id.to_owned(),
        PortalRow { community_id: c.id.clone(), channel_id: channel_id.to_owned(), room_id: room.to_owned(), enabled: true, encrypted, name },
    );
    Ok(())
}

/// Undo a link. The ghosts leave the room; the bot stays, so it can be linked again.
pub async fn unlink(c: &mut Community, channel_id: &str, why: &str) -> Result<()> {
    let Some(p) = c.portals.remove(channel_id) else { return Ok(()) };
    c.b.notice(&p.room_id, why).await;
    for mxid in c.b.db.room_members(&p.room_id).await? {
        if mxid != c.b.bot_mxid {
            let _ = c.b.mx.leave(&mxid, &p.room_id).await;
            c.b.db.set_room_member(&p.room_id, &mxid, false).await?;
        }
    }
    c.b.db.delete_portal(&p.room_id).await?;
    c.b.unregister_room(&p.room_id).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord::control::FoldedCategory;
    use concord::roles::{Overwrite, OverwriteTarget};

    fn ch(id: &str, rank: Option<&str>, category: Option<&str>, view: Option<&str>) -> ChannelView {
        ChannelView {
            id_hex: id.repeat(32),
            name: id.into(),
            private: false,
            forum: false,
            category: None,
            category_id: category.map(|c| c.repeat(32)),
            position: None,
            rank: rank.map(str::to_owned),
            view: view.map(str::to_owned),
            streams: vec![],
            views: vec![],
            writers: vec![],
            public_until: None,
        }
    }

    fn ranked() -> FoldedControl {
        let mut f = FoldedControl { owner: "aa".repeat(32), ranked: true, ..Default::default() };
        f.roster.everyone = Some(perm::EVERYONE_DEFAULT);
        for (id, rank) in [("c1", "b"), ("c2", "a")] {
            f.categories.insert(id.repeat(32), FoldedCategory { id_hex: id.repeat(32), name: id.into(), position: Some(rank.into()), deleted: false });
        }
        f
    }

    #[test]
    fn a_ranked_space_follows_armadas_sidebar_voice_included() {
        let f = ranked();
        let channels = [
            ch("11", Some("b"), Some("c1"), None),
            ch("22", Some("a"), Some("c1"), None),
            ch("33", Some("z"), None, None),
            ch("44", Some("a"), Some("c2"), None),
            ch("55", Some("c"), None, Some("voice")),
            ch("66", None, None, None),
            ch("77", Some("a"), None, None),
        ];
        let order: Vec<String> = space_channels(&f, &channels).into_iter().map(|c| c.name).collect();
        assert_eq!(order, ["77", "55", "33", "66", "44", "22", "11"]);
    }

    #[test]
    fn a_channel_closed_to_everyone_isnt_open_to_the_space() {
        let mut f = ranked();
        let open = ch("11", Some("a"), None, None);
        assert!(open_to_everyone(&f, &open));
        f.roster.overwrites.push(Overwrite { scope: open.id_hex.clone(), target: OverwriteTarget::Everyone, allow: 0, deny: perm::VIEW_CHANNEL });
        assert!(!open_to_everyone(&f, &open), "only some Roles see it on Armada");
        assert!(!open_to_everyone(&ranked(), &ChannelView { private: true, ..open }));
    }
}
