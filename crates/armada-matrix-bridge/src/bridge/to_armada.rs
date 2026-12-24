//! Matrix → Armada: events in portal rooms become rumors sealed by the sender's
//! puppet — an Armada key derived from their MXID — and wrapped at the channel's
//! current stream.

use anyhow::{Context, Result};
use concord::chat::{self, Binding, Target};
use concord::kinds::{self, Plane};
use concord::stream::WrapOptions;
use nostr::prelude::{Keys, PublicKey};
use serde_json::Value;

use super::community::Community;
use super::posting::{PostRefused, with_tags};
use concord::guestbook::{MemberState, OwnNickname, WantedPicture};
use concord::community::ChannelView;
use super::{format, now_ms};
use crate::config::Permission;
use crate::db::{MessageRow, PortalRow};

fn proxy_tag(c: &Community, room: &str, event_id: &str) -> Vec<String> {
    let url = format!("https://matrix.to/#/{room}/{event_id}?via={}", c.b.config.homeserver.server_name);
    vec!["proxy".into(), url, "web".into()]
}

/// The puppet for a Matrix user, joined to the community at the current epoch
/// and named there as on Matrix.
async fn puppet(c: &mut Community, mxid: &str) -> Result<Keys> {
    let keys = c.b.keys.puppet(mxid);
    let hex = keys.public_key().to_hex();
    c.b.db.upsert_puppet(&hex, mxid).await?;

    // Joined only while the Guestbook, read whole, holds no standing state of
    // theirs: never over a Join (a Refounding's snapshot carries one across),
    // and never over a moderator's Kick, which stands until they're let back.
    let state = c.members.get(&hex).map(|m| m.state);
    if !matches!(state, Some(MemberState::Join | MemberState::Kick)) {
        let ms = if state == Some(MemberState::Refounded) { c.join_to_restore(&hex).unwrap_or_else(now_ms) } else { now_ms() };
        let join = concord::guestbook::join(&hex, ms, None);
        let wrap = c.publish(&join, Plane::Guestbook, &c.m.current_guestbook_stream(), &keys, WrapOptions::default()).await.context("puppet Join")?;
        c.on_own_guestbook(&wrap).await;
        c.b.db.set_puppet_joined(&c.id, &hex, c.m.root_epoch).await?;
    }
    // A name is cosmetic: what the puppet is about to send goes all the same.
    if let Err(e) = name_puppet(c, mxid, &keys).await {
        tracing::warn!(%mxid, error = %format!("{e:#}"), "couldn't name a puppet");
    }
    Ok(keys)
}

/// Name the puppet as on Matrix, avatar and all, by its own Nickname in the
/// community (CORD-04 §10): sealed on the Guestbook, the picture encrypted on
/// Blossom, so nothing about the person is published outside it. Written when
/// their Matrix name or avatar changed since its own last one, so an Armada
/// moderator's rename stands until one does, and carried onto a Refounding's
/// new epoch. An avatar that won't fetch or upload keeps the standing picture.
async fn name_puppet(c: &mut Community, mxid: &str, keys: &Keys) -> Result<()> {
    let profile = c.b.mx.profile(mxid).await.unwrap_or_default();
    let name = profile.get("displayname").and_then(Value::as_str).filter(|n| !n.trim().is_empty()).unwrap_or(mxid).to_owned();
    let avatar = profile.get("avatar_url").and_then(Value::as_str).filter(|a| a.starts_with("mxc://")).map(str::to_owned);
    let hex = keys.public_key().to_hex();
    let fingerprint = format!("{}|{name}|{}", c.m.current_guestbook_stream().pk_hex(), avatar.as_deref().unwrap_or(""));
    if c.named.get(&hex) == Some(&fingerprint) {
        return Ok(());
    }
    let nick = puppet_nickname(&name, &c.b.config.bridge.puppet_name_suffix);
    let image = match &avatar {
        Some(mxc) => avatar_image(c, mxc).await,
        None => None,
    };
    let ox = image.as_ref().map(|(bytes, _)| concord::media::sha256_hex(bytes));
    let wanted = match (&avatar, &ox) {
        (None, _) => WantedPicture::None,
        (Some(_), Some(ox)) => WantedPicture::Image(ox),
        (Some(_), None) => WantedPicture::Keep,
    };
    let mut decision = c.own_nickname(&hex, &nick, wanted);
    let upload = match (&decision, image) {
        (OwnNickname::Write { keep: None }, Some(image)) => Some(image),
        _ => None,
    };
    let mut picture = None;
    if let Some((bytes, mime)) = upload {
        match super::media::upload_picture(&c.b, keys, &bytes, &mime).await {
            Ok(uploaded) => picture = Some(uploaded),
            Err(e) => {
                tracing::warn!(%mxid, error = %format!("{e:#}"), "couldn't upload a puppet's picture");
                decision = c.own_nickname(&hex, &nick, WantedPicture::Keep);
            }
        }
    }
    let rumor = match decision {
        OwnNickname::Stands => None,
        OwnNickname::Barred => {
            tracing::debug!(%mxid, community = %c.id, "the puppet may not name itself here");
            None
        }
        OwnNickname::Carry(rumor) => Some(rumor),
        OwnNickname::Write { keep } => Some(concord::guestbook::nickname(&hex, &hex, &nick, now_ms(), None, picture.or(keep).as_ref())),
    };
    if let Some(rumor) = rumor {
        let wrap = c.publish(&rumor, Plane::Guestbook, &c.m.current_guestbook_stream(), keys, WrapOptions::default()).await.context("puppet Nickname")?;
        c.on_own_guestbook(&wrap).await;
    }
    c.named.insert(hex, fingerprint);
    Ok(())
}

/// A Matrix display name as a puppet's Nickname, the configured suffix kept
/// whole and the name cut to fit (CORD-04 §10).
fn puppet_nickname(name: &str, suffix: &str) -> String {
    let room = concord::guestbook::NICKNAME_MAX_CHARS.saturating_sub(suffix.chars().count());
    let name: String = concord::guestbook::nickname_from(name).chars().take(room).collect();
    concord::guestbook::nickname_from(&format!("{}{suffix}", name.trim_end()))
}

/// A Matrix avatar as a small image for a puppet's picture: the homeserver's
/// 256 px thumbnail, else the file itself when it's small enough.
async fn avatar_image(c: &Community, mxc: &str) -> Option<(Vec<u8>, String)> {
    let cap = concord::guestbook::PICTURE_WRITE_MAX_BYTES as u64;
    let fetched = match c.b.mx.thumbnail(mxc, 256, cap).await {
        Ok(thumbnail) => Ok(thumbnail),
        Err(_) => c.b.mx.download(mxc, cap).await,
    };
    match fetched {
        Ok((bytes, mime)) => {
            let mime = mime.map(|m| m.split(';').next().unwrap_or_default().trim().to_owned()).filter(|m| m.starts_with("image/"));
            mime.map(|m| (bytes, m))
        }
        Err(e) => {
            tracing::debug!(%mxc, error = %format!("{e:#}"), "couldn't fetch an avatar for a puppet's picture");
            None
        }
    }
}

/// A NIP-30 `emoji` tag for a Matrix custom emoji, its image on Blossom.
async fn emoji_tag(c: &mut Community, keys: &Keys, code: &str, mxc: &str) -> Option<Vec<String>> {
    let url = match c.emoji_up.get(mxc) {
        Some(u) => u.clone(),
        None => {
            let uploaded = match c.b.mx.download(mxc, 2 * 1024 * 1024).await {
                Ok((bytes, _)) => super::media::upload_blob(&c.b, keys, bytes).await,
                Err(e) => Err(e),
            };
            match uploaded {
                Ok(u) => {
                    c.emoji_up.insert(mxc.to_owned(), u.clone());
                    u
                }
                Err(e) => {
                    tracing::debug!(%mxc, error = %e, "custom emoji not bridged");
                    return None;
                }
            }
        }
    };
    Some(vec!["emoji".into(), code.to_owned(), url])
}

/// Matrix HTML with its custom emoji as `:code:`, and their tags.
async fn emoticons(c: &mut Community, keys: &Keys, html: Option<&str>) -> (Option<String>, Vec<Vec<String>>) {
    let Some(html) = html else { return (None, vec![]) };
    let (html, found) = format::take_emoticons(html);
    let mut tags = vec![];
    for (code, mxc) in found {
        tags.extend(emoji_tag(c, keys, &code, &mxc).await);
    }
    (Some(html), tags)
}

/// Who a pill should mention on Armada: a ghost's own key, or a Matrix user's puppet.
fn mention_key(c: &Community, mxid: &str) -> Option<PublicKey> {
    c.b.ghost_pubkey(mxid).or_else(|| (mxid != c.b.bot_mxid).then(|| c.b.keys.puppet(mxid).public_key()))
}

pub async fn handle(c: &mut Community, event: Value) -> Result<()> {
    let room = event["room_id"].as_str().unwrap_or_default().to_owned();
    let sender = event["sender"].as_str().unwrap_or_default().to_owned();
    let Some(portal) = c.portal_for_room(&room).filter(|p| p.enabled).cloned() else { return Ok(()) };
    if c.b.permission(&sender) < Permission::User || c.dissolved || c.m.excluded_at.is_some() {
        return Ok(());
    }
    match event["type"].as_str().unwrap_or_default() {
        "m.room.message" if event["content"]["m.relates_to"]["rel_type"] == "m.replace" => edit(c, &portal, &sender, &event).await,
        "m.room.message" | "m.sticker" => message(c, &portal, &sender, &event).await,
        "m.reaction" => reaction(c, &portal, &sender, &event).await,
        "m.room.redaction" => redaction(c, &portal, &sender, &event).await,
        "m.room.encrypted" if c.b.crypto.is_none() => {
            if c.seen.put(format!("encrypted:{room}"), ()).is_none() {
                c.b.notice(&room, "This room is encrypted, but end-to-end encryption isn't enabled on this bridge, so messages here can't reach Armada.").await;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The Channel a portal bridges, when `keys` may make a write of `kind` there
/// that Armada's readers will take. Otherwise the room is told why, once, and
/// nothing is published: a post Armada holds or collapses would only sit on
/// the relays while Matrix shows it as sent.
async fn writable(c: &mut Community, portal: &PortalRow, sender: &str, keys: &Keys, kind: u16) -> Result<Option<ChannelView>> {
    let channel = c.channel(&portal.channel_id).cloned().context("channel is not readable")?;
    let mut refused = c.post_refusal(&channel, keys, kind);
    // Let in the way a verification bot would: the bridged Role, where the
    // refusal is for want of one (`/bridge role`).
    if refused.as_ref().is_some_and(|r| r.awaiting || r.channel_wide) && c.grant_bridged_role(&keys.public_key().to_hex(), Some(&portal.channel_id)).await {
        refused = c.post_refusal(&channel, keys, kind);
    }
    match refused {
        Some(refused) => {
            tell_refused(c, portal, sender, &refused).await;
            Ok(None)
        }
        None => Ok(Some(channel)),
    }
}

async fn tell_refused(c: &mut Community, portal: &PortalRow, sender: &str, refused: &PostRefused) {
    let key = if refused.channel_wide { format!("refused:{}:{}", portal.room_id, refused.reason) } else { format!("refused:{}:{sender}:{}", portal.room_id, refused.reason) };
    if c.seen.put(key, ()).is_some() {
        return;
    }
    let text = if refused.channel_wide {
        format!("Messages from Matrix can't reach Armada in this room: {}.", refused.reason)
    } else if refused.awaiting {
        format!("{sender}: your messages can't reach Armada yet: {}. They will once you're let in there; until then they stay on Matrix.", refused.reason)
    } else {
        format!("{sender}: your messages can't reach Armada yet: {}.", refused.reason)
    };
    c.b.notice(&portal.room_id, &text).await;
}

fn binding<'a>(portal: &'a PortalRow, channel: &ChannelView) -> Binding<'a> {
    Binding { channel_id_hex: &portal.channel_id, epoch: channel.current().epoch }
}

/// The message a Matrix event is of. One that an edit became is still of the
/// message edited.
async fn row_for(c: &Community, room: &str, event_id: &str) -> Result<Option<MessageRow>> {
    match c.b.db.message_by_event(room, event_id).await? {
        Some(row) if row.kind == i32::from(kinds::EDIT) => Ok(c.b.db.messages_by_rumor(&c.id, &row.rumor_id).await?.into_iter().next()),
        row => Ok(row),
    }
}

/// What a message, or an edit's `m.new_content`, says on Armada, and who it
/// mentions. `html` is its own, with the custom emoji taken out.
fn said(c: &Community, content: &Value, html: Option<&str>, msgtype: &str, is_reply: bool) -> (String, Vec<PublicKey>) {
    let body = content["body"].as_str().unwrap_or_default();
    match msgtype {
        "m.text" | "m.notice" => format::matrix_to_armada(body, html, is_reply, &|m| mention_key(c, m)),
        "m.emote" => {
            let (text, mentioned) = format::matrix_to_armada(body, html, is_reply, &|m| mention_key(c, m));
            (format!("* {text}"), mentioned)
        }
        // A media body is a filename unless a caption was given (`filename` set).
        _ => (content["filename"].as_str().filter(|f| *f != body).map(|_| body.to_owned()).unwrap_or_default(), vec![]),
    }
}

async fn message(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    let room = &portal.room_id;
    let event_id = event["event_id"].as_str().unwrap_or_default();
    let content = &event["content"];
    let msgtype = if event["type"] == "m.sticker" { "m.image" } else { content["msgtype"].as_str().unwrap_or("m.text") };
    let keys = puppet(c, sender).await?;
    let author = keys.public_key().to_hex();
    let relates = &content["m.relates_to"];
    let thread_root_event = (relates["rel_type"] == "m.thread").then(|| relates["event_id"].as_str()).flatten();
    let kind = if thread_root_event.is_some() { kinds::COMMENT } else { kinds::MESSAGE };
    let Some(channel) = writable(c, portal, sender, &keys, kind).await? else { return Ok(()) };

    let reply_to = relates["m.in_reply_to"]["event_id"].as_str();

    // Text, with Matrix pills turned into nostr: mentions.
    let html = (content["format"] == "org.matrix.custom.html").then(|| content["formatted_body"].as_str()).flatten();
    let (html, emoji) = emoticons(c, &keys, html).await;
    let (mut text, mentioned) = said(c, content, html.as_deref(), msgtype, reply_to.is_some());

    let mut extra: Vec<Vec<String>> = mentioned.iter().map(|pk| vec!["p".to_string(), pk.to_hex()]).collect();
    // `@Role` pings the Role on Armada where its author may ping it (CORD-03 §3).
    extra.extend(
        concord::mentions::pingable_roles(&c.folded, &author)
            .into_iter()
            .filter(|r| format::names_role(&text, &r.name))
            .take(concord::mentions::MAX_ROLE_MENTIONS)
            .map(|r| vec!["role".to_string(), r.role_id.clone()]),
    );
    extra.extend(emoji);
    extra.push(proxy_tag(c, room, event_id));

    if matches!(msgtype, "m.image" | "m.video" | "m.audio" | "m.file") {
        let info = &content["info"];
        let mime = info["mimetype"].as_str().unwrap_or("application/octet-stream").to_owned();
        let bytes = if let Some(mxc) = content["url"].as_str() {
            c.b.mx.download(mxc, c.b.config.bridge.max_media_bytes).await?.0
        } else if content["file"].is_object() {
            super::crypto::download_encrypted(&c.b, &content["file"]).await?
        } else {
            anyhow::bail!("media event without a url");
        };
        let dim = info["w"].as_u64().zip(info["h"].as_u64()).map(|(w, h)| (w as u32, h as u32));
        let imeta = super::media::upload_attachment(&c.b, &keys, &bytes, &mime, dim, None).await?;
        text = if text.is_empty() { imeta.url.clone() } else { format!("{text}\n{}", imeta.url) };
        extra.push(imeta.to_tag());
    }
    if text.trim().is_empty() {
        return Ok(());
    }

    // A Matrix thread is a NIP-22 thread; a plain reply is a NIP-C7 quote.
    let thread = match thread_root_event {
        Some(root) => row_for(c, room, root).await?,
        None => None,
    };
    let reply_row = match reply_to.filter(|_| relates["is_falling_back"] != true) {
        Some(r) => row_for(c, room, r).await?,
        None => None,
    };
    let thread_kind = if thread.is_some() { kinds::COMMENT } else { kinds::MESSAGE };
    let (stream, writer_tags) = c.send_target(&channel, &keys, thread_kind);
    extra.extend(writer_tags);
    let b = binding(portal, &channel);
    let rumor = match &thread {
        Some(root) => {
            let parent = reply_row.as_ref().filter(|r| r.rumor_id != root.rumor_id);
            let root_tags = vec![
                vec!["K".to_string(), root.kind.to_string()],
                vec!["E".to_string(), root.rumor_id.clone(), String::new(), root.author.clone()],
                vec!["P".to_string(), root.author.clone()],
            ];
            let target = match parent {
                Some(p) => Target { id: &p.rumor_id, kind: p.kind as u16, author: &p.author, tags: &root_tags },
                None => Target { id: &root.rumor_id, kind: root.kind as u16, author: &root.author, tags: &[] },
            };
            chat::message(&b, &author, text, Some(&target), None, extra, now_ms(), c.timer_secs())
        }
        None => {
            let quote = reply_row.as_ref().map(|r| Target { id: &r.rumor_id, kind: r.kind as u16, author: &r.author, tags: &[] });
            chat::message(&b, &author, text, None, quote.as_ref(), extra, now_ms(), c.timer_secs())
        }
    };
    let expiration = rumor.tag_value("expiration").and_then(concord::parse_tag_decimal);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { expiration, ..Default::default() }).await?;
    let thread_root = thread.map(|t| t.thread_root.unwrap_or(t.event_id));
    c.b.db
        .insert_message(room, event_id, &c.id, &portal.channel_id, &rumor.id, 0, rumor.kind, &author, "matrix", thread_root.as_deref(), expiration)
        .await?;
    Ok(())
}

async fn edit(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    let content = &event["content"];
    let Some(target) = content["m.relates_to"]["event_id"].as_str() else { return Ok(()) };
    let keys = c.b.keys.puppet(sender);
    let author = keys.public_key().to_hex();
    let Some(row) = row_for(c, &portal.room_id, target).await? else { return Ok(()) };
    if row.origin != "matrix" || row.author != author {
        return Ok(());
    }
    let Some(channel) = writable(c, portal, sender, &keys, kinds::EDIT).await? else { return Ok(()) };
    let new = &content["m.new_content"];
    let html = (new["format"] == "org.matrix.custom.html").then(|| new["formatted_body"].as_str()).flatten();
    let (html, emoji) = emoticons(c, &keys, html).await;
    let (text, mentioned) = said(c, new, html.as_deref(), new["msgtype"].as_str().unwrap_or("m.text"), false);
    let mut extra: Vec<Vec<String>> = mentioned.iter().map(|pk| vec!["p".to_string(), pk.to_hex()]).collect();
    extra.extend(emoji);
    extra.push(proxy_tag(c, &portal.room_id, event["event_id"].as_str().unwrap_or_default()));
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::EDIT);
    extra.extend(writer_tags);
    let b = binding(portal, &channel);
    let expiration = row.expires_at.map(|e| e as u64);
    let rumor = chat::edit(&b, &author, &row.rumor_id, text, extra, now_ms(), expiration);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { expiration, ..Default::default() }).await?;
    Ok(())
}

async fn reaction(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    let rel = &event["content"]["m.relates_to"];
    let (Some(target), Some(key)) = (rel["event_id"].as_str(), rel["key"].as_str()) else { return Ok(()) };
    let Some(row) = row_for(c, &portal.room_id, target).await? else { return Ok(()) };
    let keys = puppet(c, sender).await?;
    let author = keys.public_key().to_hex();
    let Some(channel) = writable(c, portal, sender, &keys, kinds::REACTION).await? else { return Ok(()) };
    // A custom emoji reaction's key is its image; Armada reacts with `:code:` (NIP-30).
    let (text, mut tags) = if key.starts_with("mxc://") {
        let content = &event["content"];
        let name = content["com.beeper.reaction.shortcode"].as_str().or(content["shortcode"].as_str()).unwrap_or_default();
        let code = format::shortcode(name);
        (format!(":{code}:"), emoji_tag(c, &keys, &code, key).await.into_iter().collect())
    } else {
        (key.to_owned(), vec![])
    };
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::REACTION);
    tags.extend(writer_tags);
    let b = binding(portal, &channel);
    let t = Target { id: &row.rumor_id, kind: row.kind as u16, author: &row.author, tags: &[] };
    let rumor = chat::reaction(&b, &author, &t, &text, tags, now_ms(), c.timer_secs());
    let expiration = rumor.tag_value("expiration").and_then(concord::parse_tag_decimal);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { expiration, ..Default::default() }).await?;
    let event_id = event["event_id"].as_str().unwrap_or_default();
    c.b.db.insert_reaction(&portal.room_id, event_id, &c.id, &rumor.id, &row.rumor_id, &author, key, "matrix").await?;
    Ok(())
}

async fn redaction(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    // Room v11 moved `redacts` into content.
    let Some(target) = event["content"]["redacts"].as_str().or(event["redacts"].as_str()) else { return Ok(()) };
    let keys = c.b.keys.puppet(sender);
    let author = keys.public_key().to_hex();
    let Some(channel) = writable(c, portal, sender, &keys, kinds::DELETE).await? else { return Ok(()) };
    let (rumor_id, kind) = if let Some(r) = c.b.db.reaction_by_event(&portal.room_id, target).await? {
        if r.origin != "matrix" || r.author != author {
            return Ok(());
        }
        c.b.db.delete_reaction(&portal.room_id, target).await?;
        (r.rumor_id, kinds::REACTION)
    } else if let Some(row) = row_for(c, &portal.room_id, target).await? {
        // Only the author's own redaction deletes on Armada; Matrix moderators
        // have no authority over Armada history.
        if row.origin != "matrix" || row.author != author {
            return Ok(());
        }
        c.b.db.delete_messages_by_rumor(&c.id, &row.rumor_id).await?;
        (row.rumor_id, row.kind as u16)
    } else {
        return Ok(());
    };
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::DELETE);
    let b = binding(portal, &channel);
    let rumor = with_tags(chat::delete(&b, &author, &rumor_id, kind, now_ms()), writer_tags);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions::default()).await?;
    Ok(())
}

/// Matrix typing → an ephemeral Armada typing signal, at most every 4 s per user.
pub async fn typing(c: &mut Community, room: &str, user: &str) -> Result<()> {
    let Some(portal) = c.portal_for_room(room).filter(|p| p.enabled).cloned() else { return Ok(()) };
    if c.b.permission(user) < Permission::User {
        return Ok(());
    }
    let now = std::time::Instant::now();
    if c.typing_sent.get(user).is_some_and(|t| now.duration_since(*t).as_secs() < 4) {
        return Ok(());
    }
    let keys = c.b.keys.puppet(user);
    let author = keys.public_key().to_hex();
    // Typing never makes someone a member; only speaking does.
    if !c.b.db.puppet_joined(&c.id, &author, c.m.root_epoch).await? {
        return Ok(());
    }
    c.typing_sent.insert(user.to_owned(), now);
    // A signal of the moment that wouldn't stand is simply not sent.
    let channel = c.channel(&portal.channel_id).cloned().context("channel is not readable")?;
    if c.post_refusal(&channel, &keys, kinds::TYPING).is_some() {
        return Ok(());
    }
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::TYPING);
    let b = binding(&portal, &channel);
    let rumor = with_tags(chat::typing(&b, &author, now_ms()), writer_tags);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { ephemeral: true, ..Default::default() }).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::puppet_nickname;

    #[test]
    fn a_matrix_name_keeps_its_suffix_whole_within_a_nicknames_thirty_two() {
        assert_eq!(puppet_nickname("alice\n", " (Matrix)"), "alice (Matrix)");
        let long = puppet_nickname(&"x".repeat(40), " (Matrix)");
        assert_eq!(long.chars().count(), 32);
        assert!(long.ends_with("x (Matrix)"));
        assert_eq!(puppet_nickname("a b                              c", " (Matrix)"), "a b (Matrix)", "no gap left before the suffix");
    }
}
