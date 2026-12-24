//! Matrix → Armada: events in portal rooms become rumors sealed by the sender's
//! puppet — an Armada key derived from their MXID — and wrapped at the channel's
//! current stream.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use concord::chat::{self, Binding, Target};
use concord::emoji::{is_shortcode, shortcode};
use concord::kinds::{self, Plane};
use concord::media::Imeta;
use concord::stream::WrapOptions;
use nostr::prelude::{Keys, PublicKey};
use serde_json::{Value, json};

use super::community::Community;
use super::html::{Said, matrix_to_armada};
use super::posting::{PostRefused, with_tags};
use concord::guestbook::{MemberState, OwnNickname, WantedPicture};
use concord::community::ChannelView;
use super::to_matrix::expires_at;
use super::{emoji, format, guarded, media, now_ms};
use crate::config::Permission;
use crate::db::{MessageRow, PortalRow};
use crate::net::DEFAULT_TIMEOUT;

/// Why something never got to Armada, as its sender is told.
#[derive(Debug, thiserror::Error)]
pub enum Unsent {
    #[error("this is too long for Armada, so it stays on Matrix only")]
    TooLong,
    /// With the most a file may weigh, in megabytes.
    #[error("this file couldn't be sent to Armada ({0} MB at most), so it stays on Matrix only")]
    File(u64),
    #[error("this couldn't be sent to Armada, so it stays on Matrix only")]
    Message,
    #[error("this edit couldn't be sent to Armada, where the message stays as it was")]
    Edit,
    #[error("this couldn't be deleted on Armada, where it can still be seen")]
    Deletion,
}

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
    let hex = keys.public_key().to_hex();
    let profile = match c.b.profile(mxid).await {
        // One that can't be read now isn't one without a name.
        None if c.nicknames.contains_key(&hex) => return Ok(()),
        profile => profile.unwrap_or_default(),
    };
    let name = profile.get("displayname").and_then(Value::as_str).filter(|n| !n.trim().is_empty()).unwrap_or(mxid).to_owned();
    let avatar = profile.get("avatar_url").and_then(Value::as_str).filter(|a| a.starts_with("mxc://")).map(str::to_owned);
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
async fn avatar_image(c: &mut Community, mxc: &str) -> Option<(Vec<u8>, String)> {
    let cap = concord::guestbook::PICTURE_WRITE_MAX_BYTES as u64;
    let fetched = match c.media_patience.fetch(DEFAULT_TIMEOUT, |wait| c.b.mx.thumbnail(mxc, 256, cap, wait)).await {
        Ok(thumbnail) => Ok(thumbnail),
        Err(_) => c.media_patience.fetch(DEFAULT_TIMEOUT, |wait| c.b.mx.download(mxc, cap, wait)).await,
    };
    match fetched {
        Ok(image) => image.mime.filter(|mime| mime.starts_with("image/")).map(|mime| (image.body, mime)),
        Err(e) => {
            tracing::debug!(%mxc, error = %format!("{e:#}"), "couldn't fetch an avatar for a puppet's picture");
            None
        }
    }
}

/// Who a pill should mention on Armada: a ghost's own key, or a Matrix user's puppet.
fn mention_key(c: &Community, mxid: &str) -> Option<PublicKey> {
    c.b.ghost_pubkey(mxid).or_else(|| (mxid != c.b.bot_mxid).then(|| c.b.keys.puppet(mxid).public_key()))
}

/// What a poll asks, and what there is to choose from.
fn poll(content: &Value) -> Option<String> {
    let poll = ["m.poll", "org.matrix.msc3381.poll.start", "org.matrix.msc3381.v2.poll"].iter().find_map(|key| content.get(*key))?;
    let text = |of: &Value| {
        let text = of["m.text"][0]["body"].as_str().or(of["org.matrix.msc1767.text"].as_str()).or(of["body"].as_str());
        super::html::as_it_is(text.unwrap_or_default(), false)
    };
    let answers = poll["answers"].as_array().into_iter().flatten().map(|answer| format!("- {}\n", text(answer)));
    Some(format!("📊 Poll: {}\n{}(Vote on Matrix)", text(&poll["question"]), answers.collect::<String>()))
}

/// A poll as a message that says it, since nobody on Armada can vote in one here. What
/// edits one is an edit of that.
fn poll_as_message(event: &mut Value) {
    if !matches!(event["type"].as_str(), Some("m.poll.start" | "org.matrix.msc3381.poll.start" | "org.matrix.msc3381.v2.poll.start")) {
        return;
    }
    event["type"] = json!("m.room.message");
    let say = |content: &mut Value| {
        if let Some(poll) = poll(content) {
            content["msgtype"] = json!("m.text");
            content["body"] = json!(poll);
        }
    };
    say(&mut event["content"]);
    if let Some(new) = event["content"].get_mut("m.new_content") {
        say(new);
    }
}

pub async fn handle(c: &mut Community, mut event: Value) -> Result<()> {
    let room = event["room_id"].as_str().unwrap_or_default().to_owned();
    let sender = event["sender"].as_str().unwrap_or_default().to_owned();
    let Some(portal) = c.portal_for_room(&room).filter(|p| p.enabled).cloned() else { return Ok(()) };
    if c.b.permission(&sender) < Permission::User || c.dissolved || c.m.excluded_at.is_some() {
        return Ok(());
    }
    // The homeserver sends again what it doesn't know was taken, as at a restart.
    if c.b.db.has_event(&room, event["event_id"].as_str().unwrap_or_default()).await? {
        return Ok(());
    }
    c.patience.renew();
    c.media_patience.renew();
    poll_as_message(&mut event);
    let content = &event["content"];
    let edited = Some(&content["m.relates_to"]).filter(|relates| relates["rel_type"] == "m.replace").map(|relates| &relates["event_id"]);
    // Of what fails, its sender is told, in reply to the message it is about.
    let (otherwise, about) = match event["type"].as_str().unwrap_or_default() {
        "m.room.redaction" => (Some(Unsent::Deletion), redacts(&event)),
        "m.room.message" | "m.sticker" => match edited {
            Some(edited) => (Some(Unsent::Edit), edited.as_str()),
            None => (Some(Unsent::Message), event["event_id"].as_str()),
        },
        _ => (None, None),
    };
    let done = guarded(async {
        match event["type"].as_str().unwrap_or_default() {
            "m.room.message" if edited.is_some() => edit(c, &portal, &sender, &event).await,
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
    });
    let done = done.await;
    if let (Err(e), Some(otherwise)) = (&done, otherwise) {
        let why = e.downcast_ref::<Unsent>().unwrap_or(&otherwise);
        c.b.answer(&room, about.unwrap_or_default(), &format!("{sender}: {why}.")).await;
    }
    done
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

/// What a message, or an edit's `m.new_content`, says on Armada.
fn said(c: &Community, content: &Value, msgtype: &str, is_reply: bool) -> Said {
    let body = content["body"].as_str().unwrap_or_default();
    // A file's body is its name, unless it has another and this is a caption. That of
    // what isn't known, such as a place, says what it is.
    if is_file(msgtype) && content["filename"].as_str().is_none_or(|name| name == body) || msgtype.starts_with("m.key.verification.") {
        return Said::default();
    }
    let html = content["formatted_body"].as_str().filter(|_| content["format"] == "org.matrix.custom.html");
    let mut said = matrix_to_armada(body, html, is_reply, &|mxid| mention_key(c, mxid));
    if msgtype == "m.emote" && !said.text.is_empty() {
        said.text.insert_str(0, chat::ACTION_PREFIX);
    }
    said
}

/// A Matrix message that is a file.
fn is_file(msgtype: &str) -> bool {
    matches!(msgtype, "m.image" | "m.video" | "m.audio" | "m.file")
}

/// Whether a file's sender covered it until its reader uncovers it. No field for that is
/// in the specification yet, and what Discord calls a covered one may have come from there.
fn is_covered(content: &Value) -> bool {
    let marks = ["page.codeberg.everypizza.msc4193.spoiler", "m.spoiler", "fi.mau.spoiler", "town.robin.msc3725.content_warning"];
    let marked = |of: &Value| marks.iter().any(|mark| !matches!(of[*mark], Value::Null | Value::Bool(false)));
    let name = content["filename"].as_str().or(content["body"].as_str()).unwrap_or_default();
    marked(content) || marked(&content["info"]) || name.starts_with(media::COVERED)
}

/// What the `imeta` of a message's file says of it, but for where it is and how to open it.
fn about_file(event: &Value, served: Option<&str>) -> Imeta {
    let content = &event["content"];
    let info = &content["info"];
    let mime = media::mime_type(info["mimetype"].as_str().or(served));
    let body = content["body"].as_str();
    // A sticker's body says what is on it, another file's what it is called.
    let sticker = event["type"] == "m.sticker";
    let name = content["filename"].as_str().or(body).filter(|_| !sticker).map(|name| media::file_name(Some(name), &mime));
    let side = |side: &str| info[side].as_u64().and_then(|n| u32::try_from(n).ok());
    Imeta {
        name,
        spoiler: is_covered(content),
        dim: side("w").zip(side("h")),
        alt: body.filter(|body| sticker && !body.is_empty()).map(|body| body.chars().take(1_000).collect()),
        mime: Some(mime),
        ..Default::default()
    }
}

/// What a message says with the link of its file, or, if Armada covers that only in a
/// spoiler of the text, with one: first, and apart from the text, which then can't undo it.
fn with_file(text: &str, file: &Imeta) -> String {
    let link = if in_spoiler(file) { &*format!("||{}||\n", file.url) } else { &*file.url };
    let parts = if in_spoiler(file) { [link, text] } else { [text, link] };
    parts.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("\n").trim_end().to_owned()
}

fn in_spoiler(file: &Imeta) -> bool {
    file.spoiler && !file.covers_itself()
}

/// How long to wait for a file, which the homeserver may have to ask another for first.
const FILE_PATIENCE: Duration = Duration::from_secs(100);

/// A message's file, put on Blossom encrypted, as Armada's are.
async fn upload_file(c: &mut Community, keys: &Keys, event: &Value) -> Result<Imeta> {
    let content = &event["content"];
    let sealed = (!content["url"].is_string()).then_some(&content["file"]);
    let mxc = sealed.unwrap_or(content)["url"].as_str().context("a file without a url")?;
    let max = c.b.config.bridge.max_media_bytes;
    let fetched = c.media_patience.fetch(FILE_PATIENCE, |wait| c.b.mx.download(mxc, max, wait)).await?;
    let bytes = match sealed {
        Some(file) => super::crypto::decrypt_attachment(fetched.body, file)?,
        None => fetched.body,
    };
    media::upload_attachment(&c.b, keys, &bytes, about_file(event, fetched.mime.as_deref().filter(|_| sealed.is_none()))).await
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

    let Said { mut text, mentioned, emoji } = said(c, content, msgtype, reply_to.is_some());
    let mut extra: Vec<Vec<String>> = mentioned.iter().map(|pk| vec!["p".to_string(), pk.to_hex()]).collect();
    // `@Role` pings the Role on Armada where its author may ping it (CORD-03 §3).
    extra.extend(
        concord::mentions::pingable_roles(&c.folded, &author)
            .into_iter()
            .filter(|r| format::names_role(&text, &r.name))
            .take(concord::mentions::MAX_ROLE_MENTIONS)
            .map(|r| vec!["role".to_string(), r.role_id.clone()]),
    );
    extra.extend(media::emoji_tags(&c.b, &mut c.media_patience, &keys, emoji).await);
    extra.push(proxy_tag(c, room, event_id));

    if is_file(msgtype) {
        let imeta = upload_file(c, &keys, event).await.context(Unsent::File(c.b.config.bridge.max_media_bytes / 1_000_000))?;
        text = with_file(&text, &imeta);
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
    let ms = now_ms();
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
            chat::message(&b, &author, text, Some(&target), None, extra, ms, c.timer_secs())
        }
        None => {
            let quote = reply_row.as_ref().map(|r| Target { id: &r.rumor_id, kind: r.kind as u16, author: &r.author, tags: &[] });
            chat::message(&b, &author, text, None, quote.as_ref(), extra, ms, c.timer_secs())
        }
    };
    let expiration = expires_at(&rumor);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { expiration, ..Default::default() }).await?;
    let thread_root = thread.map(|t| t.thread_root.unwrap_or(t.event_id));
    recorded(async {
        c.b.db
            .insert_message(room, event_id, &c.id, &portal.channel_id, &rumor.id, 0, rumor.kind, &author, "matrix", thread_root.as_deref(), expiration, None)
            .await?;
        // An edit is judged by what it edits.
        c.b.db.note_judged(&c.id, &rumor.id, ms, &rumor.tags).await
    })
    .await;
    Ok(())
}

/// Record what went out to Armada. Should that fail, it is there all the same, and its
/// sender isn't told otherwise.
async fn recorded(record: impl Future<Output = Result<()>>) {
    if let Err(e) = record.await {
        tracing::error!(error = %format!("{e:#}"), "couldn't record what went out to Armada");
    }
}

async fn edit(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    let content = &event["content"];
    let Some(target) = content["m.relates_to"]["event_id"].as_str() else { return Ok(()) };
    let new = &content["m.new_content"];
    let msgtype = new["msgtype"].as_str().unwrap_or("m.text");
    let Said { mut text, mentioned, emoji } = said(c, new, msgtype, false);
    let keys = c.b.keys.puppet(sender);
    let author = keys.public_key().to_hex();
    let Some(row) = row_for(c, &portal.room_id, target).await? else { return Ok(()) };
    if row.origin != "matrix" || row.author != author {
        return Ok(());
    }
    let file = concord::media::files("", &c.b.db.rumor_tags(&c.id, &row.rumor_id).await?).into_iter().next();
    // What it says is missing, unless it takes a file's caption away.
    if text.is_empty() && file.is_none() {
        return Ok(());
    }
    // A file that an edit doesn't name shows below it, and without its spoiler.
    if let Some(file) = file.filter(in_spoiler) {
        text = with_file(&text, &file);
    }
    let Some(channel) = writable(c, portal, sender, &keys, kinds::EDIT).await? else { return Ok(()) };
    let mut extra: Vec<Vec<String>> = mentioned.iter().map(|pk| vec!["p".to_string(), pk.to_hex()]).collect();
    extra.extend(media::emoji_tags(&c.b, &mut c.media_patience, &keys, emoji).await);
    let event_id = event["event_id"].as_str().unwrap_or_default();
    extra.push(proxy_tag(c, &portal.room_id, event_id));
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::EDIT);
    extra.extend(writer_tags);
    let b = binding(portal, &channel);
    let expiration = row.expires_at.map(|e| e as u64);
    let ms = now_ms();
    let rumor = chat::edit(&b, &author, &row.rumor_id, text, extra, ms, expiration);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { expiration, ..Default::default() }).await?;
    // It goes with the message, whose text it holds too.
    recorded(c.b.db.insert_edit(&row, event_id, None, "")).await;
    Ok(())
}

async fn reaction(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    let rel = &event["content"]["m.relates_to"];
    let (Some(target), Some(key)) = (rel["event_id"].as_str(), rel["key"].as_str()) else { return Ok(()) };
    // A custom emoji reaction's key is its image; Armada reacts with `:code:` (NIP-30).
    let image = key.starts_with("mxc://").then(|| {
        let content = &event["content"];
        let name = content["com.beeper.reaction.shortcode"].as_str().or(content["shortcode"].as_str()).unwrap_or_default().trim_matches(':');
        // Those of one name are counted together, and it is no part of a text.
        if is_shortcode(name) { name.to_owned() } else { shortcode(name, |_| false) }
    });
    let text = image.as_ref().map_or_else(|| emoji::for_armada(key), |code| format!(":{code}:"));
    // Nor could the database hold a NUL.
    if !chat::reaction_shown(&text) || key.contains('\0') {
        return Ok(());
    }
    let Some(row) = row_for(c, &portal.room_id, target).await? else { return Ok(()) };
    let keys = puppet(c, sender).await?;
    let author = keys.public_key().to_hex();
    let Some(channel) = writable(c, portal, sender, &keys, kinds::REACTION).await? else { return Ok(()) };
    let mut tags = match image {
        Some(code) => media::emoji_tags(&c.b, &mut c.media_patience, &keys, vec![(code, key.to_owned())]).await,
        None => vec![],
    };
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::REACTION);
    tags.extend(writer_tags);
    let b = binding(portal, &channel);
    let t = Target { id: &row.rumor_id, kind: row.kind as u16, author: &row.author, tags: &[] };
    let rumor = chat::reaction(&b, &author, &t, &text, tags, now_ms(), c.timer_secs());
    let expiration = expires_at(&rumor);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions { expiration, ..Default::default() }).await?;
    let event_id = event["event_id"].as_str().unwrap_or_default();
    c.b.db.insert_reaction(&portal.room_id, event_id, &c.id, &rumor.id, &row.rumor_id, &author, key, "matrix", expiration).await
}

/// What a redaction redacts. Room v11 moved it into the content.
pub fn redacts(event: &Value) -> Option<&str> {
    event["content"]["redacts"].as_str().or(event["redacts"].as_str())
}

/// Only its author's own redaction deletes a message on Armada: Matrix moderators have no
/// authority over what is there.
async fn redaction(c: &mut Community, portal: &PortalRow, sender: &str, event: &Value) -> Result<()> {
    let Some(target) = redacts(event) else { return Ok(()) };
    let keys = c.b.keys.puppet(sender);
    let author = keys.public_key().to_hex();
    let (rumor_id, kind) = if let Some(r) = c.b.db.reaction_by_event(&portal.room_id, target).await?.filter(|r| r.origin == "matrix" && r.author == author) {
        (r.rumor_id, kinds::REACTION)
    // One edit can't be taken back there, and is no reason to delete the message.
    } else if let Some(row) = c.b.db.message_by_event(&portal.room_id, target).await?.filter(|row| row.origin == "matrix" && row.author == author && row.kind != i32::from(kinds::EDIT)) {
        (row.rumor_id, row.kind as u16)
    } else {
        return Ok(());
    };
    let Some(channel) = writable(c, portal, sender, &keys, kinds::DELETE).await? else { return Ok(()) };
    let (stream, writer_tags) = c.send_target(&channel, &keys, kinds::DELETE);
    let b = binding(portal, &channel);
    let rumor = with_tags(chat::delete(&b, &author, &rumor_id, kind, now_ms()), writer_tags);
    c.publish(&rumor, Plane::Chat, &stream, &keys, WrapOptions::default()).await?;
    recorded(async { if kind == kinds::REACTION { c.b.db.delete_reaction(&portal.room_id, target).await } else { c.b.db.delete_messages_by_rumor(&c.id, &rumor_id).await } }).await;
    Ok(())
}

/// Matrix typing → an ephemeral Armada typing signal, at most every 4 s per user.
pub async fn typing(c: &mut Community, room: &str, user: &str) -> Result<()> {
    let Some(portal) = c.portal_for_room(room).filter(|p| p.enabled).cloned() else { return Ok(()) };
    if c.b.permission(user) < Permission::User {
        return Ok(());
    }
    let now = Instant::now();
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
    use serde_json::json;

    use super::*;

    #[test]
    fn a_file_keeps_its_name_and_its_cover() {
        let about = |content: Value| about_file(&json!({ "type": "m.room.message", "content": content }), Some("image/webp"));
        let file = about(json!({ "body": "a cat", "filename": "../c.png", "info": { "mimetype": "image/png", "w": 4, "h": 5 } }));
        assert_eq!((file.name.as_deref(), file.mime.as_deref(), file.dim, file.spoiler, file.alt), (Some("_c.png"), Some("image/png"), Some((4, 5)), false, None));
        let file = about(json!({ "body": "c.webp", "info": { "w": 4, "h": -1 } }));
        assert_eq!((file.name.as_deref(), file.mime.as_deref(), file.dim), (Some("c.webp"), Some("image/webp"), None), "as it was served");

        for covered in [
            json!({ "body": "c.png", "page.codeberg.everypizza.msc4193.spoiler": true }),
            json!({ "body": "c.png", "m.spoiler": {} }),
            json!({ "body": "c.png", "info": { "fi.mau.spoiler": true } }),
            json!({ "body": "c.png", "town.robin.msc3725.content_warning": { "type": "town.robin.msc3725.spoiler" } }),
            json!({ "body": "SPOILER_c.png" }),
            json!({ "body": "look", "filename": "SPOILER_c.png" }),
        ] {
            assert!(about(covered.clone()).spoiler, "{covered}");
        }
        for not in [json!({ "body": "c.png", "page.codeberg.everypizza.msc4193.spoiler": false }), json!({ "body": "SPOILER_ no", "filename": "c.png", "fi.mau.spoiler": null })] {
            assert!(!about(not.clone()).spoiler, "{not}");
        }

        let sticker = about_file(&json!({ "type": "m.sticker", "content": { "body": "waves", "info": { "mimetype": "image/png" } } }), None);
        assert_eq!((sticker.name, sticker.alt.as_deref()), (None, Some("waves")));
    }

    #[test]
    fn a_file_is_covered_by_its_tag_or_in_the_text() {
        let file = |mime: &str, spoiler| Imeta { url: "https://b.example/1".into(), mime: Some(mime.into()), spoiler, ..Default::default() };
        for (text, file, said) in [
            ("look", file("image/png", true), "look\nhttps://b.example/1"),
            ("", file("application/pdf", false), "https://b.example/1"),
            ("", file("application/pdf", true), "||https://b.example/1||"),
            // Nor can the text make a table's head of it.
            ("|-|-|-|\n|||", file("application/pdf", true), "||https://b.example/1||\n\n|-|-|-|\n|||"),
        ] {
            let with = with_file(text, &file);
            assert_eq!(with, said);
            let read = concord::media::files(&with, &[Imeta { spoiler: false, ..file.clone() }.to_tag()]);
            assert_eq!(read[0].spoiler, in_spoiler(&file), "{said:?}");
        }
    }

    #[test]
    fn a_poll_is_a_message_that_says_it() {
        let unstable = json!({
            "org.matrix.msc3381.poll.start": {
                "question": { "org.matrix.msc1767.text": "Lunch?" },
                "answers": [{ "id": "1", "org.matrix.msc1767.text": "Now" }, { "id": "2", "org.matrix.msc1767.text": "Later" }],
            },
            "m.relates_to": { "rel_type": "m.thread", "event_id": "$root" },
        });
        let mut event = json!({ "type": "org.matrix.msc3381.poll.start", "content": unstable });
        poll_as_message(&mut event);
        let body = "📊 Poll: Lunch?\n- Now\n- Later\n(Vote on Matrix)";
        assert_eq!((&event["type"], &event["content"]["msgtype"], &event["content"]["body"]), (&json!("m.room.message"), &json!("m.text"), &json!(body)));
        assert_eq!(event["content"]["m.relates_to"]["event_id"], "$root");

        let stable = json!({ "m.poll": { "question": { "m.text": [{ "body": "*Lunch*?" }] }, "answers": [{ "m.id": "1", "m.text": [{ "body": "Now" }] }] } });
        let mut edit = json!({ "type": "m.poll.start", "content": { "m.new_content": stable, "m.relates_to": { "rel_type": "m.replace", "event_id": "$poll" } } });
        poll_as_message(&mut edit);
        assert_eq!(edit["content"]["m.new_content"]["body"], "📊 Poll: \\*Lunch\\*?\n- Now\n(Vote on Matrix)");

        let message = json!({ "type": "m.room.message", "content": { "msgtype": "m.text", "body": "m.poll" } });
        let mut same = message.clone();
        poll_as_message(&mut same);
        assert_eq!(same, message);
    }

    #[test]
    fn a_matrix_name_keeps_its_suffix_whole_within_a_nicknames_thirty_two() {
        assert_eq!(puppet_nickname("alice\n", " (Matrix)"), "alice (Matrix)");
        let long = puppet_nickname(&"x".repeat(40), " (Matrix)");
        assert_eq!(long.chars().count(), 32);
        assert!(long.ends_with("x (Matrix)"));
        assert_eq!(puppet_nickname("a b                              c", " (Matrix)"), "a b (Matrix)", "no gap left before the suffix");
    }
}
