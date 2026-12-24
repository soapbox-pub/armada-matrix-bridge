//! Armada → Matrix: chat rumors become events sent by the author's ghost.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::Result;
use concord::Bytes32;
use concord::chat;
use concord::control::FoldedControl;
use concord::edition::Citation;
use concord::emoji::{attachment_imetas, with_edited_emoji};
use concord::kinds::{self, Plane};
use concord::media::Imeta;
use concord::roles::perm;
use concord::rumor::{Rumor, tag_value};
use concord::community::ChannelView;
use concord::judge::{Verdict, is_beyond_horizon, is_held_ahead};
use concord::stream::{Opened, StreamKey, check_channel_binding, check_writer_binding, open_plane_wrap};
use nostr::prelude::{Event, Filter, Kind, PublicKey};
use serde_json::{Value, json};

use super::community::Community;
use super::format::{self, Pill, Rendered};
use super::{ghosts, media, now_ms};
use crate::db::{MessageRow, PortalRow};
use crate::matrix::As;

/// Open a chat wrap and apply every reader-side rule (binding, retirement
/// cutoff, expiry, banlist). `None` means drop it. Judging is separate.
fn open_chat(c: &Community, channel: &ChannelView, event: &Event) -> Option<Opened> {
    let opened = if let Some(stream) = channel.streams.iter().find(|s| s.key.pubkey() == event.pubkey) {
        finish_chat(event, &(&stream.key).into(), channel, stream.epoch, stream.retired_at, None)?
    } else if let Some(view) = channel.views.iter().find(|v| v.pk == event.pubkey) {
        finish_chat(event, &view.stream(), channel, view.epoch, None, None)?
    } else {
        // A writer address signs its wraps with the writer key but encrypts
        // under the Channel's READ key (CORD-03 §1), so it is tried under every
        // one, those of past epochs held read-only included.
        let writer = channel.writers.iter().find(|w| w.pk == event.pubkey)?;
        let mut reads = channel.streams.iter().map(|s| (s.key.conv_key, s.epoch, s.retired_at)).chain(channel.views.iter().map(|v| (v.conv_key, v.epoch, None)));
        reads.find_map(|(conv_key, epoch, retired_at)| {
            let key = StreamKey { pk: writer.pk, conv_key, sk: None, restricted: false };
            finish_chat(event, &key, channel, epoch, retired_at, Some(writer.epoch))
        })?
    };
    if chat::is_expired(&opened.rumor, now_ms() / 1000) || c.folded.banned.contains(opened.author()) {
        return None;
    }
    Some(opened)
}

fn finish_chat(event: &Event, key: &StreamKey, channel: &ChannelView, epoch: u64, retired_at: Option<u64>, writer_epoch: Option<u64>) -> Option<Opened> {
    let opened = open_plane_wrap(event, key, Plane::Chat).ok()?;
    check_channel_binding(&opened.rumor, &channel.id_hex, epoch).ok()?;
    check_writer_binding(&opened.rumor, writer_epoch).ok()?;
    // A retired epoch's rotation time is a hard cutoff for writes under it.
    if retired_at.is_some_and(|r| opened.rumor.created_at > r) {
        return None;
    }
    Some(opened)
}

/// Whether Armada's readers show this: the bridge relays only what stands, or
/// it becomes the way around a Timeout, a pause or a read-only Channel.
/// Reactions and deletions are only ever held, never collapsed, and a
/// reaction whose author lacks Add Reactions there isn't counted (CORD-04 §8).
fn shown(c: &Community, channel_id: &str, opened: &Opened) -> bool {
    if opened.rumor.kind == kinds::REACTION && concord::judge::reaction_ignored(&c.folded, channel_id, opened.author()) {
        return false;
    }
    matches!((opened.rumor.kind, c.judge(channel_id, opened)), (_, Verdict::Stands) | (kinds::REACTION | kinds::DELETE, Verdict::Collapsed))
}

pub async fn handle(c: &mut Community, event: Event) -> Result<()> {
    handle_inner(c, event, None, false).await
}

/// A post from history, caught up rather than live: never a command, nor one
/// that history goes on to delete.
pub async fn handle_backfill(c: &mut Community, event: Event, deleted: &Deletions) -> Result<()> {
    handle_inner(c, event, Some(deleted), false).await
}

/// Who deleted what in a stretch of history: by Channel and rumor id, each
/// deleter with the authority they cite.
pub type Deletions = HashMap<(String, String), Vec<(String, Option<Citation>)>>;

/// The deletions among `events`, read before any of them is mirrored: a post
/// deleted while the bridge was away would otherwise be public again until its
/// deletion's turn came.
pub fn deletions(c: &Community, events: &[Event]) -> Deletions {
    let mut out = Deletions::new();
    for event in events {
        let Some(channel) = c.routes.get(&event.pubkey.to_hex()).and_then(|id| c.channel(id)) else { continue };
        let Some(opened) = open_chat(c, channel, event).filter(|o| o.rumor.kind == kinds::DELETE && stands(c, &channel.id_hex, o)) else { continue };
        let citation = Citation::from_tags(&opened.rumor.tags);
        for target in opened.rumor.tags_named("e").filter_map(|t| t.get(1)) {
            out.entry((channel.id_hex.clone(), target.clone())).or_default().push((opened.author().to_owned(), citation.clone()));
        }
    }
    out
}

/// Whether one of `deleted` takes back `author`'s rumor of `kind`: their own
/// deletion, or for a post a moderator's.
fn taken_back(f: &FoldedControl, community: &Bytes32, channel_id: &str, rumor_id: &str, author: &str, kind: u16, deleted: &Deletions) -> bool {
    let by = deleted.get(&(channel_id.to_owned(), rumor_id.to_owned()));
    by.into_iter().flatten().any(|(deleter, citation)| deleter == author || (kind != kinds::REACTION && may_hide(f, community, channel_id, deleter, author, citation.as_ref())))
}

/// Manage Messages in the Channel (its overwrites on the ranked Roster) and a
/// strict outrank of the author (CORD-03 §3).
fn may_hide(f: &FoldedControl, community: &Bytes32, channel_id: &str, deleter: &str, author: &str, citation: Option<&Citation>) -> bool {
    f.may_hide_in(deleter, author, channel_id) && f.citation_satisfied(community, deleter, citation)
}

/// Whether Armada's readers show this now: not a post dated ahead, which waits
/// for its time (CORD-03 §3), nor one [`shown`] says they don't.
fn stands(c: &Community, channel_id: &str, opened: &Opened) -> bool {
    let now = now_ms();
    !is_beyond_horizon(opened.ms, now) && !is_held_ahead(opened.rumor.kind, opened.ms, now) && shown(c, channel_id, opened)
}

/// The most chat wraps kept waiting per Channel, per author, and in bytes
/// over a community (CORD-03 §1's caps on held posts).
const WAITING_PER_CHANNEL: usize = 500;
const WAITING_PER_AUTHOR: usize = 50;
const WAITING_BYTES: usize = 4 * 1024 * 1024;

/// Chat Armada's readers don't show yet but may: a post the ledger or Roster
/// doesn't stand behind (judged again as they move), and one dated ahead
/// (shown once its time comes, CORD-03 §3). Marked seen as it arrives, so
/// only this keeps it from being lost for good.
#[derive(Default)]
pub struct Waiting {
    posts: Vec<(Event, String, String)>,
    bytes: usize,
}

impl Waiting {
    fn keep(&mut self, event: &Event, channel_id: &str, author: &str) {
        if self.posts.iter().any(|(e, _, _)| e.id == event.id) {
            return;
        }
        let len = event.content.len();
        let in_channel = self.posts.iter().filter(|(_, ch, _)| ch == channel_id).count();
        let by_author = self.posts.iter().filter(|(_, ch, a)| ch == channel_id && a == author).count();
        if in_channel >= WAITING_PER_CHANNEL || by_author >= WAITING_PER_AUTHOR || self.bytes + len > WAITING_BYTES {
            return;
        }
        self.bytes += len;
        self.posts.push((event.clone(), channel_id.to_owned(), author.to_owned()));
    }

    fn take(&mut self) -> Vec<Event> {
        self.bytes = 0;
        std::mem::take(&mut self.posts).into_iter().map(|(e, _, _)| e).collect()
    }

    /// Let go of what a deleted Channel had waiting (CORD-03 §2).
    pub fn forget_channel(&mut self, channel_id: &str) {
        self.posts.retain(|(_, ch, _)| ch != channel_id);
        self.bytes = self.posts.iter().map(|(e, _, _)| e.content.len()).sum();
    }
}

/// Judge what is waiting again, after the ledger, Roster or Guestbook moved
/// or time passed; what stands now is mirrored as a late arrival.
pub async fn retry_waiting(c: &mut Community) {
    for event in c.waiting.take() {
        if let Err(e) = handle_inner(c, event, None, true).await {
            tracing::debug!(community = %c.id, error = %format!("{e:#}"), "a waiting post failed");
        }
    }
}

/// Commands only run live: never from backfill, and never once stale (a
/// restart replays a little history).
const COMMAND_MAX_AGE_SECS: u64 = 600;

/// `past` is for history: the deletions in the stretch being read.
async fn handle_inner(c: &mut Community, event: Event, past: Option<&Deletions>, retry: bool) -> Result<()> {
    let Some(channel_id) = c.routes.get(&event.pubkey.to_hex()).cloned() else { return Ok(()) };
    let Some(channel) = c.channel(&channel_id).cloned() else { return Ok(()) };
    if !retry && c.seen.put(event.id.to_hex(), ()).is_some() {
        return Ok(());
    }
    let Some(opened) = open_chat(c, &channel, &event) else { return Ok(()) };
    if opened.author() == c.b.bot_hex() {
        return Ok(());
    }
    if !stands(c, &channel_id, &opened) {
        c.waiting.keep(&event, &channel_id, opened.author());
        return Ok(());
    }
    if super::commands::is_armada_command(&opened.rumor) {
        if past.is_some() || opened.rumor.created_at + COMMAND_MAX_AGE_SECS < now_ms() / 1000 {
            return Ok(());
        }
        return super::commands::armada(c, &opened, &channel_id).await;
    }
    if c.status != super::community::Status::Active {
        return Ok(());
    }
    let Some(portal) = c.portals.get(&channel_id).filter(|p| p.enabled).cloned() else { return Ok(()) };
    // Our own puppets' messages started on Matrix.
    if c.b.db.puppet_mxid(opened.author()).await?.is_some() {
        return Ok(());
    }
    if c.b.db.has_rumor(&c.id, &opened.rumor.id).await? || c.b.db.reaction_by_rumor(&c.id, &opened.rumor.id).await?.is_some() {
        return Ok(());
    }
    if past.is_some_and(|deleted| taken_back(&c.folded, &c.id_bytes, &channel_id, &opened.rumor.id, opened.author(), opened.rumor.kind, deleted)) {
        return Ok(());
    }
    let res = match opened.rumor.kind {
        kinds::MESSAGE | kinds::COMMENT | kinds::POLL => message(c, &portal, &opened).await,
        kinds::REACTION => reaction(c, &portal, &opened).await,
        kinds::EDIT => edit(c, &portal, &opened).await,
        kinds::DELETE => delete(c, &portal, &opened).await,
        kinds::TIMER_NOTICE => timer_notice(c, &portal, &opened).await,
        _ => Ok(()),
    };
    // Kept to judge it again by, should the ledger or the Guestbook move.
    if res.is_ok() && matches!(opened.rumor.kind, kinds::MESSAGE | kinds::COMMENT | kinds::POLL | kinds::REACTION) {
        c.b.db.note_judged(&c.id, &opened.rumor.id, opened.ms, &opened.rumor.tags).await?;
    }
    res
}

/// Take back what Matrix shows that Armada's readers no longer would
/// (CORD-03 §1): after a restricted Channel's ledger gains an entry, or the
/// Guestbook records a departure, the newest mirrored posts and reactions
/// there (by `author`, if given) are judged again, and those held redacted.
pub async fn take_back(c: &mut Community, channel_id: &str, author: Option<&str>) -> Result<()> {
    if !c.folded.writers.contains_key(channel_id) {
        return Ok(());
    }
    let Some(portal) = c.portals.get(channel_id).cloned() else { return Ok(()) };
    let rows = c.b.db.judged_in_room(&c.id, &portal.room_id, author, 2_000).await?;
    let history = c.history.clone();
    let timeouts = c.timeouts();
    for (rumor_id, who, kind, ms, tags, is_reaction) in rows {
        let post = concord::judge::Post { author: &who, kind, ms, edited_ms: None, tags: &tags };
        let public_until = c.m.public_until(&c.folded, channel_id);
        if concord::judge::judge_post(&c.folded, &c.id_bytes, channel_id, post, &timeouts, Some(&history), now_ms(), public_until) != Verdict::Held {
            continue;
        }
        let Ok(pk) = PublicKey::from_hex(&who) else { continue };
        let ghost = c.b.ghost_mxid(&pk);
        if is_reaction {
            if let Some(r) = c.b.db.reaction_by_rumor(&c.id, &rumor_id).await? {
                let _ = c.b.mx.redact(As::user(&ghost), &r.room_id, &r.event_id, None).await;
                c.b.db.delete_reaction(&r.room_id, &r.event_id).await?;
            }
            continue;
        }
        for row in c.b.db.messages_by_rumor(&c.id, &rumor_id).await? {
            let _ = c.b.mx.redact(As::user(&ghost), &row.room_id, &row.event_id, Some("No longer shown on Armada")).await;
        }
        c.b.db.delete_messages_by_rumor(&c.id, &rumor_id).await?;
    }
    Ok(())
}

/// Ephemeral traffic: typing.
pub async fn live(c: &mut Community, event: Event) -> Result<()> {
    if c.status != super::community::Status::Active {
        return Ok(());
    }
    let Some(channel_id) = c.routes.get(&event.pubkey.to_hex()).cloned() else { return Ok(()) };
    let Some(channel) = c.channel(&channel_id) else { return Ok(()) };
    let Some(opened) = open_chat(c, channel, &event) else { return Ok(()) };
    // A member a Kick or Leave holds away isn't shown typing (Armada `typingSilenced`).
    if opened.rumor.kind != kinds::TYPING || opened.author() == c.b.bot_hex() || !shown(c, &channel_id, &opened) || concord::guestbook::away_at(&c.history, opened.author(), now_ms()) {
        return Ok(());
    }
    let Some(portal) = c.portals.get(&channel_id).filter(|p| p.enabled) else { return Ok(()) };
    let Ok(pk) = PublicKey::from_hex(opened.author()) else { return Ok(()) };
    let mxid = c.b.ghost_mxid(&pk);
    // Typing alone never pulls a ghost into a room.
    if c.b.db.is_room_member(&portal.room_id, &mxid).await? {
        c.b.mx.typing(&mxid, &portal.room_id, true).await?;
    }
    Ok(())
}

/// The Matrix event that represents a rumor (its first part).
async fn mapped(c: &Community, rumor_id: &str) -> Result<Option<MessageRow>> {
    Ok(c.b.db.messages_by_rumor(&c.id, rumor_id).await?.into_iter().next())
}

async fn pills(c: &Community, content: &str) -> HashMap<PublicKey, Pill> {
    let mut out = HashMap::new();
    for (_, pk) in format::find_mentions(content) {
        let hex = pk.to_hex();
        let pill = if let Ok(Some(mxid)) = c.b.db.puppet_mxid(&hex).await {
            Some(Pill { name: mxid.clone(), mxid })
        } else if let Ok(Some(g)) = c.b.db.ghost(&hex).await {
            Some(Pill { name: g.displayname.unwrap_or_else(|| g.mxid.clone()), mxid: g.mxid })
        } else {
            None
        };
        if let Some(p) = pill {
            out.insert(pk, p);
        }
    }
    out
}

/// The files of a message, none of them an emoji.
fn files(tags: &[Vec<String>]) -> Vec<Imeta> {
    attachment_imetas(tags).into_iter().filter_map(|t| Imeta::parse(t)).collect()
}

/// What a message says in markdown: under its title, without the links of its
/// files, which follow as events of their own, and with a poll's options.
fn words(kind: u16, content: &str, tags: &[Vec<String>]) -> String {
    let mut text = content.to_owned();
    for file in files(tags) {
        text = text.replace(&file.url, "");
    }
    if let Some(subject) = tag_value(tags, "subject").filter(|s| !s.is_empty()) {
        // A title caps at 256 bytes; a receiver cuts a longer one (CORD-03 §3).
        let subject: String = subject.char_indices().take_while(|(i, c)| i + c.len_utf8() <= 256).map(|(_, c)| c).collect();
        text = format!("**{subject}**\n\n{text}");
    }
    if kind == kinds::POLL {
        let options = tags.iter().filter(|t| t.first().is_some_and(|n| n == "option")).filter_map(|t| t.get(2)).map(|label| format!("- {label}"));
        text = format!("📊 **Poll:** {text}\n{}\n\n_Vote on Armada._", options.collect::<Vec<_>>().join("\n"));
    }
    text.trim().to_owned()
}

/// `text`, which `rumor` says, for Matrix. `tags` hold its emoji: the rumor's own,
/// or for an edit those of the whole message.
async fn rendered(c: &Community, rumor: &Rumor, text: &str, tags: &[Vec<String>]) -> Rendered {
    let pills = pills(c, text).await;
    let emoji = media::emoji_images(&c.b, tags, text).await;
    format::armada_to_matrix(text, &rumor.tags, &pills, &emoji)
}

/// A reply to a bridged message, in its thread if it is in one.
fn reply_to(row: &MessageRow) -> Value {
    let reply = json!({ "event_id": row.event_id });
    match &row.thread_root {
        Some(root) => json!({ "rel_type": "m.thread", "event_id": root, "is_falling_back": false, "m.in_reply_to": reply }),
        None => json!({ "m.in_reply_to": reply }),
    }
}

/// The relation a message carries: an inline reply (`q`) or a thread (1111).
async fn relation(c: &Community, rumor: &Rumor) -> Result<(Option<Value>, Option<String>)> {
    if let Some(root) = chat::thread_root(rumor) {
        let Some(root_row) = mapped(c, root).await? else { return Ok((None, None)) };
        let thread_root = root_row.thread_root.clone().unwrap_or(root_row.event_id.clone());
        let parent = chat::thread_parent(rumor).filter(|p| *p != root);
        let reply_to = match parent {
            Some(p) => mapped(c, p).await?.map(|r| r.event_id),
            None => None,
        };
        let rel = json!({
            "rel_type": "m.thread",
            "event_id": thread_root,
            "is_falling_back": reply_to.is_none(),
            "m.in_reply_to": { "event_id": reply_to.unwrap_or_else(|| thread_root.clone()) },
        });
        return Ok((Some(rel), Some(thread_root)));
    }
    if let Some(parent) = chat::inline_reply_parent(rumor)
        && let Some(row) = mapped(c, parent).await?
    {
        return Ok((Some(reply_to(&row)), row.thread_root));
    }
    Ok((None, None))
}

async fn message(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let rumor = &opened.rumor;
    let pk = PublicKey::from_hex(opened.author())?;
    let ghost = ghosts::ready(c, &pk, &portal.room_id).await?;
    let (relates, thread_root) = relation(c, rumor).await?;
    let expires_at = rumor.tag_value("expiration").and_then(concord::parse_tag_decimal);

    let text = words(rumor.kind, &rumor.content, &rumor.tags);
    let mut parts: Vec<Value> = vec![];
    if !text.is_empty() {
        let mut said = rendered(c, rumor, &text, &rumor.tags).await;
        said.mentioned.extend(role_pings(c, opened).await);
        parts.push(said.message());
    }
    for m in files(&rumor.tags) {
        match media::download_imeta(&c.b, &m).await {
            Ok(att) => {
                let size = att.bytes.len();
                let (media_key, media) = c.b.upload_for_room(&ghost, &portal.room_id, att.bytes, &att.mime, &att.name).await?;
                let mut info = json!({ "mimetype": att.mime, "size": size });
                if let Some((w, h)) = att.dim {
                    info["w"] = json!(w);
                    info["h"] = json!(h);
                }
                if let Some(d) = att.duration {
                    info["duration"] = json!((d * 1000.0) as u64);
                }
                let mut part = json!({
                    "msgtype": media::msgtype(&att.mime),
                    "body": att.alt.clone().unwrap_or(att.name.clone()),
                    "filename": att.name,
                    "info": info,
                });
                part[media_key] = media;
                parts.push(part);
            }
            Err(e) => {
                tracing::debug!(url = %m.url, error = %e, "attachment not bridged");
                parts.push(json!({ "msgtype": "m.text", "body": format!("📎 {} (couldn't be bridged)", m.url) }));
            }
        }
    }
    for (i, mut content) in parts.into_iter().enumerate() {
        if let Some(rel) = &relates {
            content["m.relates_to"] = rel.clone();
        }
        let event_id = c.b.send(&ghost, &portal.room_id, "m.room.message", &content, Some(opened.ms)).await?;
        c.b.db
            .insert_message(&portal.room_id, &event_id, &c.id, &portal.channel_id, &rumor.id, i as i32, rumor.kind, opened.author(), "armada", thread_root.as_deref(), expires_at)
            .await?;
    }
    Ok(())
}

/// The Matrix users a message's Role mentions ping (CORD-04 §8): those whose
/// puppets hold a Role it pings. The mention itself stays `@Role` text.
async fn role_pings(c: &Community, opened: &Opened) -> Vec<String> {
    let roles = concord::mentions::pinged_roles(&c.folded, opened.author(), &opened.rumor.content, &opened.rumor.tags);
    let holders: Vec<String> =
        roles.iter().flat_map(|r| concord::mentions::holders(&c.folded, &r.role_id)).filter(|pk| *pk != opened.author()).map(str::to_owned).collect();
    if holders.is_empty() {
        return vec![];
    }
    c.b.db.puppet_mxids(&holders).await.unwrap_or_default()
}

pub fn reaction_key(content: &str) -> String {
    match content {
        "+" | "" => "👍".into(),
        "-" => "👎".into(),
        other => other.to_owned(),
    }
}

async fn reaction(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let Some(target) = chat::e_target(&opened.rumor) else { return Ok(()) };
    let Some(row) = mapped(c, target).await? else { return Ok(()) };
    let pk = PublicKey::from_hex(opened.author())?;
    let ghost = ghosts::ready(c, &pk, &portal.room_id).await?;
    let mut key = reaction_key(&opened.rumor.content);
    let mut content = json!({ "m.relates_to": { "rel_type": "m.annotation", "event_id": row.event_id, "key": key } });
    // A custom emoji reacts with its image, as Matrix clients do (MSC4027).
    if let Some(code) = key.strip_prefix(':').and_then(|k| k.strip_suffix(':')).map(str::to_owned)
        && let Some(mxc) = media::emoji_images(&c.b, &opened.rumor.tags, &key).await.remove(&code)
    {
        content["m.relates_to"]["key"] = json!(mxc);
        content["shortcode"] = json!(key);
        content["com.beeper.reaction.shortcode"] = json!(code);
        key = mxc;
    }
    let event_id = c.b.send(&ghost, &portal.room_id, "m.reaction", &content, Some(opened.ms)).await?;
    c.b.db.insert_reaction(&portal.room_id, &event_id, &c.id, &opened.rumor.id, target, opened.author(), &key, "armada").await?;
    Ok(())
}

/// `now` in the place of the message `event_id` is.
fn replacement(now: Value, event_id: &str) -> Value {
    let mut content = json!({
        "msgtype": "m.text",
        "body": format!("* {}", now["body"].as_str().unwrap_or_default()),
        "m.relates_to": { "rel_type": "m.replace", "event_id": event_id },
        "m.mentions": {},
    });
    if let Some(html) = now["formatted_body"].as_str() {
        content["format"] = now["format"].clone();
        content["formatted_body"] = json!(format!("* {html}"));
    }
    content["m.new_content"] = now;
    content
}

async fn edit(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let Some(target) = chat::e_target(&opened.rumor) else { return Ok(()) };
    let rows = c.b.db.messages_by_rumor(&c.id, target).await?;
    let (sent, edits): (Vec<_>, Vec<_>) = rows.into_iter().filter(|r| r.room_id == portal.room_id).partition(|r| r.kind != i32::from(kinds::EDIT));
    // Only the original author may edit, and the newest edit stands (CORD-03 fold
    // rule): one that comes late, or is read again after a restart, isn't shown.
    let Some(post) = sent.first().filter(|r| r.author == opened.author()) else { return Ok(()) };
    if edits.iter().any(|e| e.rumor_ms >= Some(opened.ms as i64)) {
        return Ok(());
    }
    let tags = with_edited_emoji(&c.b.db.rumor_tags(&c.id, target).await?, &opened.rumor.tags, &opened.rumor.content);
    let text = words(post.kind as u16, &opened.rumor.content, &tags);
    // The event its text is in: its first, or for a post of files alone the one an
    // edit added. An edit in the place of a file would be shown instead of it.
    let said = if sent.len() > files(&tags).len() { Some(post) } else { edits.first() };
    if said.is_none() && text.is_empty() {
        return Ok(());
    }
    let pk = PublicKey::from_hex(opened.author())?;
    let ghost = ghosts::ready(c, &pk, &portal.room_id).await?;
    let mut content = rendered(c, &opened.rumor, &text, &tags).await.message();
    match said {
        Some(row) => content = replacement(content, &row.event_id),
        None => content["m.relates_to"] = reply_to(post),
    }
    let event_id = c.b.send(&ghost, &portal.room_id, "m.room.message", &content, Some(opened.ms)).await?;
    c.b.db.insert_edit(post, &event_id, opened.ms, &tags).await
}

async fn delete(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let deleter = opened.author();
    let citation = Citation::from_tags(&opened.rumor.tags);
    for t in opened.rumor.tags_named("e") {
        let Some(target) = t.get(1) else { continue };
        if let Some(r) = c.b.db.reaction_by_rumor(&c.id, target).await? {
            if r.author == deleter {
                let pk = PublicKey::from_hex(deleter)?;
                c.b.mx.redact(As::user(&c.b.ghost_mxid(&pk)), &r.room_id, &r.event_id, None).await?;
                c.b.db.note_deleted(&c.id, target).await?;
            }
            continue;
        }
        let rows = c.b.db.messages_by_rumor(&c.id, target).await?;
        let Some(first) = rows.first() else { continue };
        let by_author = first.author == deleter;
        if !by_author && !may_hide(&c.folded, &c.id_bytes, &portal.channel_id, deleter, &first.author, citation.as_ref()) {
            continue;
        }
        let actor = redactor(c, first);
        let reason = (!by_author).then_some("Deleted by a moderator on Armada");
        for row in rows.iter().filter(|r| r.room_id == portal.room_id) {
            c.b.mx.redact(As::user(&actor), &row.room_id, &row.event_id, reason).await?;
        }
        c.b.db.note_deleted(&c.id, target).await?;
    }
    Ok(())
}

async fn timer_notice(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    if !c.folded.roster.is_authorized(opened.author(), &c.folded.owner, perm::MANAGE_METADATA) {
        return Ok(());
    }
    let Some(secs) = opened.rumor.tag_value("timer").and_then(concord::parse_tag_decimal) else { return Ok(()) };
    let text = if secs == 0 {
        "Disappearing messages were turned off on Armada.".to_owned()
    } else {
        format!("Disappearing messages are on: new messages disappear after {}. The bridge redacts them here too.", human_duration(secs))
    };
    c.b.notice(&portal.room_id, &text).await;
    Ok(())
}

fn human_duration(secs: u64) -> String {
    let (n, unit) = match secs {
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3600 == 0 => (s / 3600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// Who redacts a bridged event: its ghost sender, who may always redact its own
/// events (the bot may lack the power in a linked room), else the bot.
fn redactor(c: &Community, row: &MessageRow) -> String {
    match PublicKey::from_hex(&row.author) {
        Ok(pk) if row.origin == "armada" => c.b.ghost_mxid(&pk),
        _ => c.b.bot_mxid.clone(),
    }
}

/// Take a banned member's messages and reactions off Matrix: every honest
/// Armada reader drops everything a banned npub published (CORD-04 §4).
pub async fn redact_banned(c: &mut Community, pk: &PublicKey) -> Result<()> {
    let hex = pk.to_hex();
    let ghost = c.b.ghost_mxid(pk);
    loop {
        let rows = c.b.db.armada_messages_by_author(&c.id, &hex, 200).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let _ = c.b.mx.redact(As::user(&ghost), &row.room_id, &row.event_id, Some("Banned on Armada")).await;
            c.b.db.delete_message_event(&row.room_id, &row.event_id).await?;
        }
    }
    loop {
        let rows = c.b.db.armada_reactions_by_author(&c.id, &hex, 200).await?;
        if rows.is_empty() {
            break;
        }
        for r in rows {
            let _ = c.b.mx.redact(As::user(&ghost), &r.room_id, &r.event_id, None).await;
            c.b.db.delete_reaction(&r.room_id, &r.event_id).await?;
        }
    }
    Ok(())
}

/// Redact Matrix copies of messages whose Armada timer ran out (CORD-08).
pub async fn expire(c: &mut Community) -> Result<()> {
    for row in c.b.db.expired_messages(&c.id, now_ms() / 1000, 100).await? {
        let _ = c.b.mx.redact(As::user(&redactor(c, &row)), &row.room_id, &row.event_id, Some("Disappeared on Armada")).await;
        c.b.db.delete_message_event(&row.room_id, &row.event_id).await?;
    }
    Ok(())
}

/// Bring recent history into a newly created portal.
pub async fn backfill(c: &mut Community, channel_id: &str) -> Result<()> {
    let limit = c.b.config.bridge.backfill_messages;
    if limit == 0 {
        return Ok(());
    }
    let Some(ch) = c.channel(channel_id).cloned() else { return Ok(()) };
    let authors: Vec<PublicKey> = super::community::chat_addresses(&ch);
    let filter = Filter::new().kind(Kind::Custom(kinds::WRAP)).authors(authors).limit(limit * 3);
    let mut events = c.b.pool.query_settled(&c.relays(), vec![filter], Duration::from_secs(10), Duration::from_secs(2)).await;
    events.sort_by_key(|e| e.created_at);
    let deleted = deletions(c, &events);
    // Keep the newest `limit` visible messages plus whatever refers to them.
    let mut visible = 0usize;
    let mut keep_from = 0;
    for (i, e) in events.iter().enumerate().rev() {
        if let Some(o) = open_chat(c, &ch, e)
            && chat::is_visible_kind(o.rumor.kind)
            && !taken_back(&c.folded, &c.id_bytes, channel_id, &o.rumor.id, o.author(), o.rumor.kind, &deleted)
        {
            visible += 1;
            if visible >= limit {
                keep_from = i;
                break;
            }
        }
    }
    for event in events.into_iter().skip(keep_from) {
        if let Err(e) = handle_backfill(c, event, &deleted).await {
            tracing::debug!(error = %e, "backfill event failed");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn a_message_says_its_text_without_its_files_links() {
        let says = |kind, content: &str, tags: &[Vec<String>]| words(kind, content, tags);
        let file = [tag(&["imeta", "url https://b.example/1", "m image/png"])];
        assert_eq!(says(kinds::MESSAGE, "look https://b.example/2\nhttps://b.example/1", &file), "look https://b.example/2");
        assert_eq!(says(kinds::MESSAGE, "https://b.example/1", &file), "");
        assert_eq!(says(kinds::MESSAGE, "text", &[tag(&["subject", "Title"])]), "**Title**\n\ntext");
        let poll = [tag(&["option", "a", "Yes"]), tag(&["option", "b", "No"])];
        assert_eq!(says(kinds::POLL, "Well?", &poll), "📊 **Poll:** Well?\n- Yes\n- No\n\n_Vote on Armada._");
    }

    #[test]
    fn an_edit_stands_in_the_place_of_its_message() {
        let now = Rendered { body: "a".into(), html: Some("<b>a</b>".into()), mentioned: vec!["@b:hs".into()] }.message();
        let content = replacement(now.clone(), "$post");
        assert_eq!(content["m.new_content"], now);
        assert_eq!(content["m.relates_to"], json!({ "rel_type": "m.replace", "event_id": "$post" }));
        assert_eq!((&content["body"], &content["formatted_body"], &content["format"]), (&json!("* a"), &json!("* <b>a</b>"), &now["format"]));
        assert_eq!(content["m.mentions"], json!({}), "it pings nobody again");
    }

    // What history goes on to delete isn't shown on the way there: its author's
    // own deletion, or a moderator's of a post, in the Channel it was sent to.
    #[test]
    fn a_deletion_in_the_history_read_takes_back_only_what_its_author_may() {
        let f = FoldedControl { owner: "owner".into(), ..Default::default() };
        let by = |deleter: &str| Deletions::from([(("general".to_owned(), "post".to_owned()), vec![(deleter.to_owned(), None)])]);
        let gone = |channel: &str, kind, deleted: &Deletions| taken_back(&f, &[0; 32], channel, "post", "alice", kind, deleted);
        assert!(gone("general", kinds::MESSAGE, &by("alice")));
        assert!(gone("general", kinds::REACTION, &by("alice")));
        assert!(gone("general", kinds::MESSAGE, &by("owner")), "the owner outranks every member");
        assert!(!gone("general", kinds::REACTION, &by("owner")), "a reaction is only its author's to take back");
        assert!(!gone("general", kinds::MESSAGE, &by("mallory")));
        assert!(!gone("random", kinds::MESSAGE, &by("alice")), "a deletion counts in its own Channel");
        assert!(!gone("general", kinds::MESSAGE, &Deletions::new()));
    }
}
