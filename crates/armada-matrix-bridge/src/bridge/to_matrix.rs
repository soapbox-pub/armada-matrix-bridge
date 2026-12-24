//! Armada → Matrix: chat rumors become events sent by the author's ghost.

use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::time::Duration;

use anyhow::{Context, Result};
use concord::Bytes32;
use concord::chat;
use concord::control::FoldedControl;
use concord::edition::Citation;
use concord::drawn::is_loose;
use concord::emoji::{edited_tags, shortcodes};
use concord::kinds::{self, Plane};
use concord::media::{Imeta, files, without_links};
use concord::roles::perm;
use concord::rumor::{Rumor, tag_value};
use concord::community::ChannelView;
use concord::judge::{Verdict, is_beyond_horizon, is_held_ahead};
use concord::stream::{Opened, StreamKey, check_channel_binding, check_writer_binding, open_plane_wrap};
use nostr::prelude::{Event, Filter, Kind, PublicKey};
use serde_json::{Value, json};
use tokio::time::Instant;

use super::community::Community;
use super::format::{self, Pill, Rendered};
use super::html::as_it_is;
use super::{Bridge, emoji, ghosts, guarded, media, now_ms};
use crate::db::{Due, MessageRow, PortalRow};
use crate::matrix::As;
use crate::matrix::client::refused_with;

/// Open a chat wrap and apply every reader-side rule. `None` means drop it.
/// Judging is separate.
fn open_chat(c: &Community, channel: &ChannelView, event: &Event) -> Option<Opened> {
    vetted(c, channel, unwrap_chat(channel, event)?)
}

/// What a chat wrap holds, and what the key that opened it says it must be.
struct Unwrapped {
    opened: Opened,
    epoch: u64,
    retired_at: Option<u64>,
    writer_epoch: Option<u64>,
}

/// Open a chat wrap with whichever of the Channel's keys it is under. `None` if that
/// isn't held.
fn unwrap_chat(channel: &ChannelView, event: &Event) -> Option<Unwrapped> {
    let open = |key: &StreamKey, epoch, retired_at, writer_epoch| {
        let opened = open_plane_wrap(event, key, Plane::Chat).ok()?;
        Some(Unwrapped { opened, epoch, retired_at, writer_epoch })
    };
    if let Some(stream) = channel.streams.iter().find(|s| s.key.pubkey() == event.pubkey) {
        return open(&(&stream.key).into(), stream.epoch, stream.retired_at, None);
    }
    if let Some(view) = channel.views.iter().find(|v| v.pk == event.pubkey) {
        return open(&view.stream(), view.epoch, None, None);
    }
    // A writer address signs its wraps with the writer key but encrypts
    // under the Channel's READ key (CORD-03 §1), so it is tried under every
    // one, those of past epochs held read-only included.
    let writer = channel.writers.iter().find(|w| w.pk == event.pubkey)?;
    let mut reads = channel.streams.iter().map(|s| (s.key.conv_key, s.epoch, s.retired_at)).chain(channel.views.iter().map(|v| (v.conv_key, v.epoch, None)));
    reads.find_map(|(conv_key, epoch, retired_at)| open(&StreamKey { pk: writer.pk, conv_key, sk: None, restricted: false }, epoch, retired_at, Some(writer.epoch)))
}

/// What a chat wrap says, unless a rule says to drop it: binding, retirement cutoff,
/// expiry, banlist.
fn vetted(c: &Community, channel: &ChannelView, Unwrapped { opened, epoch, retired_at, writer_epoch }: Unwrapped) -> Option<Opened> {
    check_channel_binding(&opened.rumor, &channel.id_hex, epoch).ok()?;
    check_writer_binding(&opened.rumor, writer_epoch).ok()?;
    // A retired epoch's rotation time is a hard cutoff for writes under it.
    if retired_at.is_some_and(|r| opened.rumor.created_at > r) {
        return None;
    }
    if chat::is_expired(&opened.rumor, now_ms() / 1000) || c.folded.banned.contains(opened.author()) {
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

/// Puts wraps from history in order, the oldest first.
pub fn oldest_first(c: &Community, events: &mut [Event]) {
    in_order(events, |event| {
        let channel = c.routes.get(&event.pubkey.to_hex()).and_then(|id| c.channel(id))?;
        Some(unwrap_chat(channel, event)?.opened.ms)
    });
}

/// A wrap tells its time to the second alone, so of those of one second it is `said_at`,
/// the time of what each holds, that tells which came first.
fn in_order(events: &mut [Event], said_at: impl Fn(&Event) -> Option<u64>) {
    events.sort_by_key(|event| event.created_at);
    for second in events.chunk_by_mut(|a, b| a.created_at == b.created_at).filter(|second| second.len() > 1) {
        second.sort_by_cached_key(&said_at);
    }
}

/// Who deleted something, with the authority they cite.
type Deleter = (String, Option<Citation>);

/// Who deleted what in a stretch of history, by Channel and rumor id.
pub type Deletions = HashMap<(String, String), Vec<Deleter>>;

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

/// How many deletions of what isn't there are kept in mind, and of how many people each.
const EARLY_MAX: usize = 4096;
const EARLY_DELETERS_MAX: usize = 8;

/// Deletions of what hasn't come, by Channel and rumor id. A relay may send one first,
/// and what it deletes is then not to be shown when it comes.
pub struct Early(lru::LruCache<(String, String), Vec<Deleter>>);

impl Default for Early {
    fn default() -> Self {
        Early(lru::LruCache::new(NonZeroUsize::new(EARLY_MAX).expect("nonzero")))
    }
}

impl Early {
    fn note(&mut self, channel_id: &str, rumor_id: &str, by: Deleter) {
        let deleters = self.0.get_or_insert_mut((channel_id.to_owned(), rumor_id.to_owned()), Vec::new);
        if deleters.len() < EARLY_DELETERS_MAX && !deleters.contains(&by) {
            deleters.push(by);
        }
    }
}

/// Whether one of `deleters` takes back `author`'s rumor of `kind`: they themselves, or
/// for a post a moderator.
fn taken_back<'a>(f: &FoldedControl, community: &Bytes32, channel_id: &str, author: &str, kind: u16, deleters: impl IntoIterator<Item = &'a Deleter>) -> bool {
    deleters.into_iter().any(|(deleter, citation)| deleter == author || (kind != kinds::REACTION && may_hide(f, community, channel_id, deleter, author, citation.as_ref())))
}

/// Manage Messages in the Channel (its overwrites on the ranked Roster) and a
/// strict outrank of the author (CORD-03 §3).
fn may_hide(f: &FoldedControl, community: &Bytes32, channel_id: &str, deleter: &str, author: &str, citation: Option<&Citation>) -> bool {
    f.may_hide_in(deleter, author, channel_id) && f.citation_satisfied(community, deleter, citation)
}

/// Whether a deletion cites its author's Grant as one newer than has come.
fn outruns_grant(f: &FoldedControl, community: &Bytes32, (deleter, citation): &Deleter) -> bool {
    let (Some(cited), Some(deleter)) = (citation, concord::hex32(deleter)) else { return false };
    let grant = concord::derive::grant_locator(community, &deleter);
    cited.entity_id == grant && f.heads.get(&hex::encode(grant)).is_none_or(|head| head.version < cited.version)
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
    held: Vec<Held>,
    bytes: usize,
    /// The newest that couldn't be opened: a restricted Channel's writers keep their
    /// addresses when its key moves, so what they say may come before that key.
    unopened: VecDeque<Event>,
}

/// The most of it kept that couldn't be opened, and in bytes.
const UNOPENED_MAX: usize = 200;
const UNOPENED_BYTES: usize = 1024 * 1024;

struct Held {
    event: Event,
    channel_id: String,
    author: String,
    rumor_id: String,
}

impl Waiting {
    fn keep(&mut self, event: &Event, channel_id: &str, rumor: &Rumor) {
        if self.held.iter().any(|h| h.event.id == event.id) {
            return;
        }
        let len = event.content.len();
        let in_channel = self.held.iter().filter(|h| h.channel_id == channel_id).count();
        let by_author = self.held.iter().filter(|h| h.channel_id == channel_id && h.author == rumor.pubkey).count();
        if in_channel >= WAITING_PER_CHANNEL || by_author >= WAITING_PER_AUTHOR || self.bytes + len > WAITING_BYTES {
            return;
        }
        self.bytes += len;
        self.held.push(Held { event: event.clone(), channel_id: channel_id.to_owned(), author: rumor.pubkey.clone(), rumor_id: rumor.id.clone() });
    }

    fn holds(&self, channel_id: &str, rumor_id: &str) -> bool {
        self.held.iter().any(|h| h.rumor_id == rumor_id && h.channel_id == channel_id)
    }

    fn keep_unopened(&mut self, event: Event) {
        self.unopened.push_back(event);
        while self.unopened.len() > UNOPENED_MAX || self.unopened.iter().map(|e| e.content.len()).sum::<usize>() > UNOPENED_BYTES {
            self.unopened.pop_front();
        }
    }

    fn take(&mut self) -> Vec<Event> {
        self.bytes = 0;
        std::mem::take(&mut self.held).into_iter().map(|h| h.event).chain(std::mem::take(&mut self.unopened)).collect()
    }

    /// Let go of what a deleted Channel had waiting (CORD-03 §2).
    pub fn forget_channel(&mut self, channel_id: &str) {
        self.held.retain(|h| h.channel_id != channel_id);
        self.bytes = self.held.iter().map(|h| h.event.content.len()).sum();
    }
}

/// Judge what is waiting again, after the keys, ledger, Roster or Guestbook moved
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
    let id = event.id;
    guarded(handle_one(c, event, past, retry)).await.with_context(|| format!("bridging {id}"))
}

async fn handle_one(c: &mut Community, event: Event, past: Option<&Deletions>, retry: bool) -> Result<()> {
    let Some(channel_id) = c.routes.get(&event.pubkey.to_hex()).cloned() else { return Ok(()) };
    let Some(channel) = c.channel(&channel_id).cloned() else { return Ok(()) };
    if !retry && c.seen.put(event.id.to_hex(), ()).is_some() {
        return Ok(());
    }
    let Some(unwrapped) = unwrap_chat(&channel, &event) else {
        // Only a writer's address outlasts the key what is sent there is under.
        if channel.writers.iter().any(|writer| writer.pk == event.pubkey) {
            c.waiting.keep_unopened(event);
        }
        return Ok(());
    };
    let Some(mut opened) = vetted(c, &channel, unwrapped) else { return Ok(()) };
    if opened.author() == c.b.bot_hex() {
        return Ok(());
    }
    // What is about a post waits with it.
    let post = chat::e_target(&opened.rumor).filter(|_| matches!(opened.rumor.kind, kinds::EDIT | kinds::REACTION));
    if !stands(c, &channel_id, &opened) || post.is_some_and(|post| c.waiting.holds(&channel_id, post)) {
        c.waiting.keep(&event, &channel_id, &opened.rumor);
        return Ok(());
    }
    if super::commands::is_armada_command(&opened.rumor) {
        if past.is_some() || opened.rumor.created_at + COMMAND_MAX_AGE_SECS < now_ms() / 1000 {
            return Ok(());
        }
        return super::commands::armada(c, &opened, &channel_id).await;
    }
    // What is deleted goes from Matrix, even from a Channel that is no longer bridged.
    let portal = c.portals.get(&channel_id).filter(|p| p.enabled).cloned();
    if c.status != super::community::Status::Active || (portal.is_none() && opened.rumor.kind != kinds::DELETE) {
        // New again to the backfill, should its Channel be bridged after all.
        c.seen.pop(&event.id.to_hex());
        return Ok(());
    }
    // Our own puppets' messages started on Matrix.
    if c.b.db.puppet_mxid(opened.author()).await?.is_some() {
        return Ok(());
    }
    // The database holds no NUL, and what can't be recorded can't be taken back.
    opened.rumor.content.retain(|c| c != '\0');
    opened.rumor.tags.retain(|tag| !tag.iter().any(|value| value.contains('\0')));
    if opened.rumor.kind == kinds::DELETE {
        if !delete(c, &channel_id, &opened, retry).await? {
            c.waiting.keep(&event, &channel_id, &opened.rumor);
        }
        return Ok(());
    }
    let Some(portal) = portal else { return Ok(()) };
    if c.b.db.has_rumor(&c.id, &opened.rumor.id).await? || c.b.db.reaction_by_rumor(&c.id, &opened.rumor.id).await?.is_some() {
        return Ok(());
    }
    // An edit goes the way of the post it is of.
    let (id, kind) = match chat::e_target(&opened.rumor) {
        Some(post) if opened.rumor.kind == kinds::EDIT => (post, kinds::MESSAGE),
        _ => (opened.rumor.id.as_str(), opened.rumor.kind),
    };
    let named = (channel_id.clone(), id.to_owned());
    let deleters = past.and_then(|past| past.get(&named)).into_iter().chain(c.early.0.peek(&named)).flatten();
    if taken_back(&c.folded, &c.id_bytes, &channel_id, opened.author(), kind, deleters) {
        return Ok(());
    }
    c.patience.renew();
    let done = match opened.rumor.kind {
        kinds::MESSAGE | kinds::COMMENT | kinds::POLL => message(c, &portal, &opened).await,
        kinds::REACTION => reaction(c, &portal, &opened).await,
        kinds::EDIT => edit(c, &portal, &opened).await,
        kinds::TIMER_NOTICE => timer_notice(c, &portal, &opened).await,
        _ => Ok(()),
    };
    // Kept to judge it again by, should the ledger or the Guestbook move: some of it may
    // be there even if not all of it is.
    if matches!(opened.rumor.kind, kinds::MESSAGE | kinds::COMMENT | kinds::POLL | kinds::REACTION) {
        c.b.db.note_judged(&c.id, &opened.rumor.id, opened.ms, &opened.rumor.tags).await?;
    }
    done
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
    for (rumor_id, who, kind, ms, tags) in rows {
        let post = concord::judge::Post { author: &who, kind, ms, edited_ms: None, tags: &tags };
        let public_until = c.m.public_until(&c.folded, channel_id);
        if concord::judge::judge_post(&c.folded, &c.id_bytes, channel_id, post, &timeouts, Some(&history), now_ms(), public_until) == Verdict::Held {
            c.b.db.let_go(&c.id, &rumor_id, "No longer shown on Armada").await?;
        }
    }
    redact_due(&c.b, Some(&c.id)).await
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

/// The Matrix event that represents a rumor in a room (its first part). No event can
/// refer to one in another.
async fn mapped(c: &Community, room: &str, rumor_id: &str) -> Result<Option<MessageRow>> {
    Ok(c.b.db.messages_by_rumor(&c.id, rumor_id).await?.into_iter().find(|row| row.room_id == room))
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

/// The most files of a message that are bridged, each fetched and sent on in turn, and
/// how long fetching them may take in all.
const FILES_MAX: usize = 10;
const FILES_TIME: Duration = Duration::from_secs(180);

/// One thing that a post shows, which is an event of its own on Matrix.
#[derive(Debug)]
enum Piece {
    /// Its text, and the `msgtype` it is said as.
    Text(String, &'static str),
    File(Box<Imeta>),
    /// How many more files it has than are bridged.
    More(usize),
    /// What stays of one that an edit left nothing to show.
    Removed,
}

/// What the event of a post's text shows of it.
const TEXT: &str = "text";

impl Piece {
    /// What tells it from the post's others, and from what an edit makes of it.
    fn id(&self) -> String {
        match self {
            Piece::Text(..) => TEXT.to_owned(),
            Piece::File(file) if file.spoiler => format!("||{}||", file.url),
            Piece::File(file) => file.url.clone(),
            Piece::More(files) => format!("{files} more"),
            Piece::Removed => "removed".to_owned(),
        }
    }
}

/// What a post shows, in order.
fn pieces(kind: u16, content: &str, tags: &[Vec<String>]) -> Vec<Piece> {
    let mut files = files(content, tags);
    let (text, msgtype) = words(kind, content, tags, &files);
    let more = files.len().saturating_sub(FILES_MAX);
    files.truncate(FILES_MAX);
    let text = (!text.is_empty()).then_some(Piece::Text(text, msgtype));
    text.into_iter().chain(files.into_iter().map(|file| Piece::File(Box::new(file)))).chain((more > 0).then_some(Piece::More(more))).collect()
}

/// What a message says in markdown: under its title, without the links of its
/// files, which follow as events of their own, and with a poll's options. And the
/// `msgtype` it says it as, which for a `/me` is another.
fn words(kind: u16, content: &str, tags: &[Vec<String>], files: &[Imeta]) -> (String, &'static str) {
    let action = chat::action(content);
    let mut text = without_links(action.unwrap_or(content), files.iter().map(|file| &*file.url), is_loose(content, tags));
    if let Some(subject) = tag_value(tags, "subject").filter(|s| !s.is_empty()) {
        // A title caps at 256 bytes; a receiver cuts a longer one (CORD-03 §3).
        let subject: String = subject.char_indices().take_while(|(i, c)| i + c.len_utf8() <= 256).map(|(_, c)| c).collect();
        text = format!("{}\n\n{text}", as_it_is(&subject, true));
    }
    if kind == kinds::POLL {
        let options = tags.iter().filter(|t| t.first().is_some_and(|n| n == "option")).filter_map(|t| t.get(2)).map(|label| format!("- {}", as_it_is(label, false)));
        text = format!("📊 **Poll**\n\n{text}\n\n{}\n\n_Vote on Armada._", options.collect::<Vec<_>>().join("\n"));
    }
    // A space that a line begins with may be what keeps it from being a quote.
    let mut text = text.trim_end();
    while let Some((_, rest)) = text.split_once('\n').filter(|(line, _)| line.trim().is_empty()) {
        text = rest;
    }
    (text.to_owned(), if action.is_some() { "m.emote" } else { "m.text" })
}

/// `text`, which `rumor` says, for Matrix. `tags` hold its emoji: the rumor's own,
/// or for an edit those of the whole message.
async fn rendered(c: &mut Community, rumor: &Rumor, text: &str, tags: &[Vec<String>]) -> Rendered {
    let pills = pills(c, text).await;
    let named = shortcodes(text).into_iter().map(|(_, code)| code).collect();
    let emoji = media::emoji_images(&c.b, &mut c.patience, tags, &named).await;
    format::armada_to_matrix(text, &rumor.tags, is_loose(&rumor.content, &rumor.tags), &pills, &emoji)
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
async fn relation(c: &Community, room: &str, rumor: &Rumor) -> Result<(Option<Value>, Option<String>)> {
    if let Some(root) = chat::thread_root(rumor) {
        let Some(root_row) = mapped(c, room, root).await? else { return Ok((None, None)) };
        let thread_root = root_row.thread_root.clone().unwrap_or(root_row.event_id.clone());
        let parent = chat::thread_parent(rumor).filter(|p| *p != root);
        let reply_to = match parent {
            Some(p) => mapped(c, room, p).await?.map(|r| r.event_id),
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
        && let Some(row) = mapped(c, room, parent).await?
    {
        return Ok((Some(reply_to(&row)), row.thread_root));
    }
    Ok((None, None))
}

/// One of a message's files as an event, if it can be had by `deadline`.
async fn file(c: &mut Community, ghost: &str, room: &str, file: &Imeta, deadline: Instant) -> Result<Value> {
    let fetched = media::download_imeta(&mut c.patience, file, c.b.config.bridge.max_media_bytes);
    let (bytes, mime) = tokio::time::timeout_at(deadline, fetched).await.context("the message's files took too long")??;
    let mut content = file_content(file, &mime, bytes.len());
    let name = content["filename"].as_str().unwrap_or_default().to_owned();
    let (key, uploaded) = c.b.upload_for_room(ghost, room, bytes, &mime, &name).await?;
    content[key] = uploaded;
    Ok(content)
}

/// What a file is called on Matrix. The name of one that is covered may tell what is in it.
fn name_of(file: &Imeta, mime: &str) -> String {
    media::file_name(file.name.as_deref().filter(|_| !file.spoiler), mime)
}

/// What an event says of a file, but for where it is. One that is covered on Armada goes
/// under the name that says so elsewhere, and as a file: a client shows a picture that is
/// marked as covered like any other, unless it knows the mark.
fn file_content(file: &Imeta, mime: &str, size: usize) -> Value {
    let mut info = json!({ "mimetype": mime, "size": size });
    let name = name_of(file, mime);
    if file.spoiler {
        let name = format!("{}{name}", media::COVERED);
        return json!({ "msgtype": "m.file", "body": name, "filename": name, "info": info });
    }
    if let Some((w, h)) = file.dim {
        info["w"] = json!(w);
        info["h"] = json!(h);
    }
    if let Some(d) = file.duration {
        info["duration"] = json!((d * 1000.0) as u64);
    }
    json!({ "msgtype": media::msgtype(mime), "body": file.alt.as_ref().unwrap_or(&name), "filename": name, "info": info })
}

/// What stands for a file that couldn't be had. The address of an encrypted one is of
/// no use, and a covered one's would be shown with a preview.
fn missing(file: &Imeta) -> String {
    let name = || name_of(file, &media::mime_type(file.mime.as_deref()));
    format!("📎 {} (couldn't be bridged)", if file.encryption.is_some() || file.spoiler { name() } else { file.url.clone() })
}

/// The event of one piece of the post that is `opened` or that it edits, which has `tags`.
/// Its file, if it is one, is to be had by `deadline`.
async fn said(c: &mut Community, ghost: &str, room: &str, opened: &Opened, tags: &[Vec<String>], piece: &Piece, deadline: Instant) -> Value {
    let line = |body: String| json!({ "msgtype": "m.text", "body": body });
    match piece {
        Piece::Text(text, msgtype) => {
            let mut said = rendered(c, &opened.rumor, text, tags).await;
            // An edit pings nobody.
            if opened.rumor.kind != kinds::EDIT {
                said.mentioned.extend(role_pings(c, opened).await);
            }
            said.message(msgtype)
        }
        Piece::File(each) => file(c, ghost, room, each, deadline).await.unwrap_or_else(|e| {
            tracing::debug!(url = %each.url, error = %format!("{e:#}"), "attachment not bridged");
            line(missing(each))
        }),
        Piece::More(files) => line(format!("📎 {files} more on Armada")),
        Piece::Removed => line("(removed by edit)".to_owned()),
    }
}

/// When a rumor disappears (CORD-08).
pub fn expires_at(rumor: &Rumor) -> Option<u64> {
    rumor.tag_value("expiration").and_then(concord::parse_tag_decimal)
}

async fn message(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let rumor = &opened.rumor;
    let pk = PublicKey::from_hex(opened.author())?;
    let ghost = ghosts::ready(c, &pk, &portal.room_id).await?;
    let (relates, thread_root) = relation(c, &portal.room_id, rumor).await?;

    let deadline = Instant::now() + FILES_TIME;
    // A stop may have come between its parts, and those that went aren't said again.
    let there = c.b.db.messages_by_rumor(&c.id, &rumor.id).await?;
    let mut parts = vec![];
    for (i, piece) in pieces(rumor.kind, &rumor.content, &rumor.tags).into_iter().enumerate() {
        let shows = piece.id();
        if !there.iter().any(|row| row.shows.as_ref() == Some(&shows)) {
            parts.push((i, shows, said(c, &ghost, &portal.room_id, opened, &rumor.tags, &piece, deadline).await));
        }
    }
    let mut done = Ok(());
    let mut sent = there.len() as i32;
    for (i, shows, mut content) in parts {
        if let Some(rel) = &relates {
            content["m.relates_to"] = rel.clone();
        }
        // Named, so that one a stop came between is no second one when it is sent again.
        let name = format!("{}-{i}", rumor.id);
        let event_id = match c.b.send(&ghost, &portal.room_id, "m.room.message", &content, Some(opened.ms), Some(&name)).await {
            Ok(event_id) => event_id,
            // The others may go all the same.
            Err(e) => {
                done = Err(e);
                continue;
            }
        };
        c.b.db
            .insert_message(&portal.room_id, &event_id, &c.id, &portal.channel_id, &rumor.id, sent, rumor.kind, opened.author(), "armada", thread_root.as_deref(), expires_at(rumor), Some(&shows))
            .await?;
        sent += 1;
    }
    done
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

/// What a reaction is on Matrix, unless it is a custom emoji.
fn reaction_key(content: &str) -> String {
    emoji::for_matrix(match content {
        "+" => "👍",
        "-" => "👎",
        other => other,
    })
}

async fn reaction(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let reaction = &opened.rumor;
    let Some(target) = chat::e_target(reaction).filter(|_| chat::reaction_shown(&reaction.content)) else { return Ok(()) };
    let Some(row) = mapped(c, &portal.room_id, target).await? else { return Ok(()) };
    let pk = PublicKey::from_hex(opened.author())?;
    let ghost = ghosts::ready(c, &pk, &portal.room_id).await?;
    // A custom emoji reacts with its image, as Matrix clients do (MSC4027).
    let code = reaction.content.strip_prefix(':').and_then(|code| code.strip_suffix(':'));
    let image = match code {
        Some(code) => media::emoji_images(&c.b, &mut c.patience, &reaction.tags, &HashSet::from([code])).await.remove(code),
        None => None,
    };
    let key = image.clone().unwrap_or_else(|| reaction_key(&reaction.content));
    let mut content = json!({ "m.relates_to": { "rel_type": "m.annotation", "event_id": row.event_id, "key": key } });
    if let (Some(code), Some(_)) = (code, image) {
        content["shortcode"] = json!(reaction.content);
        content["com.beeper.reaction.shortcode"] = json!(code);
    }
    let event_id = c.b.send(&ghost, &portal.room_id, "m.reaction", &content, Some(opened.ms), Some(&reaction.id)).await?;
    c.b.db.insert_reaction(&portal.room_id, &event_id, &c.id, &reaction.id, target, opened.author(), &key, "armada", expires_at(reaction)).await
}

/// `now` in the place of the message `event_id` is.
fn replacement(now: Value, event_id: &str) -> Value {
    let mut content = now.clone();
    // What clients that know no edits show: words are marked as another's.
    if now["info"].is_null() {
        for body in ["body", "formatted_body"] {
            if let Some(says) = now[body].as_str() {
                content[body] = json!(format!("* {says}"));
            }
        }
    }
    content["m.mentions"] = json!({});
    content["m.relates_to"] = json!({ "rel_type": "m.replace", "event_id": event_id });
    content["m.new_content"] = now;
    content
}

/// What each event of a post showed before that was recorded: its files, uncovered, were
/// the last of them.
fn shown_before(events: usize, tags: &[Vec<String>]) -> Vec<String> {
    let files = files("", tags).into_iter().map(|file| file.url);
    let text = (events != files.len()).then(|| TEXT.to_owned());
    text.into_iter().chain(files).chain(std::iter::repeat(String::new())).take(events).collect()
}

/// What an edit does to the events of a post, all by where they are in their lists.
#[derive(Debug, PartialEq)]
enum Change {
    /// A piece is said in the place of an event, or else as one more.
    Say(usize, Option<usize>),
    Take(usize),
}

/// How the events that are `there`, each by what it shows, come to show what the post is
/// `now`. A file that stays is left alone; the text is said anew.
fn changes(there: &[String], now: &[String]) -> Vec<Change> {
    let mut new = (0..now.len()).filter(|piece| !there.contains(&now[*piece]));
    let mut changes = vec![];
    for (event, shows) in there.iter().enumerate() {
        match now.iter().position(|piece| piece == shows) {
            Some(piece) if shows == TEXT => changes.push(Change::Say(piece, Some(event))),
            Some(_) => {}
            None => changes.push(new.next().map_or(Change::Take(event), |piece| Change::Say(piece, Some(event)))),
        }
    }
    changes.extend(new.map(|piece| Change::Say(piece, None)));
    changes
}

async fn edit(c: &mut Community, portal: &PortalRow, opened: &Opened) -> Result<()> {
    let rumor = &opened.rumor;
    let Some(target) = chat::e_target(rumor) else { return Ok(()) };
    let mut rows = c.b.db.messages_by_rumor(&c.id, target).await?;
    rows.retain(|row| row.room_id == portal.room_id);
    // Only the original author may edit, and the newest edit stands (CORD-03 fold
    // rule): one that comes late, or is read again after a restart, isn't shown.
    let edits = |post: &&MessageRow| post.part == 0 && post.why.is_none() && post.author == opened.author() && post.edited_ms < Some(opened.ms as i64);
    let Some(post) = rows.first().filter(edits).cloned() else { return Ok(()) };
    let before = c.b.db.rumor_tags(&c.id, target).await?;
    if rows.iter().any(|row| row.shows.is_none()) {
        let shown = shown_before(rows.len(), &before);
        for (row, shows) in rows.iter_mut().zip(shown) {
            c.b.db.set_shows(row, &shows).await?;
            row.shows = Some(shows);
        }
    }
    let (events, there): (Vec<&MessageRow>, Vec<String>) = rows.iter().filter_map(|row| Some((row, row.shows.clone().filter(|shows| !shows.is_empty())?))).unzip();

    let tags = edited_tags(&before, &rumor.tags, &rumor.content);
    let mut now = pieces(post.kind as u16, &rumor.content, &tags);
    let mut shows: Vec<String> = now.iter().map(Piece::id).collect();
    // Replies and reactions are to the first event, so that one never goes before the post.
    if there.first().is_some_and(|first| !shows.contains(first)) && shows.iter().all(|piece| there.contains(piece)) {
        shows.push(Piece::Removed.id());
        now.push(Piece::Removed);
    }
    let changes = changes(&there, &shows);
    for change in &changes {
        if let Change::Take(event) = change {
            c.b.db.let_go_event(events[*event], "Removed on Armada").await?;
        }
    }
    redact_due(&c.b, Some(&c.id)).await?;

    let pk = PublicKey::from_hex(opened.author())?;
    let ghost = ghosts::ready(c, &pk, &portal.room_id).await?;
    let deadline = Instant::now() + FILES_TIME;
    let mut done = Ok(());
    for change in changes {
        let Change::Say(piece, event) = change else { continue };
        let instead = event.map(|event| &*events[event].event_id);
        let mut content = said(c, &ghost, &portal.room_id, opened, &tags, &now[piece], deadline).await;
        match instead {
            Some(event_id) => content = replacement(content, event_id),
            None => content["m.relates_to"] = reply_to(&post),
        }
        let name = format!("{}-{piece}", rumor.id);
        match c.b.send(&ghost, &portal.room_id, "m.room.message", &content, Some(opened.ms), Some(&name)).await {
            Ok(event_id) => c.b.db.insert_edit(&post, &event_id, instead, &shows[piece]).await?,
            Err(e) => done = Err(e),
        }
    }
    c.b.db.note_edited(&post, opened.ms, &tags).await?;
    done
}

/// Take back what a deletion names, where it is of the Channel the deletion was sent to
/// and its author may. What hasn't come is kept in mind. False if the Grant that its author
/// says lets them hasn't come either: once it has, it is tried again.
async fn delete(c: &mut Community, channel_id: &str, opened: &Opened, retry: bool) -> Result<bool> {
    let by = (opened.author().to_owned(), Citation::from_tags(&opened.rumor.tags));
    let lacks_grant = outruns_grant(&c.folded, &c.id_bytes, &by);
    if retry && lacks_grant {
        return Ok(false);
    }
    let mut judged = true;
    for target in opened.rumor.tags_named("e").filter_map(|t| t.get(1)) {
        let Some(it) = c.b.db.mirrored(&c.id, target).await? else {
            c.early.note(channel_id, target, by.clone());
            judged &= !lacks_grant;
            continue;
        };
        if it.channel_id != channel_id {
            continue;
        }
        if !taken_back(&c.folded, &c.id_bytes, channel_id, &it.author, it.kind, [&by]) {
            judged &= it.kind == kinds::REACTION || !lacks_grant;
            continue;
        }
        c.b.db.note_deleted(&c.id, target).await?;
        let why = if it.author == by.0 { "Deleted on Armada" } else { "Deleted by a moderator on Armada" };
        c.b.db.let_go(&c.id, target, why).await?;
    }
    redact_due(&c.b, Some(&c.id)).await?;
    Ok(judged)
}

/// How long until an event that couldn't be redacted is tried again: longer where it is
/// for want of the power to, which someone has to give the bot first.
const REDACT_AGAIN: Duration = Duration::from_secs(60 * 60);
const REDACT_ALLOWED: Duration = Duration::from_secs(24 * 60 * 60);

/// Redact what is to go from Matrix by now: of one community, or of every one, those no
/// longer bridged included. What can't be is left for later.
pub async fn redact_due(b: &Bridge, cid: Option<&str>) -> Result<()> {
    loop {
        let now = now_ms() / 1000;
        let due = b.db.due(cid, now, 100).await?;
        if due.is_empty() {
            return Ok(());
        }
        for due in due {
            let Err(e) = redact(b, &due).await else {
                b.db.gone(&due).await?;
                continue;
            };
            let is_refused = refused_with(&e, "M_FORBIDDEN");
            tracing::warn!(room = %due.room_id, event = %due.event_id, error = %format!("{e:#}"), "couldn't redact an event");
            // Every message runs out in some linked rooms, whose bot may never redact.
            if is_refused && due.why.is_none() {
                b.db.gone(&due).await?;
                continue;
            }
            let later = if is_refused { REDACT_ALLOWED } else { REDACT_AGAIN };
            b.db.put_off(&due, now + later.as_secs()).await?;
        }
    }
}

/// Redact an event as who sent it, who always may; as the bot if they have left the
/// room, or sent it on Matrix.
async fn redact(b: &Bridge, due: &Due) -> Result<()> {
    let why = due.why.as_deref().unwrap_or("Disappeared on Armada");
    if due.by_ghost {
        let ghost = b.ghost_mxid(&PublicKey::from_hex(&due.author)?);
        if b.db.is_room_member(&due.room_id, &ghost).await? {
            match b.mx.redact(As::user(&ghost), &due.room_id, &due.event_id, why).await {
                Err(e) if refused_with(&e, "M_FORBIDDEN") => {}
                done => return done,
            }
        }
    }
    b.mx.redact(As::BOT, &due.room_id, &due.event_id, why).await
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
    // It is no post, but isn't to be said again either when it is read again.
    c.b.db.note_deleted(&c.id, &opened.rumor.id).await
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

/// Bring recent history into a newly created portal.
pub async fn backfill(c: &mut Community, channel_id: &str) -> Result<()> {
    let limit = c.b.config.bridge.backfill_messages;
    if limit == 0 {
        return Ok(());
    }
    let Some(ch) = c.channel(channel_id).cloned() else { return Ok(()) };
    let authors: Vec<PublicKey> = super::community::chat_addresses(&ch);
    let filter = Filter::new().kind(Kind::Custom(kinds::WRAP)).authors(authors).limit(limit * 3);
    let mut events = c.b.pool.query_settled(&c.relays(), vec![filter], Duration::from_secs(10), Duration::from_secs(2)).await.events;
    oldest_first(c, &mut events);
    let deleted = deletions(c, &events);
    // Keep the newest `limit` visible messages plus whatever refers to them.
    let mut visible = 0usize;
    let mut keep_from = 0;
    for (i, e) in events.iter().enumerate().rev() {
        if let Some(o) = open_chat(c, &ch, e)
            && chat::is_visible_kind(o.rumor.kind)
            && !taken_back(&c.folded, &c.id_bytes, channel_id, o.author(), o.rumor.kind, deleted.get(&(channel_id.to_owned(), o.rumor.id.clone())).into_iter().flatten())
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
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Timestamp};

    use super::*;

    fn tag(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn a_message_says_its_text_without_its_files_links() {
        let words = |kind, content: &str, tags: &[Vec<String>]| super::words(kind, content, tags, &files(content, tags));
        let says = |kind, content: &str, tags: &[Vec<String>]| words(kind, content, tags).0;
        let file = [tag(&["imeta", "url https://b.example/1", "m image/png"])];
        assert_eq!(says(kinds::MESSAGE, "look https://b.example/2\nhttps://b.example/1", &file), "look https://b.example/2");
        assert_eq!(says(kinds::MESSAGE, "https://b.example/1", &file), "");
        assert_eq!(says(kinds::MESSAGE, "look ||https://b.example/1||", &file), "look");
        assert_eq!(says(kinds::MESSAGE, "https://b.example/1\n \n > a ||b\nc|| d \n", &file), " > a ||b\nc|| d", "which is no quote");
        assert_eq!(says(kinds::MESSAGE, "text", &[tag(&["subject", "Title"])]), "**Title**\n\ntext");
        let poll = [tag(&["option", "a", "Yes"]), tag(&["option", "b", "No"])];
        assert_eq!(says(kinds::POLL, "Well?", &poll), "📊 **Poll**\n\nWell?\n\n- Yes\n- No\n\n_Vote on Armada._");
        // What isn't markdown on Armada has no marks for the text's to pair with.
        let marks = [tag(&["subject", "a || b"]), tag(&["option", "a", "||c"])];
        assert_eq!(says(kinds::POLL, "d ||e||", &marks), "📊 **Poll**\n\n**a \\|| b**\n\nd ||e||\n\n- \\||c\n\n_Vote on Armada._");
        assert_eq!(words(kinds::MESSAGE, "\u{200B}/me waves https://b.example/1", &file), ("waves".into(), "m.emote"));
        assert_eq!(words(kinds::MESSAGE, "/me waves", &[]), ("/me waves".into(), "m.text"), "typed where it isn't read");
    }

    #[test]
    fn what_was_said_within_a_second_stays_in_order() {
        let keys = Keys::generate();
        let wrap = |at: u64, said_at: &str| EventBuilder::new(Kind::Custom(kinds::WRAP), said_at).custom_created_at(Timestamp::from_secs(at)).finalize(&keys).unwrap();
        // The last was made late, as when a relay took it only then.
        let mut events = vec![wrap(8, "7100"), wrap(7, "7900"), wrap(7, "7300"), wrap(7, "7500"), wrap(6, "6400"), wrap(7, "?")];
        in_order(&mut events, |event| event.content.parse().ok());
        assert_eq!(events.iter().map(|event| &*event.content).collect::<Vec<_>>(), ["6400", "?", "7300", "7500", "7900", "7100"]);
    }

    #[test]
    fn a_covered_file_is_named_so_and_not_shown() {
        let mime = "image/png";
        let picture = Imeta { url: "https://b.example/1".into(), name: Some("cat.png".into()), mime: Some(mime.into()), dim: Some((4, 5)), alt: Some("a cat".into()), ..Default::default() };
        let shown = json!({ "msgtype": "m.image", "body": "a cat", "filename": "cat.png", "info": { "mimetype": mime, "size": 3, "w": 4, "h": 5 } });
        assert_eq!(file_content(&picture, mime, 3), shown);
        assert_eq!(missing(&picture), "📎 https://b.example/1 (couldn't be bridged)");

        // Neither its name nor what is on it may tell.
        let covered = Imeta { spoiler: true, ..picture };
        let named = json!({ "msgtype": "m.file", "body": "SPOILER_image.png", "filename": "SPOILER_image.png", "info": { "mimetype": mime, "size": 3 } });
        assert_eq!(file_content(&covered, mime, 3), named);
        assert_eq!(missing(&covered), "📎 image.png (couldn't be bridged)", "its address would be shown with a preview");
    }

    #[test]
    fn a_reaction_is_spelled_as_matrix_clients_do() {
        for (armada, matrix) in [("+", "\u{1F44D}\u{FE0F}"), ("-", "\u{1F44E}\u{FE0F}"), ("\u{2705}", "\u{2705}\u{FE0F}"), ("\u{1F600}", "\u{1F600}"), (":+1:", ":+1:")] {
            assert_eq!(reaction_key(armada), matrix);
        }
    }

    #[test]
    fn an_edit_stands_in_the_place_of_its_message() {
        let now = Rendered { body: "a".into(), html: Some("<b>a</b>".into()), mentioned: vec!["@b:hs".into()] }.message("m.emote");
        let content = replacement(now.clone(), "$post");
        assert_eq!(content["m.new_content"], now);
        assert_eq!(content["m.relates_to"], json!({ "rel_type": "m.replace", "event_id": "$post" }));
        assert_eq!((&content["body"], &content["formatted_body"], &content["format"]), (&json!("* a"), &json!("* <b>a</b>"), &now["format"]));
        assert_eq!(content["m.mentions"], json!({}), "it pings nobody again");
        assert_eq!(content["msgtype"], "m.emote");

        let file = json!({ "msgtype": "m.image", "body": "a.png", "info": {}, "url": "mxc://hs/a" });
        let content = replacement(file.clone(), "$post");
        assert_eq!((&content["body"], &content["url"], &content["m.new_content"]), (&file["body"], &file["url"], &file), "it is a file to every client");
    }

    /// How `there` comes to show `now`, read as `piece > event it is in the place of`,
    /// `+ piece` for one more and `- event` for one that goes.
    fn becomes(there: &[&str], now: &[&str]) -> Vec<String> {
        let own = |list: &[&str]| list.iter().map(|shows| (*shows).to_owned()).collect::<Vec<_>>();
        let read = |change| match change {
            Change::Say(piece, Some(event)) => format!("{} > {}", now[piece], there[event]),
            Change::Say(piece, None) => format!("+ {}", now[piece]),
            Change::Take(event) => format!("- {}", there[event]),
        };
        changes(&own(there), &own(now)).into_iter().map(read).collect()
    }

    #[test]
    fn an_edit_changes_only_the_events_it_has_to() {
        let same: [&str; 0] = [];
        assert_eq!(becomes(&["text", "a", "b"], &["text", "a", "b"]), ["text > text"], "the files stay");
        assert_eq!(becomes(&["a", "b"], &["a", "b"]), same);
        assert_eq!(becomes(&["text", "a", "b"], &["text", "c", "b"]), ["text > text", "c > a"], "swapped");
        assert_eq!(becomes(&["text", "a"], &["text", "||a||"]), ["text > text", "||a|| > a"], "covered");
        assert_eq!(becomes(&["text", "a", "b", "c"], &["text", "d", "c"]), ["text > text", "d > a", "- b"]);
        assert_eq!(becomes(&["text", "a"], &["text", "a", "b", "c"]), ["text > text", "+ b", "+ c"]);
        assert_eq!(becomes(&["text", "a", "2 more"], &["text", "a", "1 more"]), ["text > text", "1 more > 2 more"]);
        assert_eq!(becomes(&["a", "b"], &["text", "a", "b"]), ["+ text"], "never in the place of a file that stays");
        assert_eq!(becomes(&["a", "b"], &["text", "b"]), ["text > a"]);
        assert_eq!(becomes(&["a", "b", "text"], &["text", "b", "c"]), ["c > a", "text > text"], "the text an edit added is where it is");
        assert_eq!(becomes(&["text"], &["removed"]), ["removed > text"]);
        assert_eq!(becomes(&["removed", "b"], &["text", "b"]), ["text > removed"]);
    }

    #[test]
    fn a_post_is_in_pieces() {
        let file = |n: usize| tag(&["imeta", &format!("url https://b.example/{n}")]);
        let shows = |content: &str, files: usize| {
            let tags: Vec<Vec<String>> = (1..=files).map(file).collect();
            pieces(kinds::MESSAGE, content, &tags).iter().map(Piece::id).collect::<Vec<_>>()
        };
        assert_eq!(shows("look https://b.example/1", 2), ["text", "https://b.example/1", "https://b.example/2"]);
        assert_eq!(shows("||https://b.example/1||", 1), ["||https://b.example/1||"]);
        assert_eq!(shows("", 0), [""; 0]);
        let many = shows("", FILES_MAX + 3);
        assert_eq!((many.len(), many.last().unwrap().as_str()), (FILES_MAX + 1, "3 more"));
    }

    #[test]
    fn what_a_post_showed_before_is_told_by_how_many_events_it_has() {
        let tags = [tag(&["imeta", "url https://b.example/1", "content-warning"]), tag(&["p", "x"]), tag(&["imeta", "url https://b.example/2"])];
        let (one, two) = ("https://b.example/1", "https://b.example/2");
        assert_eq!(shown_before(3, &tags), ["text", one, two], "none was covered");
        assert_eq!(shown_before(2, &tags), [one, two]);
        assert_eq!(shown_before(1, &tags), ["text"], "the first file that failed was the last");
        assert_eq!(shown_before(4, &tags), ["text", one, two, ""]);
        assert_eq!(shown_before(1, &[]), ["text"]);
    }

    // What goes on to be deleted isn't shown on the way there: by its author's own
    // deletion, or a moderator's of a post.
    #[test]
    fn a_deletion_takes_back_only_what_its_author_may() {
        let f = FoldedControl { owner: "owner".into(), ..Default::default() };
        let gone = |kind, deleters: &[&str]| {
            let deleters: Vec<Deleter> = deleters.iter().map(|deleter| ((*deleter).to_owned(), None)).collect();
            taken_back(&f, &[0; 32], "general", "alice", kind, &deleters)
        };
        assert!(gone(kinds::MESSAGE, &["alice"]));
        assert!(gone(kinds::REACTION, &["alice"]));
        assert!(gone(kinds::MESSAGE, &["mallory", "owner"]), "the owner outranks every member");
        assert!(!gone(kinds::REACTION, &["owner"]), "a reaction is only its author's to take back");
        assert!(!gone(kinds::MESSAGE, &["mallory"]));
        assert!(!gone(kinds::MESSAGE, &[]));
    }

    #[test]
    fn a_deletion_that_comes_first_is_kept_in_mind() {
        let mut early = Early::default();
        for who in ["mallory", "mallory", "alice"] {
            early.note("general", "post", (who.to_owned(), None));
        }
        let deleters = |early: &Early, channel: &str, rumor: &str| early.0.peek(&(channel.to_owned(), rumor.to_owned())).map_or(0, Vec::len);
        assert_eq!(deleters(&early, "general", "post"), 2);
        assert_eq!(deleters(&early, "random", "post"), 0, "a deletion counts in its own Channel");
        for n in 0..EARLY_MAX {
            early.note("general", &n.to_string(), ("mallory".into(), None));
        }
        assert_eq!(deleters(&early, "general", "post"), 0, "only so many are");
        for n in 0..100 {
            early.note("general", "1", (n.to_string(), None));
        }
        assert_eq!(deleters(&early, "general", "1"), EARLY_DELETERS_MAX);
    }

    // A Grant and what it lets its holder do are sent together, and either may come first.
    #[test]
    fn a_deletion_waits_for_the_grant_it_cites() {
        use concord::edition::Head;
        let community = [7; 32];
        let moderator = "ab".repeat(32);
        let entity_id = concord::derive::grant_locator(&community, &[0xab; 32]);
        let cites = |entity_id, version| (moderator.clone(), Some(Citation { entity_id, version, edition_hash: [1; 32] }));
        let mut f = FoldedControl::default();
        assert!(outruns_grant(&f, &community, &cites(entity_id, 1)), "none has come");
        f.heads.insert(hex::encode(entity_id), Head { version: 2, hash: [1; 32] });
        assert!(outruns_grant(&f, &community, &cites(entity_id, 3)));
        assert!(!outruns_grant(&f, &community, &cites(entity_id, 2)));
        assert!(!outruns_grant(&f, &community, &cites([9; 32], 3)), "that is another's");
        assert!(!outruns_grant(&f, &community, &(moderator.clone(), None)));
    }

    /// An event of its own, as big as asked for.
    fn event(n: u16, bytes: usize) -> Event {
        EventBuilder::new(Kind::Custom(n), "a".repeat(bytes)).finalize(&Keys::generate()).unwrap()
    }

    #[test]
    fn what_cannot_be_opened_yet_waits_the_newest_of_it() {
        let mut waiting = Waiting::default();
        let many = UNOPENED_MAX as u16 + 5;
        (0..many).for_each(|n| waiting.keep_unopened(event(n, 3)));
        let kinds = |events: Vec<Event>| events.iter().map(|e| e.kind.as_u16()).collect::<Vec<_>>();
        assert_eq!(kinds(waiting.take()), (5..many).collect::<Vec<_>>());
        assert!(waiting.take().is_empty(), "each is judged again once at a time");

        (0..4).for_each(|n| waiting.keep_unopened(event(n, UNOPENED_BYTES / 3)));
        assert_eq!(kinds(waiting.take()), [1, 2, 3]);
        // One too large for that alone is let go of, and holds up no other.
        waiting.keep_unopened(event(1, UNOPENED_BYTES + 1));
        waiting.keep_unopened(event(2, 3));
        assert_eq!(kinds(waiting.take()), [2]);
    }

    #[test]
    fn what_waits_is_known_by_its_rumor() {
        let keys = nostr::prelude::Keys::generate();
        let event = |n: u16| event(n, 3);
        let rumor = |text: &str| Rumor::new(kinds::MESSAGE, text, vec![], &keys.public_key().to_hex(), Some(1), None);
        let mut waiting = Waiting::default();
        let (first, second) = (rumor("a"), rumor("b"));
        waiting.keep(&event(1), "general", &first);
        waiting.keep(&event(2), "random", &second);
        assert!(waiting.holds("general", &first.id) && !waiting.holds("general", &second.id));
        waiting.forget_channel("general");
        assert!(!waiting.holds("general", &first.id) && waiting.holds("random", &second.id));
        assert_eq!(waiting.bytes, 3);
        assert_eq!(waiting.take().len(), 1);
        assert_eq!(waiting.bytes, 0);
    }
}
