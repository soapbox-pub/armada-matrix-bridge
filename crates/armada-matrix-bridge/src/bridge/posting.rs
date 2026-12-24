//! Posting as Armada's readers will take it (CORD-03 §1, §5; CORD-04 §8): where
//! a write goes, why one wouldn't stand, and the keys that let it — Private
//! Channel keys and writer keys, both delivered on each Channel's access plane.
//!
//! A Channel is restricted while `@everyone` can't post there, which is every
//! Channel of a Community that requires approval to post. Armada holds a post
//! at its read address from every reader; only one signed by the live writer
//! key, with a certificate from the epoch's certifier, stands. In a Locked
//! Channel (where `@everyone` can't react or join calls either) reactions and
//! deletions go to the writer address too. A puppet is a member like any other
//! here: once a moderator lets it post, Armada's writer duty delivers it the
//! key, and it takes it the same way.

use std::collections::HashMap;

use concord::community::ChannelView;
use concord::control::FoldedControl;
use concord::delivery::{ParsedDelivery, access_delivery_admits, access_key_refuted, open_access_key, parse_delivery};
use concord::kinds::{self, Plane};
use concord::roles::perm;
use concord::rumor::Rumor;
use concord::stream::{StreamKey, open_plane_wrap};
use concord::writers::{ledger_locked, rides_writer_address, writer_bit};
use nostr::prelude::{Event, Keys};

use super::community::Community;
use super::now_ms;
use concord::writer_keys::{HeldWriters, UsableWriter, take_writer_deliveries, usable_writer};

/// Why the bridge declined to post for someone: Armada's readers would hold or
/// collapse the post, so publishing it would only put a message on the relays
/// that nobody sees, while Matrix shows it as sent.
#[derive(Debug, Clone)]
pub struct PostRefused {
    pub reason: &'static str,
    /// Every Matrix user's post would be refused here, not one user's.
    pub channel_wide: bool,
    /// This user could post once an Armada moderator lets them: they lack a
    /// Role that posts here (approval to post), or hold one and their writer
    /// key hasn't been delivered yet.
    pub awaiting: bool,
}

impl PostRefused {
    fn channel(reason: &'static str) -> PostRefused {
        PostRefused { reason, channel_wide: true, awaiting: false }
    }

    fn awaiting(reason: &'static str) -> PostRefused {
        PostRefused { reason, channel_wide: false, awaiting: true }
    }
}

/// What the access planes carry, per Channel: every delivery parsed, of any
/// scope. Writer and Private Channel key intake each pick theirs out.
#[derive(Default)]
pub struct AccessBook {
    /// Access-plane address → channel id.
    pub planes: HashMap<String, String>,
    pub deliveries: HashMap<String, Vec<ParsedDelivery>>,
    /// Writer keys by identity (the bot and each puppet).
    pub held: HashMap<String, HeldWriters>,
}

/// The access planes worth reading: every live Channel's, since any may become
/// restricted (or private) while the bridge runs.
pub fn access_planes(c: &Community) -> HashMap<String, (String, StreamKey)> {
    c.folded
        .channels
        .values()
        .filter(|ch| !ch.deleted)
        .filter_map(|ch| {
            let key: StreamKey = (&c.m.access_plane(&concord::hex32(&ch.channel_id_hex)?)).into();
            Some((key.pk.to_hex(), (ch.channel_id_hex.clone(), key)))
        })
        .collect()
}

/// A rumor with `extra` tags appended, its id recomputed.
pub fn with_tags(mut rumor: Rumor, extra: Vec<Vec<String>>) -> Rumor {
    if extra.is_empty() {
        return rumor;
    }
    rumor.tags.extend(extra);
    rumor.id = rumor.compute_id();
    rumor
}

impl Community {
    /// Re-read every stored access-plane wrap under the current root's planes.
    pub async fn reparse_access(&mut self) {
        let planes = access_planes(self);
        self.access.planes = planes.iter().map(|(pk, (ch, _))| (pk.clone(), ch.clone())).collect();
        self.access.deliveries.clear();
        let Ok(wraps) = self.b.db.wraps(&self.id, "access").await else { return };
        let mut wraps = wraps;
        wraps.sort_by_key(|w| w.created_at);
        for wrap in &wraps {
            if let Some((channel, key)) = planes.get(&wrap.pubkey.to_hex())
                && let Some(d) = open_plane_wrap(wrap, key, Plane::Rekey).ok().and_then(|o| parse_delivery(&o))
            {
                self.access.deliveries.entry(channel.clone()).or_default().push(d);
            }
        }
    }

    /// One access-plane wrap arrived live. True when it handed the bot a
    /// Private Channel key or a past epoch of one, so the caller refolds and
    /// resubscribes.
    pub fn on_access_wrap(&mut self, wrap: &Event) -> bool {
        let Some(channel) = self.access.planes.get(&wrap.pubkey.to_hex()).cloned() else { return false };
        let Some(id) = concord::hex32(&channel) else { return false };
        let key: StreamKey = (&self.m.access_plane(&id)).into();
        let Some(d) = open_plane_wrap(wrap, &key, Plane::Rekey).ok().and_then(|o| parse_delivery(&o)) else { return false };
        self.access.deliveries.entry(channel).or_default().push(d);
        // History rides behind the key, and is taken only for a Channel held.
        let keys = self.take_access_keys();
        self.take_history_views() || keys
    }

    /// Take the Private Channel keys the ranked Roster hands the bot on the
    /// access planes, only as Armada takes one: the fold lets the bot view the
    /// Channel, the deliverer holds it and isn't banned, the epoch is the sealed
    /// head's or the next (the next only from the owner or a manager), and at
    /// the sealed head's epoch the key must open the seal. The seal is what
    /// authenticates a key; without these checks anyone who can reach the
    /// plane could hand the bridge a key of their own and read all it mirrors.
    pub fn take_access_keys(&mut self) -> bool {
        if !self.folded.ranked {
            return false;
        }
        let me = self.b.bot_hex();
        let mut learned = false;
        for (channel, list) in &self.access.deliveries {
            let Some(def) = self.folded.channels.get(channel).filter(|c| c.private && !c.deleted) else { continue };
            let Some(id) = concord::hex32(channel) else { continue };
            // A key at or below the epoch held teaches nothing; skip it before opening it.
            let held = self.m.private_channels.iter().find(|h| h.id.eq_ignore_ascii_case(channel)).map(|h| h.epoch);
            for d in list.iter().filter(|d| d.form == "access" && d.scope_hex == *channel && held.is_none_or(|e| d.new_epoch > e)) {
                let sealed = def.sealed.as_ref();
                if !access_delivery_admits(&self.folded, sealed, channel, &me, &d.deliverer, d.new_epoch) {
                    continue;
                }
                let Some((epoch, key)) = open_access_key(d, &self.b.bot, &id) else { continue };
                if access_key_refuted(sealed, &id, epoch, &key) {
                    tracing::warn!(community = %self.id, %channel, deliverer = %d.deliverer, "refusing a delivered key that doesn't open the channel's seal");
                    continue;
                }
                learned |= self.m.adopt_channel_key(channel, epoch, &key);
            }
        }
        learned
    }

    /// Take the read-only history the access planes hand the bot for the
    /// Private Channels it holds and may read the history of (CORD-03 §5):
    /// past epochs' addresses and conversation keys, from a deliverer the fold
    /// lets view the Channel. Without Read Message History nobody owes it any.
    pub fn take_history_views(&mut self) -> bool {
        if !self.folded.ranked {
            return false;
        }
        let me = self.b.bot_hex();
        let mut taken = 0;
        for (channel, list) in &self.access.deliveries {
            let private = self.folded.channels.get(channel).is_some_and(|c| c.private && !c.deleted);
            if private && self.folded.channel_permissions(&me, channel) & perm::READ_MESSAGE_HISTORY != 0 {
                taken += self.m.adopt_history(channel, list, &self.folded, &self.b.bot);
            }
        }
        taken > 0
    }

    /// The live writer key `author` may make a write of `kind` with in this
    /// Channel: one it holds, or one the deliveries read hand it.
    pub fn writer_for(&mut self, channel_id: &str, author: &Keys, kind: u16) -> Option<UsableWriter> {
        let me = author.public_key().to_hex();
        let held = self.access.held.get(&me).cloned().unwrap_or_default();
        if let Some(w) = usable_writer(&self.folded, &self.id_bytes, channel_id, &me, kind, &held, Some(&self.history)) {
            return Some(w);
        }
        let taken = take_writer_deliveries(self.access.deliveries.get(channel_id)?, author, &self.id_bytes, &self.folded, channel_id, &held);
        if taken.is_empty() {
            return None;
        }
        let held = self.access.held.entry(me.clone()).or_default();
        held.extend(taken);
        usable_writer(&self.folded, &self.id_bytes, channel_id, &me, kind, held, Some(&self.history))
    }

    /// Where a write of `kind` by `author` goes: the read address, or in a
    /// restricted Channel the live writer address (signed by the writer key,
    /// encrypted under the read key) and the tags committing its epoch and
    /// certificate (Armada `sendTarget`). In a Locked one reactions and
    /// deletions go there too.
    pub fn send_target(&mut self, channel: &ChannelView, author: &Keys, kind: u16) -> (StreamKey, Vec<Vec<String>>) {
        let read: StreamKey = (&channel.current().key).into();
        let rides = self.folded.restricting_ledger(&channel.id_hex).is_some_and(|l| rides_writer_address(kind, ledger_locked(l)));
        match rides.then(|| self.writer_for(&channel.id_hex, author, kind)).flatten() {
            Some(w) => (w.stream(&read), w.tags()),
            None => (read, vec![]),
        }
    }

    /// Why a write of `kind` by `author` would not stand in this Channel, if
    /// it wouldn't: every reader drops a banned author; in a restricted Channel
    /// a write without a writer key is held (reactions and deletions only when
    /// it is Locked); inside a Timeout, or without the bit the write needs, it
    /// is collapsed or ignored.
    pub fn post_refusal(&mut self, channel: &ChannelView, author: &Keys, kind: u16) -> Option<PostRefused> {
        let pk = author.public_key().to_hex();
        if self.folded.banned.contains(&pk) {
            return Some(PostRefused { reason: "you are banned from the Armada community", channel_wide: false, awaiting: false });
        }
        let locked = self.folded.restricting_ledger(&channel.id_hex).map(ledger_locked);
        // Whoever is gone may still delete what they said, except where a deletion is
        // judged like a post.
        let judged = kind != kinds::DELETE || locked == Some(true);
        if judged && self.members.get(&pk).is_some_and(|m| m.state == concord::guestbook::MemberState::Kick) {
            return Some(PostRefused { reason: "an Armada moderator removed you from the community", channel_wide: false, awaiting: false });
        }
        // A writer posts at the writer address; the owner and a manager's posts
        // stand at the read address too (CORD-03 §1).
        if rides_writer_address(kind, locked.unwrap_or(false))
            && locked.is_some()
            && !self.folded.manages_channels(&pk)
            && self.writer_for(&channel.id_hex, author, kind).is_none()
        {
            return Some(unwritable(&self.folded, &channel.id_hex, &pk, kind, true, "the Armada channel is read-only: only its writers can post there"));
        }
        // A Timeout is a moderator's word on Armada: posts, edits and reactions
        // inside it collapse there (CORD-04 §8), so a timed-out puppet's aren't
        // sent. Deleting their own messages is still theirs to do.
        if kind != kinds::DELETE && self.timeouts().get(&pk).is_some_and(|t| t.running(now_ms())) {
            return Some(PostRefused { reason: "you are timed out in the Armada community", channel_wide: false, awaiting: false });
        }
        let f = &self.folded;
        if f.ranked {
            let p = f.channel_permissions(&pk, &channel.id_hex);
            // A private channel lets in only those its overwrites name, and a
            // puppet is named by none: every post would be collapsed.
            if p & perm::VIEW_CHANNEL == 0 {
                return Some(PostRefused::channel("the Armada channel is private, and Matrix users aren't let into it"));
            }
            if writer_bit(kind).is_some_and(|bit| p & bit == 0) {
                return Some(unwritable(f, &channel.id_hex, &pk, kind, false, "Send Messages is denied to Matrix users in the Armada channel"));
            }
        }
        None
    }
}

/// Why `pk` can't make a write of `kind` here: waiting on a writer key they're
/// owed, waiting on approval when a plain Role would let them write here, or,
/// when none would, `otherwise` for the whole Channel.
fn unwritable(f: &FoldedControl, channel_id_hex: &str, pk: &str, kind: u16, restricted: bool, otherwise: &'static str) -> PostRefused {
    if restricted && f.may_send_kind(pk, channel_id_hex, kind) {
        return PostRefused::awaiting("your Armada writer key hasn't been delivered yet; it arrives once an Armada moderator's app is online");
    }
    let bit = writer_bit(kind).unwrap_or(perm::SEND_MESSAGES);
    let private = f.channels.get(channel_id_hex).is_some_and(|c| c.private);
    let approvable =
        f.roster.roles.iter().any(|r| r.rank.is_some() && concord::grant::is_plain(r) && f.roster.role_channel_permissions(r, channel_id_hex, private) & bit != 0);
    if approvable { PostRefused::awaiting("you aren't approved to post in the Armada community yet") } else { PostRefused::channel(otherwise) }
}
