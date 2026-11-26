//! The Guestbook Plane — CORD-02 §5: self-signed Joins and Leaves, authorized
//! Kicks, and refounder snapshots, coalesced flat to one state per npub.

use std::collections::{HashMap, HashSet};

use crate::edition::Citation;
use crate::kinds;
use crate::rumor::{Rumor, tag};
use crate::stream::Opened;

/// Entries dated further than this ahead of the local clock are dropped.
pub const MAX_FUTURE_MS: u64 = 60 * 60 * 1000;

pub fn join(author: &str, ms: u64, invite: Option<(&str, &str)>) -> Rumor {
    let tags = invite.map(|(creator, label)| vec![tag(["invite", creator, label])]).unwrap_or_default();
    Rumor::new(kinds::JOIN_LEAVE, "join", tags, author, Some(ms), None)
}

pub fn leave(author: &str, ms: u64) -> Rumor {
    Rumor::new(kinds::JOIN_LEAVE, "leave", vec![], author, Some(ms), None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberState {
    Join,
    Leave,
    Kick,
}

#[derive(Clone, Debug)]
pub struct Coalesced {
    pub state: MemberState,
    pub ms: u64,
    pub rumor_id: String,
    pub from_snapshot: bool,
}

/// Coalesce opened guestbook events: latest ms per npub wins, ties to the lower
/// rumor id, firsthand beats a snapshot at the same instant. Kicks need
/// `can_kick(actor, target, citation)`; snapshots count only from `snapshot_authorities`.
pub fn coalesce(
    opened: &[Opened],
    now_ms: u64,
    banned: &HashSet<String>,
    snapshot_authorities: &HashSet<String>,
    can_kick: impl Fn(&str, &str, Option<&Citation>) -> bool,
) -> HashMap<String, Coalesced> {
    let mut by_member: HashMap<String, Coalesced> = HashMap::new();
    let mut apply = |pk: String, c: Coalesced| {
        let replace = match by_member.get(&pk) {
            None => true,
            Some(prev) if c.ms != prev.ms => c.ms > prev.ms,
            Some(prev) if prev.from_snapshot != c.from_snapshot => prev.from_snapshot,
            Some(prev) => c.rumor_id < prev.rumor_id,
        };
        if replace {
            by_member.insert(pk, c);
        }
    };
    for ev in opened {
        if ev.ms > now_ms + MAX_FUTURE_MS || ev.seal_kind() != kinds::SEAL_ENCRYPTED || banned.contains(ev.author()) {
            continue;
        }
        let r = &ev.rumor;
        match r.kind {
            kinds::JOIN_LEAVE => {
                let state = match r.content.as_str() {
                    "join" => MemberState::Join,
                    "leave" => MemberState::Leave,
                    _ => continue,
                };
                apply(r.pubkey.clone(), Coalesced { state, ms: ev.ms, rumor_id: r.id.clone(), from_snapshot: false });
            }
            kinds::KICK => {
                let Some(target) = r.tag_value("p") else { continue };
                if !can_kick(&r.pubkey, target, Citation::from_tags(&r.tags).as_ref()) {
                    continue;
                }
                apply(target.to_owned(), Coalesced { state: MemberState::Kick, ms: ev.ms, rumor_id: r.id.clone(), from_snapshot: false });
            }
            kinds::SNAPSHOT => {
                if !snapshot_authorities.contains(&r.pubkey) {
                    continue;
                }
                let Ok(members) = serde_json::from_str::<Vec<serde_json::Value>>(&r.content) else { continue };
                for pk in members.iter().filter_map(|v| v.as_str()).filter(|s| crate::is_hex64(s)) {
                    apply(pk.to_lowercase(), Coalesced { state: MemberState::Join, ms: ev.ms, rumor_id: r.id.clone(), from_snapshot: true });
                }
            }
            _ => {}
        }
    }
    by_member
}

/// A Timeout's `until` is capped this far past the rumor's own time (CORD-04 §8).
pub const TIMEOUT_MAX_SECS: u64 = 28 * 24 * 60 * 60;

/// One folded Timeout (CORD-04 §8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldedTimeout {
    pub by: String,
    /// Its window: from its own time in whole seconds, inclusive, to `until`, exclusive.
    pub from_secs: u64,
    pub until: u64,
    pub ms: u64,
    pub rumor_id: String,
}

impl FoldedTimeout {
    /// Whether it runs at `now_ms`.
    pub fn running(&self, now_ms: u64) -> bool {
        self.until.saturating_mul(1000) > now_ms
    }

    /// Whether a post at `at_ms` falls inside its window while it runs: what
    /// readers collapse.
    pub fn silences(&self, at_ms: u64, now_ms: u64) -> bool {
        self.running(now_ms) && at_ms >= self.from_secs * 1000 && at_ms < self.until.saturating_mul(1000)
    }
}

fn sole_tag<'a>(r: &'a Rumor, name: &str) -> Option<&'a str> {
    let mut found = None;
    for t in r.tags.iter().filter(|t| t.len() >= 2 && t[0] == name) {
        if found.is_some() {
            return None;
        }
        found = Some(t[1].as_str());
    }
    found
}

/// The most Timeout rumors a [`TimeoutBook`] holds.
pub const MAX_TIMEOUTS_HELD: usize = 10_000;

/// The Guestbook's Timeout rumors a member holds for [`fold_timeouts`], kept
/// raw since whether one counts is judged against the Roster as it stands.
///
/// Any member holds the Guestbook key, so any member can publish Timeouts. A
/// plain bounded list filled with a flood stopped taking real ones, and every
/// Timeout after it went unseen. Only the newest per (author, target) is kept,
/// a rumor whose author couldn't time anyone out now is refused, and when the
/// book is full such authors' rumors are evicted first.
#[derive(Clone, Debug, Default)]
pub struct TimeoutBook {
    held: HashMap<(String, String), Opened>,
}

impl TimeoutBook {
    /// Hold `opened` if it is a Timeout. `moderates(author)` says whether the
    /// author could time anyone out by the Roster as read; pass `|_| true`
    /// before any fold, and [`TimeoutBook::prune`] once there is one.
    pub fn hold(&mut self, opened: Opened, moderates: impl Fn(&str) -> bool) {
        let r = &opened.rumor;
        if r.kind != kinds::TIMEOUT || !moderates(&r.pubkey) {
            return;
        }
        let Some(target) = sole_tag(r, "p").map(str::to_lowercase) else { return };
        let key = (r.pubkey.clone(), target);
        if let Some(prev) = self.held.get(&key)
            && (opened.ms < prev.ms || (opened.ms == prev.ms && r.id >= prev.rumor.id))
        {
            return;
        }
        if !self.held.contains_key(&key) && self.held.len() >= MAX_TIMEOUTS_HELD {
            self.prune(&moderates);
            if self.held.len() >= MAX_TIMEOUTS_HELD {
                return;
            }
        }
        self.held.insert(key, opened);
    }

    /// Drop the rumors of authors who couldn't time anyone out now.
    pub fn prune(&mut self, moderates: impl Fn(&str) -> bool) {
        self.held.retain(|(author, _), _| moderates(author));
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub fn rumors(&self) -> Vec<Opened> {
        self.held.values().cloned().collect()
    }
}

/// Fold Timeouts (kind 3314, CORD-04 §8): per target, the newest by its time to
/// the millisecond among those `may_timeout(actor, target, citation)` lets time
/// the target out, the lower rumor id breaking a tie. `until` is capped at 28
/// days past the rumor's own time; a past `until` lifts. Exactly one `p` and one
/// `until`, and never the owner.
pub fn fold_timeouts(
    opened: &[Opened],
    now_ms: u64,
    owner: &str,
    banned: &HashSet<String>,
    may_timeout: impl Fn(&str, &str, Option<&Citation>) -> bool,
) -> HashMap<String, FoldedTimeout> {
    let mut out: HashMap<String, FoldedTimeout> = HashMap::new();
    for ev in opened {
        let r = &ev.rumor;
        if r.kind != kinds::TIMEOUT || ev.ms > now_ms + MAX_FUTURE_MS || ev.seal_kind() != kinds::SEAL_ENCRYPTED || banned.contains(ev.author()) {
            continue;
        }
        let Some(target) = sole_tag(r, "p").map(str::to_lowercase) else { continue };
        let Some(until_raw) = sole_tag(r, "until") else { continue };
        // Digits fitting a u64, leading zeros allowed, as Vector parses them.
        if until_raw.is_empty() || !until_raw.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(until) = until_raw.parse::<u64>() else { continue };
        if !crate::is_hex64(&target) || nostr::prelude::PublicKey::from_hex(&target).is_err() || target == owner {
            continue;
        }
        if !may_timeout(&r.pubkey, &target, Citation::from_tags(&r.tags).as_ref()) {
            continue;
        }
        let from_secs = ev.ms / 1000;
        let until = until.min(from_secs + TIMEOUT_MAX_SECS);
        if let Some(prev) = out.get(&target)
            && (ev.ms < prev.ms || (ev.ms == prev.ms && r.id >= prev.rumor_id)) {
                continue;
            }
        out.insert(target, FoldedTimeout { by: r.pubkey.clone(), from_secs, until, ms: ev.ms, rumor_id: r.id.clone() });
    }
    out
}

#[cfg(test)]
mod timeout_book_tests {
    use super::*;
    use crate::kinds::Plane;
    use crate::stream::{StreamKey, WrapOptions, open_plane_wrap, seal_and_wrap};
    use nostr::prelude::Keys;

    fn timeout(by: &Keys, target: &str, ms: u64) -> Opened {
        let stream: StreamKey = (&crate::derive::guestbook_group_key(&[1; 32], &[2; 32], 0)).into();
        let r = Rumor::new(kinds::TIMEOUT, "", vec![tag(["p", target]), tag(["until", "9999999999"])], &by.public_key().to_hex(), Some(ms), None);
        open_plane_wrap(&seal_and_wrap(&r, Plane::Guestbook, &stream, by, WrapOptions::default()).unwrap(), &stream, Plane::Guestbook).unwrap()
    }

    #[test]
    fn a_flood_from_one_member_cant_crowd_out_a_moderators_timeout() {
        let (spammer, moderator) = (Keys::generate(), Keys::generate());
        let target = Keys::generate().public_key().to_hex();
        let mut book = TimeoutBook::default();
        for i in 0..20 {
            book.hold(timeout(&spammer, &target, 1_000 + i), |_| true);
        }
        assert_eq!(book.len(), 1, "one per author and target, the newest");
        assert_eq!(book.rumors()[0].ms, 1_019);
        let mod_hex = moderator.public_key().to_hex();
        book.prune(|a| a == mod_hex);
        assert!(book.is_empty());
        book.hold(timeout(&spammer, &target, 5_000), |a| a == mod_hex);
        book.hold(timeout(&moderator, &target, 5_000), |a| a == mod_hex);
        assert_eq!(book.len(), 1);
        assert_eq!(book.rumors()[0].author(), mod_hex);
    }
}
