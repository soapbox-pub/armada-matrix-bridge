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
    /// A Joined member the live epoch's complete snapshot omitted (CORD-02 §5).
    Refounded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coalesced {
    pub pubkey: String,
    pub state: MemberState,
    pub ms: u64,
    pub rumor_id: String,
    pub from_snapshot: bool,
}

/// Whether `actor`'s Kick of `target`, citing `citation`, at `ms`, is honored.
pub type CanKick<'a> = dyn Fn(&str, &str, Option<&Citation>, u64) -> bool + 'a;

/// How a Guestbook is read (Armada `coalesceGuestbook`'s options).
pub struct GuestbookOpts<'a> {
    pub now_ms: u64,
    pub banned: &'a HashSet<String>,
    /// KICK or BAN and a strict outrank, plus the sync floor via the Kick's citation.
    pub can_kick: &'a CanKick<'a>,
    /// Guestbook address → its epoch's minter: only that npub's snapshots count there.
    pub snapshot_authority_of: HashMap<String, String>,
    /// Addresses of epochs whose minter this member never verified, as a joiner
    /// holds them; resolved by [`GuestbookOpts::with_joiner_authorities`].
    pub unrecorded: HashSet<String>,
    /// Whether the fold lets an npub rotate the base: the owner, or a BAN holder.
    pub may_rotate: &'a dyn Fn(&str) -> bool,
    /// The live epoch's Guestbook address.
    pub live_pk: Option<String>,
}

impl GuestbookOpts<'_> {
    /// Names the minter of each unrecorded epoch (Armada `withJoinerAuthorities`):
    /// the earliest snapshot there from an npub that may rotate the base, the
    /// lower npub breaking a tie. The Refounder writes its snapshot as it mints.
    fn with_joiner_authorities(&self, opened: &[Opened]) -> HashMap<String, String> {
        let mut out = self.snapshot_authority_of.clone();
        let mut earliest: HashMap<&str, (&str, u64)> = HashMap::new();
        for ev in opened {
            if ev.rumor.kind != kinds::SNAPSHOT || !self.unrecorded.contains(&ev.stream_pk) || !self.admissible(ev) {
                continue;
            }
            if snap_tag(&ev.rumor.tags).is_none() || !(self.may_rotate)(ev.author()) {
                continue;
            }
            let best = earliest.get(ev.stream_pk.as_str());
            if best.is_none_or(|(a, ms)| ev.ms < *ms || (ev.ms == *ms && ev.author() < *a)) {
                earliest.insert(&ev.stream_pk, (ev.author(), ev.ms));
            }
        }
        for (pk, (author, _)) in earliest {
            out.insert(pk.to_owned(), author.to_owned());
        }
        out
    }

    fn admissible(&self, ev: &Opened) -> bool {
        ev.ms <= self.now_ms + MAX_FUTURE_MS && ev.seal_kind() == kinds::SEAL_ENCRYPTED && !self.banned.contains(ev.author())
    }
}

/// A Snapshot's `["snap", id, i, n]`: exactly one, 1 ≤ i ≤ n.
fn snap_tag(tags: &[Vec<String>]) -> Option<(String, u64, u64)> {
    let snaps: Vec<&Vec<String>> = tags.iter().filter(|t| t.len() >= 2 && t[0] == "snap").collect();
    let [t] = snaps.as_slice() else { return None };
    if t.len() < 4 || !crate::is_hex64(&t[1]) || !t[2].bytes().all(|b| b.is_ascii_digit()) || !t[3].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (i, n) = (t[2].parse::<u64>().ok()?, t[3].parse::<u64>().ok()?);
    (i >= 1 && i <= n && n <= u32::MAX as u64).then(|| (t[1].to_lowercase(), i, n))
}

/// A Snapshot's members; malformed entries are dropped alone.
fn snapshot_members(content: &str) -> Vec<String> {
    let Ok(serde_json::Value::Array(list)) = serde_json::from_str::<serde_json::Value>(content) else { return vec![] };
    list.iter()
        .filter_map(|v| v.as_str())
        .map(str::to_lowercase)
        .filter(|pk| crate::is_hex64(pk) && nostr::prelude::PublicKey::from_hex(pk).is_ok())
        .collect()
}

/// Every Guestbook entry, judged (Armada `guestbookEntries`).
fn entries(opened: &[Opened], opts: &GuestbookOpts, mut apply: impl FnMut(Coalesced)) {
    let authority_of = opts.with_joiner_authorities(opened);
    for ev in opened {
        if !opts.admissible(ev) {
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
                apply(Coalesced { pubkey: r.pubkey.clone(), state, ms: ev.ms, rumor_id: r.id.clone(), from_snapshot: false });
            }
            kinds::KICK => {
                let Some(target) = sole_tag(r, "p").map(str::to_lowercase) else { continue };
                if !crate::is_hex64(&target) || !(opts.can_kick)(&r.pubkey, &target, Citation::from_tags(&r.tags).as_ref(), ev.ms) {
                    continue;
                }
                apply(Coalesced { pubkey: target, state: MemberState::Kick, ms: ev.ms, rumor_id: r.id.clone(), from_snapshot: false });
            }
            kinds::SNAPSHOT => {
                if authority_of.get(&ev.stream_pk) != Some(&r.pubkey) || snap_tag(&r.tags).is_none() {
                    continue;
                }
                for pk in snapshot_members(&r.content) {
                    apply(Coalesced { pubkey: pk, state: MemberState::Join, ms: ev.ms, rumor_id: r.id.clone(), from_snapshot: true });
                }
            }
            _ => {}
        }
    }
}

/// The live epoch's Refounding (CORD-02 §5, Armada `liveRefound`): the union of
/// every snapshot its minter put on the live epoch, cut at the earliest.
/// `None` unless every snapshot is whole — a missing chunk is no departure.
pub struct Refound {
    pub cut: u64,
    pub base: HashSet<String>,
    pub rumor_id: String,
}

pub fn live_refound(opened: &[Opened], opts: &GuestbookOpts) -> Option<Refound> {
    let live = opts.live_pk.as_ref()?;
    let authority = opts.with_joiner_authorities(opened).get(live)?.clone();
    let mut snapshots: HashMap<String, (HashSet<u64>, u64, Vec<&Opened>)> = HashMap::new();
    for ev in opened {
        if ev.rumor.kind != kinds::SNAPSHOT || &ev.stream_pk != live || ev.author() != authority || !opts.admissible(ev) {
            continue;
        }
        let Some((id, i, n)) = snap_tag(&ev.rumor.tags) else { continue };
        let s = snapshots.entry(id).or_default();
        s.0.insert(i);
        s.1 = s.1.max(n);
        s.2.push(ev);
    }
    if snapshots.is_empty() || snapshots.values().any(|(held, n, _)| (1..=*n).any(|i| !held.contains(&i))) {
        return None;
    }
    let mut out = Refound { cut: u64::MAX, base: HashSet::new(), rumor_id: String::new() };
    for ev in snapshots.values().flat_map(|s| s.2.iter()) {
        out.base.extend(snapshot_members(&ev.rumor.content));
        out.cut = out.cut.min(ev.ms);
        if out.rumor_id.is_empty() || ev.rumor.id < out.rumor_id {
            out.rumor_id = ev.rumor.id.clone();
        }
    }
    Some(out)
}

/// One final state per npub (CORD-02 §5): the latest Join, Leave or Kick wins,
/// ties to the lower rumor id, firsthand before a snapshot at one instant; a
/// Joined member the live Refounding omitted is `Refounded`.
pub fn coalesce(opened: &[Opened], opts: &GuestbookOpts) -> HashMap<String, Coalesced> {
    let mut by: HashMap<String, Coalesced> = HashMap::new();
    entries(opened, opts, |c| {
        let replace = match by.get(&c.pubkey) {
            None => true,
            Some(prev) if c.ms != prev.ms => c.ms > prev.ms,
            Some(prev) if prev.from_snapshot != c.from_snapshot => prev.from_snapshot,
            Some(prev) => c.rumor_id < prev.rumor_id,
        };
        if replace {
            by.insert(c.pubkey.clone(), c);
        }
    });
    if let (Some(refound), Some(live)) = (live_refound(opened, opts), opts.live_pk.as_ref()) {
        let plane_of: HashMap<&str, &str> = opened.iter().map(|e| (e.rumor.id.as_str(), e.stream_pk.as_str())).collect();
        for (pk, m) in by.iter_mut() {
            if m.state != MemberState::Join || refound.base.contains(pk) {
                continue;
            }
            let plane = plane_of.get(m.rumor_id.as_str());
            if m.ms < refound.cut || plane.is_some_and(|p| p != live) {
                *m = Coalesced { pubkey: pk.clone(), state: MemberState::Refounded, ms: refound.cut, rumor_id: refound.rumor_id.clone(), from_snapshot: true };
            }
        }
    }
    by
}

/// When to date `me`'s Join if the Guestbook, read whole, holds no state of
/// theirs (CORD-02 §5, Armada `joinToRestore`): at the live Refounding's cut,
/// else the live epoch's oldest entry, so two instances restoring it write one
/// rumor. `None` when a state of theirs stands, or nothing dates it.
pub fn join_to_restore(opened: &[Opened], opts: &GuestbookOpts, me: &str, owner: &str) -> Option<u64> {
    let live = opts.live_pk.as_ref()?;
    if me == owner || opts.banned.contains(me) {
        return None;
    }
    if coalesce(opened, opts).get(me).is_some_and(|c| c.state != MemberState::Refounded) {
        return None;
    }
    if let Some(r) = live_refound(opened, opts) {
        return Some(r.cut);
    }
    opened.iter().filter(|e| &e.stream_pk == live).map(|e| e.ms).min()
}

/// A Nickname's cap in Unicode scalar values (CORD-04 §10).
pub const NICKNAME_MAX_CHARS: usize = 32;

/// Whether `actor` may set `target`'s Nickname (Armada `mayName`): another's
/// with MANAGE_NICKNAMES over a member they outrank; one's own with
/// CHANGE_NICKNAME, which any member holds on the legacy Roster.
pub fn may_name(f: &crate::control::FoldedControl, actor: &str, target: &str) -> bool {
    if actor != target {
        return f.roster.can_act_on_member(actor, &f.owner, target, crate::roles::perm::MANAGE_NICKNAMES);
    }
    actor == f.owner || f.roster.everyone.is_none() || f.roster.has(actor, crate::roles::perm::CHANGE_NICKNAME)
}

/// The most bytes of a Nickname's picture a reader fetches (CORD-04 §10).
pub const PICTURE_MAX_BYTES: usize = 1024 * 1024;

/// What a writer keeps a Nickname's picture under: ample for an avatar (CORD-04 §10).
pub const PICTURE_WRITE_MAX_BYTES: usize = 512 * 1024;

/// A Nickname's picture (CORD-04 §10): encrypted as a Community's icon is,
/// with its `picture` and `imeta` tags kept verbatim so a writer carries them
/// unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    pub url: String,
    /// The plaintext's type.
    pub mime: String,
    /// The ciphertext's SHA-256.
    pub x: String,
    /// The plaintext's SHA-256.
    pub ox: String,
    /// Lowercase hex.
    pub key: String,
    pub nonce: String,
    /// Other URLs serving the same blob.
    pub fallbacks: Vec<String>,
    pub tags: Vec<Vec<String>>,
}

/// A second `picture` tag, which drops its Nickname like a second `p` (CORD-04 §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondPicture;

fn lower_hex(s: &str) -> bool {
    !s.is_empty() && s.len().is_multiple_of(2) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Picture {
    /// The picture of an image just encrypted under `key` and uploaded (Armada `communityPictureTags`).
    pub fn new(url: &str, mime: &str, x: &str, ox: &str, key: &crate::media::MediaKey, fallbacks: &[String]) -> Picture {
        let (hex_key, nonce) = (hex::encode(key.key), hex::encode(&key.nonce));
        let mut imeta = vec![
            "imeta".to_owned(),
            format!("url {url}"),
            format!("m {mime}"),
            format!("x {x}"),
            format!("ox {ox}"),
            "encryption-algorithm aes-gcm".to_owned(),
            format!("decryption-key {hex_key}"),
            format!("decryption-nonce {nonce}"),
        ];
        imeta.extend(fallbacks.iter().map(|f| format!("fallback {f}")));
        Picture {
            url: url.into(),
            mime: mime.into(),
            x: x.into(),
            ox: ox.into(),
            key: hex_key,
            nonce,
            fallbacks: fallbacks.to_vec(),
            tags: vec![tag(["picture", url]), imeta],
        }
    }

    /// A Nickname's picture (Armada `readCommunityPicture`). One `imeta` must
    /// match its URL and name the icon's encryption in lowercase hex, with
    /// `x`, `ox` and `m`; otherwise none shows, while the Nickname still names.
    pub fn read(tags: &[Vec<String>]) -> Result<Option<Picture>, SecondPicture> {
        let mut pictures = tags.iter().filter(|t| t.first().is_some_and(|n| n == "picture"));
        let picture = pictures.next();
        if pictures.next().is_some() {
            return Err(SecondPicture);
        }
        let Some((picture, url)) = picture.and_then(|t| Some((t, t.get(1).filter(|u| !u.is_empty())?))) else { return Ok(None) };
        let named = format!("url {url}");
        let mut described = tags.iter().filter(|t| t.first().is_some_and(|n| n == "imeta") && t[1..].contains(&named));
        let (Some(imeta), None) = (described.next(), described.next()) else { return Ok(None) };
        let (mut fields, mut fallbacks) = (HashMap::new(), vec![]);
        for (name, value) in imeta[1..].iter().filter_map(|p| p.split_once(' ')).filter(|(n, _)| !n.is_empty()) {
            if name == "fallback" {
                fallbacks.push(value.to_owned());
            }
            fields.entry(name).or_insert(value);
        }
        let field = |n: &str| fields.get(n).copied().unwrap_or_default().to_owned();
        let hex64 = |n: &str| field(n).len() == 64 && lower_hex(&field(n));
        let encrypted = field("encryption-algorithm") == "aes-gcm" && hex64("decryption-key") && lower_hex(&field("decryption-nonce"));
        if field("url") != *url || field("m").is_empty() || !encrypted || !hex64("x") || !hex64("ox") {
            return Ok(None);
        }
        Ok(Some(Picture {
            url: url.clone(),
            mime: field("m"),
            x: field("x"),
            ox: field("ox"),
            key: field("decryption-key"),
            nonce: field("decryption-nonce"),
            fallbacks,
            tags: vec![picture.clone(), imeta.clone()],
        }))
    }

    /// Where its blob is served: its URL, then the fallbacks.
    pub fn sources(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.url.as_str()).chain(self.fallbacks.iter().map(String::as_str))
    }

    /// The image in a blob a source served: decrypted and matched to `ox`,
    /// so a swapped blob fails closed.
    pub fn open(&self, blob: &[u8]) -> Option<Vec<u8>> {
        let plain = crate::media::decrypt_pointer(blob, &self.key, &self.nonce)?;
        (crate::media::sha256_hex(&plain) == self.ox).then_some(plain)
    }
}

/// The Nickname rumor deciding a target (CORD-04 §10): the name it gives,
/// as read, and the picture riding it whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicknameWinner {
    pub nick: String,
    pub picture: Option<Picture>,
    pub ms: u64,
    pub rumor_id: String,
    pub author: String,
}

/// The rumor each target's Nickname stands on (CORD-04 §10, Armada
/// `foldNicknameWinners`): per target the newest kind-3315 among those
/// `may_name` lets name them, the lower rumor id breaking a tie; while a
/// member's Timeout runs their own name nobody; one with a second `picture`
/// tag is dropped. One naming nothing and showing no picture is absent.
pub fn nickname_winners(
    opened: &[Opened],
    now_ms: u64,
    banned: &HashSet<String>,
    timeouts: &HashMap<String, FoldedTimeout>,
    may_name: impl Fn(&str, &str, Option<&Citation>) -> bool,
) -> HashMap<String, NicknameWinner> {
    let mut best: HashMap<String, NicknameWinner> = HashMap::new();
    for ev in opened {
        let r = &ev.rumor;
        if r.kind != kinds::NICKNAME || ev.ms > now_ms + MAX_FUTURE_MS || ev.seal_kind() != kinds::SEAL_ENCRYPTED || banned.contains(ev.author()) {
            continue;
        }
        let Some(target) = sole_tag(r, "p").map(str::to_lowercase) else { continue };
        if !crate::is_hex64(&target) || r.content.chars().any(char::is_control) {
            continue;
        }
        let Ok(picture) = Picture::read(&r.tags) else { continue };
        if target == r.pubkey && timeouts.get(&target).is_some_and(|t| t.running(now_ms)) {
            continue;
        }
        if !may_name(&r.pubkey, &target, Citation::from_tags(&r.tags).as_ref()) {
            continue;
        }
        if best.get(&target).is_some_and(|b| ev.ms < b.ms || (ev.ms == b.ms && r.id >= b.rumor_id)) {
            continue;
        }
        let nick = r.content.chars().take(NICKNAME_MAX_CHARS).collect();
        best.insert(target, NicknameWinner { nick, picture, ms: ev.ms, rumor_id: r.id.clone(), author: r.pubkey.clone() });
    }
    best.retain(|_, w| !w.nick.is_empty() || w.picture.is_some());
    best
}

/// A Nickname as shown (Armada `displayNickname`): without direction controls
/// and invisible spacers, which let one pass for another, and trimmed. `None`
/// when that leaves nothing.
pub fn shown_nickname(nick: &str) -> Option<String> {
    const SPOOFING: &[char] = &['\u{061C}', '\u{200B}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\u{FEFF}'];
    let shown: String = nick.chars().filter(|c| !SPOOFING.contains(c)).collect();
    let shown = shown.trim();
    (!shown.is_empty()).then(|| shown.to_owned())
}

/// How members are shown here (CORD-04 §10, Armada `nicknameIdentities`):
/// the names and pictures standing winners give. A blank name shows none,
/// while its picture still shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identities {
    pub nicknames: HashMap<String, String>,
    pub pictures: HashMap<String, Picture>,
}

impl Identities {
    pub fn of(winners: HashMap<String, NicknameWinner>) -> Identities {
        let mut out = Identities::default();
        for (pk, w) in winners {
            if let Some(shown) = shown_nickname(&w.nick) {
                out.nicknames.insert(pk.clone(), shown);
            }
            if let Some(picture) = w.picture {
                out.pictures.insert(pk, picture);
            }
        }
        out
    }
}

/// How members are shown here: [`nickname_winners`] over the live epoch's
/// Guestbook only.
pub fn fold_identities(
    opened: &[Opened],
    now_ms: u64,
    banned: &HashSet<String>,
    timeouts: &HashMap<String, FoldedTimeout>,
    may_name: impl Fn(&str, &str, Option<&Citation>) -> bool,
) -> Identities {
    Identities::of(nickname_winners(opened, now_ms, banned, timeouts, may_name))
}

/// The Nicknames members go by (CORD-04 §10, Armada `foldNicknames`): the
/// names of [`fold_identities`].
pub fn fold_nicknames(
    opened: &[Opened],
    now_ms: u64,
    banned: &HashSet<String>,
    timeouts: &HashMap<String, FoldedTimeout>,
    may_name: impl Fn(&str, &str, Option<&Citation>) -> bool,
) -> HashMap<String, String> {
    fold_identities(opened, now_ms, banned, timeouts, may_name).nicknames
}

/// A Nickname rumor (CORD-04 §10, Armada `buildNicknameRumor`), the picture
/// riding it; another's cites the Grant it acts under.
pub fn nickname(actor: &str, target: &str, nick: &str, ms: u64, citation: Option<&Citation>, picture: Option<&Picture>) -> Rumor {
    let mut tags = vec![tag(["p", target])];
    if let Some(c) = citation.filter(|_| actor != target) {
        tags.push(c.to_tag());
    }
    tags.extend(picture.into_iter().flat_map(|p| p.tags.iter().cloned()));
    Rumor::new(kinds::NICKNAME, nick, tags, actor, Some(ms), None)
}

/// A name as a writer may set it for a Nickname (CORD-04 §10): control
/// characters as spaces, trimmed, and cut to 32 characters.
pub fn nickname_from(name: &str) -> String {
    let spaced: String = name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let cut: String = spaced.trim().chars().take(NICKNAME_MAX_CHARS).collect();
    cut.trim_end().to_owned()
}

/// The picture a member wants their own Nickname to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WantedPicture<'a> {
    None,
    /// The image whose plaintext SHA-256 (`ox`) this is.
    Image(&'a str),
    /// Whichever stands: what's wanted isn't known, so it isn't changed.
    Keep,
}

/// What a member's own Nickname needs for it to show what they want.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnNickname {
    /// It shows it, or one someone set for them since stands: nothing to write.
    Stands,
    /// They may not name themselves now: banned, timed out, or without
    /// CHANGE_NICKNAME, when a writer refuses one (CORD-04 §10).
    Barred,
    /// Their newest shows it on an earlier epoch only: re-issued onto the
    /// live one, dated as first issued.
    Carry(Rumor),
    /// A new one, carrying `keep`: the standing picture when the picture
    /// isn't changing, or one already up that shows the image wanted.
    Write { keep: Option<Picture> },
}

/// What `me`'s own Nickname needs to show `nick` and `picture` (CORD-04 §10).
/// Judged against their own newest, so one someone set for them since stands
/// until what they want changes; their newest held only on an earlier epoch
/// is carried to the live one unless that has a newer winner (Armada
/// `nicknameToCarry`). `opened` is the Guestbook across epochs.
#[allow(clippy::too_many_arguments)]
pub fn own_nickname(
    opened: &[Opened],
    live_pk: &str,
    me: &str,
    nick: &str,
    picture: WantedPicture,
    now_ms: u64,
    banned: &HashSet<String>,
    timeouts: &HashMap<String, FoldedTimeout>,
    may_name: impl Fn(&str, &str, Option<&Citation>) -> bool,
) -> OwnNickname {
    if banned.contains(me) || timeouts.get(me).is_some_and(|t| t.running(now_ms)) || !may_name(me, me, None) {
        return OwnNickname::Barred;
    }
    let live: Vec<Opened> = opened.iter().filter(|e| e.stream_pk == live_pk).cloned().collect();
    let standing = nickname_winners(&live, now_ms, banned, timeouts, &may_name).remove(me);
    let mine = nickname_winners(opened, now_ms, banned, timeouts, |actor, target, c| actor == me && may_name(actor, target, c)).remove(me);
    let shows = |w: &NicknameWinner| {
        w.nick == nick
            && match picture {
                WantedPicture::None => w.picture.is_none(),
                WantedPicture::Image(ox) => w.picture.as_ref().is_some_and(|p| p.ox == ox),
                WantedPicture::Keep => true,
            }
    };
    match mine {
        Some(mine) if shows(&mine) => {
            let holds = |s: &NicknameWinner| s.ms > mine.ms || (s.ms == mine.ms && s.rumor_id <= mine.rumor_id) || (s.nick == mine.nick && s.picture == mine.picture);
            if standing.as_ref().is_some_and(holds) {
                return OwnNickname::Stands;
            }
            OwnNickname::Carry(nickname(me, me, &mine.nick, mine.ms, None, mine.picture.as_ref()))
        }
        mine => {
            // The standing picture: the live winner's, even none; on an epoch
            // holding no winner yet, their own newest's. An image already up
            // rides on rather than going up again.
            let keep = match (picture, standing) {
                (WantedPicture::Keep, Some(s)) => s.picture,
                (WantedPicture::Keep, None) => mine.and_then(|m| m.picture),
                (WantedPicture::Image(ox), standing) => {
                    let showing = |p: &Picture| p.ox == ox;
                    standing.and_then(|s| s.picture).filter(showing).or_else(|| mine.and_then(|m| m.picture).filter(showing))
                }
                (WantedPicture::None, _) => None,
            };
            OwnNickname::Write { keep }
        }
    }
}

/// Every member's Guestbook entries in order of time: what a departure window reads.
pub type GuestbookHistory = HashMap<String, Vec<Coalesced>>;

pub fn guestbook_history(opened: &[Opened], opts: &GuestbookOpts) -> GuestbookHistory {
    let mut out: GuestbookHistory = HashMap::new();
    entries(opened, opts, |c| out.entry(c.pubkey.clone()).or_default().push(c));
    for list in out.values_mut() {
        // Winner last: time, a snapshot seed before a firsthand entry, then the higher id first.
        list.sort_by(|a, b| a.ms.cmp(&b.ms).then((!a.from_snapshot).cmp(&!b.from_snapshot)).then(b.rumor_id.cmp(&a.rumor_id)));
    }
    out
}

/// Whether `member` was away at `at_ms`: a Leave or Kick not yet followed by a Join (CORD-03 §1).
pub fn away_at(h: &GuestbookHistory, member: &str, at_ms: u64) -> bool {
    let mut away = false;
    for e in h.get(member).into_iter().flatten() {
        if e.ms > at_ms {
            break;
        }
        away = e.state != MemberState::Join;
    }
    away
}

/// Whether a span `member` spent away holding a Kick began by `at_ms` and
/// reaches a window that opened at `start_ms` (Armada `kickedAwayIn`).
pub fn kicked_away_in(h: &GuestbookHistory, member: &str, start_ms: u64, at_ms: u64) -> bool {
    let (mut from, mut kicked) = (None::<u64>, false);
    for e in h.get(member).into_iter().flatten() {
        match e.state {
            MemberState::Refounded => continue,
            MemberState::Join => {
                if from.is_some_and(|f| kicked && f <= at_ms && e.ms > start_ms) {
                    return true;
                }
                (from, kicked) = (None, false);
            }
            state => {
                from.get_or_insert(e.ms);
                kicked |= state == MemberState::Kick;
            }
        }
    }
    from.is_some_and(|f| kicked && f <= at_ms)
}

/// Whether a span `member` spent away holding a Kick reaches into a window that
/// opened at `start_ms` (Armada `kickedInto`): a span runs from the first Leave
/// or Kick after a Join to the next Join.
pub fn kicked_into(h: &GuestbookHistory, member: &str, start_ms: u64) -> bool {
    let (mut from, mut kicked) = (None::<u64>, false);
    for e in h.get(member).into_iter().flatten() {
        match e.state {
            MemberState::Refounded => continue,
            MemberState::Join => {
                if from.is_some() && kicked && e.ms > start_ms {
                    return true;
                }
                (from, kicked) = (None, false);
            }
            state => {
                from.get_or_insert(e.ms);
                kicked |= state == MemberState::Kick;
            }
        }
    }
    from.is_some() && kicked
}

/// Whether `member`'s latest entry is a Join.
pub fn is_member_in(h: &GuestbookHistory, member: &str) -> bool {
    h.get(member).and_then(|l| l.last()).is_some_and(|e| e.state == MemberState::Join)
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

#[cfg(test)]
mod coalesce_tests {
    use super::*;
    use crate::kinds::Plane;
    use crate::stream::{StreamKey, WrapOptions, open_plane_wrap, seal_and_wrap};
    use nostr::prelude::Keys;

    fn stream(epoch: u64) -> StreamKey {
        (&crate::derive::guestbook_group_key(&[1; 32], &[2; 32], epoch)).into()
    }

    fn put(by: &Keys, r: Rumor, epoch: u64) -> Opened {
        let s = stream(epoch);
        open_plane_wrap(&seal_and_wrap(&r, Plane::Guestbook, &s, by, WrapOptions::default()).unwrap(), &s, Plane::Guestbook).unwrap()
    }

    fn kick(by: &Keys, target: &str, ms: u64) -> Rumor {
        Rumor::new(kinds::KICK, "", vec![tag(["p", target])], &by.public_key().to_hex(), Some(ms), None)
    }

    fn opts<'a>(banned: &'a HashSet<String>, kicker: &'a str, live: u64) -> GuestbookOpts<'a> {
        let can: &'a CanKick<'a> = Box::leak(Box::new(move |a: &str, _: &str, _: Option<&Citation>, _| a == kicker));
        let rot: &'a dyn Fn(&str) -> bool = Box::leak(Box::new(move |a: &str| a == kicker));
        GuestbookOpts {
            now_ms: 10_000_000,
            banned,
            can_kick: can,
            snapshot_authority_of: HashMap::new(),
            unrecorded: HashSet::new(),
            may_rotate: rot,
            live_pk: Some(stream(live).pk.to_hex()),
        }
    }

    #[test]
    fn a_kick_before_a_later_join_counts_for_nothing_and_a_stranger_kicks_nobody() {
        let (moderator, stranger, bot) = (Keys::generate(), Keys::generate(), Keys::generate());
        let me = bot.public_key().to_hex();
        let banned = HashSet::new();
        let mod_hex = moderator.public_key().to_hex();
        let o = opts(&banned, &mod_hex, 0);
        let mut opened = vec![put(&bot, join(&me, 1_000, None), 0), put(&moderator, kick(&moderator, &me, 2_000), 0)];
        assert_eq!(coalesce(&opened, &o)[&me].state, MemberState::Kick);
        opened.push(put(&bot, join(&me, 3_000, None), 0));
        assert_eq!(coalesce(&opened, &o)[&me].state, MemberState::Join, "re-invited after it");
        opened.push(put(&stranger, kick(&stranger, &me, 4_000), 0));
        assert_eq!(coalesce(&opened, &o)[&me].state, MemberState::Join);
        let h = guestbook_history(&opened, &o);
        assert!(away_at(&h, &me, 2_500) && !away_at(&h, &me, 3_500));
        assert!(kicked_away_in(&h, &me, 0, 2_500));
        assert!(is_member_in(&h, &me));
    }

    #[test]
    fn a_lost_join_is_restored_at_the_refounding_cut_and_never_over_one_that_stands() {
        let (refounder, bot) = (Keys::generate(), Keys::generate());
        let me = bot.public_key().to_hex();
        let banned = HashSet::new();
        let r_hex = refounder.public_key().to_hex();
        let mut o = opts(&banned, &r_hex, 1);
        o.unrecorded.insert(stream(1).pk.to_hex());
        let snap = |members: Vec<&str>, ms| {
            let snap_tag = vec!["snap".to_string(), "ab".repeat(32), "1".into(), "1".into()];
            Rumor::new(kinds::SNAPSHOT, serde_json::to_string(&members).unwrap(), vec![snap_tag], &r_hex, Some(ms), None)
        };
        let other = Keys::generate().public_key().to_hex();
        let mut opened = vec![put(&bot, join(&me, 1_000, None), 0), put(&refounder, snap(vec![&other], 5_000), 1)];
        assert_eq!(coalesce(&opened, &o)[&me].state, MemberState::Refounded, "the snapshot omitted us");
        assert_eq!(join_to_restore(&opened, &o, &me, "owner"), Some(5_000));
        opened.push(put(&refounder, snap(vec![&me], 5_000), 1));
        assert_eq!(join_to_restore(&opened, &o, &me, "owner"), None, "carried across by a snapshot");
    }
}

#[cfg(test)]
mod nickname_tests {
    use super::*;
    use crate::kinds::Plane;
    use crate::stream::{StreamKey, WrapOptions, open_plane_wrap, seal_and_wrap};
    use nostr::prelude::Keys;

    fn stream(epoch: u64) -> StreamKey {
        (&crate::derive::guestbook_group_key(&[1; 32], &[2; 32], epoch)).into()
    }

    fn nick_at(by: &Keys, target: &str, name: &str, ms: u64, extra: Vec<Vec<String>>, epoch: u64) -> Opened {
        let mut tags = vec![tag(["p", target])];
        tags.extend(extra);
        let r = Rumor::new(kinds::NICKNAME, name, tags, &by.public_key().to_hex(), Some(ms), None);
        let s = stream(epoch);
        open_plane_wrap(&seal_and_wrap(&r, Plane::Guestbook, &s, by, WrapOptions::default()).unwrap(), &s, Plane::Guestbook).unwrap()
    }

    fn nick(by: &Keys, target: &str, name: &str, ms: u64) -> Opened {
        nick_at(by, target, name, ms, vec![], 0)
    }

    /// A member's own Nickname carrying `extra` tags.
    fn own(by: &Keys, name: &str, ms: u64, extra: Vec<Vec<String>>, epoch: u64) -> Opened {
        nick_at(by, &by.public_key().to_hex(), name, ms, extra, epoch)
    }

    fn pic(url: &str) -> Vec<Vec<String>> {
        let key = crate::media::MediaKey { key: [0x33; 32], nonce: vec![0x44; 16] };
        Picture::new(url, "image/webp", &"11".repeat(32), &"22".repeat(32), &key, &[]).tags
    }

    fn shown(opened: &[Opened]) -> Identities {
        fold_identities(opened, 10_000_000, &HashSet::new(), &HashMap::new(), |actor, target, _| actor == target)
    }

    #[test]
    fn a_picture_rides_its_nickname_whole_and_shows_under_a_blank_name() {
        let alice = Keys::generate();
        let a = alice.public_key().to_hex();
        let url = "https://blossom.example/a";
        assert_eq!(shown(&[own(&alice, "Moth", 5_000, pic(url), 0)]).pictures[&a].url, url);
        let later = shown(&[own(&alice, "Moth", 5_000, pic(url), 0), own(&alice, "Moth", 6_000, vec![], 0)]);
        assert_eq!(later.nicknames[&a], "Moth");
        assert!(!later.pictures.contains_key(&a), "the newest decides both, so one without a picture shows none");
        let blank = shown(&[own(&alice, "", 5_000, pic(url), 0)]);
        assert!(!blank.nicknames.contains_key(&a) && blank.pictures.contains_key(&a));
    }

    #[test]
    fn a_second_picture_drops_its_rumor_and_one_without_a_matching_encrypted_imeta_shows_none() {
        let alice = Keys::generate();
        let a = alice.public_key().to_hex();
        let url = "https://blossom.example/a";
        let mut two = pic(url);
        two.push(tag(["picture", "https://x.example/b"]));
        let spoofed = shown(&[own(&alice, "Moth", 5_000, vec![], 0), own(&alice, "Spoof", 6_000, two, 0)]);
        assert_eq!(spoofed.nicknames[&a], "Moth", "the one before it stands");

        let [picture, imeta]: [Vec<String>; 2] = pic(url).try_into().unwrap();
        let plain = imeta.iter().filter(|p| !p.starts_with("encryption-") && !p.starts_with("decryption-")).cloned().collect();
        let upper = imeta.iter().map(|p| if p.starts_with("decryption-key ") { format!("decryption-key {}", "AB".repeat(32)) } else { p.clone() }).collect();
        for tags in [vec![picture.clone()], vec![picture.clone(), plain], vec![picture.clone(), imeta.clone(), imeta.clone()], vec![picture.clone(), upper]] {
            let s = shown(&[own(&alice, "Moth", 5_000, tags, 0)]);
            assert_eq!(s.nicknames[&a], "Moth", "the name still names");
            assert!(!s.pictures.contains_key(&a));
        }
    }

    #[test]
    fn a_picture_opens_only_to_the_image_it_names() {
        let image = b"\x89PNG and the rest".to_vec();
        let (blob, key) = crate::media::encrypt(&image);
        let sum = crate::media::sha256_hex;
        let p = Picture::new("https://blossom.example/b", "image/png", &sum(&blob), &sum(&image), &key, &["https://mirror.example/b".into()]);
        let read = Picture::read(&p.tags).unwrap().unwrap();
        assert_eq!(read, p, "read back as written");
        assert_eq!(read.sources().collect::<Vec<_>>(), ["https://blossom.example/b", "https://mirror.example/b"]);
        assert_eq!(read.open(&blob), Some(image));
        assert_eq!(read.open(&crate::media::encrypt(b"another").0), None);
        let rumor = nickname("ab", "ab", "Moth", 5_000, None, Some(&p));
        assert_eq!(Picture::read(&rumor.tags), Ok(Some(p)), "written as it reads");
    }

    #[test]
    fn a_member_writes_their_own_once_lets_a_rename_since_stand_and_carries_theirs_across_a_refounding() {
        let (member, moderator) = (Keys::generate(), Keys::generate());
        let (me, m) = (member.public_key().to_hex(), moderator.public_key().to_hex());
        let may = |actor: &str, target: &str, _: Option<&Citation>| actor == target || actor == m;
        let ox = "22".repeat(32);
        let decide = |opened: &[Opened], nick: &str, picture: WantedPicture, live: u64| {
            own_nickname(opened, &stream(live).pk.to_hex(), &me, nick, picture, 10_000_000, &HashSet::new(), &HashMap::new(), may)
        };
        let url = "https://blossom.example/a";
        assert_eq!(decide(&[], "mk", WantedPicture::Image(&ox), 0), OwnNickname::Write { keep: None });
        let mut opened = vec![own(&member, "mk", 5_000, pic(url), 0)];
        assert_eq!(decide(&opened, "mk", WantedPicture::Image(&ox), 0), OwnNickname::Stands);
        assert_eq!(decide(&opened, "mk", WantedPicture::None, 0), OwnNickname::Write { keep: None }, "a picture to clear");
        let OwnNickname::Write { keep } = decide(&opened, "mk2", WantedPicture::Keep, 0) else { panic!("a rename") };
        assert_eq!(keep.map(|p| p.url).as_deref(), Some(url), "the standing picture rides a rename");
        let OwnNickname::Write { keep } = decide(&opened, "mk2", WantedPicture::Image(&ox), 0) else { panic!("a rename") };
        assert_eq!(keep.map(|p| p.url).as_deref(), Some(url), "an image already up isn't put up again");
        let other = "55".repeat(32);
        assert_eq!(decide(&opened, "mk", WantedPicture::Image(&other), 0), OwnNickname::Write { keep: None }, "a new image goes up");

        opened.push(nick_at(&moderator, &me, "Renamed", 6_000, vec![], 0));
        assert_eq!(decide(&opened, "mk", WantedPicture::Image(&ox), 0), OwnNickname::Stands, "a moderator's rename since stands");
        assert_eq!(decide(&opened, "mk2", WantedPicture::Keep, 0), OwnNickname::Write { keep: None }, "and its want of a picture with it");

        let OwnNickname::Carry(carried) = decide(&opened[..1], "mk", WantedPicture::Image(&ox), 1) else { panic!("a Refounding's new epoch holds none") };
        assert_eq!(carried.id, opened[0].rumor.id, "the identical rumor");
        let renamed_there = [opened[0].clone(), nick_at(&moderator, &me, "Renamed", 6_000, vec![], 1)];
        assert_eq!(decide(&renamed_there, "mk", WantedPicture::Image(&ox), 1), OwnNickname::Stands);

        let t = HashMap::from([(me.clone(), FoldedTimeout { by: m.clone(), from_secs: 0, until: 100_000, ms: 0, rumor_id: String::new() })]);
        let timed_out = own_nickname(&opened, &stream(0).pk.to_hex(), &me, "mk2", WantedPicture::None, 10_000_000, &HashSet::new(), &t, may);
        assert_eq!(timed_out, OwnNickname::Barred);
        let unnamed = own_nickname(&opened, &stream(0).pk.to_hex(), &me, "mk2", WantedPicture::None, 10_000_000, &HashSet::new(), &HashMap::new(), |_, _, _| false);
        assert_eq!(unnamed, OwnNickname::Barred);
    }

    #[test]
    fn a_name_is_written_without_control_characters_and_cut_to_thirty_two() {
        assert_eq!(nickname_from("  mk\n(away)\t "), "mk (away)");
        assert_eq!(nickname_from(&"x".repeat(40)).chars().count(), NICKNAME_MAX_CHARS);
        assert_eq!(nickname_from(&format!("{}  y", "x".repeat(31))), "x".repeat(31), "no space left trailing");
    }

    #[test]
    fn a_member_names_themselves_unless_timed_out_and_spoofing_marks_are_stripped() {
        let (alice, mallory) = (Keys::generate(), Keys::generate());
        let a = alice.public_key().to_hex();
        let may = |actor: &str, target: &str, _: Option<&Citation>| actor == target;
        let opened = vec![nick(&alice, &a, "Al\u{202E}ice", 1_000), nick(&mallory, &a, "Mal", 2_000)];
        let folded = fold_nicknames(&opened, 10_000, &HashSet::new(), &HashMap::new(), may);
        assert_eq!(folded.get(&a).map(String::as_str), Some("Alice"), "another's Nickname for her doesn't count");
        let t = HashMap::from([(a.clone(), FoldedTimeout { by: String::new(), from_secs: 0, until: 100, ms: 0, rumor_id: String::new() })]);
        assert!(fold_nicknames(&opened, 10_000, &HashSet::new(), &t, may).is_empty());
        let cleared = vec![opened[0].clone(), nick(&alice, &a, "", 3_000)];
        assert!(fold_nicknames(&cleared, 10_000, &HashSet::new(), &HashMap::new(), may).is_empty());
    }
}
