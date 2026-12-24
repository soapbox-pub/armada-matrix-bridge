//! One Armada community: its keys, its folded Control Plane, its subscriptions,
//! and its Matrix portals. Owned by a single actor task; everything that touches
//! the community goes through its mailbox.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use concord::community::{ChannelView, Membership, RekeyOutcome};
use concord::control::{FoldedControl, fold_control};
use concord::direct_invite::{DirectInvite, VendVerdict, judge_vend};
use concord::invite::{BundleChannel, InviteBundle};
use concord::edition::{Edition, parse_edition};
use concord::kinds::{self, Plane};
use concord::rumor::Rumor;
use concord::nip44::Nip44Error;
use concord::stream::{Opened, StreamError, StreamKey, WrapOptions, open_plane_wrap, seal_and_wrap};
use concord::Bytes32;
use concord::guestbook::{Coalesced, FoldedTimeout, GuestbookHistory, GuestbookOpts, MemberState, OwnNickname, Picture, TimeoutBook, WantedPicture, fold_timeouts};
use concord::judge::{Post, Verdict, judge_post};
use concord::roles::perm;
use nostr::prelude::{Event, Filter, Keys, Kind, PublicKey, Timestamp};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use super::to_armada::Unsent;
use super::{Bridge, now_ms};
use crate::db::{CommunityRow, PortalRow};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PlaneSub {
    Control,
    Guestbook,
    Rekey,
    Chat,
    /// Ephemeral chat traffic (typing), live only.
    Live,
    Dissolved,
    /// Each Channel's access plane: Private Channel keys and writer keys.
    Access,
}

/// A relay subscription id, `<community id prefix>:<plane>`. Most relays cap
/// ids at 64 characters, so the full 64-hex id doesn't fit.
pub fn sub_id(cid: &str, plane: PlaneSub) -> String {
    format!("{}:{}", &cid[..SUB_PREFIX.min(cid.len())], plane.name())
}

pub const SUB_PREFIX: usize = 32;

/// How a bridge a rotation left out comes back.
const RESUMES: &str = "It resumes if a later rotation takes it back in, or when an Armada member invites the bridge again.";


/// Every address a Channel's posts arrive at: its read streams, the past
/// epochs it holds read-only (CORD-03 §5) and, in a restricted Channel, its
/// writer addresses (CORD-03 §1).
pub fn chat_addresses(channel: &ChannelView) -> Vec<PublicKey> {
    channel.streams.iter().map(|s| s.key.pubkey()).chain(channel.views.iter().map(|v| v.pk)).chain(channel.writers.iter().map(|w| w.pk)).collect()
}

impl PlaneSub {
    pub fn name(self) -> &'static str {
        match self {
            PlaneSub::Control => "control",
            PlaneSub::Guestbook => "guestbook",
            PlaneSub::Rekey => "rekey",
            PlaneSub::Chat => "chat",
            PlaneSub::Live => "live",
            PlaneSub::Dissolved => "dissolved",
            PlaneSub::Access => "access",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "control" => PlaneSub::Control,
            "guestbook" => PlaneSub::Guestbook,
            "rekey" => PlaneSub::Rekey,
            "chat" => PlaneSub::Chat,
            "live" => PlaneSub::Live,
            "dissolved" => PlaneSub::Dissolved,
            "access" => PlaneSub::Access,
            _ => return None,
        })
    }
}

pub enum Command {
    Status,
    /// Unbridge from the Matrix side.
    Unbridge { by: String },
    /// Invite a Matrix user into the community's space.
    Invite { mxid: String },
    /// Give up on a request nobody approved: leave the community and stop.
    Expire,
    /// Unlink a linked Matrix room (its moderators asked, or the bot was removed).
    Unlink { room: String, by: String },
}

pub enum Msg {
    Wrap { plane: PlaneSub, relay: String, event: Box<Event> },
    Matrix(Box<Value>),
    Typing { room: String, user: String },
    /// With the wrap it came in, which is unmarked while a key of it is held.
    /// `held`: its wrap's keys were held before (a restart's replay of the inbox).
    DirectInvite { invite: Box<DirectInvite>, wrap: String, held: bool },
    Command(Command, oneshot::Sender<String>),
    Tick,
    /// The bridge stops. Answered once what came before this is done.
    Stop(oneshot::Sender<()>),
    /// Read the Control Plane again for what a held key waits on.
    ResweepControl,
    /// A member's picture copied again in the background, or not.
    PictureCopied { pk: String, ox: String, ok: bool },
}

#[derive(Clone)]
pub struct CommunityHandle {
    pub id: String,
    pub tx: mpsc::UnboundedSender<Msg>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Active,
    Revoked,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Active => "active",
            Status::Revoked => "revoked",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "active" => Status::Active,
            "revoked" => Status::Revoked,
            _ => Status::Pending,
        }
    }
}

pub struct Community {
    pub b: Arc<Bridge>,
    pub id: String,
    pub id_bytes: Bytes32,
    pub m: Membership,
    pub status: Status,
    /// Why it was revoked, as told to Matrix.
    pub revoked_reason: Option<String>,
    pub approval_code: Option<String>,
    pub requested_by: String,
    pub approved_by: Option<String>,
    pub management_room: Option<String>,
    /// Existing Matrix rooms are linked to channels one by one, instead of the
    /// bot building a space.
    pub linked: bool,
    pub space: Option<String>,
    pub folded: FoldedControl,
    editions: Vec<Edition>,
    edition_ids: HashSet<String>,
    pub channels: Vec<ChannelView>,
    /// Chat address (a read stream or a writer address) → channel id.
    pub routes: HashMap<String, String>,
    /// The Guestbook's Timeout rumors, by rumor id. Kept raw: whether one
    /// counts is judged against the Roster as it stands (CORD-04 §8).
    timeouts: TimeoutBook,
    /// Every Guestbook rumor opened, by wrap id: read whole at start, then live.
    guestbook: HashMap<String, Opened>,
    /// Each member's Guestbook entries in order, and their final state.
    pub history: GuestbookHistory,
    pub members: HashMap<String, Coalesced>,
    /// The Nicknames members go by here (CORD-04 §10), from the live epoch.
    pub nicknames: HashMap<String, String>,
    /// The pictures riding them.
    pub pictures: HashMap<String, Picture>,
    /// Puppet → the "Guestbook epoch|name|avatar" its own Nickname was last
    /// seen to show: its Matrix profile is judged again only once that moves.
    pub named: HashMap<String, String>,
    pub access: super::posting::AccessBook,
    /// Chat not shown yet that may be: judged again as things move.
    pub waiting: super::to_matrix::Waiting,
    pub early: super::to_matrix::Early,
    /// The Role Matrix users are given (`/bridge role`).
    pub role_setting: super::auto_role::RoleSetting,
    /// (member, Role) pairs a Grant was published for, or failed, this run.
    pub grants_tried: HashSet<String>,
    /// channel id → portal.
    pub portals: HashMap<String, PortalRow>,
    /// channel id → an Armada admin's include/exclude decision.
    pub settings: HashMap<String, bool>,
    pub dissolved: bool,
    pub seen: lru::LruCache<String, ()>,
    pub typing_sent: HashMap<String, Instant>,
    /// For the servers its members name.
    pub patience: crate::net::Patience,
    /// For the homeserver, which has files from others to ask for.
    pub media_patience: crate::net::Patience,
    /// The relays took a post in none of the time one is offered them, nor any since.
    refusing: std::sync::atomic::AtomicBool,
    /// Banned members whose ghosts have something left to take back before they leave.
    leaving: HashSet<String>,
    subscribed: HashMap<PlaneSub, Vec<String>>,
    /// Newest chat wrap seen, for catching up after downtime.
    chat_cursor: Option<u64>,
    cut_short: CutShort,
    /// Deleted Channels as last folded, and the deletion of the bridge's own
    /// wraps in them (CORD-03 §2).
    deleted: HashSet<String>,
    scrub: Arc<Scrub>,
    /// The relays the community names, as last vetted to dial.
    relays_vetted: RelaysVetted,
    /// Vended keys the fold refused in a way a Grant still in flight explains,
    /// judged again as the fold moves (see [`VEND_HOLD`]).
    held_vends: Vec<HeldVend>,
    resweep_pending: bool,
    last_resweep: Option<Instant>,
    /// Members whose Nickname picture failed to copy, by pubkey: copied again
    /// from the Tick, never on the way to posting a message, and shown in every
    /// room once it lands. Shared through `&self`, as `ghosts::show_nickname` is.
    pictures_unshown: std::sync::Mutex<HashMap<String, Unshown>>,
}

/// What a changed fold is compared with, to act on what is new in it.
struct Stood {
    banned: HashSet<String>,
    writers: HashMap<String, concord::writers::Ledger>,
    /// See [`Community::shown`].
    shown: HashMap<String, (Option<String>, Option<String>)>,
}

/// Reads that no relay was read to the end of, to be made again from the Tick
/// ([`Community::read_again`]).
#[derive(Default)]
struct CutShort {
    planes: bool,
    chat: bool,
    /// How many in a row were, and when the last was.
    tries: u32,
    at: Option<Instant>,
}

impl CutShort {
    fn note(&mut self) -> &mut Self {
        self.at = Some(Instant::now());
        self
    }

    fn is_due_at(&self, now: Instant) -> bool {
        self.at.is_some_and(|at| now.saturating_duration_since(at) >= REREAD_AFTER * (1 << self.tries.min(6)))
    }
}

/// How long until a read that was cut short is made again, doubling each time to about
/// an hour.
const REREAD_AFTER: Duration = Duration::from_secs(60);

/// A community's relays as last vetted ([`Community::vet_relays`]).
#[derive(Default)]
struct RelaysVetted {
    /// The list the verdict is about.
    named: Vec<String>,
    /// Those of them to dial, or the bridge's own.
    dial: Vec<String>,
    /// Vettings in a row in which a name didn't resolve, and when the last was:
    /// asked again from the Tick, less often each time ([`RELAY_REVET`]).
    unresolved: u32,
    at: Option<Instant>,
}

/// How long after a relay's name failed to resolve it is looked up again,
/// doubling each time it fails again, to about an hour.
const RELAY_REVET: Duration = Duration::from_secs(60);

/// What vetting `named` again found, keeping a relay already dialled whose name
/// merely didn't resolve this time: each connect is judged anyway
/// (`relay_pool::Pool::guarded`), and one lookup's blip shouldn't drop it until
/// the next vetting, up to an hour later.
fn keep_dialled(named: &[String], mut vetted: crate::net::VettedRelays, prior: &RelaysVetted) -> crate::net::VettedRelays {
    if named == prior.named {
        vetted.public = named.iter().filter(|r| vetted.public.contains(r) || (vetted.unresolved.contains(r) && prior.dial.contains(r))).cloned().collect();
    }
    vetted
}

impl RelaysVetted {
    fn due(&self) -> bool {
        self.due_at(Instant::now())
    }

    fn due_at(&self, now: Instant) -> bool {
        self.unresolved > 0 && self.at.is_none_or(|at| now.saturating_duration_since(at) >= RELAY_REVET.saturating_mul(1 << (self.unresolved - 1).min(6)))
    }
}

/// A member's picture that failed to copy.
struct Unshown {
    ox: String,
    tries: u32,
    next: Instant,
    copying: bool,
}

/// How long after a member's picture failed to copy it is tried again, doubling
/// with each failure up to [`PICTURE_RETRY_MAX`].
const PICTURE_RETRY: Duration = Duration::from_secs(600);
const PICTURE_RETRY_MAX: Duration = Duration::from_secs(6 * 60 * 60);
/// Pictures copied again per Tick, at most.
const PICTURE_RETRIES_PER_TICK: usize = 3;

fn picture_retry_after(tries: u32) -> Duration {
    PICTURE_RETRY.saturating_mul(1 << tries.saturating_sub(1).min(16)).min(PICTURE_RETRY_MAX)
}

/// How long, at most, a vended key the fold refuses as not yet entitled is held
/// for the Grant behind it, which is sent with it and often lands after; the
/// invite's own shelf life when that is shorter. Armada adopts such a key
/// whenever its fold comes to stand behind it; the bridge has no manual Accept
/// to fall back on past that.
const VEND_HOLD: Duration = Duration::from_secs(24 * 60 * 60);

/// After a key is held, the Control Plane is read again once this much later,
/// for a Grant the live subscription missed (Armada `CATCH_UP_RESWEEP_MS`).
const VEND_RESWEEP: Duration = Duration::from_secs(4);
/// The least time between two such reads.
const RESWEEP_EVERY: Duration = Duration::from_secs(300);

/// Invites held from one inviter at once; a newer one lets that inviter's
/// oldest go.
const HELD_PER_INVITER: usize = 4;
/// Invites held at once. An inviter is any key that seals one, so past this a
/// hold whose sender couldn't vend the key goes first, then the oldest.
const HELD_MAX: usize = 64;

/// The Control Plane is read again from this long before the oldest held invite
/// was sent: the Grant behind a vend is sent with it, often just before.
const RESWEEP_MARGIN: Duration = Duration::from_secs(600);

/// A Direct Invite's keys held for the Grant behind them.
struct HeldVend {
    /// Only what adopting reads ([`slim_invite`]).
    invite: DirectInvite,
    /// Its wrap, held in the store too: a re-delivery or a restart's replay of
    /// the inbox brings it back here, and it never reads as an invitation back.
    wrap: String,
    /// Unix seconds ([`hold_until`]).
    until: u64,
    /// Whether its sender may vend the keys now, which is the case holding is
    /// for: such holds are kept before others when there are too many.
    authorized: bool,
}

/// When holding the keys of `invite` ends: [`VEND_HOLD`] after it was sent,
/// counting from no later than `now`, so a date in the future buys nothing, and
/// a replay of the inbox after a restart doesn't start the wait over.
fn hold_until(invite: &DirectInvite, now: u64) -> u64 {
    invite.created_at.min(now).saturating_add(VEND_HOLD.as_secs())
}

/// What a hold keeps of an invite: the base [`Membership::adopt_catch_up`]
/// checks, the channels held and its shelf life, not its text, its relays or
/// fields this bridge doesn't know.
fn slim_invite(invite: &DirectInvite, channels: Vec<BundleChannel>) -> DirectInvite {
    let b = &invite.bundle;
    let bundle = InviteBundle {
        community_id: b.community_id.clone(),
        owner: b.owner.clone(),
        owner_salt: b.owner_salt.clone(),
        community_root: b.community_root.clone(),
        root_epoch: b.root_epoch,
        control_pk: b.control_pk.clone(),
        channels,
        relays: Vec::new(),
        name: String::new(),
        icon: None,
        description: None,
        expires_at: b.expires_at,
        creator_npub: None,
        label: None,
        extra: Default::default(),
    };
    DirectInvite { inviter: invite.inviter.clone(), bundle, created_at: invite.created_at, expiration: invite.expiration }
}

/// Whether the fold lets `sender` vend `channel`'s key, the bridge's own entitlement
/// aside: [`judge_vend`]'s sender checks, which it reaches only once the bridge is
/// entitled, so without them a hold couldn't tell a stranger's key from a member's.
fn sender_may_vend(folded: &FoldedControl, sender: &str, channel: &str) -> bool {
    let (owner, id) = (folded.owner.as_str(), channel.to_lowercase());
    !folded.banned.contains(sender) && (folded.roster.is_authorized(sender, owner, perm::MANAGE_CHANNELS) || folded.roster.entitled_to_channel(sender, owner, &id))
}

/// Which hold to let go for a new one when [`HELD_MAX`] are held: the oldest
/// whose sender couldn't vend its keys, else the oldest, unless the new one's
/// sender couldn't either; then none, and the new one isn't held.
fn hold_to_evict(held: &[HeldVend], authorized: bool) -> Option<usize> {
    held.iter().position(|h| !h.authorized).or(if authorized && !held.is_empty() { Some(0) } else { None })
}

/// A Direct Invite's channel keys as the fold judges them now.
#[derive(Debug, Default)]
struct VendSort {
    adopt: Vec<BundleChannel>,
    /// Refused only as a Grant still in flight would explain: not yet entitled,
    /// or a sender not yet authorized. Empty once `may_wait` is false.
    wait: Vec<BundleChannel>,
    refused: Vec<(String, VendVerdict)>,
}

fn sort_vends(folded: &FoldedControl, me: &str, m: &Membership, inviter: &str, channels: &[BundleChannel], may_wait: bool) -> VendSort {
    let mut out = VendSort::default();
    for ch in channels {
        let held = m.private_channels.iter().find(|h| h.id.eq_ignore_ascii_case(&ch.id)).map(|h| h.epoch);
        match judge_vend(folded, me, inviter, ch, held) {
            VendVerdict::Adopt => out.adopt.push(ch.clone()),
            VendVerdict::NotEntitled | VendVerdict::SenderUnauthorized if may_wait => out.wait.push(ch.clone()),
            verdict => out.refused.push((ch.id.clone(), verdict)),
        }
    }
    out
}

/// Of the keys waiting, those worth holding: a member's, as only a member has the
/// root and control key `Membership::adopt_catch_up` requires of a bundle, from
/// no one banned, and newer than the epoch held. `judge_vend` asks entitlement
/// first, so without this anyone naming a live private channel would be held.
fn holdable(m: &Membership, folded: &FoldedControl, bundle: &InviteBundle, inviter: &str, wait: Vec<BundleChannel>) -> Vec<BundleChannel> {
    let member = bundle.community_root.eq_ignore_ascii_case(&m.root)
        && bundle.root_epoch == m.root_epoch
        && bundle.control_pk.as_deref().map(str::to_lowercase) == m.control_pk.as_deref().map(str::to_lowercase);
    if !member || folded.banned.contains(inviter) {
        return vec![];
    }
    wait.into_iter().filter(|ch| m.private_channels.iter().find(|h| h.id.eq_ignore_ascii_case(&ch.id)).is_none_or(|h| ch.epoch > h.epoch)).collect()
}

/// The bridge's own wraps in deleted Channels: being deleted, or owed a
/// retry because a drain stopped short.
#[derive(Default)]
pub struct Scrub {
    running: std::sync::atomic::AtomicBool,
    owed: std::sync::atomic::AtomicBool,
}

impl Community {
    pub fn name(&self) -> String {
        self.folded.metadata.as_ref().map(|m| m.name.clone()).unwrap_or_else(|| self.m.name.clone())
    }

    /// The community's relays as vetted by [`Self::vet_relays`]: they come from its
    /// invite and its owner's metadata, outside the bridge's configuration, and a
    /// relay connection is a request to whatever host and port they name. A list
    /// not yet vetted is never dialled: the last vetted one is, else the bridge's own.
    pub fn relays(&self) -> Vec<String> {
        if self.relays_vetted.dial.is_empty() { self.b.relays() } else { self.relays_vetted.dial.clone() }
    }

    /// The fold is the authority for relays; the invite's copy bootstraps.
    fn named_relays(&self) -> Vec<String> {
        let from_fold = self.folded.metadata.as_ref().map(|m| m.relays.clone()).filter(|r| !r.is_empty());
        from_fold.unwrap_or_else(|| self.m.relays.clone()).iter().filter_map(|r| relay_pool::normalize_relay_url(r)).collect()
    }

    /// Vet the relays the community names, before they are dialled; nothing to do
    /// when they haven't changed since, unless a name didn't resolve and is due.
    pub async fn vet_relays(&mut self) {
        let named = self.named_relays();
        if named == self.relays_vetted.named && !self.relays_vetted.due() {
            return;
        }
        let unresolved = if named == self.relays_vetted.named { self.relays_vetted.unresolved } else { 0 };
        let vetted = keep_dialled(&named, crate::net::vet_relays(&named, &self.b.relays()).await, &self.relays_vetted);
        self.relays_vetted = RelaysVetted {
            dial: vetted.dial(&self.b.relays()),
            unresolved: if vetted.unresolved.is_empty() { 0 } else { unresolved + 1 },
            at: Some(Instant::now()),
            named,
        };
    }

    pub fn channel(&self, id: &str) -> Option<&ChannelView> {
        self.channels.iter().find(|c| c.id_hex == id)
    }

    pub fn timer_secs(&self) -> Option<u64> {
        self.folded.metadata.as_ref().and_then(|m| m.message_expiration)
    }

    /// Whether a channel's messages cross to Matrix: channels everyone on
    /// Armada can see unless an Armada admin excluded them; private ones, and
    /// ones only some Roles can see, only when one included them.
    pub fn channel_enabled(&self, channel: &ChannelView) -> bool {
        self.settings.get(&channel.id_hex).copied().unwrap_or_else(|| super::portals::open_to_everyone(&self.folded, channel))
    }

    pub fn portal_for_room(&self, room: &str) -> Option<&PortalRow> {
        self.portals.values().find(|p| p.room_id == room)
    }

    // ── Loading and folding ─────────────────────────────────────────────────

    fn open_control(&self, wrap: &Event) -> Option<Opened> {
        let pk = wrap.pubkey;
        let stream = self.m.control_streams().into_iter().find(|s| s.pk == pk)?;
        open_plane_wrap(wrap, &stream, Plane::Control).ok()
    }

    fn add_edition(&mut self, opened: Opened) -> bool {
        let key = format!("{}:{}", opened.rumor.id, opened.stream_pk);
        if !self.edition_ids.insert(key) {
            return false;
        }
        match parse_edition(opened) {
            Ok(e) => {
                self.editions.push(e);
                true
            }
            Err(_) => false,
        }
    }

    async fn load(&mut self) -> Result<()> {
        self.chat_cursor = self.b.db.cursor(&format!("{}:chat", self.id)).await?.map(|at| at.min(now_ms() / 1000));
        self.read_control_whole().await;
        for wrap in self.b.db.wraps(&self.id, "control").await? {
            if let Some(opened) = self.open_control(&wrap) {
                self.add_edition(opened);
            }
        }
        for wrap in self.b.db.wraps(&self.id, "guestbook").await? {
            self.take_guestbook(&wrap);
        }
        self.settings = self.b.db.channel_settings(&self.id).await?.into_iter().collect();
        self.refold();
        self.vet_relays().await;
        self.take_staff_key().await;
        self.read_access_whole().await;
        self.refresh_access(true).await;
        self.fetch_rotations().await;
        self.try_rekeys().await;
        self.check_dissolved().await;
        Ok(())
    }

    /// Read the Control Plane and the Guestbook whole into the store. The live
    /// subscription's backlog is a relay's newest few hundred wraps, so a
    /// Community past that (a few hundred approval Grants will do it) folded
    /// from its newest editions alone, and every Channel and Role defined
    /// before them was missing. Departures, Kicks and restoring a lost Join
    /// all read the Guestbook whole (CORD-02 §5).
    async fn read_control_whole(&mut self) {
        let relays = self.relays();
        let dissolved: StreamKey = concord::derive::dissolved_group_key(&self.id_bytes).into();
        let planes = [("control", self.m.control_streams()), ("guestbook", self.m.guestbook_streams()), ("dissolved", vec![dissolved])];
        self.b.pool.register_auth_keys(&relays, planes.iter().flat_map(|(_, streams)| streams).filter_map(|s| s.sk.clone().map(Keys::new)).collect());
        for (plane, streams) in planes {
            self.read_plane_whole(&relays, plane, streams.iter().map(|s| s.pk).collect()).await;
        }
    }

    /// Read what the relays hold at a plane's addresses whole into the store.
    async fn read_plane_whole(&mut self, relays: &[String], plane: &str, authors: Vec<PublicKey>) {
        let read = super::query_all(&self.b.pool, relays, Filter::new().kind(Kind::Custom(kinds::WRAP)).authors(authors)).await;
        for event in &read.events {
            if let Err(e) = self.b.db.store_wrap(&self.id, plane, event).await {
                tracing::warn!(community = %self.id, error = %e, "could not store a wrap");
            }
        }
        if !read.whole {
            tracing::warn!(community = %self.id, plane, "no relay could be read to its end; trying again later");
            self.cut_short.note().planes = true;
        }
    }

    /// Make the reads again that were cut short.
    async fn read_again(&mut self) {
        let was = std::mem::take(&mut self.cut_short);
        if was.planes {
            let before = self.stood();
            self.reread_whole().await;
            self.check_dissolved().await;
            self.fetch_rotations().await;
            self.try_rekeys().await;
            self.subscribe();
            // The live subscription has nothing more to say of what this found.
            if self.status != Status::Revoked {
                self.act_on_fold(before).await;
                self.on_departures().await;
            }
        }
        if was.chat {
            self.catch_up().await;
        }
        if self.cut_short.at.is_some() {
            self.cut_short.tries = was.tries + 1;
        }
    }

    /// Read every Channel's access plane whole into the store: a delivery
    /// handing the bot a Private Channel key may be far behind a relay's
    /// newest few hundred wraps there.
    async fn read_access_whole(&mut self) {
        let relays = self.relays();
        let planes = super::posting::access_planes(self);
        if planes.is_empty() {
            return;
        }
        self.b.pool.register_auth_keys(&relays, planes.values().filter_map(|(_, k)| k.sk.clone().map(Keys::new)).collect());
        self.read_plane_whole(&relays, "access", planes.values().map(|(_, k)| k.pk).collect()).await;
    }

    /// Re-read the stored access planes when the set of planes moved (a new
    /// Channel, a Refounding), or `force`, and take any Private Channel key
    /// they hand the bot; and the past epochs they hand it read-only, which
    /// the fold may have just let it read.
    async fn refresh_access(&mut self, force: bool) {
        let planes = super::posting::access_planes(self);
        let moved = planes.len() != self.access.planes.len() || planes.keys().any(|k| !self.access.planes.contains_key(k));
        if force || moved {
            self.reparse_access().await;
        }
        // A Grant a control change brought may entitle a delivery already read,
        // one that arrived before it (CORD-03 §5).
        let keys = self.take_access_keys();
        let views = self.take_history_views();
        if keys || views {
            tracing::info!(community = %self.id, keys, views, "took private channel keys or history from access deliveries");
            self.save().await;
            self.refold();
        }
    }

    /// The staff write key the bot's own Grant carries, kept once taken.
    async fn take_staff_key(&mut self) {
        if self.adopt_staff_key() {
            tracing::info!(community = %self.id, "took the staff write key from the bridge's Grant");
            self.save().await;
            self.refold();
        }
    }

    /// Open a Guestbook wrap and hold what it says; Timeouts go to their book.
    fn take_guestbook(&mut self, wrap: &Event) -> Option<Opened> {
        let stream = self.m.guestbook_streams().into_iter().find(|s| s.pk == wrap.pubkey)?;
        let opened = open_plane_wrap(wrap, &stream, Plane::Guestbook).ok()?;
        if opened.rumor.kind == kinds::TIMEOUT {
            self.hold_timeout(opened.clone());
        } else {
            self.guestbook.insert(opened.wrap_id.clone(), opened.clone());
        }
        Some(opened)
    }

    /// How this Community's Guestbook is read, by the fold as it stands.
    fn guestbook_opts<'a>(&'a self, can_kick: &'a concord::guestbook::CanKick<'a>, may_rotate: &'a dyn Fn(&str) -> bool) -> GuestbookOpts<'a> {
        let (snapshot_authority_of, unrecorded) = self.m.guestbook_authorities();
        GuestbookOpts {
            now_ms: now_ms(),
            banned: &self.folded.banned,
            can_kick,
            snapshot_authority_of,
            unrecorded,
            may_rotate,
            live_pk: Some(self.m.current_guestbook_stream().pk_hex()),
        }
    }

    /// Coalesce the Guestbook against the fold as it stands.
    fn regroup(&mut self) {
        let f = &self.folded;
        let cid = self.id_bytes;
        let can_kick = |actor: &str, target: &str, citation: Option<&concord::edition::Citation>, _ms: u64| f.may_kick(actor, target) && f.citation_satisfied(&cid, actor, citation);
        let may_rotate = |pk: &str| pk == f.owner || (!f.banned.contains(pk) && f.roster.has(pk, perm::BAN));
        let opts = self.guestbook_opts(&can_kick, &may_rotate);
        let opened: Vec<Opened> = self.guestbook.values().cloned().collect();
        let history = concord::guestbook::guestbook_history(&opened, &opts);
        let members = concord::guestbook::coalesce(&opened, &opts);
        let live = self.m.current_guestbook_stream().pk_hex();
        let here: Vec<Opened> = opened.into_iter().filter(|e| e.stream_pk == live).collect();
        let shown = concord::guestbook::fold_identities(&here, now_ms(), &f.banned, &self.timeouts(), |actor, target, citation| {
            concord::guestbook::may_name(f, actor, target) && (actor == target || f.citation_satisfied(&cid, actor, citation))
        });
        self.history = history;
        self.members = members;
        self.nicknames = shown.nicknames;
        self.pictures = shown.pictures;
    }

    /// Each member's Nickname and picture as shown here, to tell what a change moved.
    fn shown(&self) -> HashMap<String, (Option<String>, Option<String>)> {
        let mut out: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        for (pk, nick) in &self.nicknames {
            out.entry(pk.clone()).or_default().0 = Some(nick.clone());
        }
        for (pk, picture) in &self.pictures {
            out.entry(pk.clone()).or_default().1 = Some(picture.ox.clone());
        }
        out
    }

    /// What `me`'s own Nickname needs to show `nick` and `picture` (CORD-04
    /// §10), judged against the Guestbook as held across epochs.
    pub fn own_nickname(&self, me: &str, nick: &str, picture: WantedPicture) -> OwnNickname {
        let f = &self.folded;
        let cid = self.id_bytes;
        let opened: Vec<Opened> = self.guestbook.values().cloned().collect();
        let live = self.m.current_guestbook_stream().pk_hex();
        concord::guestbook::own_nickname(&opened, &live, me, nick, picture, now_ms(), &f.banned, &self.timeouts(), |actor, target, citation| {
            concord::guestbook::may_name(f, actor, target) && (actor == target || f.citation_satisfied(&cid, actor, citation))
        })
    }

    /// Show changed Nicknames and pictures on Matrix, as each ghost's name
    /// and avatar in the rooms it's in.
    async fn rename_ghosts(&mut self, before: &HashMap<String, (Option<String>, Option<String>)>) {
        let now = self.shown();
        let changed: Vec<String> = now.keys().chain(before.keys()).filter(|pk| now.get(*pk) != before.get(*pk)).cloned().collect::<HashSet<_>>().into_iter().collect();
        for hex in changed {
            let Ok(pk) = PublicKey::from_hex(&hex) else { continue };
            let rooms: Vec<String> = self.portals.values().map(|p| p.room_id.clone()).collect();
            for room in rooms {
                if self.b.db.is_room_member(&room, &self.b.ghost_mxid(&pk)).await.unwrap_or(false) {
                    super::ghosts::show_nickname(self, &pk, &room).await;
                }
            }
        }
    }

    /// When to date `me`'s Join, if the Guestbook read whole holds no state of
    /// theirs (CORD-02 §5): see `concord::guestbook::join_to_restore`.
    pub fn join_to_restore(&self, me: &str) -> Option<u64> {
        let f = &self.folded;
        let cid = self.id_bytes;
        let can_kick = |actor: &str, target: &str, citation: Option<&concord::edition::Citation>, _ms: u64| f.may_kick(actor, target) && f.citation_satisfied(&cid, actor, citation);
        let may_rotate = |pk: &str| pk == f.owner || (!f.banned.contains(pk) && f.roster.has(pk, perm::BAN));
        let opts = self.guestbook_opts(&can_kick, &may_rotate);
        let opened: Vec<Opened> = self.guestbook.values().cloned().collect();
        concord::guestbook::join_to_restore(&opened, &opts, me, &f.owner)
    }

    /// Whether a Kick standing against `pk` postdates `since_ms`: the bot or a
    /// puppet was removed after it last joined, not by an old Kick replayed.
    pub fn kicked_since(&self, pk: &str, since_ms: u64) -> bool {
        self.members.get(pk).is_some_and(|m| m.state == MemberState::Kick && m.ms >= since_ms)
    }

    /// Publish the bot's Join if the Guestbook holds no state of its own, dated
    /// by the plane so two instances restoring it write one rumor.
    async fn restore_bot_join(&mut self) {
        // The Guestbook it holds is one the Community has left.
        if self.m.excluded_at.is_some() {
            return;
        }
        let me = self.b.bot_hex();
        let Some(ms) = self.join_to_restore(&me) else { return };
        let rumor = concord::guestbook::join(&me, ms, None);
        // It is tried again at the next Tick, so nothing need wait for it now.
        let stream = self.m.current_guestbook_stream();
        let published = self.publish(&rumor, Plane::Guestbook, &stream, &self.b.bot, WrapOptions::default());
        match tokio::time::timeout(Duration::from_secs(10), published).await.map_err(anyhow::Error::from).flatten() {
            Ok(wrap) => {
                let _ = self.b.db.store_wrap(&self.id, "guestbook", &wrap).await;
                self.take_guestbook(&wrap);
                self.regroup();
                tracing::info!(community = %self.id, "restored the bridge's Join");
            }
            Err(e) => tracing::warn!(community = %self.id, error = %format!("{e:#}"), "could not restore the bridge's Join; retrying later"),
        }
    }

    /// Before the first fold every author is taken; `refold` prunes.
    fn hold_timeout(&mut self, opened: Opened) {
        let f = &self.folded;
        let folded = !f.owner.is_empty();
        self.timeouts.hold(opened, |a| !folded || f.moderates_members(a));
    }

    /// The Timeouts running now, judged against the current Roster.
    pub fn timeouts(&self) -> HashMap<String, FoldedTimeout> {
        let f = &self.folded;
        let opened = self.timeouts.rumors();
        fold_timeouts(&opened, now_ms(), &f.owner, &f.banned, |actor, target, citation| {
            f.roster.can_act_on_member(actor, &f.owner, target, perm::MODERATE_MEMBERS) && f.citation_satisfied(&self.id_bytes, actor, citation)
        })
    }

    /// How Armada's readers judge a post in a Channel (CORD-03 §1, CORD-04 §8),
    /// departures from the Guestbook included.
    pub fn judge(&self, channel_id: &str, opened: &Opened) -> Verdict {
        let post = Post { author: opened.author(), kind: opened.rumor.kind, ms: opened.ms, edited_ms: None, tags: &opened.rumor.tags };
        let public_until = self.m.public_until(&self.folded, channel_id);
        judge_post(&self.folded, &self.id_bytes, channel_id, post, &self.timeouts(), Some(&self.history), now_ms(), public_until)
    }

    /// Re-fold the Control Plane and recompute everything derived from it.
    pub fn refold(&mut self) {
        // Editions that arrived at the current post-Refounding address fold by
        // bootstrap: compaction re-wraps heads whose `prev` is not served there.
        let current_pk = self.m.current_control_stream().pk_hex();
        let snapshot: HashSet<Bytes32> = if self.m.root_epoch > 0 {
            self.editions.iter().filter(|e| e.opened.stream_pk == current_pk).map(|e| e.rumor_id).collect()
        } else {
            HashSet::new()
        };
        self.folded = fold_control(&self.editions, &self.id_bytes, &self.m.owner, None, (!snapshot.is_empty()).then_some(&snapshot));
        // A sealed Private Channel's creator is readable only with its key and
        // changes who may view it (CORD-04 §8), so the fold takes the creators
        // the keys held open, as Armada's does.
        if self.folded.ranked {
            let creators = self.m.open_creators(&self.folded);
            if !creators.is_empty() {
                self.folded.roster.creators = creators;
            }
        }
        let f = &self.folded;
        self.timeouts.prune(|a| f.moderates_members(a));
        self.regroup();
        self.channels = self.m.channels(Some(&self.folded));
        for channel in &mut self.channels {
            // The database holds no NUL: a room made for a name with one couldn't be recorded.
            channel.name.retain(|c| !c.is_control());
        }
        self.routes.clear();
        for ch in &self.channels {
            for pk in chat_addresses(ch) {
                self.routes.insert(pk.to_hex(), ch.id_hex.clone());
            }
        }
        if let Some(meta) = &self.folded.metadata
            && !meta.relays.is_empty()
        {
            self.m.relays = meta.relays.clone();
        }
    }

    /// (Re)subscribe every plane; only planes whose address set changed are re-sent.
    pub fn subscribe(&mut self) {
        let relays = self.relays();
        let mut auth: Vec<Keys> = Vec::new();
        let mut want: Vec<(PlaneSub, Vec<String>, Vec<Filter>)> = Vec::new();
        let wrap = Kind::Custom(kinds::WRAP);
        let authors = |pks: &[String]| -> Vec<PublicKey> { pks.iter().filter_map(|p| PublicKey::from_hex(p).ok()).collect() };

        let control: Vec<String> = self.m.control_streams().iter().map(|s| s.pk_hex()).collect();
        auth.extend(self.m.control_streams().into_iter().filter_map(|s| s.sk.map(Keys::new)));
        want.push((PlaneSub::Control, control.clone(), vec![Filter::new().kind(wrap).authors(authors(&control))]));

        let guestbook: Vec<String> = self.m.guestbook_streams().iter().map(|s| s.pk_hex()).collect();
        auth.extend(self.m.guestbook_streams().into_iter().filter_map(|s| s.sk.map(Keys::new)));
        want.push((PlaneSub::Guestbook, guestbook.clone(), vec![Filter::new().kind(wrap).authors(authors(&guestbook))]));

        let rekey: Vec<concord::derive::GroupKey> = self.rekey_addresses().into_iter().map(|(g, _)| g).collect();
        let rekey_pks: Vec<String> = rekey.iter().map(|g| g.pk_hex()).collect();
        auth.extend(rekey.iter().map(|g| g.keys.clone()));
        want.push((PlaneSub::Rekey, rekey_pks.clone(), vec![Filter::new().kind(wrap).authors(authors(&rekey_pks))]));

        let dissolved = concord::derive::dissolved_group_key(&self.id_bytes);
        auth.push(dissolved.keys.clone());
        want.push((PlaneSub::Dissolved, vec![dissolved.pk_hex()], vec![Filter::new().kind(wrap).author(dissolved.pubkey())]));

        let chat: Vec<String> = self.routes.keys().cloned().collect();
        // A writer address signs with a key only its writers hold, so only the
        // read streams are AUTHed as; relays serve a wrap to its read address.
        auth.extend(self.channels.iter().flat_map(|c| c.streams.iter().map(|s| s.key.keys.clone())));
        let since = self.chat_since();
        let mut chat_filter = Filter::new().kind(wrap).authors(authors(&chat));
        if let Some(since) = since {
            chat_filter = chat_filter.since(Timestamp::from(since));
        } else {
            // A fresh community starts live; backfill is explicit.
            chat_filter = chat_filter.since(Timestamp::from(now_ms() / 1000 - 60));
        }
        want.push((PlaneSub::Chat, chat.clone(), vec![chat_filter]));

        let access: Vec<String> = self.access.planes.keys().cloned().collect();
        auth.extend(super::posting::access_planes(self).into_values().filter_map(|(_, k)| k.sk.map(Keys::new)));
        want.push((PlaneSub::Access, access.clone(), vec![Filter::new().kind(wrap).authors(authors(&access))]));

        let current: Vec<String> =
            self.channels.iter().flat_map(|c| std::iter::once(c.current().key.pubkey()).chain(c.writers.iter().map(|w| w.pk))).map(|pk| pk.to_hex()).collect();
        let live = Filter::new().kind(Kind::Custom(kinds::WRAP_EPHEMERAL)).authors(authors(&current)).since(Timestamp::now());
        want.push((PlaneSub::Live, current.clone(), vec![live]));

        self.b.pool.register_auth_keys(&relays, auth);
        // Left out by a rotation, it reads no chat until taken back in.
        if self.m.excluded_at.is_some() {
            want.retain(|(plane, _, _)| !matches!(plane, PlaneSub::Chat | PlaneSub::Live));
        }
        for (plane, mut pks, filters) in want {
            if pks.is_empty() {
                if self.subscribed.remove(&plane).is_some() {
                    self.b.pool.unsubscribe(&sub_id(&self.id, plane));
                }
                continue;
            }
            pks.sort();
            pks.push(relays.join(","));
            if self.subscribed.get(&plane) == Some(&pks) {
                continue;
            }
            self.subscribed.insert(plane, pks);
            self.b.pool.subscribe(&sub_id(&self.id, plane), &relays, filters);
        }
    }

    /// Catch up on chat after downtime: every chat address read whole from the
    /// cursor, oldest first. The live subscription's backlog is a relay's
    /// newest few hundred, so a busy community's posts from a long outage
    /// were skipped without a word.
    async fn catch_up(&mut self) {
        let Some(since) = self.chat_since() else { return };
        let authors: Vec<PublicKey> = self.routes.keys().filter_map(|pk| PublicKey::from_hex(pk).ok()).collect();
        if authors.is_empty() || self.status != Status::Active || self.m.excluded_at.is_some() {
            return;
        }
        let filter = Filter::new().kind(Kind::Custom(kinds::WRAP)).authors(authors).since(Timestamp::from(since));
        let relay_pool::Read { mut events, whole } = super::query_all(&self.b.pool, &self.relays(), filter).await;
        if !whole {
            tracing::warn!(community = %self.id, "no relay could be read to its end; catching up again later");
            self.cut_short.note().chat = true;
        }
        super::to_matrix::oldest_first(self, &mut events);
        tracing::info!(community = %self.id, count = events.len(), "catching up on chat");
        let deleted = super::to_matrix::deletions(self, &events);
        for event in events {
            let created = event.created_at.as_secs();
            if let Err(e) = super::to_matrix::handle_backfill(self, event, &deleted).await {
                tracing::debug!(community = %self.id, error = %format!("{e:#}"), "a caught-up post failed");
            }
            if whole && let Some(moved) = advanced(self.chat_cursor, created, now_ms() / 1000) {
                self.chat_cursor = Some(moved);
            }
        }
    }

    fn chat_since(&self) -> Option<u64> {
        self.chat_cursor.map(|c| c.saturating_sub(60))
    }

    // ── Publishing ──────────────────────────────────────────────────────────

    /// Seal `rumor` as `author`, wrap it at `stream`, and publish to the community's
    /// relays. Succeeds once any relay accepts it, and waits a while for one that does.
    pub async fn publish(&self, rumor: &Rumor, plane: Plane, stream: &StreamKey, author: &Keys, mut opts: WrapOptions) -> Result<Event> {
        // A chat wrap's `p` is its author's wrap-owner key, so the author (any
        // instance of this bridge) can find and delete it later (CORD-01 §Deletions).
        let mut owned = false;
        if plane == Plane::Chat
            && !opts.ephemeral
            && opts.p.is_none()
            && let Some(id) = concord::hex32(&rumor.id)
        {
            opts.p = Some(concord::derive::wrap_owner_key(author.secret_key(), &stream.pk.to_bytes(), &id).public_key());
            owned = true;
        }
        let patience = if opts.ephemeral { SIGNAL_PATIENCE } else { PUBLISH_PATIENCE };
        let wrap = seal_and_wrap(rumor, plane, stream, author, opts).map_err(|e| match e {
            StreamError::Decrypt(Nip44Error::Oversize) => Unsent::TooLong.into(),
            e => anyhow::Error::from(e),
        })?;
        // Relays drop an event past 64 KB (CORD-02 Appendix B): refuse here,
        // where the caller can still say so.
        anyhow::ensure!(wrap.as_json().len() <= concord::stream::MAX_EVENT_BYTES, Unsent::TooLong);
        self.offer(&wrap, patience).await?;
        if owned && let Some(channel) = rumor.tag_value("channel") {
            // Kept so a deleted Channel's can come off the relays (CORD-03 §2).
            let uploads: Vec<String> = rumor.tags_named("imeta").filter_map(concord::media::Imeta::parse).map(|m| m.url).collect();
            let recorded = self.b.db.record_own_wrap(&self.id, channel, &wrap.id.to_hex(), &stream.pk.to_hex(), &author.public_key().to_hex(), &rumor.id, &uploads).await;
            if let Err(e) = recorded {
                tracing::warn!(community = %self.id, error = %e, "could not record a wrap the bridge sent");
            }
        }
        Ok(wrap)
    }

    /// Send `wrap` to the community's relays until one has it, for as long as there is
    /// `patience`: they may be away, or too busy for now. Everything after it waits for
    /// that, so once they took one in none of that time, the next are offered only once,
    /// until they take one again.
    async fn offer(&self, wrap: &Event, patience: Duration) -> Result<()> {
        use std::sync::atomic::Ordering;
        let once = self.refusing.load(Ordering::Relaxed);
        let is_post = patience == PUBLISH_PATIENCE;
        let patience = if once { patience.min(ONCE_PATIENCE) } else { patience };
        let started = Instant::now();
        let mut pause = Duration::from_secs(1);
        loop {
            // One that says nothing keeps the others from being offered it again no longer
            // than that.
            let left = patience.saturating_sub(started.elapsed()).min(ONCE_PATIENCE);
            let refused = match self.b.pool.publish_any(&self.relays(), wrap, left).await {
                Ok(_) => {
                    if is_post {
                        self.refusing.store(false, Ordering::Relaxed);
                    }
                    return Ok(());
                }
                Err(refused) => refused,
            };
            let is_final = refused.iter().all(|(_, why)| is_final(why));
            if is_final || once || started.elapsed() + pause >= patience {
                if is_post && !is_final {
                    self.refusing.store(true, Ordering::Relaxed);
                }
                anyhow::bail!("no relay accepted the event: {refused:?}");
            }
            tokio::time::sleep(pause).await;
            pause *= 2;
        }
    }

    /// Post a message into a channel as the bridge bot.
    pub async fn post_as_bot(&mut self, channel_id: &str, text: &str, quote: Option<&Rumor>) -> Result<()> {
        let channel = self.channel(channel_id).cloned().context("channel not readable")?;
        let bot = self.b.bot.clone();
        // A restricted Channel takes the bot's posts at its writer address, as
        // any member's; without a key it still posts where a manager's stand.
        let (stream, writer_tags) = self.send_target(&channel, &bot, kinds::MESSAGE);
        let binding = concord::chat::Binding { channel_id_hex: channel_id, epoch: channel.current().epoch };
        let target = quote.map(|q| concord::chat::Target { id: &q.id, kind: q.kind, author: &q.pubkey, tags: &q.tags });
        let rumor = concord::chat::message(
            &binding,
            &self.b.bot_hex(),
            text.to_owned(),
            None,
            target.as_ref(),
            [vec!["bot".into(), self.b.bot_hex()]].into_iter().chain(writer_tags).collect(),
            now_ms(),
            self.timer_secs(),
        );
        let opts = WrapOptions { expiration: rumor.tag_value("expiration").and_then(|e| e.parse().ok()), ..Default::default() };
        self.publish(&rumor, Plane::Chat, &stream, &bot, opts).await?;
        Ok(())
    }

    /// The bot's Guestbook Join at the current epoch, stored so the first
    /// whole read already counts it.
    pub async fn publish_bot_join(&self, invite: Option<(&str, &str)>) -> Result<()> {
        let rumor = concord::guestbook::join(&self.b.bot_hex(), now_ms(), invite);
        let wrap = self.publish(&rumor, Plane::Guestbook, &self.m.current_guestbook_stream(), &self.b.bot, WrapOptions::default()).await?;
        self.b.db.store_wrap(&self.id, "guestbook", &wrap).await?;
        Ok(())
    }

    /// Take a Guestbook wrap this bridge just published, as if it had arrived.
    pub async fn on_own_guestbook(&mut self, wrap: &Event) {
        let _ = self.b.db.store_wrap(&self.id, "guestbook", wrap).await;
        self.take_guestbook(wrap);
        self.regroup();
    }

    pub async fn save(&self) {
        if let Err(e) = self.b.db.save_membership(&self.m).await {
            tracing::error!(community = %self.id, error = %e, "failed to persist community keys");
        }
    }

    // ── Planes ──────────────────────────────────────────────────────────────

    pub(super) async fn on_control(&mut self, event: Event) -> Result<()> {
        if !self.b.db.store_wrap(&self.id, "control", &event).await? {
            return Ok(());
        }
        let Some(opened) = self.open_control(&event) else { return Ok(()) };
        if self.add_edition(opened) {
            self.on_control_changed().await;
        }
        Ok(())
    }

    async fn on_control_changed(&mut self) {
        let before = self.stood();
        self.refold();
        self.take_staff_key().await;
        self.refresh_access(false).await;
        self.vet_relays().await;
        self.subscribe();
        self.act_on_fold(before).await;
    }

    fn stood(&self) -> Stood {
        Stood { banned: self.folded.banned.clone(), writers: self.folded.writers.clone(), shown: self.shown() }
    }

    /// Do what the fold calls for that it didn't `before`.
    async fn act_on_fold(&mut self, before: Stood) {
        self.rename_ghosts(&before.shown).await;
        let me = self.b.bot_hex();
        if !before.banned.contains(&me) && self.folded.banned.contains(&me) {
            self.revoke("The bridge was banned from this community on Armada.").await;
            return;
        }
        let newly: Vec<String> = self.folded.banned.difference(&before.banned).cloned().collect();
        self.drop_banned(newly).await;
        self.scrub_deleted();
        // A ledger that gained an entry (a stop, a new writer) may stand behind
        // less than it did: what's mirrored there is judged again.
        let moved: Vec<String> = self.folded.writers.iter().filter(|(ch, l)| before.writers.get(*ch) != Some(l)).map(|(ch, _)| ch.clone()).collect();
        for ch in moved {
            if let Err(e) = Box::pin(super::to_matrix::take_back(self, &ch, None)).await {
                tracing::warn!(community = %self.id, channel = %ch, error = %format!("{e:#}"), "couldn't take back what a ledger no longer stands behind");
            }
        }
        if self.status == Status::Active
            && let Err(e) = super::portals::reconcile(self).await
        {
            tracing::warn!(community = %self.id, error = %e, "failed to reconcile portals");
        }
        // A Grant this change brought may stand behind a key that outran it.
        Box::pin(self.retry_held_vends()).await;
        Box::pin(super::to_matrix::retry_waiting(self)).await;
    }

    /// Deleted Channels: let go of what's waiting in them, and take the
    /// bridge's own wraps there off the relays, with the files uploaded for
    /// them that nothing else names (CORD-03 §2), paced in a task of its own so
    /// a large Channel neither floods the relays nor holds up the community. A
    /// Channel newly deleted starts it, and a drain that stopped short is
    /// tried again. The Channel's keys stay: a Roster change can undo a deletion.
    fn scrub_deleted(&mut self) {
        use std::sync::atomic::Ordering;
        let deleted: HashSet<String> = self.folded.channels.values().filter(|c| c.deleted).map(|c| c.channel_id_hex.clone()).collect();
        for ch in deleted.difference(&self.deleted) {
            self.waiting.forget_channel(ch);
            self.scrub.owed.store(true, Ordering::Release);
        }
        self.deleted = deleted;
        if self.deleted.is_empty() || !self.scrub.owed.load(Ordering::Acquire) || self.scrub.running.swap(true, Ordering::AcqRel) {
            return;
        }
        self.scrub.owed.store(false, Ordering::Release);
        let channels: Vec<String> = self.deleted.iter().cloned().collect();
        let planes = self.plane_keys(&channels);
        tokio::spawn(drain_scrubs(self.b.clone(), self.id.clone(), self.relays(), channels, planes, self.scrub.clone()));
    }

    /// The plane secrets held for `channels`, by address: each held root's
    /// plane, and each key held of a private one.
    fn plane_keys(&self, channels: &[String]) -> HashMap<String, Keys> {
        let mut out = HashMap::new();
        for ch in channels {
            let Some(id) = concord::hex32(ch) else { continue };
            let roots = self.m.held_roots.iter().map(|r| (r.key.as_str(), r.epoch));
            let held = self.m.private_channels.iter().filter(|c| c.id == *ch).flat_map(|h| std::iter::once((h.key.as_str(), h.epoch)).chain(h.priors.iter().map(|p| (p.key.as_str(), p.epoch))));
            for (key, epoch) in roots.chain(held) {
                if let Some(key) = concord::hex32(key) {
                    let g = concord::derive::channel_group_key(&key, &id, epoch);
                    out.insert(g.pk_hex(), g.keys);
                }
            }
        }
        out
    }

    /// Take banned members off Matrix, since every honest Armada reader drops all that a
    /// banned npub published (CORD-04 §4): what they posted is redacted, by their ghosts
    /// while they still may, and then those leave the rooms. A Matrix user's own puppet
    /// stays: its sends are refused instead.
    async fn drop_banned(&mut self, mut banned: Vec<String>) {
        let puppets: HashSet<String> = self.b.db.puppets_among(&banned).await.unwrap_or_default();
        banned.retain(|hex| *hex != self.b.bot_hex() && !puppets.contains(hex));
        if banned.is_empty() {
            return;
        }
        let gone = async {
            self.b.db.let_go_of(&self.id, &banned, "Banned on Armada").await?;
            super::to_matrix::redact_due(&self.b, Some(&self.id)).await
        };
        if let Err(e) = gone.await {
            tracing::warn!(community = %self.id, error = %format!("{e:#}"), "couldn't take banned members' messages off Matrix yet");
        }
        self.leaving.extend(banned);
        self.see_off().await;
    }

    /// Have the ghosts of banned members leave, once they have taken back what they said.
    async fn see_off(&mut self) {
        for hex in std::mem::take(&mut self.leaving) {
            let Some(pk) = PublicKey::from_hex(&hex).ok().filter(|_| self.folded.banned.contains(&hex)) else { continue };
            if !super::ghosts::remove_from_portals(self, &pk, "Banned on Armada").await {
                self.leaving.insert(hex);
            }
        }
    }

    async fn on_guestbook(&mut self, event: Event) -> Result<()> {
        if !self.b.db.store_wrap(&self.id, "guestbook", &event).await? {
            return Ok(());
        }
        let Some(opened) = self.take_guestbook(&event) else { return Ok(()) };
        if opened.rumor.kind == kinds::TIMEOUT {
            return Ok(());
        }
        let shown_before = self.shown();
        self.regroup();
        self.rename_ghosts(&shown_before).await;
        // A departure ends a writer's standing from when it happened (CORD-03 §1). Before
        // their ghost leaves the rooms: where the bot may not redact, only it can.
        let departed = match opened.rumor.kind {
            kinds::KICK => opened.rumor.tag_value("p").map(str::to_lowercase),
            kinds::JOIN_LEAVE if opened.rumor.content == "leave" => Some(opened.author().to_owned()),
            _ => None,
        };
        if let Some(who) = departed {
            let restricted: Vec<String> = self.folded.writers.keys().cloned().collect();
            for ch in restricted {
                let _ = Box::pin(super::to_matrix::take_back(self, &ch, Some(&who))).await;
            }
        }
        self.on_departures().await;
        Box::pin(super::to_matrix::retry_waiting(self)).await;
        Ok(())
    }

    /// Act on the Guestbook as coalesced: a Kick of the bot after it joined
    /// revokes the bridge, and a kicked Armada member's ghost leaves the rooms.
    /// Coalesced, so a Kick replayed from before a re-invite counts for nothing.
    async fn on_departures(&mut self) {
        if self.status != Status::Revoked && self.kicked_since(&self.b.bot_hex(), self.m.joined_at_ms) {
            self.revoke("The bridge was kicked from this community on Armada.").await;
            return;
        }
        let kicked: Vec<String> = self.members.values().filter(|m| m.state == MemberState::Kick).map(|m| m.pubkey.clone()).collect();
        for hex in kicked {
            if self.b.db.puppet_mxid(&hex).await.ok().flatten().is_some() {
                continue;
            }
            if let Ok(pk) = PublicKey::from_hex(&hex) {
                super::ghosts::remove_from_portals(self, &pk, "Kicked on Armada").await;
            }
        }
    }

    /// Every rekey address worth reading now: the next Refounding's, the held
    /// epoch's own (for a lower sibling, CORD-06 §3), and each held private
    /// Channel's next ones, with the Channel and epoch each was derived for.
    fn rekey_addresses(&self) -> Vec<(concord::derive::GroupKey, Option<(String, u64)>)> {
        let mut out = vec![(self.m.next_base_rekey_address(), None)];
        out.extend(self.m.current_base_rekey_address().map(|g| (g, None)));
        out.extend(self.m.channel_rekey_addresses_with(&self.folded, &self.b.bot_hex()).into_iter().map(|(g, ch, epoch)| (g, Some((ch, epoch)))));
        out
    }

    /// Read every rekey address whole into the store: a Refounding that landed
    /// while the bridge was down is found at start, not when a relay's backlog
    /// happens to carry it.
    async fn fetch_rotations(&mut self) {
        let relays = self.relays();
        let addresses = self.rekey_addresses();
        self.b.pool.register_auth_keys(&relays, addresses.iter().map(|(g, _)| g.keys.clone()).collect());
        self.read_plane_whole(&relays, "rekey", addresses.iter().map(|(g, _)| g.pubkey()).collect()).await;
    }

    /// Re-read the rekey addresses we hold wraps for and adopt any rotation.
    /// After the root moves, the new epoch's planes are read whole again and
    /// its next rotation address fetched, so a run of Refoundings is followed
    /// to its end.
    async fn try_rekeys(&mut self) {
        let left_out = self.m.excluded_at;
        for _ in 0..16 {
            let Ok(wraps) = self.b.db.wraps(&self.id, "rekey").await else { return };
            let next = self.m.next_base_rekey_address();
            let current = self.m.current_base_rekey_address();
            let channel_addrs = self.m.channel_rekey_addresses_with(&self.folded, &self.b.bot_hex());
            let mut base_parsed = vec![];
            let mut sibling_parsed = vec![];
            let mut channel_parsed = vec![];
            for w in &wraps {
                let open = |g: &concord::derive::GroupKey| open_plane_wrap(w, &g.into(), Plane::Rekey).ok().and_then(|o| concord::rekey::parse_rekey(&o).ok());
                if w.pubkey == next.pubkey() {
                    base_parsed.extend(open(&next));
                } else if let Some(cur) = current.as_ref().filter(|c| c.pubkey() == w.pubkey) {
                    sibling_parsed.extend(open(cur));
                } else if let Some((g, ch, epoch)) = channel_addrs.iter().find(|(g, _, _)| g.pubkey() == w.pubkey).cloned() {
                    // A rotation is for the epoch and Channel its address was derived for (CORD-06 §2).
                    channel_parsed.extend(open(&g).filter(|p| p.new_epoch == epoch && p.scope_hex == ch));
                }
            }
            let mut root_moved = false;
            let mut changed = false;
            if !self.dissolved && !sibling_parsed.is_empty() && self.m.heal_base_sibling(&concord::rekey::group_rotations(sibling_parsed), &self.folded, &self.b.bot) {
                tracing::info!(community = %self.id, epoch = self.m.root_epoch, "converged on a lower sibling root");
                root_moved = true;
            }
            if !base_parsed.is_empty() && !self.dissolved {
                let rotations = concord::rekey::group_rotations(base_parsed);
                let was = self.m.excluded_at;
                match self.m.apply_base_rotations(&rotations, &self.folded, &self.b.bot) {
                    RekeyOutcome::AdoptedRoot(epoch) => {
                        tracing::info!(community = %self.id, epoch, "adopted a Refounding");
                        root_moved = true;
                    }
                    // Kept, and the root it holds retired, but no move: the
                    // loop goes on to the Channel rotations riding it.
                    RekeyOutcome::Excluded(epoch) => changed |= was != Some(epoch),
                    RekeyOutcome::Nothing => {}
                }
            }
            if !channel_parsed.is_empty() {
                let rotations = concord::rekey::group_rotations(channel_parsed);
                for (channel, outcome) in self.m.apply_channel_rotations(&rotations, &self.folded, &self.b.bot) {
                    tracing::info!(community = %self.id, %channel, ?outcome, "private channel rotated");
                    changed = true;
                }
            }
            if !(changed || root_moved) {
                break;
            }
            self.save().await;
            self.refold();
            self.vet_relays().await;
            if root_moved {
                self.reread_whole().await;
                self.fetch_rotations().await;
                self.restore_bot_join().await;
            } else {
                self.refresh_access(false).await;
            }
        }
        match (left_out, self.m.excluded_at) {
            (None, Some(epoch)) => self.on_excluded(epoch).await,
            (Some(_), None) => self.resume().await,
            _ => {}
        }
        self.vet_relays().await;
        self.subscribe();
    }

    /// Read the Control Plane, the Guestbook and the access planes whole at
    /// the root held, and fold them: a new epoch's compaction snapshot and its
    /// deliveries are often past what a relay's live backlog holds.
    async fn reread_whole(&mut self) {
        self.read_control_whole().await;
        if let Ok(wraps) = self.b.db.wraps(&self.id, "control").await {
            for wrap in wraps {
                if let Some(opened) = self.open_control(&wrap) {
                    self.add_edition(opened);
                }
            }
        }
        if let Ok(wraps) = self.b.db.wraps(&self.id, "guestbook").await {
            for wrap in wraps {
                self.take_guestbook(&wrap);
            }
        }
        self.refold();
        self.vet_relays().await;
        self.take_staff_key().await;
        self.read_access_whole().await;
        self.refresh_access(true).await;
    }

    async fn on_rekey(&mut self, event: Event) -> Result<()> {
        if self.b.db.store_wrap(&self.id, "rekey", &event).await? {
            let before = self.stood();
            self.try_rekeys().await;
            self.act_on_fold(before).await;
        }
        Ok(())
    }

    async fn check_dissolved(&mut self) {
        let Ok(wraps) = self.b.db.wraps(&self.id, "dissolved").await else { return };
        let key: StreamKey = concord::derive::dissolved_group_key(&self.id_bytes).into();
        let dead = wraps.iter().any(|w| {
            open_plane_wrap(w, &key, Plane::Control).is_ok_and(|o| concord::control::is_dissolved_opened(&o, &self.m.owner, &self.id_bytes))
        });
        if dead && !self.dissolved {
            self.dissolved = true;
            self.revoke("This community was dissolved by its owner on Armada.").await;
        }
    }

    async fn on_dissolved(&mut self, event: Event) -> Result<()> {
        if self.b.db.store_wrap(&self.id, "dissolved", &event).await? {
            self.check_dissolved().await;
        }
        Ok(())
    }

    /// A member's Nickname picture in the media repository, or None. A copy that
    /// fails is noted and tried again from the Tick ([`Self::retry_pictures`]),
    /// not fetched again for each room meanwhile.
    pub async fn member_picture(&self, pk: &str, picture: &Picture) -> Option<String> {
        if let Some(mxc) = super::media::picture_cached(&self.b, picture) {
            return Some(mxc);
        }
        if self.unshown().get(pk).is_some_and(|u| u.ox == picture.ox) {
            return None;
        }
        match super::media::picture_mxc(&self.b, picture).await {
            Ok(mxc) => Some(mxc),
            Err(e) => {
                tracing::debug!(community = %self.id, member = %pk, error = %format!("{e:#}"), "couldn't show a member's community picture");
                self.note_unshown(pk, &picture.ox);
                None
            }
        }
    }

    fn unshown(&self) -> std::sync::MutexGuard<'_, HashMap<String, Unshown>> {
        self.pictures_unshown.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn note_unshown(&self, pk: &str, ox: &str) {
        let mut unshown = self.unshown();
        let tries = unshown.get(pk).filter(|u| u.ox == ox).map_or(1, |u| u.tries + 1);
        unshown.insert(pk.to_owned(), Unshown { ox: ox.to_owned(), tries, next: Instant::now() + picture_retry_after(tries), copying: false });
    }

    /// Copy again, in the background, the pictures that failed and are due, a few
    /// each Tick; one another community has copied since is shown at once.
    async fn retry_pictures(&mut self) {
        let mut ready = Vec::new();
        let mut copy = Vec::new();
        {
            let pictures = &self.pictures;
            let b = &self.b;
            let mut unshown = self.pictures_unshown.lock().unwrap_or_else(|e| e.into_inner());
            // A member whose picture changed or went is shown afresh by `rename_ghosts`.
            unshown.retain(|pk, u| pictures.get(pk).is_some_and(|p| p.ox == u.ox));
            let now = Instant::now();
            for (pk, u) in unshown.iter_mut().filter(|(_, u)| !u.copying) {
                let picture = &pictures[pk];
                if super::media::picture_cached(b, picture).is_some() {
                    ready.push(pk.clone());
                } else if u.next <= now && copy.len() < PICTURE_RETRIES_PER_TICK {
                    u.copying = true;
                    copy.push((pk.clone(), picture.clone()));
                }
            }
        }
        for pk in ready {
            self.show_picture_everywhere(&pk).await;
        }
        for (pk, picture) in copy {
            let (b, id) = (self.b.clone(), self.id.clone());
            tokio::spawn(async move {
                let ok = super::media::picture_mxc(&b, &picture).await.is_ok();
                if let Some(handle) = b.handle(&id).await {
                    let _ = handle.tx.send(Msg::PictureCopied { pk, ox: picture.ox, ok });
                }
            });
        }
    }

    /// Show a member's picture, now copied, in every room their ghost is in.
    async fn show_picture_everywhere(&mut self, pk: &str) {
        self.unshown().remove(pk);
        let Ok(key) = PublicKey::from_hex(pk) else { return };
        let mxid = self.b.ghost_mxid(&key);
        let rooms: Vec<String> = self.portals.values().map(|p| p.room_id.clone()).collect();
        for room in rooms {
            if self.b.db.is_room_member(&room, &mxid).await.unwrap_or(false) {
                super::ghosts::show_nickname(self, &key, &room).await;
            }
        }
    }

    async fn on_direct_invite(&mut self, invite: DirectInvite, wrap: String, was_held: bool) {
        let held = self.take_direct_invite(invite, &wrap).await;
        // Held before a restart, and now taken or refused: nothing of it waits any more.
        if was_held && !held {
            self.settle_wrap(&wrap).await;
        }
    }

    /// Take what a Direct Invite hands the bridge; whether any of its keys are held.
    async fn take_direct_invite(&mut self, invite: DirectInvite, wrap: &str) -> bool {
        // A revoke settled every hold; one taken after it would be held while the
        // community reads as revoked, and a re-delivery then as an invitation back.
        if self.status == Status::Revoked {
            return false;
        }
        if self.m.excluded_at.is_some_and(|x| invite.bundle.root_epoch >= x) {
            self.rejoin(&invite).await;
            return false;
        }
        // Who sealed it, and whether the fold stands behind each key, before
        // what it says: our npub is public and the community's id rides in every
        // invite, so anyone can seal us a bundle naming a real channel at a
        // higher epoch, which would move everything we mirror into a stream
        // only they read.
        let sorted = sort_vends(&self.folded, &self.b.bot_hex(), &self.m, &invite.inviter, &invite.bundle.channels, true);
        self.log_refused(&invite.inviter, &sorted.refused);
        let wait = holdable(&self.m, &self.folded, &invite.bundle, &invite.inviter, sorted.wait.clone());
        for ch in sorted.wait.iter().filter(|ch| !wait.iter().any(|w| w.id == ch.id)) {
            tracing::warn!(community = %self.id, sender = %invite.inviter, channel = %ch.id, "ignoring a vended channel key the fold doesn't stand behind: not a member's current bundle, from a banned sender, or no newer than the key held");
        }
        let held = !wait.is_empty() && self.hold_vend(&invite, wait, wrap.to_owned()).await;
        self.adopt_vended(&invite, sorted.adopt).await;
        held
    }

    /// Hold `channels` of `invite` for the Grant behind them; whether a hold was taken.
    async fn hold_vend(&mut self, invite: &DirectInvite, channels: Vec<BundleChannel>, wrap: String) -> bool {
        let until = hold_until(invite, now_ms() / 1000);
        if until <= now_ms() / 1000 {
            tracing::debug!(community = %self.id, sender = %invite.inviter, "not holding a vended channel key: its invite was sent over a day ago");
            return false;
        }
        let channels: Vec<BundleChannel> = channels
            .into_iter()
            .filter(|ch| !self.held_vends.iter().any(|h| h.invite.inviter == invite.inviter && h.invite.bundle.channels.iter().any(|c| c.id.eq_ignore_ascii_case(&ch.id) && c.epoch == ch.epoch)))
            .collect();
        if channels.is_empty() {
            return false;
        }
        // Over the keys this hold takes, not those the inviter has held already.
        let authorized = channels.iter().all(|ch| sender_may_vend(&self.folded, &invite.inviter, &ch.id));
        let theirs: Vec<usize> = self.held_vends.iter().enumerate().filter(|(_, h)| h.invite.inviter == invite.inviter).map(|(i, _)| i).collect();
        if theirs.len() >= HELD_PER_INVITER {
            let gone = self.held_vends.remove(theirs[0]);
            let ids: Vec<&str> = gone.invite.bundle.channels.iter().map(|c| c.id.as_str()).collect();
            tracing::warn!(community = %self.id, sender = %gone.invite.inviter, channels = ?ids, "let go of a held channel key for a newer one from the same inviter");
            self.settle_wrap(&gone.wrap).await;
        }
        if self.held_vends.len() >= HELD_MAX {
            let Some(i) = hold_to_evict(&self.held_vends, authorized) else {
                tracing::warn!(community = %self.id, sender = %invite.inviter, "not holding a vended channel key: too many are held, from senders who may vend them");
                return false;
            };
            let gone = self.held_vends.remove(i);
            tracing::warn!(community = %self.id, sender = %gone.invite.inviter, "let go of a held channel key: too many are held");
            self.settle_wrap(&gone.wrap).await;
        }
        let ids: Vec<&str> = channels.iter().map(|c| c.id.as_str()).collect();
        tracing::info!(community = %self.id, sender = %invite.inviter, channels = ?ids, "holding a vended channel key for the Grant behind it");
        if let Err(e) = self.b.db.hold_direct_invite(&wrap, until).await {
            tracing::warn!(community = %self.id, error = %e, "could not note a held invite; a restart won't hold it again");
        }
        self.held_vends.push(HeldVend { invite: slim_invite(invite, channels), wrap, until, authorized });
        if !self.resweep_pending
            && self.last_resweep.is_none_or(|at| at.elapsed() >= RESWEEP_EVERY)
            && let Some(handle) = self.b.handle(&self.id).await
        {
            self.resweep_pending = true;
            tokio::spawn(async move {
                tokio::time::sleep(VEND_RESWEEP).await;
                let _ = handle.tx.send(Msg::ResweepControl);
            });
        }
        true
    }

    /// Judge again the keys held for a Grant in flight, now the fold or the
    /// clock has moved: adopt what the fold stands behind, and past the hold, or
    /// once the community is revoked, let the rest go.
    async fn retry_held_vends(&mut self) {
        if self.held_vends.is_empty() {
            return;
        }
        let me = self.b.bot_hex();
        let mut settled = Vec::new();
        for held in std::mem::take(&mut self.held_vends) {
            // Past the hold a key the fold has come to stand behind is still taken.
            let adoptable = self.status != Status::Revoked && !held.invite.is_expired(now_ms());
            let live = adoptable && now_ms() / 1000 < held.until;
            let sorted = sort_vends(&self.folded, &me, &self.m, &held.invite.inviter, &held.invite.bundle.channels, live);
            self.log_refused(&held.invite.inviter, &sorted.refused);
            // As when it was held: still a member's current bundle, from no one banned since.
            let wait = holdable(&self.m, &self.folded, &held.invite.bundle, &held.invite.inviter, sorted.wait);
            if wait.is_empty() {
                settled.push(held.wrap.clone());
            } else {
                let authorized = wait.iter().all(|ch| sender_may_vend(&self.folded, &held.invite.inviter, &ch.id));
                self.held_vends.push(HeldVend { invite: slim_invite(&held.invite, wait), wrap: held.wrap.clone(), until: held.until, authorized });
            }
            if adoptable {
                self.adopt_vended(&held.invite, sorted.adopt).await;
            }
        }
        for wrap in settled {
            self.settle_wrap(&wrap).await;
        }
    }

    /// Settle a held wrap in the store once no hold of it waits, so a restart's
    /// replay of the inbox leaves it be.
    async fn settle_wrap(&self, wrap: &str) {
        if self.held_vends.iter().any(|h| h.wrap == wrap) {
            return;
        }
        if let Err(e) = self.b.db.settle_direct_invite(wrap).await {
            tracing::warn!(community = %self.id, error = %e, "could not settle a held invite");
        }
    }

    /// Read the Control Plane again, for an edition the live subscription missed:
    /// from shortly before the oldest invite held was sent (stream wraps carry
    /// their send time; only the inbox's are backdated).
    async fn reread_control(&mut self) {
        let relays = self.relays();
        let Some(sent) = self.held_vends.iter().map(|h| h.invite.created_at).min() else { return };
        let since = Timestamp::from_secs(sent.min(now_ms() / 1000).saturating_sub(RESWEEP_MARGIN.as_secs()));
        let filter = Filter::new().kind(Kind::Custom(kinds::WRAP)).authors(self.m.control_streams().iter().map(|s| s.pk).collect::<Vec<_>>()).since(since);
        for event in super::query_all(&self.b.pool, &relays, filter).await.events {
            if let Err(e) = self.on_control(event).await {
                tracing::debug!(community = %self.id, error = %format!("{e:#}"), "a control edition read again didn't take");
            }
        }
    }

    fn log_refused(&self, inviter: &str, refused: &[(String, VendVerdict)]) {
        for (channel, verdict) in refused {
            tracing::warn!(community = %self.id, sender = %inviter, %channel, ?verdict, "ignoring a vended channel key");
        }
    }

    /// Take `channels`, judged from `invite`, into the membership.
    async fn adopt_vended(&mut self, invite: &DirectInvite, channels: Vec<BundleChannel>) {
        if channels.is_empty() {
            return;
        }
        let mut bundle = invite.bundle.clone();
        bundle.channels = channels;
        let adopted = self.m.adopt_catch_up(&bundle);
        if adopted.is_empty() {
            tracing::debug!(community = %self.id, sender = %invite.inviter, "a vended key the fold stands behind seats nothing: its bundle's base has moved, or the key is held already");
            return;
        }
        tracing::info!(community = %self.id, channels = ?adopted, "adopted private channel keys from a Direct Invite");
        self.save().await;
        self.refold();
        self.vet_relays().await;
        self.subscribe();
        if self.status == Status::Active {
            let _ = super::portals::reconcile(self).await;
        }
    }

    // ── Lifecycle ───────────────────────────────────────────────────────────

    /// Stop bridging: tell Matrix why and mark the community revoked. Portal rooms
    /// stay as an archive.
    pub async fn revoke(&mut self, why: &str) {
        if self.status == Status::Revoked {
            return;
        }
        // Their wraps settled first, so nothing held outlives the community.
        for held in std::mem::take(&mut self.held_vends) {
            self.settle_wrap(&held.wrap).await;
        }
        self.status = Status::Revoked;
        self.revoked_reason = Some(why.to_owned());
        if let Err(e) = self.b.db.revoke(&self.id, why).await {
            tracing::warn!(community = %self.id, error = %e, "could not record the revoke");
        }
        if self.linked {
            let channels: Vec<String> = self.portals.keys().cloned().collect();
            for channel in channels {
                if let Err(e) = super::portals::unlink(self, &channel, &format!("{why} Messages are no longer bridged.")).await {
                    tracing::warn!(community = %self.id, error = %e, "could not unlink a room");
                }
            }
        }
        for portal in self.portals.values() {
            self.b.notice(&portal.room_id, &format!("{why} Messages are no longer bridged.")).await;
        }
        if let Some(room) = &self.management_room {
            self.b.notice(room, &format!("**{}**: {why}", self.name())).await;
        }
        for plane in [PlaneSub::Chat, PlaneSub::Live, PlaneSub::Guestbook, PlaneSub::Rekey, PlaneSub::Access] {
            self.b.pool.unsubscribe(&sub_id(&self.id, plane));
        }
    }

    pub fn status_text(&self) -> String {
        let bridged: Vec<String> = self
            .channels
            .iter()
            .filter(|c| self.portals.get(&c.id_hex).is_some_and(|p| p.enabled))
            .map(|c| format!("#{}", c.name))
            .collect();
        let mut s = format!("**{}** ({}…) — {}", self.name(), &self.id[..12], self.status.as_str());
        if self.status == Status::Revoked {
            if let Some(why) = &self.revoked_reason {
                s.push_str(&format!(": {why}"));
            }
            return s;
        }
        if self.m.excluded_at.is_some() {
            s.push_str(&format!(", paused: a key rotation on Armada left the bridge out. {RESUMES}"));
            return s;
        }
        if self.linked {
            if bridged.is_empty() {
                s.push_str(&format!(", no channels linked yet. {}", super::commands::LINK_HOWTO));
            } else {
                s.push_str(&format!(", linked to Matrix: {}", bridged.join(", ")));
            }
            return s;
        }
        match self.status {
            Status::Pending => {
                if let Some(code) = &self.approval_code {
                    s.push_str(&format!(", waiting for an Armada admin to post `/bridge approve {code}`"));
                }
            }
            Status::Active => {
                s.push_str(&format!(", bridging {}", if bridged.is_empty() { "no channels".into() } else { bridged.join(", ") }));
                if let Some(by) = self.approved_by.as_deref().and_then(|pk| PublicKey::from_hex(pk).ok()) {
                    s.push_str(&format!(" (approved by nostr:{})", nostr::nips::nip19::ToBech32::to_bech32(&by).unwrap_or_default()));
                }
            }
            Status::Revoked => {}
        }
        s
    }

    /// A rotation left the bridge out (CORD-06 §2): what it holds reaches
    /// nobody now, so chat stops both ways, but it keeps following the
    /// Community, since a later rotation or a Direct Invite can take it back.
    async fn on_excluded(&mut self, epoch: u64) {
        tracing::warn!(community = %self.id, epoch, "a Refounding left the bridge out");
        for plane in [PlaneSub::Chat, PlaneSub::Live] {
            self.b.pool.unsubscribe(&sub_id(&self.id, plane));
            self.subscribed.remove(&plane);
        }
        self.tell_matrix(&format!("A key rotation on Armada left the bridge out of this community, so nothing is bridged. {RESUMES}")).await;
    }

    /// Say `text` in every portal and the management room.
    async fn tell_matrix(&self, text: &str) {
        for portal in self.portals.values() {
            self.b.notice(&portal.room_id, text).await;
        }
        if let Some(room) = &self.management_room {
            self.b.notice(room, &format!("**{}**: {text}", self.name())).await;
        }
    }

    /// A Direct Invite after a rotation left the bridge out takes it back in,
    /// as Armada re-includes a member on an accepted invite, vetted as any
    /// join is: the root authenticated, no ban, not dissolved (CORD-05 §1).
    async fn rejoin(&mut self, invite: &DirectInvite) {
        let (fresh, wraps) = match vet_join(&self.b, &invite.bundle, Some(&invite.inviter)).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(community = %self.id, inviter = %invite.inviter, error = %format!("{e:#}"), "could not rejoin on a Direct Invite");
                return;
            }
        };
        if !self.m.rejoin(&fresh) {
            return;
        }
        tracing::info!(community = %self.id, epoch = self.m.root_epoch, inviter = %invite.inviter, "a Direct Invite took the bridge back in");
        for w in &wraps {
            let _ = self.b.db.store_wrap(&self.id, "control", w).await;
        }
        self.save().await;
        let before = self.stood();
        self.refold();
        self.vet_relays().await;
        self.reread_whole().await;
        // A Join at the new epoch, attributed to the inviter (CORD-05 §6).
        let label = invite.bundle.label.as_deref().unwrap_or("");
        let join = concord::guestbook::join(&self.b.bot_hex(), now_ms(), Some((invite.inviter.as_str(), label)));
        match self.publish(&join, Plane::Guestbook, &self.m.current_guestbook_stream(), &self.b.bot, WrapOptions::default()).await {
            Ok(wrap) => self.on_own_guestbook(&wrap).await,
            Err(e) => tracing::warn!(community = %self.id, error = %format!("{e:#}"), "could not publish the bridge's Join; retrying later"),
        }
        self.fetch_rotations().await;
        self.try_rekeys().await;
        self.act_on_fold(before).await;
        if self.m.excluded_at.is_none() && self.status != Status::Revoked {
            self.resume().await;
        }
    }

    /// Back in after being left out: say so, and bridge what was missed.
    async fn resume(&mut self) {
        self.tell_matrix("The bridge is back in this community on Armada, and bridging resumes.").await;
        self.vet_relays().await;
        self.subscribe();
        self.catch_up().await;
        if self.status == Status::Active
            && let Err(e) = super::portals::reconcile(self).await
        {
            tracing::warn!(community = %self.id, error = %format!("{e:#}"), "reconcile failed");
        }
    }

    async fn command(&mut self, cmd: Command) -> String {
        match cmd {
            Command::Status => self.status_text(),
            Command::Unbridge { by } => {
                self.revoke(&format!("{by} unbridged this community.")).await;
                // Say goodbye on Armada so members know the bridge is gone.
                let leave = concord::guestbook::leave(&self.b.bot_hex(), now_ms());
                let _ = self.publish(&leave, Plane::Guestbook, &self.m.current_guestbook_stream(), &self.b.bot, WrapOptions::default()).await;
                format!("Unbridged **{}**.", self.name())
            }
            Command::Invite { .. } if self.linked => "This community's channels are linked to existing Matrix rooms; invite people to those rooms directly.".into(),
            Command::Invite { mxid } => match &self.space {
                Some(space) => match super::portals::invite_user(self, space, &mxid).await {
                    Ok(()) => format!("Invited {mxid} to **{}**.", self.name()),
                    Err(e) => format!("Couldn't invite {mxid}: {e}"),
                },
                None => "This community has no Matrix space yet (it isn't approved).".into(),
            },
            Command::Expire => {
                if let Some(room) = &self.management_room {
                    let note = format!(
                        "Nobody approved bridging **{}** on Armada within {} days, so I left it. Send the invite link again to retry.",
                        self.name(),
                        super::commands::PENDING_DAYS
                    );
                    self.b.notice(room, &note).await;
                }
                // Leaving: nothing held outlives the community.
                for held in std::mem::take(&mut self.held_vends) {
                    self.settle_wrap(&held.wrap).await;
                }
                let leave = concord::guestbook::leave(&self.b.bot_hex(), now_ms());
                let _ = self.publish(&leave, Plane::Guestbook, &self.m.current_guestbook_stream(), &self.b.bot, WrapOptions::default()).await;
                for plane in [PlaneSub::Control, PlaneSub::Guestbook, PlaneSub::Rekey, PlaneSub::Chat, PlaneSub::Live, PlaneSub::Dissolved, PlaneSub::Access] {
                    self.b.pool.unsubscribe(&sub_id(&self.id, plane));
                }
                String::new()
            }
            Command::Unlink { room, by } => {
                let Some(p) = self.portal_for_room(&room).cloned() else { return "This room isn't linked.".into() };
                if !self.linked {
                    return "This room is part of a bridged space, so it can't be unlinked on its own. Use `unbridge` in a DM with me.".into();
                }
                let why = format!("{by} unlinked this room from #{} on Armada. Messages are no longer bridged.", p.name);
                if let Err(e) = super::portals::unlink(self, &p.channel_id, &why).await {
                    return format!("Couldn't unlink: {e:#}");
                }
                let _ = self.post_as_bot(&p.channel_id, &format!("{by} unlinked this channel from Matrix."), None).await;
                String::new()
            }
        }
    }

    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>) {
        while let Some(msg) = rx.recv().await {
            let last = matches!(msg, Msg::Command(Command::Expire, _) | Msg::Stop(_));
            if let Err(e) = super::guarded(self.take(msg)).await {
                tracing::warn!(community = %self.id, error = %format!("{e:#}"), "community task error");
            }
            if last {
                return;
            }
        }
    }

    async fn take(&mut self, msg: Msg) -> Result<()> {
        match msg {
            Msg::Wrap { plane, relay, event } => self.on_wrap(plane, relay, *event).await,
            Msg::Matrix(event) if self.status == Status::Active => super::to_armada::handle(self, *event).await,
            Msg::Matrix(_) => Ok(()),
            Msg::Typing { room, user } if self.status == Status::Active && self.m.excluded_at.is_none() => super::to_armada::typing(self, &room, &user).await,
            Msg::Typing { .. } => Ok(()),
            Msg::DirectInvite { invite, wrap, held } => {
                self.on_direct_invite(*invite, wrap, held).await;
                Ok(())
            }
            Msg::PictureCopied { pk, ox, ok } => {
                // Only for the picture it copied: the member may have set another since.
                // A statement of its own, so the lock is let go before either branch takes it.
                let still = self.unshown().get(&pk).is_some_and(|u| u.ox == ox);
                if still && ok {
                    self.show_picture_everywhere(&pk).await;
                } else if still {
                    self.note_unshown(&pk, &ox);
                }
                Ok(())
            }
            Msg::ResweepControl => {
                self.resweep_pending = false;
                self.last_resweep = Some(Instant::now());
                if self.status != Status::Revoked && !self.held_vends.is_empty() {
                    self.reread_control().await;
                }
                Ok(())
            }
            Msg::Command(cmd, reply) => {
                let _ = reply.send(self.command(cmd).await);
                Ok(())
            }
            Msg::Tick => {
                if self.status != Status::Revoked && self.relays_vetted.due() {
                    let before = self.relays();
                    self.vet_relays().await;
                    if self.relays() != before {
                        self.subscribe();
                    }
                }
                if self.status != Status::Revoked && self.cut_short.is_due_at(Instant::now()) {
                    self.read_again().await;
                }
                // Retries a Join that failed to publish; nothing when one stands.
                if self.status != Status::Revoked {
                    self.restore_bot_join().await;
                }
                self.retry_held_vends().await;
                if self.status == Status::Active {
                    self.retry_pictures().await;
                }
                super::to_matrix::retry_waiting(self).await;
                self.scrub_deleted();
                self.see_off().await;
                // Also heals a reconcile that failed partway (e.g. a homeserver error).
                if self.status == Status::Active
                    && let Err(e) = super::portals::reconcile(self).await
                {
                    tracing::warn!(community = %self.id, error = %format!("{e:#}"), "reconcile failed");
                }
                Ok(())
            }
            Msg::Stop(done) => {
                let _ = done.send(());
                Ok(())
            }
        }
    }

    async fn on_wrap(&mut self, plane: PlaneSub, relay: String, event: Event) -> Result<()> {
        match plane {
            PlaneSub::Control => self.on_control(event).await,
            PlaneSub::Guestbook => self.on_guestbook(event).await,
            PlaneSub::Rekey => self.on_rekey(event).await,
            PlaneSub::Dissolved => self.on_dissolved(event).await,
            PlaneSub::Chat => {
                let created = event.created_at.as_secs();
                let res = super::to_matrix::handle(self, event).await;
                // Not past what is yet to be caught up on.
                if !self.cut_short.chat && let Some(moved) = advanced(self.chat_cursor, created, now_ms() / 1000) {
                    self.chat_cursor = Some(moved);
                    let _ = self.b.db.bump_cursor(&format!("{}:chat", self.id), &relay, moved).await;
                }
                res
            }
            PlaneSub::Live => super::to_matrix::live(self, event).await,
            PlaneSub::Access => {
                if self.b.db.store_wrap(&self.id, "access", &event).await? && self.on_access_wrap(&event) {
                    tracing::info!(community = %self.id, "took a private channel key or its history from an access delivery");
                    self.save().await;
                    self.refold();
                    self.vet_relays().await;
                    self.subscribe();
                    super::to_matrix::retry_waiting(self).await;
                    if self.status == Status::Active {
                        super::portals::reconcile(self).await?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// How long until a community that couldn't be read is tried again.
const LOAD_AGAIN: Duration = Duration::from_secs(10);

/// How long a rumor is offered to relays that don't take it, and one that is of the
/// moment, such as typing.
const PUBLISH_PATIENCE: Duration = Duration::from_secs(60);
const SIGNAL_PATIENCE: Duration = Duration::from_secs(5);
/// How long relays have to answer each time.
const ONCE_PATIENCE: Duration = Duration::from_secs(10);

/// Whether a relay that refuses an event for this reason (NIP-01) will again.
fn is_final(why: &str) -> bool {
    ["invalid:", "blocked:", "restricted:", "mute:", "pow:"].iter().any(|prefix| why.trim_start().starts_with(prefix))
}

/// Where the chat cursor moves to on a wrap dated `created`, if it does. Never
/// past now: one wrap dated ahead would have every later read skip what came
/// before it.
fn advanced(cursor: Option<u64>, created: u64, now: u64) -> Option<u64> {
    let at = created.min(now);
    (at > cursor.unwrap_or(0)).then_some(at)
}

/// One wrap a second: a large Channel leaves the relays without flooding them.
const SCRUB_PACE: Duration = Duration::from_secs(1);
/// A wrap's deletion outlives any honest re-broadcast of it, then leaves (Armada's 90 days).
const WRAP_DELETION_EXPIRY_SECS: u64 = 90 * 24 * 60 * 60;

/// Work through the bridge's own wraps in `channels`, oldest first. One that
/// no relay would take a deletion for stops the drain, owed again on a later
/// tick, so a relay outage never loses the rest.
async fn drain_scrubs(b: Arc<Bridge>, cid: String, relays: Vec<String>, channels: Vec<String>, planes: HashMap<String, Keys>, scrub: Arc<Scrub>) {
    use std::sync::atomic::Ordering;
    let mut done = 0usize;
    'drain: loop {
        let rows = match b.db.own_wraps_in(&cid, &channels, 50).await {
            Ok(rows) if !rows.is_empty() => rows,
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(community = %cid, error = %e, "could not read the wraps to delete");
                scrub.owed.store(true, Ordering::Release);
                break;
            }
        };
        for row in rows {
            if let Err(e) = scrub_one(&b, &cid, &relays, &planes, &row).await {
                tracing::debug!(community = %cid, wrap = %row.wrap_id, error = %format!("{e:#}"), "a wrap's deletion didn't go out; retrying later");
                scrub.owed.store(true, Ordering::Release);
                break 'drain;
            }
            done += 1;
            tokio::time::sleep(SCRUB_PACE).await;
        }
    }
    if done > 0 {
        tracing::info!(community = %cid, done, "deleted the bridge's own wraps from deleted channels");
    }
    scrub.running.store(false, Ordering::Release);
}

/// Delete one of the bridge's wraps by its owner key (CORD-01 §Deletions), and
/// by the plane's where held, for relays that judge by author; then the files
/// uploaded for it that nothing else names.
async fn scrub_one(b: &Bridge, cid: &str, relays: &[String], planes: &HashMap<String, Keys>, row: &crate::db::OwnWrapRow) -> Result<()> {
    let author = if row.author == b.bot_hex() {
        Some(b.bot.clone())
    } else {
        b.db.puppet_mxid(&row.author).await?.map(|mxid| b.keys.puppet(&mxid))
    };
    // Its author's key is no longer derivable here: nothing can delete it.
    let (Some(author), Some(address), Some(rumor_id)) = (author, concord::hex32(&row.stream_pk), concord::hex32(&row.rumor_id)) else {
        return b.db.forget_own_wrap(cid, &row.wrap_id).await;
    };
    let owner = concord::derive::wrap_owner_key(author.secret_key(), &address, &rumor_id);
    let res = b.pool.publish(relays, &wrap_deletion(&row.wrap_id, &owner)?, Duration::from_secs(10)).await;
    anyhow::ensure!(!res.accepted.is_empty(), "no relay took it: {:?}", res.rejected);
    if let Some(plane) = planes.get(&row.stream_pk) {
        let _ = b.pool.publish(relays, &wrap_deletion(&row.wrap_id, plane)?, Duration::from_secs(10)).await;
    }
    for url in &row.uploads {
        let Some(hash) = super::media::blob_hash(url) else { continue };
        if b.db.upload_used_elsewhere(cid, &row.channel_id, url, &hash).await? {
            continue;
        }
        if let Err(e) = super::media::delete_blob(&author, url).await {
            tracing::debug!(community = %cid, %url, error = %format!("{e:#}"), "couldn't delete an upload");
        }
    }
    b.db.forget_own_wrap(cid, &row.wrap_id).await
}

/// A NIP-09 deletion of one giftwrap, expiring once nothing could re-broadcast it.
fn wrap_deletion(wrap_id: &str, keys: &Keys) -> Result<Event> {
    let expiration = Timestamp::now().as_secs() + WRAP_DELETION_EXPIRY_SECS;
    let tags = [
        nostr::prelude::Tag::parse(["e", wrap_id])?,
        nostr::prelude::Tag::parse(["k".to_string(), kinds::WRAP.to_string()])?,
        nostr::prelude::Tag::parse(["expiration".to_string(), expiration.to_string()])?,
    ];
    let event = nostr::prelude::UnsignedEvent::new(keys.public_key(), Timestamp::now(), Kind::EventDeletion, tags, "");
    Ok(nostr::event::FinalizeEvent::finalize(event, keys)?)
}

fn new_community(b: Arc<Bridge>, row: &CommunityRow, m: Membership) -> Community {
    Community {
        id_bytes: m.id(),
        id: m.community_id.clone(),
        m,
        status: Status::parse(&row.status),
        revoked_reason: row.status_reason.clone(),
        approval_code: row.approval_code.clone(),
        requested_by: row.requested_by.clone(),
        approved_by: row.approved_by.clone(),
        management_room: row.management_room.clone(),
        linked: row.mode == "linked",
        space: row.space_room_id.clone(),
        folded: FoldedControl::default(),
        editions: vec![],
        edition_ids: HashSet::new(),
        channels: vec![],
        routes: HashMap::new(),
        timeouts: TimeoutBook::default(),
        guestbook: HashMap::new(),
        history: HashMap::new(),
        members: HashMap::new(),
        nicknames: HashMap::new(),
        pictures: HashMap::new(),
        named: HashMap::new(),
        access: Default::default(),
        waiting: Default::default(),
        early: Default::default(),
        role_setting: super::auto_role::RoleSetting::from_column(row.bridged_role.clone()),
        grants_tried: HashSet::new(),
        portals: HashMap::new(),
        settings: HashMap::new(),
        dissolved: false,
        seen: lru::LruCache::new(NonZeroUsize::new(20_000).unwrap()),
        typing_sent: HashMap::new(),
        patience: Default::default(),
        media_patience: crate::net::Patience::of_homeserver(),
        refusing: Default::default(),
        leaving: HashSet::new(),
        subscribed: HashMap::new(),
        chat_cursor: None,
        cut_short: Default::default(),
        deleted: HashSet::new(),
        scrub: Arc::default(),
        relays_vetted: Default::default(),
        held_vends: Vec::new(),
        resweep_pending: false,
        last_resweep: None,
        pictures_unshown: Default::default(),
        b,
    }
}

/// A community that is yet to load. What comes for it meanwhile waits in its mailbox,
/// rather than being dropped unrouted: the pool never sends an event twice, nor does the
/// homeserver.
pub struct Opening {
    c: Community,
    mailbox: mpsc::UnboundedReceiver<Msg>,
}

/// Open the mailbox of a stored community, and have its rooms lead there.
pub async fn open(b: Arc<Bridge>, row: CommunityRow, m: Membership, portals: Vec<PortalRow>) -> Opening {
    let mut c = new_community(b.clone(), &row, m);
    let (tx, mailbox) = mpsc::unbounded_channel();
    b.insert_handle(&c.id, CommunityHandle { id: c.id.clone(), tx }).await;
    for p in portals {
        b.register_room(&p.room_id, &c.id).await;
        c.portals.insert(p.channel_id.clone(), p);
    }
    if let Some(space) = &c.space {
        b.register_room(space, &c.id).await;
    }
    Opening { c, mailbox }
}

impl Opening {
    pub fn id(&self) -> &str {
        &self.c.id
    }

    /// Load the community, and have it work through its mailbox from then on.
    pub async fn start(self) {
        let Opening { mut c, mailbox } = self;
        // Before `load` reads them, and again once the fold may name others.
        c.vet_relays().await;
        // One that isn't read seems to have no Channels, which every room would be told.
        while let Err(e) = c.load().await {
            tracing::error!(community = %c.id, error = %format!("{e:#}"), "failed to load community; trying again");
            tokio::time::sleep(LOAD_AGAIN).await;
        }
        c.vet_relays().await;
        // What landed while the bridge was down: a ban or Kick of the bridge
        // itself, bans and Kicks of others, and a Join of its own lost since.
        if c.status != Status::Revoked {
            if c.folded.banned.contains(&c.b.bot_hex()) {
                c.revoke("The bridge was banned from this community on Armada.").await;
            } else if c.dissolved {
                c.revoke("This community was dissolved by its owner on Armada.").await;
            }
        }
        let banned: Vec<String> = c.folded.banned.iter().cloned().collect();
        c.drop_banned(banned).await;
        c.scrub_deleted();
        if c.status != Status::Revoked {
            c.on_departures().await;
        }
        if c.status != Status::Revoked {
            c.restore_bot_join().await;
        }
        c.catch_up().await;
        c.subscribe();
        if c.status == Status::Active
            && let Err(e) = super::portals::reconcile(&mut c).await
        {
            tracing::warn!(community = %c.id, error = %format!("{e:#}"), "reconcile failed");
        }
        tracing::info!(community = %c.id, name = %c.name(), status = c.status.as_str(), "community loaded");
        tokio::spawn(c.run(mailbox));
    }
}

/// The community's Control Plane couldn't be read to authenticate its root:
/// the join waits and is tried again, never waved through (CORD-05 §1).
#[derive(Debug, thiserror::Error)]
#[error("the community's relays didn't answer; try again shortly")]
pub struct JoinDeferred;

/// A membership vetted before it is persisted (CORD-05 §1, §6): its root
/// authenticated by the owner's anchor under the delivered keys, the
/// Community neither banning the bridge nor dissolved, and the bundle's
/// private Channel keys judged against the fold as a catch-up vend is, from
/// `sender` (the Direct Invite's inviter, or the link's creator). The wraps
/// read come back so the fold needn't read them twice.
async fn vet_join(b: &Bridge, bundle: &concord::invite::InviteBundle, sender: Option<&str>) -> Result<(Membership, Vec<Event>)> {
    let mut bare = bundle.clone();
    bare.channels.clear();
    let mut m = Membership::from_bundle(&bare, now_ms());
    // Anyone can send the bridge a bundle, and its relays are dialled before its root is authenticated.
    let named: Vec<String> = m.relays.iter().filter_map(|r| relay_pool::normalize_relay_url(r)).collect();
    let relays = crate::net::vet_relays(&named, &b.relays()).await.dial(&b.relays());
    let control = m.control_streams();
    b.pool.register_auth_keys(&relays, control.iter().filter_map(|s| s.sk.clone().map(Keys::new)).collect());
    let filter = Filter::new().kind(Kind::Custom(kinds::WRAP)).authors(control.iter().map(|s| s.pk).collect::<Vec<_>>());
    let wraps = super::query_all(&b.pool, &relays, filter).await.events;
    let editions: Vec<Edition> = wraps
        .iter()
        .filter_map(|w| {
            let stream = control.iter().find(|s| s.pk == w.pubkey)?;
            parse_edition(open_plane_wrap(w, stream, Plane::Control).ok()?).ok()
        })
        .collect();
    match concord::community::authenticate_root(&m, &editions) {
        concord::community::RootVerdict::Anchored => {}
        concord::community::RootVerdict::Unread => return Err(JoinDeferred.into()),
        concord::community::RootVerdict::Forged => anyhow::bail!("this invite's keys don't open the community's own plane, so it was forged or is stale"),
    }
    let id = m.id();
    let folded = fold_control(&editions, &id, &m.owner, None, None);
    if folded.banned.contains(&b.bot_hex()) {
        anyhow::bail!("this community has banned the bridge");
    }
    let dissolved: StreamKey = concord::derive::dissolved_group_key(&id).into();
    let filter = Filter::new().kind(Kind::Custom(kinds::WRAP)).author(dissolved.pk);
    if b.pool.query(&relays, vec![filter], Duration::from_secs(8)).await.iter().any(|w| {
        open_plane_wrap(w, &dissolved, Plane::Control).is_ok_and(|o| concord::control::is_dissolved_opened(&o, &m.owner, &id))
    }) {
        anyhow::bail!("this community was dissolved by its owner");
    }
    let me = b.bot_hex();
    let mut channels = bundle.clone();
    channels.channels.retain(|ch| match sender {
        Some(sender) => judge_vend(&folded, &me, sender, ch, None) == VendVerdict::Adopt,
        None => false,
    });
    m.adopt_catch_up(&channels);
    Ok((m, wraps))
}

/// Join a community from an invite bundle and wait for Armada-side approval.
pub async fn join(b: Arc<Bridge>, bundle: &concord::invite::InviteBundle, requested_by: &str, management_room: &str) -> Result<String> {
    let (m, wraps) = vet_join(&b, bundle, bundle.creator_npub.as_deref()).await?;
    let code = hex::encode(rand::random::<[u8; 4]>());
    b.db.insert_community(&m, "space", Some(&code), requested_by, Some(management_room)).await?;
    for w in &wraps {
        let _ = b.db.store_wrap(&m.community_id, "control", w).await;
    }
    let row = b.db.community(&m.community_id).await?.context("community vanished")?;
    let mut c = new_community(b.clone(), &row, m);
    c.vet_relays().await;
    let attribution = bundle.creator_npub.as_deref().map(|creator| (creator, bundle.label.as_deref().unwrap_or("")));
    c.publish_bot_join(attribution).await.context("publishing the bridge's Join")?;
    open(b, row, c.m, vec![]).await.start().await;
    Ok(code)
}

/// Join a community the bot was invited to on Armada, in linked mode: nothing
/// is bridged until a Matrix room is linked to one of its channels.
pub async fn join_invited(b: Arc<Bridge>, invite: &DirectInvite) -> Result<()> {
    anyhow::ensure!(!invite.is_expired(now_ms()), "the invite has expired");
    let (m, wraps) = vet_join(&b, &invite.bundle, Some(&invite.inviter)).await?;
    b.db.insert_community(&m, "linked", None, &invite.inviter, None).await?;
    for w in &wraps {
        let _ = b.db.store_wrap(&m.community_id, "control", w).await;
    }
    let row = b.db.community(&m.community_id).await?.context("community vanished")?;
    let mut c = new_community(b.clone(), &row, m);
    c.vet_relays().await;
    c.publish_bot_join(None).await.context("publishing the bridge's Join")?;
    open(b, row, c.m, vec![]).await.start().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A picture that keeps failing is tried less and less often, never less than every six hours.
    #[test]
    fn a_picture_that_keeps_failing_is_tried_again_less_often() {
        let minutes = |tries| picture_retry_after(tries).as_secs() / 60;
        assert_eq!([1, 2, 3, 4].map(minutes), [10, 20, 40, 80]);
        assert_eq!(minutes(6), 320);
        assert_eq!(minutes(7), 360);
        assert_eq!(minutes(u32::MAX), 360);
    }

    #[test]
    fn an_event_is_offered_again_unless_it_would_be_refused_again() {
        for why in ["invalid: too large", "blocked: not a member", " restricted: members only", "pow: 20 bits needed"] {
            assert!(is_final(why), "{why}");
        }
        for why in ["rate-limited: slow down", "error: database is busy", "timeout", "relay task stopped", "auth-required: sign in", ""] {
            assert!(!is_final(why), "{why}");
        }
    }

    #[test]
    fn the_chat_cursor_only_moves_forward_and_never_past_now() {
        assert_eq!(advanced(None, 100, 1_000), Some(100));
        assert_eq!(advanced(Some(100), 200, 1_000), Some(200));
        assert_eq!(advanced(Some(200), 100, 1_000), None);
        assert_eq!(advanced(Some(200), u64::MAX, 1_000), Some(1_000));
        assert_eq!(advanced(Some(1_000), u64::MAX, 1_000), None);
    }

    // A Grant and the key it entitles are sent together, and the key often
    // lands first: a member's key refused as not yet entitled is held until the
    // fold catches up; nobody else's is.
    #[test]
    fn holds_a_members_key_its_grant_has_not_reached_and_adopts_it_once_the_fold_has() {
        use concord::control::FoldedChannel;
        use concord::roles::{Overwrite, OverwriteTarget};
        let pk = || Keys::generate().public_key().to_hex();
        let (owner, me, member) = (pk(), pk(), pk());
        let id = "51".repeat(32);
        let mut folded = FoldedControl { owner: owner.clone(), ranked: true, ..Default::default() };
        folded.roster.everyone = Some(perm::EVERYONE_DEFAULT);
        folded.channels.insert(id.clone(), FoldedChannel { channel_id_hex: id.clone(), private: true, ..Default::default() });
        let m = Membership::mint("Test", &owner, vec!["wss://relay.example".into()], 0);
        let vended = vec![BundleChannel { id: id.clone(), key: "62".repeat(32), epoch: 1, name: "staff".into() }];
        let bundle: InviteBundle = serde_json::from_value(serde_json::json!({
            "community_id": m.community_id, "owner": m.owner, "owner_salt": m.owner_salt, "community_root": m.root,
            "root_epoch": m.root_epoch, "control_pk": m.control_pk, "channels": vended,
        }))
        .unwrap();

        let sorted = sort_vends(&folded, &me, &m, &owner, &vended, true);
        assert!(sorted.adopt.is_empty() && sorted.refused.is_empty());
        assert_eq!(holdable(&m, &folded, &bundle, &owner, sorted.wait), vended);
        // Past the hold the same refusal is final.
        assert_eq!(sort_vends(&folded, &me, &m, &owner, &vended, false).refused, [(id.clone(), VendVerdict::NotEntitled)]);
        // A refusal no Grant explains never waits: a channel the fold has no record of.
        let unknown = [BundleChannel { id: "52".repeat(32), ..vended[0].clone() }];
        assert_eq!(sort_vends(&folded, &me, &m, &owner, &unknown, true).refused, [("52".repeat(32), VendVerdict::NoFold)]);

        // Held from no bundle without the root held, from no one banned, at no epoch already held.
        let stranger = InviteBundle { community_root: "ab".repeat(32), ..bundle.clone() };
        assert!(holdable(&m, &folded, &stranger, &member, vended.clone()).is_empty());
        let mut banned = folded.clone();
        banned.banned.insert(member.clone());
        assert!(holdable(&m, &banned, &bundle, &member, vended.clone()).is_empty());
        let mut holding = m.clone();
        assert_eq!(holding.adopt_catch_up(&bundle), std::slice::from_ref(&id));
        assert!(holdable(&holding, &folded, &bundle, &owner, vended.clone()).is_empty());

        // The Grant lands: adopted.
        folded.roster.overwrites.push(Overwrite { scope: id, target: OverwriteTarget::Member(me.clone()), allow: perm::VIEW_CHANNEL, deny: 0 });
        assert_eq!(sort_vends(&folded, &me, &m, &owner, &vended, true).adopt, vended);
    }

    fn invite(m: &Membership, inviter: &str, channels: &[BundleChannel], created_at: u64) -> DirectInvite {
        let bundle: InviteBundle = serde_json::from_value(serde_json::json!({
            "community_id": m.community_id, "owner": m.owner, "owner_salt": m.owner_salt, "community_root": m.root,
            "root_epoch": m.root_epoch, "control_pk": m.control_pk, "channels": channels,
            "relays": ["wss://relay.example"], "name": "Test", "description": "a community", "label": "staff",
            "creator_npub": "npub1x", "expires_at": 4_000_000_000_000u64, "something_new": "x".repeat(40_000),
        }))
        .unwrap();
        DirectInvite { inviter: inviter.to_owned(), bundle, created_at, expiration: None }
    }

    // A hold is counted from when the invite was sent, so a restart's replay of
    // the inbox doesn't start it over, and a date in the future buys nothing.
    #[test]
    fn a_hold_ends_a_day_after_its_invite_was_sent() {
        let m = Membership::mint("Test", &Keys::generate().public_key().to_hex(), vec![], 0);
        let day = VEND_HOLD.as_secs();
        assert_eq!(hold_until(&invite(&m, "a", &[], 1_000_000), 1_000_500), 1_000_000 + day);
        assert_eq!(hold_until(&invite(&m, "a", &[], 9_000_000), 1_000_500), 1_000_500 + day);
    }

    // What a hold keeps is what adopting reads, not the bundle's text, relays or unknown fields.
    #[test]
    fn a_hold_keeps_only_what_adopting_reads() {
        let m = Membership::mint("Test", &Keys::generate().public_key().to_hex(), vec![], 0);
        let id = "51".repeat(32);
        let vended = vec![BundleChannel { id: id.clone(), key: "62".repeat(32), epoch: 1, name: "staff".into() }];
        let full = invite(&m, "a", &vended, 1);
        let slim = slim_invite(&full, vended.clone());
        assert!(slim.bundle.extra.is_empty() && slim.bundle.relays.is_empty() && slim.bundle.name.is_empty());
        assert!(slim.bundle.description.is_none() && slim.bundle.label.is_none() && slim.bundle.creator_npub.is_none());
        assert_eq!((slim.bundle.expires_at, slim.created_at, &slim.inviter), (full.bundle.expires_at, full.created_at, &full.inviter));
        assert!(serde_json::to_vec(&slim.bundle).unwrap().len() < 1_000);
        assert_eq!(m.clone().adopt_catch_up(&slim.bundle), m.clone().adopt_catch_up(&full.bundle));
        assert_eq!(m.clone().adopt_catch_up(&slim.bundle), [id]);
    }

    // Any key can seal an invite, so the holds a sender who couldn't vend the key
    // asked for go first, and never push out one whose sender could.
    #[test]
    fn too_many_holds_let_a_sender_who_could_not_vend_go_first() {
        let m = Membership::mint("Test", &Keys::generate().public_key().to_hex(), vec![], 0);
        let held = |authorized: &[bool]| -> Vec<HeldVend> {
            authorized.iter().map(|&authorized| HeldVend { invite: invite(&m, "a", &[], 1), wrap: String::new(), until: 2, authorized }).collect()
        };
        assert_eq!(hold_to_evict(&held(&[true, false, true, false]), true), Some(1));
        assert_eq!(hold_to_evict(&held(&[true, false]), false), Some(1));
        assert_eq!(hold_to_evict(&held(&[true, true]), true), Some(0));
        assert_eq!(hold_to_evict(&held(&[true, true]), false), None);
    }

    // judge_vend asks the bridge's entitlement before the sender's, so while the
    // Grant is in flight a stranger's key and a member's wait alike; a hold asks
    // the sender's apart, and the same of it as judge_vend does once it is entitled.
    #[test]
    fn a_hold_tells_a_sender_who_may_vend_the_key_from_one_who_may_not() {
        use concord::control::FoldedChannel;
        use concord::roles::{Overwrite, OverwriteTarget};
        let pk = || Keys::generate().public_key().to_hex();
        let (owner, me, member, stranger, banned) = (pk(), pk(), pk(), pk(), pk());
        let id = "51".repeat(32);
        let mut folded = FoldedControl { owner: owner.clone(), ranked: true, ..Default::default() };
        folded.roster.everyone = Some(perm::EVERYONE_DEFAULT);
        folded.channels.insert(id.clone(), FoldedChannel { channel_id_hex: id.clone(), private: true, ..Default::default() });
        let view = |who: &str| Overwrite { scope: id.clone(), target: OverwriteTarget::Member(who.to_owned()), allow: perm::VIEW_CHANNEL, deny: 0 };
        folded.roster.overwrites.extend([view(&member), view(&banned)]);
        folded.banned.insert(banned.clone());
        let m = Membership::mint("Test", &owner, vec![], 0);
        let vended = vec![BundleChannel { id: id.clone(), key: "62".repeat(32), epoch: 1, name: "staff".into() }];
        for sender in [&owner, &member, &stranger] {
            assert_eq!(sort_vends(&folded, &me, &m, sender, &vended, true).wait, vended);
        }
        let may = |sender: &str| sender_may_vend(&folded, sender, &id.to_uppercase());
        assert!(may(&owner) && may(&member) && !may(&stranger) && !may(&banned));
        let mut entitled = folded.clone();
        entitled.roster.overwrites.push(view(&me));
        for sender in [&owner, &member, &stranger, &banned] {
            let verdict = judge_vend(&entitled, &me, sender, &vended[0], None);
            assert_eq!(!matches!(verdict, VendVerdict::SenderUnauthorized | VendVerdict::SenderBanned), sender_may_vend(&entitled, sender, &id), "{verdict:?}");
        }
    }

    // A relay already dialled whose name merely didn't resolve this once stays
    // dialled; one never dialled, or from a list since changed, isn't taken on trust.
    #[test]
    fn a_dialled_relay_survives_one_lookup_that_did_not_resolve() {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let named = list(&["wss://a.example", "wss://b.example", "wss://c.example"]);
        let prior = RelaysVetted { named: named.clone(), dial: list(&["wss://a.example", "wss://b.example"]), ..Default::default() };
        let vetted = || crate::net::VettedRelays { public: list(&["wss://a.example"]), unresolved: list(&["wss://b.example", "wss://c.example"]) };
        assert_eq!(keep_dialled(&named, vetted(), &prior).public, list(&["wss://a.example", "wss://b.example"]));
        let changed = list(&["wss://a.example", "wss://b.example"]);
        assert_eq!(keep_dialled(&changed, vetted(), &prior).public, list(&["wss://a.example"]));
    }

    // A relay whose name didn't resolve is looked up again from the Tick, less
    // often each time, to about an hour; one that resolved isn't.
    #[test]
    fn a_relay_that_did_not_resolve_is_vetted_again_less_often() {
        let at = Instant::now();
        let vetted = |unresolved: u32| RelaysVetted { unresolved, at: Some(at), ..Default::default() };
        let after = |secs: u64| at + Duration::from_secs(secs);
        assert!(!vetted(0).due_at(after(100_000)));
        assert!(!vetted(1).due_at(after(59)) && vetted(1).due_at(after(60)));
        assert!(!vetted(3).due_at(after(239)) && vetted(3).due_at(after(240)));
        assert!(!vetted(30).due_at(after(64 * 60 - 1)) && vetted(30).due_at(after(64 * 60)));
    }

    #[test]
    fn a_read_cut_short_is_made_again_less_often() {
        let at = Instant::now();
        let cut = |tries: u32| CutShort { tries, at: Some(at), ..Default::default() };
        let after = |secs: u64| at + Duration::from_secs(secs);
        assert!(!CutShort::default().is_due_at(after(100_000)), "none was");
        assert!(!cut(0).is_due_at(after(59)) && cut(0).is_due_at(after(60)));
        assert!(!cut(2).is_due_at(after(239)) && cut(2).is_due_at(after(240)));
        assert!(!cut(30).is_due_at(after(64 * 60 - 1)) && cut(30).is_due_at(after(64 * 60)));
        assert!(CutShort::default().note().at.is_some());
    }

    #[test]
    fn sub_ids_fit_relay_limits() {
        let cid = "8065a0e7ecd6b99fa60aaffc0559b2bdb4b768c21b566ad8855ddd443416eb29";
        for plane in [PlaneSub::Control, PlaneSub::Guestbook, PlaneSub::Rekey, PlaneSub::Chat, PlaneSub::Live, PlaneSub::Dissolved, PlaneSub::Access] {
            let id = sub_id(cid, plane);
            assert!(id.len() <= 64, "{id}");
            let (prefix, name) = id.split_once(':').unwrap();
            assert!(cid.starts_with(prefix));
            assert_eq!(PlaneSub::parse(name), Some(plane));
        }
    }
}
