//! A Nostr relay pool built for the Matrix <-> Armada (Concord) bridge.
//!
//! Concord events are kind-1059 gift wraps authored by many derived "stream
//! keys". Relays such as ditto-relay only serve those events to a connection
//! that has authenticated (NIP-42) as *every* pubkey listed in a REQ's
//! `authors`. The pool therefore answers each AUTH challenge with one kind-22242
//! event signed by the main key plus one per registered stream key whose relay
//! scope covers that relay, and re-sends requests the relay closed with
//! `auth-required` once new keys have been accepted.
//!
//! Each relay gets one connection task that reconnects with exponential
//! backoff, re-subscribes with a raised `since`, pings the relay periodically,
//! and shuts down after a few minutes with nothing to do. Whatever isn't an event
//! its author signed, or isn't what was asked for, is dropped.
//!
//! All methods that may open a connection must be called from within a Tokio
//! runtime.

mod relay;
mod url;
mod wire;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::Poll;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use nostr::prelude::*;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::relay::{Cmd, QueryMsg};
pub use crate::url::normalize_relay_url;

/// Maximum number of event ids remembered per subscription for deduplication.
const DEDUP_CAPACITY: usize = 50_000;
/// Good signatures remembered; all are forgotten past it.
const VERIFIED_MAX: usize = 200_000;

/// Something that happened in the pool.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum PoolEvent {
    /// An event for a persistent subscription, delivered at most once per
    /// subscription id regardless of how many relays sent it.
    Event {
        relay: String,
        sub_id: String,
        event: Event,
    },
    /// A relay finished sending stored events for a subscription. Sent again
    /// after every (re)subscription on that relay.
    Eose {
        relay: String,
        sub_id: String,
    },
    Connected {
        relay: String,
    },
    Disconnected {
        relay: String,
    },
}

/// Outcome of [`Pool::publish`], keyed by normalized relay URL.
#[derive(Debug, Clone, Default)]
pub struct PublishResult {
    pub accepted: Vec<String>,
    /// Relays that refused the event or did not answer, with the reason.
    pub rejected: Vec<(String, String)>,
}

/// What one relay has done since the pool was made: enough to tell a relay
/// pushing back from one that is down, without reading the log.
#[derive(Debug, Clone, Default)]
pub struct RelayStats {
    pub connected: bool,
    pub connects: u64,
    pub connect_failures: u64,
    /// Subscriptions the relay closed for a transient reason (a rate limiter,
    /// a full connection), each re-sent later.
    pub refused: u64,
    /// Subscriptions the relay closed for good.
    pub closed: u64,
    pub auth_rejected: u64,
    /// REQs open on the connection now, standing and one-shot.
    pub reqs: usize,
    /// One-shot queries answered (EOSE), and the time they took in total,
    /// from asked to answered, queueing for a REQ slot included.
    pub answered: u64,
    pub answer_ms: u64,
    /// One-shot queries the caller gave up on before an answer: sent and
    /// unanswered, or never sent for want of a REQ slot.
    pub unanswered: u64,
    pub never_sent: u64,
}

/// A pool of relay connections. Cheap to clone; all clones share the same
/// connections. Connections are torn down when the last clone is dropped.
#[derive(Clone)]
pub struct Pool {
    inner: Arc<Inner>,
}

struct Inner {
    shared: Arc<Shared>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Dropping the command senders makes every relay task exit.
        self.shared.lock().relays.clear();
    }
}

pub(crate) struct Shared {
    main_keys: Keys,
    events: mpsc::UnboundedSender<PoolEvent>,
    state: Mutex<State>,
    pub(crate) guard: Option<AddressGuard>,
}

/// Whether a relay may be dialled at the addresses its host resolved to, asked
/// with its URL at every connect ([`Pool::guarded`]). The connection is then
/// made to exactly those addresses: a verdict about a name, reached before the
/// pool resolved it again, would let a host whose DNS answers differently on the
/// next lookup (a rebinding) be dialled somewhere it was never judged.
pub type AddressGuard = Arc<dyn Fn(&str, &[std::net::IpAddr]) -> bool + Send + Sync>;

#[derive(Default)]
pub(crate) struct State {
    relays: HashMap<String, mpsc::UnboundedSender<Cmd>>,
    subs: HashMap<String, PoolSub>,
    auth_keys: HashMap<PublicKey, AuthKey>,
    connected: BTreeSet<String>,
    stats: BTreeMap<String, RelayStats>,
    /// Per relay: queries left unanswered since its last answer, and when the
    /// latest was given up on. See [`Shared::unresponsive`].
    strikes: HashMap<String, (u32, Instant)>,
}

/// A query still unanswered this long when its caller gives up is a strike
/// against the relay. Healthy relays answer well inside it.
pub(crate) const STRIKE_AFTER: Duration = Duration::from_secs(2);
/// Strikes in a row after which settled queries stop waiting for a relay.
const STRIKES_TO_DEMOTE: u32 = 3;
/// How long a demotion lasts past the latest strike. After it the relay is
/// waited for again, and a few more silences demote it again.
const DEMOTION: Duration = Duration::from_secs(60);

struct PoolSub {
    relays: BTreeSet<String>,
    seen: Seen,
}

struct AuthKey {
    keys: Keys,
    relays: HashSet<String>,
}

/// Bounded set of recently seen event ids, evicting the oldest first.
#[derive(Default)]
struct Seen {
    set: HashSet<EventId>,
    order: VecDeque<EventId>,
}

impl Seen {
    fn insert(&mut self, id: EventId) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > DEDUP_CAPACITY
            && let Some(old) = self.order.pop_front()
        {
            self.set.remove(&old);
        }
        true
    }
}

/// Whether an event is what its author signed.
///
/// Its id is worked out every time, as that is what ties it to the content, but a
/// signature found good is remembered: history arrives once per relay per reader,
/// and checking each copy's was about a quarter of all boot CPU in the TypeScript
/// bridge (2026-09-24 profile).
pub(crate) fn verified(event: &Event) -> bool {
    static GOOD: Mutex<Option<HashSet<(EventId, Signature)>>> = Mutex::new(None);
    let lock = || GOOD.lock().unwrap_or_else(|e| e.into_inner());
    if !event.verify_id() {
        return false;
    }
    let key = (event.id, event.sig);
    if lock().as_ref().is_some_and(|good| good.contains(&key)) {
        return true;
    }
    if !event.verify_signature() {
        return false;
    }
    let mut good = lock();
    let good = good.get_or_insert_with(HashSet::new);
    if good.len() >= VERIFIED_MAX {
        good.clear();
    }
    good.insert(key);
    true
}

/// What an event takes in memory, about. Its JSON tells little of that: a tag of empty
/// strings takes eight times its own length.
pub(crate) fn weight(event: &Event) -> usize {
    let strings = |tag: &Tag| tag.as_slice().iter().map(|s| size_of::<String>() + s.len()).sum::<usize>();
    size_of::<Event>() + event.content.len() + event.tags.iter().map(|tag| size_of::<Tag>() + strings(tag)).sum::<usize>()
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn emit(&self, event: PoolEvent) {
        let _ = self.events.send(event);
    }

    /// Hand an event for a persistent subscription to the consumer, unless it
    /// was already delivered for that subscription.
    pub(crate) fn deliver(&self, relay: &str, sub_id: &str, event: Event) {
        let mut st = self.lock();
        let Some(sub) = st.subs.get_mut(sub_id) else {
            return;
        };
        if sub.seen.insert(event.id) {
            self.emit(PoolEvent::Event {
                relay: relay.to_string(),
                sub_id: sub_id.to_string(),
                event,
            });
        }
    }

    /// The main key plus every registered key whose scope includes `relay`,
    /// skipping those `skip` says this connection is already done with.
    ///
    /// One pool now holds every community's keys, thousands of them, and this
    /// runs on every registration: cloning them all to discard the ones
    /// already sent made a boot quadratic in keys.
    pub(crate) fn keys_for(&self, relay: &str, skip: impl Fn(&PublicKey) -> bool) -> Vec<Keys> {
        let st = self.lock();
        std::iter::once(&self.main_keys)
            .chain(st.auth_keys.values().filter(|k| k.relays.contains(relay)).map(|k| &k.keys))
            .filter(|k| !skip(&k.public_key()))
            .cloned()
            .collect()
    }

    /// Whether this pool can AUTH as every one of `pubkeys` on `relay`.
    pub(crate) fn can_auth_as(&self, relay: &str, pubkeys: &BTreeSet<PublicKey>) -> bool {
        let st = self.lock();
        pubkeys
            .iter()
            .all(|pk| *pk == self.main_keys.public_key() || st.auth_keys.get(pk).is_some_and(|k| k.relays.contains(relay)))
    }

    /// A query sent to `relay` went unanswered past [`STRIKE_AFTER`].
    pub(crate) fn strike(&self, relay: &str) {
        let mut st = self.lock();
        let entry = st.strikes.entry(relay.to_string()).or_insert((0, Instant::now()));
        *entry = (entry.0 + 1, Instant::now());
    }

    /// `relay` answered a query: it is waited for again.
    pub(crate) fn answered(&self, relay: &str) {
        self.lock().strikes.remove(relay);
    }

    /// Whether settled queries should not wait for `relay`: it has left its
    /// last few queries unanswered, the latest within [`DEMOTION`].
    ///
    /// A relay can take REQs and never answer them (relay.dreamith.to, under
    /// a boot's load: 25 answered, 1618 not, 2026-11-11). Every settled query
    /// naming it then waited out the whole grace, and a boot ran at a quarter
    /// speed. A settled query is by definition one whose caller can do
    /// without a late relay; the REQ still goes out, and whatever the relay
    /// does send is still taken.
    fn unresponsive(st: &State, relay: &str) -> bool {
        st.strikes.get(relay).is_some_and(|(n, at)| *n >= STRIKES_TO_DEMOTE && at.elapsed() < DEMOTION)
    }

    /// The relays of `relays` not to wait for; none, where that would be all of them.
    fn not_waited_for(&self, relays: &BTreeSet<String>) -> HashSet<String> {
        let st = self.lock();
        let late: HashSet<String> = relays.iter().filter(|r| Self::unresponsive(&st, r)).cloned().collect();
        if late.len() == relays.len() { HashSet::new() } else { late }
    }

    pub(crate) fn stat(&self, relay: &str, f: impl FnOnce(&mut RelayStats)) {
        f(self.lock().stats.entry(relay.to_string()).or_default());
    }

    pub(crate) fn set_connected(&self, relay: &str, connected: bool) {
        {
            let mut st = self.lock();
            let stats = st.stats.entry(relay.to_string()).or_default();
            stats.connected = connected;
            if connected {
                stats.connects += 1;
            } else {
                stats.reqs = 0;
            }
            if connected {
                st.connected.insert(relay.to_string());
            } else {
                st.connected.remove(relay);
            }
        }
        let relay = relay.to_string();
        self.emit(if connected {
            PoolEvent::Connected { relay }
        } else {
            PoolEvent::Disconnected { relay }
        });
    }

    /// Send a command to a relay task, spawning the task if needed.
    fn send(self: &Arc<Self>, st: &mut State, relay: &str, cmd: Cmd) {
        let cmd = match st.relays.get(relay) {
            Some(tx) => match tx.send(cmd) {
                Ok(()) => return,
                Err(e) => e.0,
            },
            None => cmd,
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let _ = tx.send(cmd);
        st.relays.insert(relay.to_string(), tx);
        tokio::spawn(relay::run(self.clone(), relay.to_string(), rx));
    }

    /// Send a command to a relay task only if one is running.
    fn send_existing(st: &State, relay: &str, cmd: Cmd) {
        if let Some(tx) = st.relays.get(relay) {
            let _ = tx.send(cmd);
        }
    }
}

/// The queries of one caller, taken back once it has what it wants, or is dropped
/// halfway: left with the relay, each would hold one of its few REQs until answered.
struct Asked {
    shared: Arc<Shared>,
    queries: Vec<(String, SubscriptionId)>,
}

impl Asked {
    fn new(shared: &Arc<Shared>) -> Asked {
        Asked { shared: shared.clone(), queries: Vec::new() }
    }

    fn ask(&mut self, relay: &str, filters: Vec<Filter>, tx: mpsc::UnboundedSender<QueryMsg>) {
        let id = SubscriptionId::generate();
        self.queries.push((relay.to_string(), id.clone()));
        self.shared.send(&mut self.shared.lock(), relay, Cmd::Query { id, filters, tx });
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        let st = self.shared.lock();
        for (relay, id) in self.queries.drain(..) {
            Shared::send_existing(&st, &relay, Cmd::CancelQuery { id });
        }
    }
}

/// An event one caller is publishing, given up by the relays that haven't answered once
/// that caller stops waiting for them. Declared before the receivers of their answers,
/// so that it is dropped after them: what someone else still waits for is kept.
struct Offered {
    shared: Arc<Shared>,
    id: EventId,
    relays: Vec<String>,
}

impl Offered {
    fn new(shared: &Arc<Shared>, event: &Event) -> Offered {
        Offered { shared: shared.clone(), id: event.id, relays: Vec::new() }
    }

    fn offer(&mut self, relay: &str, event: &Event) -> oneshot::Receiver<Result<(), String>> {
        let (tx, rx) = oneshot::channel();
        self.relays.push(relay.to_string());
        self.shared.send(&mut self.shared.lock(), relay, Cmd::Publish { event: Box::new(event.clone()), tx });
        rx
    }
}

impl Drop for Offered {
    fn drop(&mut self) {
        let st = self.shared.lock();
        for relay in self.relays.drain(..) {
            Shared::send_existing(&st, &relay, Cmd::CancelPublish { id: self.id });
        }
    }
}

/// Pages read of what one relay holds, at most: a backstop against one with no end to it.
const MAX_PAGES: usize = 500;
/// A page of fewer events than this is taken for the last. No relay is known to stop
/// this short, and nearly every read is of less.
const SHORT_PAGE: usize = 50;
/// How often a relay that refuses a page is asked for it again, and after how long.
const REFUSALS: usize = 5;
const REFUSED_PAUSE: Duration = Duration::from_secs(2);

/// How far [`Pool::query_all`] goes.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// How long a relay has to send the next event of a page, or say that was the last.
    pub page: Duration,
    /// The same, once one relay has sent all it holds, if it holds any.
    pub grace: Option<Duration>,
    /// How long all of it may take.
    pub total: Duration,
    /// What it may hold.
    pub bytes: usize,
}

/// What a query read.
#[derive(Debug, Clone, Default)]
pub struct Read {
    pub events: Vec<Event>,
    /// Whether that is all that was asked for, as far as the relays tell: one that holds
    /// some of it sent all, or each that can be reached says it holds none.
    pub whole: bool,
}

/// A read of all there is, as far as it has come.
struct Reading {
    limits: Limits,
    /// When the first relay that holds some of it had sent all.
    whole: watch::Sender<Option<Instant>>,
    /// Relays still being read that are worth waiting for.
    waited_for: AtomicUsize,
    /// Others, slow of late: waited for only while none has sent all it holds.
    late: AtomicUsize,
    found: Mutex<Found>,
}

#[derive(Default)]
struct Found {
    ids: HashSet<EventId>,
    events: Vec<Event>,
    bytes: usize,
    /// A relay sent some of it.
    some: bool,
    /// A relay says it holds none of it.
    none: bool,
    /// A relay that can be reached didn't say what it holds.
    unsaid: bool,
}

/// What came of asking a relay for a page.
struct Page {
    /// What it sent, false events included.
    count: usize,
    oldest: Option<u64>,
    holds_some: bool,
    end: End,
}

impl Page {
    fn passed(&mut self, at: Timestamp) {
        self.count += 1;
        self.oldest = Some(self.oldest.map_or(at.as_secs(), |oldest| oldest.min(at.as_secs())));
    }
}

#[derive(Clone, Copy, PartialEq)]
enum End {
    /// That was all it holds, or all it sends at once.
    Answered,
    /// It refused.
    Refused,
    /// It can't be reached.
    Away,
    /// It took too long.
    Late,
    /// More than a read may hold.
    Full,
}

impl Reading {
    fn found(&self) -> MutexGuard<'_, Found> {
        self.found.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep an event, if there is room.
    fn keep(&self, event: Event) -> bool {
        let mut found = self.found();
        found.some = true;
        if found.ids.insert(event.id) {
            found.bytes += weight(&event);
            found.events.push(event);
        }
        found.bytes <= self.limits.bytes
    }

    /// Note that a relay was read to its end.
    fn end(&self, holds_some: bool) {
        if holds_some {
            self.whole.send_if_modified(|whole| {
                let first = whole.is_none();
                whole.get_or_insert_with(Instant::now);
                first
            });
        } else {
            self.found().none = true;
        }
    }

    /// Whether no relay still being read is worth waiting for.
    fn is_over(&self) -> bool {
        let left = |relays: &AtomicUsize| relays.load(Ordering::Relaxed) > 0;
        !left(&self.waited_for) && (self.whole.borrow().is_some() || !left(&self.late))
    }
}

fn normalize_all(relays: &[String]) -> BTreeSet<String> {
    relays
        .iter()
        .filter_map(|r| {
            let n = normalize_relay_url(r);
            if n.is_none() {
                tracing::warn!(relay = %r, "ignoring invalid relay url");
            }
            n
        })
        .collect()
}

impl Pool {
    pub fn new(main_keys: Keys) -> (Pool, mpsc::UnboundedReceiver<PoolEvent>) {
        Self::build(main_keys, None)
    }

    /// [`Pool::new`], dialling a relay only at addresses `guard` admits.
    pub fn guarded(main_keys: Keys, guard: AddressGuard) -> (Pool, mpsc::UnboundedReceiver<PoolEvent>) {
        Self::build(main_keys, Some(guard))
    }

    fn build(main_keys: Keys, guard: Option<AddressGuard>) -> (Pool, mpsc::UnboundedReceiver<PoolEvent>) {
        let (events, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            main_keys,
            events,
            state: Mutex::new(State::default()),
            guard,
        });
        let pool = Pool {
            inner: Arc::new(Inner { shared }),
        };
        (pool, rx)
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.inner.shared
    }

    /// Register NIP-42 keys scoped to relays (normalized URLs). Idempotent;
    /// widening scope or adding keys triggers immediate AUTH for those keys on
    /// connected relays that already sent a challenge, then re-sends
    /// subscriptions on those relays that were CLOSED for auth-required.
    pub fn register_auth_keys(&self, relays: &[String], keys: Vec<Keys>) {
        let relays = normalize_all(relays);
        let mut st = self.shared().lock();
        let mut affected = BTreeSet::new();
        for k in keys {
            let entry = st
                .auth_keys
                .entry(k.public_key())
                .or_insert_with(|| AuthKey {
                    keys: k,
                    relays: HashSet::new(),
                });
            for r in &relays {
                if entry.relays.insert(r.clone()) {
                    affected.insert(r.clone());
                }
            }
        }
        for r in &affected {
            Shared::send_existing(&st, r, Cmd::AuthKeysChanged);
        }
    }

    /// Forget keys. Connections that already authenticated as them stay
    /// authenticated; they are just not used for future challenges.
    pub fn unregister_auth_keys(&self, pubkeys: &[PublicKey]) {
        let mut st = self.shared().lock();
        for pk in pubkeys {
            st.auth_keys.remove(pk);
        }
    }

    /// Persistent subscription; replaces one with the same id. Connects to
    /// relays lazily. Subscriptions do not get a REQ each: every relay task
    /// merges them into a few (see `wire.rs` and `relay.rs`), and routes what
    /// arrives by each subscription's own filters. A re-sent REQ starts each
    /// subscription whose stored events are in from a few minutes before the
    /// newest seen on that REQ, never below its own since. What a relay has stored is
    /// delivered oldest first. Each event id is delivered at most once per
    /// sub_id (bounded to the most recent 50k ids per subscription).
    pub fn subscribe(&self, sub_id: &str, relays: &[String], filters: Vec<Filter>) {
        let relays = normalize_all(relays);
        let shared = self.shared();
        let mut st = shared.lock();
        let old = match st.subs.get_mut(sub_id) {
            Some(sub) => std::mem::replace(&mut sub.relays, relays.clone()),
            None => {
                st.subs.insert(
                    sub_id.to_string(),
                    PoolSub {
                        relays: relays.clone(),
                        seen: Seen::default(),
                    },
                );
                BTreeSet::new()
            }
        };
        for r in old.difference(&relays) {
            Shared::send_existing(
                &st,
                r,
                Cmd::Unsubscribe {
                    sub_id: sub_id.to_string(),
                },
            );
        }
        for r in &relays {
            shared.send(
                &mut st,
                r,
                Cmd::Subscribe {
                    sub_id: sub_id.to_string(),
                    filters: filters.clone(),
                },
            );
        }
    }

    pub fn unsubscribe(&self, sub_id: &str) {
        let mut st = self.shared().lock();
        let Some(sub) = st.subs.remove(sub_id) else {
            return;
        };
        for r in &sub.relays {
            Shared::send_existing(
                &st,
                r,
                Cmd::Unsubscribe {
                    sub_id: sub_id.to_string(),
                },
            );
        }
    }

    /// One-shot query: REQ on each relay, collect until EOSE (or CLOSED) from
    /// all or timeout; dedup by id. A relay that answers `auth-required` is
    /// authenticated against and asked once more. Does not emit PoolEvents.
    pub async fn query(
        &self,
        relays: &[String],
        filters: Vec<Filter>,
        timeout: Duration,
    ) -> Vec<Event> {
        self.query_inner(relays, filters, timeout, None).await.events
    }

    /// [`Pool::query`] that stops waiting `grace` after the first relay
    /// ANSWERS (EOSE), rather than for every relay or the timeout.
    ///
    /// For a caller that a slow relay must not hold up, and that will hear
    /// what it missed some other way (a live subscription replaying the same
    /// filter, a retry). A relay that fails or refuses does not start the
    /// clock: it is often the first to finish, and must not cut short the wait
    /// for the ones that will answer. With one relay at 7.7s and the rest
    /// under one, every bridge start waited out the slow one several times
    /// over, and a portal boot took ~40 minutes instead of ~2 (2026-10-16).
    pub async fn query_settled(
        &self,
        relays: &[String],
        filters: Vec<Filter>,
        timeout: Duration,
        grace: Duration,
    ) -> Read {
        self.query_inner(relays, filters, timeout, Some(grace)).await
    }

    async fn query_inner(
        &self,
        relays: &[String],
        filters: Vec<Filter>,
        timeout: Duration,
        grace: Option<Duration>,
    ) -> Read {
        let mut deadline = Instant::now() + timeout;
        let relays = normalize_all(relays);
        if relays.is_empty() {
            return Read::default();
        }
        // Relays a settled query waits for answer on `tx`; the ones it won't
        // wait for on `tx_extra`, which is read for events but never holds the
        // query open.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (tx_extra, mut rx_extra) = mpsc::unbounded_channel();
        let late = grace.map(|_| self.shared().not_waited_for(&relays)).unwrap_or_default();
        let mut remaining = relays.len() - late.len();
        let mut asked = Asked::new(self.shared());
        for r in &relays {
            asked.ask(r, filters.clone(), if late.contains(r) { tx_extra.clone() } else { tx.clone() });
        }
        drop(tx);
        drop(tx_extra);

        let mut seen = HashSet::new();
        let mut events = Vec::new();
        // Whether a relay has sent all it has, and one that is waited for has.
        let (mut whole, mut settling) = (false, false);
        let mut extra_open = true;
        while remaining > 0 {
            let next = tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    m = rx.recv() => (true, m),
                    m = rx_extra.recv(), if extra_open => (false, m),
                }
            })
            .await;
            match next {
                Ok((false, Some(QueryMsg::Event(event)))) | Ok((true, Some(QueryMsg::Event(event)))) => {
                    if seen.insert(event.id) {
                        events.push(*event);
                    }
                }
                Ok((_, Some(QueryMsg::False(_)))) => {}
                Ok((false, None)) => extra_open = false,
                Ok((false, Some(msg))) => whole |= matches!(msg, QueryMsg::Eose),
                Ok((true, Some(QueryMsg::Eose))) => {
                    whole = true;
                    remaining -= 1;
                    if let Some(grace) = grace.filter(|_| !settling) {
                        settling = true;
                        deadline = deadline.min(Instant::now() + grace);
                    }
                }
                Ok((true, Some(QueryMsg::Refused | QueryMsg::Away))) => remaining -= 1,
                Ok((true, None)) | Err(_) => break,
            }
        }
        Read { events, whole }
    }

    /// Every event `filter` matches, in no order. A relay answers with its newest few
    /// hundred at most, and with an EOSE that doesn't say it stopped short, so each is
    /// asked again for what is older than the oldest it sent, until nothing is.
    ///
    /// Each on its own: paged together, what only one with small pages holds would be
    /// passed over, and one event dated 1970 would end the read for them all. A relay
    /// that refuses a page is asked again a few times, unless another has sent all it holds.
    pub async fn query_all(&self, relays: &[String], filter: Filter, limits: Limits) -> Read {
        let relays = normalize_all(relays);
        let late = self.shared().not_waited_for(&relays);
        let reading = Reading {
            limits,
            whole: watch::Sender::new(None),
            waited_for: AtomicUsize::new(relays.len() - late.len()),
            late: AtomicUsize::new(late.len()),
            found: Mutex::default(),
        };
        let mut reads: FuturesUnordered<_> = relays
            .iter()
            .map(|relay| {
                let (reading, filter) = (&reading, &filter);
                let left = if late.contains(relay) { &reading.late } else { &reading.waited_for };
                async move {
                    self.read_relay(relay, filter, left, reading).await;
                    left.fetch_sub(1, Ordering::Relaxed);
                }
            })
            .collect();
        let read = std::future::poll_fn(|cx| {
            loop {
                let next = reads.poll_next_unpin(cx);
                if reading.is_over() || matches!(next, Poll::Ready(None)) {
                    return Poll::Ready(());
                }
                if next.is_pending() {
                    return Poll::Pending;
                }
            }
        });
        let in_time = tokio::time::timeout(limits.total, read).await.is_ok();
        drop(reads);
        let found = reading.found.into_inner().unwrap_or_else(|e| e.into_inner());
        let holds_none = found.none && !found.some && !found.unsaid && in_time;
        Read { events: found.events, whole: holds_none || reading.whole.borrow().is_some() }
    }

    /// Read what one relay holds for `filter`, page by page, the newest first. It is one of
    /// those `left` to read.
    async fn read_relay(&self, relay: &str, filter: &Filter, left: &AtomicUsize, reading: &Reading) {
        let mut until = filter.until.map(|t| t.as_secs());
        let mut refusals = 0;
        let mut holds_some = false;
        for _ in 0..MAX_PAGES {
            let mut wanted = filter.clone().limit(wire::PAGE);
            wanted.until = until.map(Timestamp::from_secs);
            let page = self.read_page(relay, wanted, reading).await;
            holds_some |= page.holds_some;
            // How far back it went, if any further than the page before.
            let back = page.oldest.filter(|oldest| until.is_none_or(|t| *oldest < t));
            match (page.end, back) {
                (End::Full, _) => return,
                (End::Answered, _) if page.count < SHORT_PAGE => return reading.end(holds_some),
                (End::Answered, back) => {
                    // The second it stopped in may hold more, unless that is all this page
                    // was of.
                    let next = back.or_else(|| until?.checked_sub(1));
                    until = next.filter(|t| filter.since.is_none_or(|since| *t >= since.as_secs()));
                    if until.is_none() {
                        return reading.end(holds_some);
                    }
                    refusals = 0;
                }
                (_, Some(back)) => {
                    until = Some(back);
                    refusals = 0;
                }
                (End::Refused | End::Away, None) if refusals < REFUSALS => {
                    refusals += 1;
                    // One that is away won't be back so soon.
                    let is_passed_over = page.end == End::Away || reading.whole.borrow().is_some();
                    if is_passed_over {
                        left.fetch_sub(1, Ordering::Relaxed);
                    }
                    tokio::time::sleep(REFUSED_PAUSE).await;
                    if is_passed_over {
                        left.fetch_add(1, Ordering::Relaxed);
                    }
                }
                (End::Away, None) => return,
                (End::Refused | End::Late, None) => return reading.found().unsaid = true,
            }
        }
    }

    async fn read_page(&self, relay: &str, filter: Filter, reading: &Reading) -> Page {
        let mut heard = Instant::now();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut asked = Asked::new(self.shared());
        asked.ask(relay, vec![filter], tx);
        let mut whole = reading.whole.subscribe();
        let mut page = Page { count: 0, oldest: None, holds_some: false, end: End::Late };
        loop {
            let mut by = heard + reading.limits.page;
            let first_whole = *whole.borrow_and_update();
            if let (Some(grace), Some(at)) = (reading.limits.grace, first_whole) {
                by = by.min(heard.max(at) + grace);
            }
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(QueryMsg::Event(event)) => {
                        heard = Instant::now();
                        page.holds_some = true;
                        page.passed(event.created_at);
                        if !reading.keep(*event) {
                            page.end = End::Full;
                            return page;
                        }
                    }
                    Some(QueryMsg::False(at)) => page.passed(at),
                    Some(QueryMsg::Eose) => {
                        page.end = End::Answered;
                        return page;
                    }
                    Some(QueryMsg::Refused) => {
                        page.end = End::Refused;
                        return page;
                    }
                    Some(QueryMsg::Away) | None => {
                        page.end = End::Away;
                        return page;
                    }
                },
                Ok(()) = whole.changed() => {}
                () = tokio::time::sleep_until(by) => return page,
            }
        }
    }

    /// Publish to relays, waiting for OK until timeout. A relay that answers
    /// `auth-required` is authenticated against and sent the event once more.
    pub async fn publish(
        &self,
        relays: &[String],
        event: &Event,
        timeout: Duration,
    ) -> PublishResult {
        let deadline = Instant::now() + timeout;
        let mut offered = Offered::new(self.shared(), event);
        let pending: Vec<_> = normalize_all(relays).into_iter().map(|r| (offered.offer(&r, event), r)).collect();

        let mut result = PublishResult::default();
        for (rx, r) in pending {
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(Ok(()))) => result.accepted.push(r),
                Ok(Ok(Err(reason))) => result.rejected.push((r, reason)),
                Ok(Err(_)) => result.rejected.push((r, "relay task stopped".to_string())),
                Err(_) => result.rejected.push((r, "timeout".to_string())),
            }
        }
        result
    }

    /// Publish to relays and return as soon as ONE accepts, with its URL; the
    /// rest keep trying in the background until the deadline. Err carries every
    /// refusal when none accepted. This is Concord's broadcast rule: a stream
    /// event is durable once any relay of the community holds it.
    pub async fn publish_any(
        &self,
        relays: &[String],
        event: &Event,
        timeout: Duration,
    ) -> Result<String, Vec<(String, String)>> {
        let deadline = Instant::now() + timeout;
        let mut offered = Offered::new(self.shared(), event);
        let mut pending: FuturesUnordered<_> = normalize_all(relays)
            .into_iter()
            .map(|r| {
                let rx = offered.offer(&r, event);
                async move { (r, rx.await) }
            })
            .collect();

        let mut rejected = Vec::new();
        loop {
            match tokio::time::timeout_at(deadline, pending.next()).await {
                Ok(Some((r, Ok(Ok(()))))) => {
                    // The stragglers keep trying until the deadline.
                    tokio::spawn(async move {
                        let _offered = offered;
                        let mut pending = pending;
                        while let Ok(Some(_)) = tokio::time::timeout_at(deadline, pending.next()).await {}
                    });
                    return Ok(r);
                }
                Ok(Some((r, Ok(Err(reason))))) => rejected.push((r, reason)),
                Ok(Some((r, Err(_)))) => rejected.push((r, "relay task stopped".to_string())),
                Ok(None) => return Err(rejected),
                Err(_) => {
                    rejected.push(("*".to_string(), "timeout".to_string()));
                    return Err(rejected);
                }
            }
        }
    }

    /// One-shot query answered by the FIRST relay that completes with a match,
    /// rather than merged across all of them; empty after the timeout or when
    /// every relay came back empty.
    ///
    /// For self-certifying lookups (an invite bundle, a replaceable profile)
    /// waiting on the silent relays buys nothing and costs the whole timeout,
    /// and a relay that answers with nothing must not out-run one that holds
    /// the event, so an empty answer loses the race rather than winning it.
    pub async fn query_race(
        &self,
        relays: &[String],
        filters: Vec<Filter>,
        timeout: Duration,
    ) -> Vec<Event> {
        let deadline = Instant::now() + timeout;
        let relays = normalize_all(relays);
        let (tx, mut rx) = mpsc::unbounded_channel::<(usize, QueryMsg)>();
        let mut asked = Asked::new(self.shared());
        for (i, r) in relays.iter().enumerate() {
            let (qtx, mut qrx) = mpsc::unbounded_channel::<QueryMsg>();
            let tx = tx.clone();
            tokio::spawn(async move {
                while let Some(msg) = qrx.recv().await {
                    let done = msg.is_final();
                    if tx.send((i, msg)).is_err() || done {
                        break;
                    }
                }
            });
            asked.ask(r, filters.clone(), qtx);
        }
        drop(tx);

        let mut per_relay: Vec<Vec<Event>> = vec![Vec::new(); relays.len()];
        let mut remaining = relays.len();
        let mut winner = Vec::new();
        while remaining > 0 {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some((i, QueryMsg::Event(event)))) => per_relay[i].push(*event),
                Ok(Some((_, QueryMsg::False(_)))) => {}
                Ok(Some((i, QueryMsg::Refused | QueryMsg::Away | QueryMsg::Eose))) => {
                    remaining -= 1;
                    if !per_relay[i].is_empty() {
                        winner = std::mem::take(&mut per_relay[i]);
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }

        let mut seen = HashSet::new();
        winner.retain(|e| seen.insert(e.id));
        winner
    }

    /// Relays currently connected.
    pub fn connected(&self) -> Vec<String> {
        self.shared().lock().connected.iter().cloned().collect()
    }

    /// Per-relay counters, by normalized URL.
    pub fn stats(&self) -> BTreeMap<String, RelayStats> {
        self.shared().lock().stats.clone()
    }
}
