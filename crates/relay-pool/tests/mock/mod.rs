//! In-process mock relay.
//!
//! With `require_auth`, behaves like ditto-relay: sends an AUTH challenge on
//! connect, keeps a per-connection set of authenticated pubkeys, and closes any
//! REQ whose `authors` are not all authenticated.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use nostr::prelude::*;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_tungstenite::tungstenite::Message;

#[derive(Default)]
pub struct Log {
    /// Every REQ received: (sub id, filters).
    pub reqs: Vec<(String, Vec<Filter>)>,
    /// Pubkeys that authenticated successfully, in order.
    pub authed: Vec<PublicKey>,
    /// AUTH messages received, good or not.
    pub auths: usize,
    /// The most REQs open at once on one connection, those still to be answered included.
    pub most_open: usize,
    pub connections: usize,
}

/// What a relay does differently from a plain one.
#[derive(Clone, Default)]
pub struct Manners {
    /// The most events sent for a filter: when it doesn't ask for a number, and when it
    /// asks for more.
    pub caps: Option<(usize, usize)>,
    /// Sends all it has, whatever is asked for.
    pub deaf: bool,
    /// What it sends as its AUTH challenge.
    pub challenge: Option<String>,
}

/// An answer that stops after so many events, without an EOSE: the connection is
/// dropped there, or left open, or the REQ closed.
#[derive(Clone, Copy)]
pub enum Failure {
    Cut(usize),
    Stall(usize),
    Close(usize),
}

pub struct MockRelay {
    pub url: String,
    pub log: Arc<Mutex<Log>>,
    store: Arc<Mutex<Vec<Event>>>,
    live: broadcast::Sender<Event>,
    kill: watch::Sender<u64>,
    refuse: Arc<Mutex<(usize, String)>>,
    delay: Arc<Mutex<std::time::Duration>>,
    failure: Arc<Mutex<Option<Failure>>>,
    page_failure: Arc<Mutex<Option<(usize, Failure)>>>,
    open: Arc<Mutex<usize>>,
    manners: Arc<Mutex<Manners>>,
}

impl MockRelay {
    pub async fn start(require_auth: bool) -> MockRelay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Log::default()));
        let store = Arc::new(Mutex::new(Vec::new()));
        let (live, _) = broadcast::channel(1024);
        let (kill, _) = watch::channel(0);
        let refuse = Arc::new(Mutex::new((0, String::new())));
        let delay = Arc::new(Mutex::new(std::time::Duration::ZERO));
        let failure = Arc::new(Mutex::new(None));
        let page_failure = Arc::new(Mutex::new(None));
        let open = Arc::new(Mutex::new(0));
        let manners = Arc::new(Mutex::new(Manners::default()));
        let relay = MockRelay {
            url: url.clone(),
            log: log.clone(),
            store: store.clone(),
            live: live.clone(),
            kill: kill.clone(),
            refuse: refuse.clone(),
            delay: delay.clone(),
            failure: failure.clone(),
            page_failure: page_failure.clone(),
            open: open.clone(),
            manners: manners.clone(),
        };
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let ctx = Ctx {
                    url: RelayUrl::parse(&url).unwrap(),
                    require_auth,
                    log: log.clone(),
                    store: store.clone(),
                    live: live.subscribe(),
                    kill: kill.subscribe(),
                    live_tx: live.clone(),
                    refuse: refuse.clone(),
                    delay: delay.clone(),
                    failure: failure.clone(),
                    page_failure: page_failure.clone(),
                    open: open.clone(),
                    manners: manners.lock().unwrap().clone(),
                };
                tokio::spawn(async move {
                    if let Ok(ws) = tokio_tungstenite::accept_async(tcp).await {
                        ctx.serve(ws).await;
                    }
                });
            }
        });
        relay
    }

    pub fn urls(&self) -> Vec<String> {
        vec![self.url.clone()]
    }

    pub fn store(&self, event: Event) {
        self.store.lock().unwrap().push(event);
    }

    /// Store an event and push it to matching live subscriptions.
    pub fn inject(&self, event: Event) {
        self.store(event.clone());
        let _ = self.live.send(event);
    }

    /// CLOSE the next `n` REQs with `reason`, as a rate limiter or a full
    /// connection does.
    pub fn refuse_next_reqs(&self, n: usize, reason: &str) {
        *self.refuse.lock().unwrap() = (n, reason.to_string());
    }

    /// Answer every REQ only after `delay`, like a relay under load.
    pub fn answer_after(&self, delay: std::time::Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    /// Fail the next answer to a standing REQ.
    pub fn fail_next_answer(&self, failure: Failure) {
        *self.failure.lock().unwrap() = Some(failure);
    }

    /// Fail one of the next answers to a query, after `well` that go well.
    pub fn fail_page(&self, well: usize, failure: Failure) {
        *self.page_failure.lock().unwrap() = Some((well, failure));
    }

    /// How it behaves from its next connection on.
    pub fn behave(&self, manners: Manners) {
        *self.manners.lock().unwrap() = manners;
    }

    /// Drop every open connection.
    pub fn drop_connections(&self) {
        self.kill.send_modify(|n| *n += 1);
    }

    /// Every standing REQ received. Subscriptions are merged into the pool's
    /// own REQs, whose ids start `w.`; one-shot queries use random ids.
    pub fn standing_reqs(&self) -> Vec<Vec<Filter>> {
        self.log
            .lock()
            .unwrap()
            .reqs
            .iter()
            .filter(|(id, _)| id.starts_with("w."))
            .map(|(_, f)| f.clone())
            .collect()
    }

    /// Standing REQs open now, on every connection.
    pub fn open_standing(&self) -> usize {
        *self.open.lock().unwrap()
    }

    pub fn authed(&self) -> Vec<PublicKey> {
        self.log.lock().unwrap().authed.clone()
    }

    pub fn connections(&self) -> usize {
        self.log.lock().unwrap().connections
    }
}

struct Ctx {
    url: RelayUrl,
    require_auth: bool,
    log: Arc<Mutex<Log>>,
    store: Arc<Mutex<Vec<Event>>>,
    live: broadcast::Receiver<Event>,
    live_tx: broadcast::Sender<Event>,
    kill: watch::Receiver<u64>,
    refuse: Arc<Mutex<(usize, String)>>,
    delay: Arc<Mutex<std::time::Duration>>,
    failure: Arc<Mutex<Option<Failure>>>,
    page_failure: Arc<Mutex<Option<(usize, Failure)>>>,
    open: Arc<Mutex<usize>>,
    manners: Manners,
}

fn standing(id: &str) -> bool {
    id.starts_with("w.")
}

fn matches(filters: &[Filter], event: &Event) -> bool {
    filters
        .iter()
        .any(|f| f.match_event(event, MatchEventOptions::default()))
}

impl Ctx {
    async fn serve(mut self, ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>) {
        self.log.lock().unwrap().connections += 1;
        let (mut sink, mut stream) = ws.split();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<String>();
        let writer = tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                if sink.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });
        let send = |m: RelayMessage<'_>| {
            let _ = out_tx.send(m.as_json());
        };

        let challenge = self.manners.challenge.clone().unwrap_or_else(|| SubscriptionId::generate().to_string());
        if self.require_auth {
            send(RelayMessage::auth(challenge.clone()));
        }
        let mut authed: HashSet<PublicKey> = HashSet::new();
        let mut subs: HashMap<String, Vec<Filter>> = HashMap::new();
        self.kill.mark_unchanged();

        loop {
            tokio::select! {
                _ = self.kill.changed() => break,
                ev = self.live.recv() => {
                    let Ok(ev) = ev else { continue };
                    for (id, filters) in &subs {
                        if matches(filters, &ev) {
                            send(RelayMessage::event(SubscriptionId::new(id), ev.clone()));
                        }
                    }
                }
                msg = stream.next() => {
                    let Some(Ok(msg)) = msg else { break };
                    let Message::Text(text) = msg else { continue };
                    let Ok(cmsg) = ClientMessage::from_json(text.as_str()) else {
                        send(RelayMessage::notice("bad message"));
                        continue;
                    };
                    match cmsg {
                        ClientMessage::Auth(event) => {
                            self.log.lock().unwrap().auths += 1;
                            let ok = event.verify().is_ok()
                                && nip42::is_valid_auth_event(&event, &self.url, &challenge);
                            if ok {
                                authed.insert(event.pubkey);
                                self.log.lock().unwrap().authed.push(event.pubkey);
                                send(RelayMessage::ok(event.id, true, ""));
                            } else {
                                send(RelayMessage::ok(event.id, false, "invalid: bad auth"));
                            }
                        }
                        ClientMessage::Req { subscription_id, filters } => {
                            let id = subscription_id.to_string();
                            let filters: Vec<Filter> = filters.into_iter().map(|f| f.into_owned()).collect();
                            self.log.lock().unwrap().reqs.push((id.clone(), filters.clone()));
                            let refusal = {
                                let mut refuse = self.refuse.lock().unwrap();
                                (refuse.0 > 0).then(|| {
                                    refuse.0 -= 1;
                                    refuse.1.clone()
                                })
                            };
                            if let Some(reason) = refusal {
                                if subs.remove(&id).is_some() && standing(&id) {
                                    *self.open.lock().unwrap() -= 1;
                                }
                                send(RelayMessage::closed(SubscriptionId::new(&id), &reason));
                                continue;
                            }
                            if self.require_auth {
                                let all_authed = filters.iter().all(|f| {
                                    f.authors.as_ref().is_none_or(|a| a.iter().all(|pk| authed.contains(pk)))
                                });
                                if !all_authed {
                                    if subs.remove(&id).is_some() && standing(&id) {
                                        *self.open.lock().unwrap() -= 1;
                                    }
                                    send(RelayMessage::closed(
                                        SubscriptionId::new(&id),
                                        "auth-required: all authors must be authenticated",
                                    ));
                                    continue;
                                }
                            }
                            let delay = *self.delay.lock().unwrap();
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            let mut stored: Vec<Event> = self.store.lock().unwrap().clone();
                            // NIP-01: the newest first, and the lowest id of one second.
                            stored.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
                            if !self.manners.deaf {
                                let mut sent = HashSet::new();
                                for f in &filters {
                                    let most = match (self.manners.caps, f.limit) {
                                        (Some((_, most)), Some(asked)) => asked.min(most),
                                        (Some((most, _)), None) => most,
                                        (None, asked) => asked.unwrap_or(usize::MAX),
                                    };
                                    let one = std::slice::from_ref(f);
                                    sent.extend(stored.iter().filter(|e| matches(one, e)).take(most).map(|e| e.id));
                                }
                                stored.retain(|e| sent.contains(&e.id));
                            }
                            let failure = if standing(&id) {
                                self.failure.lock().unwrap().take()
                            } else {
                                let mut failure = self.page_failure.lock().unwrap();
                                match &mut *failure {
                                    Some((well, _)) if *well > 0 => {
                                        *well -= 1;
                                        None
                                    }
                                    _ => failure.take().map(|(_, failure)| failure),
                                }
                            };
                            let most = match failure {
                                Some(Failure::Cut(n) | Failure::Stall(n) | Failure::Close(n)) => n,
                                None => usize::MAX,
                            };
                            for ev in stored.into_iter().take(most) {
                                send(RelayMessage::event(SubscriptionId::new(&id), ev));
                            }
                            match failure {
                                Some(Failure::Cut(_)) => {
                                    // Written before the connection goes.
                                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                    break;
                                }
                                Some(Failure::Stall(_)) => {}
                                Some(Failure::Close(_)) => {
                                    send(RelayMessage::closed(SubscriptionId::new(&id), "error: too slow"));
                                    continue;
                                }
                                None => send(RelayMessage::eose(SubscriptionId::new(&id))),
                            }
                            if subs.insert(id.clone(), filters).is_none() && standing(&id) {
                                *self.open.lock().unwrap() += 1;
                            }
                            let mut log = self.log.lock().unwrap();
                            log.most_open = log.most_open.max(subs.len());
                        }
                        ClientMessage::Close(id) => {
                            if subs.remove(id.as_str()).is_some() && standing(id.as_str()) {
                                *self.open.lock().unwrap() -= 1;
                            }
                        }
                        ClientMessage::Event(event) => {
                            let event = event.into_owned();
                            if self.require_auth && !authed.contains(&event.pubkey) {
                                send(RelayMessage::ok(event.id, false, "ERROR: auth-required: sign in first"));
                            } else if event.content == "reject" {
                                send(RelayMessage::ok(event.id, false, "blocked: nope"));
                            } else {
                                send(RelayMessage::ok(event.id, true, ""));
                                self.store.lock().unwrap().push(event.clone());
                                let _ = self.live_tx.send(event);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        *self.open.lock().unwrap() -= subs.keys().filter(|id| standing(id)).count();
        writer.abort();
    }
}
