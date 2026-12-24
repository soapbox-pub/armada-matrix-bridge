mod mock;

use std::time::Duration;

use mock::{Failure, Manners, MockRelay};
use nostr::prelude::*;
use relay_pool::{AddressGuard, Limits, Pool, PoolEvent};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{Instant, timeout};

const WAIT: Duration = Duration::from_secs(10);
/// How far before the newest event it has the pool asks a relay again.
const OVERLAP: u64 = 300;

fn note(keys: &Keys, kind: u16, content: &str, created_at: u64) -> Event {
    EventBuilder::new(Kind::from(kind), content)
        .custom_created_at(Timestamp::from_secs(created_at))
        .finalize(keys)
        .unwrap()
}

/// Next Event/Eose for `sub_id`, skipping connection events.
async fn next_sub_event(rx: &mut UnboundedReceiver<PoolEvent>, sub_id: &str) -> PoolEvent {
    loop {
        let ev = timeout(WAIT, rx.recv())
            .await
            .expect("timed out")
            .expect("closed");
        match &ev {
            PoolEvent::Event { sub_id: s, .. } | PoolEvent::Eose { sub_id: s, .. }
                if s == sub_id =>
            {
                return ev;
            }
            _ => {}
        }
    }
}

/// Collect events for `sub_id` until `eoses` EOSEs have arrived.
async fn collect_until_eose(
    rx: &mut UnboundedReceiver<PoolEvent>,
    sub_id: &str,
    eoses: usize,
) -> Vec<Event> {
    let mut events = Vec::new();
    let mut seen_eose = 0;
    while seen_eose < eoses {
        match next_sub_event(rx, sub_id).await {
            PoolEvent::Event { event, .. } => events.push(event),
            PoolEvent::Eose { .. } => seen_eose += 1,
            _ => unreachable!(),
        }
    }
    events
}

/// Assert nothing for `sub_id` arrives within `d`.
async fn assert_quiet(rx: &mut UnboundedReceiver<PoolEvent>, sub_id: &str, d: Duration) {
    let deadline = Instant::now() + d;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Err(_) => return,
            Ok(None) => panic!("closed"),
            Ok(Some(PoolEvent::Event {
                sub_id: s, event, ..
            })) if s == sub_id => {
                panic!("unexpected event {}", event.id)
            }
            Ok(Some(PoolEvent::Eose { sub_id: s, .. })) if s == sub_id => panic!("unexpected EOSE"),
            Ok(Some(_)) => {}
        }
    }
}

#[tokio::test]
async fn subscribe_receives_stored_live_and_eose() {
    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    let stored = note(&author, 1, "stored", 1_700_000_000);
    relay.store(stored.clone());
    relay.store(note(&author, 7, "other kind", 1_700_000_000));

    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);

    match next_sub_event(&mut rx, "s").await {
        PoolEvent::Event {
            event, relay: r, ..
        } => {
            assert_eq!(event.id, stored.id);
            assert_eq!(r, relay.url);
        }
        other => panic!("expected event, got {other:?}"),
    }
    assert!(matches!(
        next_sub_event(&mut rx, "s").await,
        PoolEvent::Eose { .. }
    ));
    assert_eq!(pool.connected(), vec![relay.url.clone()]);

    let live = note(&author, 1, "live", 1_700_000_100);
    relay.inject(live.clone());
    match next_sub_event(&mut rx, "s").await {
        PoolEvent::Event { event, .. } => assert_eq!(event.id, live.id),
        other => panic!("expected event, got {other:?}"),
    }

    pool.unsubscribe("s");
    tokio::time::sleep(Duration::from_millis(100)).await;
    relay.inject(note(&author, 1, "after unsubscribe", 1_700_000_200));
    assert_quiet(&mut rx, "s", Duration::from_millis(300)).await;
}

#[tokio::test]
async fn dedups_across_relays() {
    let a = MockRelay::start(false).await;
    let b = MockRelay::start(false).await;
    let author = Keys::generate();
    let shared = note(&author, 1, "both", 1_700_000_000);
    let only_b = note(&author, 1, "only b", 1_700_000_001);
    a.store(shared.clone());
    b.store(shared.clone());
    b.store(only_b.clone());

    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe(
        "s",
        &[a.url.clone(), b.url.clone()],
        vec![Filter::new().kind(Kind::TextNote)],
    );

    let events = collect_until_eose(&mut rx, "s", 2).await;
    let mut ids: Vec<EventId> = events.iter().map(|e| e.id).collect();
    ids.sort();
    let mut expected = vec![shared.id, only_b.id];
    expected.sort();
    assert_eq!(ids, expected);

    // A live event arriving from both relays is still delivered once.
    let live = note(&author, 1, "live both", 1_700_000_002);
    a.inject(live.clone());
    b.inject(live.clone());
    match next_sub_event(&mut rx, "s").await {
        PoolEvent::Event { event, .. } => assert_eq!(event.id, live.id),
        other => panic!("expected event, got {other:?}"),
    }
    assert_quiet(&mut rx, "s", Duration::from_millis(300)).await;
}

#[tokio::test]
async fn query_returns_at_eose() {
    let a = MockRelay::start(false).await;
    let b = MockRelay::start(false).await;
    let author = Keys::generate();
    let e1 = note(&author, 1, "one", 1_700_000_000);
    let e2 = note(&author, 1, "two", 1_700_000_001);
    a.store(e1.clone());
    a.store(e2.clone());
    b.store(e2.clone());
    a.store(note(&Keys::generate(), 1, "someone else", 1_700_000_002));

    let (pool, mut rx) = Pool::new(Keys::generate());
    let start = Instant::now();
    let events = pool
        .query(
            &[a.url.clone(), b.url.clone()],
            vec![Filter::new().author(author.public_key())],
            Duration::from_secs(10),
        )
        .await;
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "query waited for timeout"
    );
    let mut ids: Vec<EventId> = events.iter().map(|e| e.id).collect();
    ids.sort();
    let mut expected = vec![e1.id, e2.id];
    expected.sort();
    assert_eq!(ids, expected);

    // Queries emit no subscription events.
    while let Ok(ev) = rx.try_recv() {
        assert!(
            matches!(ev, PoolEvent::Connected { .. }),
            "unexpected {ev:?}"
        );
    }
}

#[tokio::test]
async fn query_times_out_on_unreachable_relay() {
    let (pool, _rx) = Pool::new(Keys::generate());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);
    let start = Instant::now();
    let events = pool
        .query(&[dead], vec![Filter::new()], Duration::from_secs(5))
        .await;
    assert!(events.is_empty());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "connection failure should end the query"
    );
}

/// A guarded pool judges the addresses it is about to dial, and dials no
/// other: refused, the relay is never reached at all.
#[tokio::test]
async fn a_guarded_pool_dials_only_the_addresses_its_guard_admits() {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    let stored = note(&author, 1, "one", 1_700_000_000);
    relay.store(stored.clone());
    let filter = || vec![Filter::new().author(author.public_key())];

    let asked = Arc::new(Mutex::new(Vec::new()));
    let refuse: AddressGuard = {
        let asked = asked.clone();
        Arc::new(move |url: &str, ips: &[IpAddr]| {
            asked.lock().unwrap().push((url.to_string(), ips.to_vec()));
            false
        })
    };
    let (pool, _rx) = Pool::guarded(Keys::generate(), refuse);
    assert!(pool.query(std::slice::from_ref(&relay.url), filter(), Duration::from_secs(5)).await.is_empty());
    assert_eq!(relay.connections(), 0);
    let url = relay_pool::normalize_relay_url(&relay.url).unwrap();
    assert_eq!(asked.lock().unwrap().clone(), vec![(url, vec![IpAddr::from([127, 0, 0, 1])])]);

    let loopback: AddressGuard = Arc::new(|_: &str, ips: &[IpAddr]| ips.iter().all(|ip| ip.is_loopback()));
    let (pool, _rx) = Pool::guarded(Keys::generate(), loopback);
    let events = pool.query(std::slice::from_ref(&relay.url), filter(), Duration::from_secs(5)).await;
    assert_eq!(events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![stored.id]);
}

/// A guarded pool resolves a relay's name itself, and asks the guard about an
/// IPv6 literal's own address, unbracketed for the resolver.
#[tokio::test]
async fn a_guarded_pool_resolves_names_and_bare_ipv6_literals() {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    let stored = note(&author, 1, "one", 1_700_000_000);
    relay.store(stored.clone());
    let port = relay.url.rsplit(':').next().unwrap().to_string();

    let asked = Arc::new(Mutex::new(Vec::<(String, Vec<IpAddr>)>::new()));
    let loopback: AddressGuard = {
        let asked = asked.clone();
        Arc::new(move |url: &str, ips: &[IpAddr]| {
            asked.lock().unwrap().push((url.to_owned(), ips.to_vec()));
            ips.iter().all(|ip| ip.is_loopback())
        })
    };
    let (pool, _rx) = Pool::guarded(Keys::generate(), loopback);
    let filter = vec![Filter::new().author(author.public_key())];
    let events = pool.query(&[format!("ws://localhost:{port}")], filter, Duration::from_secs(5)).await;
    assert_eq!(events.iter().map(|e| e.id).collect::<Vec<_>>(), vec![stored.id]);
    let v6 = format!("ws://[::1]:{port}");
    let _ = pool.query(std::slice::from_ref(&v6), vec![Filter::new()], Duration::from_secs(2)).await;
    let v6 = relay_pool::normalize_relay_url(&v6).unwrap();
    let for_v6: Vec<Vec<IpAddr>> = asked.lock().unwrap().iter().filter(|(url, _)| *url == v6).map(|(_, ips)| ips.clone()).collect();
    assert!(!for_v6.is_empty() && for_v6.iter().all(|ips| ips[..] == [IpAddr::from(std::net::Ipv6Addr::LOCALHOST)]), "{for_v6:?}");
}

/// A relay refusing connections (a 429, say) is retried on the backoff, not
/// once per query: a pool that only queries had no backoff at all, and every
/// query reconnected to a relay already refusing it.
#[tokio::test]
async fn refused_relay_is_not_redialed_per_query() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refusing = format!("ws://{}", listener.local_addr().unwrap());
    let dials = Arc::new(AtomicUsize::new(0));
    let counted = dials.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let (pool, _rx) = Pool::new(Keys::generate());
    let start = Instant::now();
    for _ in 0..5 {
        let events = pool
            .query(std::slice::from_ref(&refusing), vec![Filter::new()], Duration::from_secs(5))
            .await;
        assert!(events.is_empty());
    }
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "queries during the backoff should fail at once, took {:?}",
        start.elapsed()
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let refused = pool.publish(&[refusing], &note(&Keys::generate(), 1, "x", 1), Duration::from_secs(5)).await;
    assert!(refused.accepted.is_empty() && refused.rejected.len() == 1);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}

/// A subscription a relay closes for a transient reason is re-sent on a
/// backoff, and delivers once the relay takes it; one it closes for good is
/// left closed.
#[tokio::test]
async fn rate_limited_subscription_is_resent() {
    let relay = MockRelay::start(false).await;
    let (pool, mut rx) = Pool::new(Keys::generate());
    relay.refuse_next_reqs(1, "rate-limited: too many subscriptions");
    pool.subscribe("s", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);
    // The re-sent REQ is answered with EOSE like any other.
    assert!(matches!(next_sub_event(&mut rx, "s").await, PoolEvent::Eose { .. }));
    assert_eq!(relay.standing_reqs().len(), 2);
    let stats = pool.stats()[&relay.url].clone();
    assert_eq!((stats.refused, stats.closed, stats.connects), (1, 0, 1), "{stats:?}");
    assert!(stats.connected);
    let keys = Keys::generate();
    relay.inject(note(&keys, 1, "after the limiter", 1_700_000_000));
    match next_sub_event(&mut rx, "s").await {
        PoolEvent::Event { event, .. } => assert_eq!(event.content, "after the limiter"),
        other => panic!("expected the event, got {other:?}"),
    }
}

#[tokio::test]
async fn blocked_subscription_is_not_resent() {
    let relay = MockRelay::start(false).await;
    let (pool, mut rx) = Pool::new(Keys::generate());
    relay.refuse_next_reqs(1, "blocked: not here");
    pool.subscribe("s", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);
    assert_quiet(&mut rx, "s", Duration::from_secs(9)).await;
    assert_eq!(relay.standing_reqs().len(), 1);
}

/// A relay that accepts TCP and never completes the websocket handshake.
async fn silent_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    url
}

#[tokio::test]
async fn settled_query_does_not_wait_for_a_silent_relay() {
    let relay = MockRelay::start(false).await;
    relay.store(note(&Keys::generate(), 1, "here", 1_700_000_000));
    let (pool, _rx) = Pool::new(Keys::generate());
    let start = Instant::now();
    let events = pool
        .query_settled(&[relay.url.clone(), silent_relay().await], vec![Filter::new()], Duration::from_secs(10), Duration::from_millis(500))
        .await
        .events;
    assert_eq!(events.len(), 1);
    assert!(start.elapsed() < Duration::from_secs(3), "waited {:?}", start.elapsed());
}

/// A relay that fails at once is not an answer: it must not start the grace
/// period and cut off a slower relay that does answer.
#[tokio::test]
async fn a_failing_relay_does_not_start_the_settle_clock() {
    let slow = MockRelay::start(false).await;
    slow.store(note(&Keys::generate(), 1, "slow but here", 1_700_000_000));
    slow.answer_after(Duration::from_millis(1500));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);
    let (pool, _rx) = Pool::new(Keys::generate());
    let settled = async |relays: &[String]| {
        let read = pool.query_settled(relays, vec![Filter::new()], Duration::from_secs(10), Duration::from_millis(200)).await;
        (read.events.len(), read.whole)
    };
    assert_eq!(settled(&[dead.clone(), slow.url.clone()]).await, (1, true));
    // Nothing from no one isn't nothing.
    assert_eq!(settled(&[dead]).await, (0, false));
}

#[tokio::test]
async fn publish_accepted_and_rejected() {
    let relay = MockRelay::start(false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("ws://{}", listener.local_addr().unwrap());
    drop(listener);

    let keys = Keys::generate();
    let (pool, _rx) = Pool::new(keys.clone());

    let good = note(&keys, 1, "hello", 1_700_000_000);
    let res = pool
        .publish(
            &[relay.url.clone(), dead.clone()],
            &good,
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(res.accepted, vec![relay.url.clone()]);
    assert_eq!(res.rejected.len(), 1);
    assert_eq!(res.rejected[0].0, dead);

    let bad = note(&keys, 1, "reject", 1_700_000_000);
    let res = pool
        .publish(&relay.urls(), &bad, Duration::from_secs(5))
        .await;
    assert!(res.accepted.is_empty());
    assert_eq!(
        res.rejected,
        vec![(relay.url.clone(), "blocked: nope".to_string())]
    );
}

#[tokio::test]
async fn nip42_authenticates_every_stream_key() {
    let relay = MockRelay::start(true).await;
    let main = Keys::generate();
    let s1 = Keys::generate();
    let s2 = Keys::generate();
    let unrelated = Keys::generate();
    let w1 = note(&s1, 1059, "wrap 1", 1_700_000_000);
    let w2 = note(&s2, 1059, "wrap 2", 1_700_000_001);
    relay.store(w1.clone());
    relay.store(w2.clone());

    let (pool, mut rx) = Pool::new(main.clone());
    pool.register_auth_keys(&relay.urls(), vec![s1.clone(), s2.clone()]);
    // Scoped to another relay; must not be sent here.
    pool.register_auth_keys(
        &["wss://elsewhere.example".to_string()],
        vec![unrelated.clone()],
    );

    let filter = Filter::new()
        .kind(Kind::GiftWrap)
        .authors([s1.public_key(), s2.public_key()]);
    pool.subscribe("concord", &relay.urls(), vec![filter.clone()]);

    let events = collect_until_eose(&mut rx, "concord", 1).await;
    let mut ids: Vec<EventId> = events.iter().map(|e| e.id).collect();
    ids.sort();
    let mut expected = vec![w1.id, w2.id];
    expected.sort();
    assert_eq!(ids, expected);

    let authed = relay.authed();
    for pk in [main.public_key(), s1.public_key(), s2.public_key()] {
        assert!(authed.contains(&pk), "{pk} did not authenticate");
    }
    assert!(!authed.contains(&unrelated.public_key()));
    assert_eq!(authed.len(), 3, "keys authenticated more than once");

    // Usually AUTH completes inside the settle and the first REQ is served;
    // if it was refused, the retry after AUTH was.
    assert!(!relay.standing_reqs().is_empty());

    // Query and publish on the already-authenticated connection.
    let got = pool
        .query(&relay.urls(), vec![filter], Duration::from_secs(5))
        .await;
    assert_eq!(got.len(), 2);
    let w3 = note(&s1, 1059, "wrap 3", 1_700_000_002);
    let res = pool
        .publish(&relay.urls(), &w3, Duration::from_secs(5))
        .await;
    assert_eq!(res.accepted, vec![relay.url.clone()]);
}

#[tokio::test]
async fn nip42_query_and_publish_on_fresh_connection() {
    let relay = MockRelay::start(true).await;
    let main = Keys::generate();
    let s1 = Keys::generate();
    relay.store(note(&s1, 1059, "wrap", 1_700_000_000));

    let (pool, _rx) = Pool::new(main);
    pool.register_auth_keys(&relay.urls(), vec![s1.clone()]);

    let got = pool
        .query(
            &relay.urls(),
            vec![Filter::new().author(s1.public_key())],
            Duration::from_secs(5),
        )
        .await;
    assert_eq!(got.len(), 1);

    // A key the relay never saw AUTH for: publish is refused after one retry.
    let stranger = Keys::generate();
    let ev = note(&stranger, 1059, "nope", 1_700_000_000);
    let res = pool
        .publish(&relay.urls(), &ev, Duration::from_secs(5))
        .await;
    assert!(res.accepted.is_empty());
    assert!(
        res.rejected[0].1.contains("auth-required"),
        "{:?}",
        res.rejected
    );

    // Query for an unauthenticated author ends without waiting for the timeout.
    let start = Instant::now();
    let got = pool
        .query(
            &relay.urls(),
            vec![Filter::new().author(stranger.public_key())],
            Duration::from_secs(5),
        )
        .await;
    assert!(got.is_empty());
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn late_key_registration_triggers_auth_and_resubscribe() {
    let relay = MockRelay::start(true).await;
    let main = Keys::generate();
    let s1 = Keys::generate();
    let s2 = Keys::generate();
    let w1 = note(&s1, 1059, "wrap 1", 1_700_000_000);
    let w2 = note(&s2, 1059, "wrap 2", 1_700_000_001);
    relay.store(w1.clone());
    relay.store(w2.clone());

    let (pool, mut rx) = Pool::new(main);
    pool.register_auth_keys(&relay.urls(), vec![s1.clone()]);
    pool.subscribe(
        "concord",
        &relay.urls(),
        vec![Filter::new().authors([s1.public_key(), s2.public_key()])],
    );

    // s2 is not authenticated, so the relay keeps refusing.
    assert_quiet(&mut rx, "concord", Duration::from_millis(800)).await;
    assert!(!relay.authed().contains(&s2.public_key()));

    pool.register_auth_keys(&relay.urls(), vec![s2.clone()]);
    let events = collect_until_eose(&mut rx, "concord", 1).await;
    assert_eq!(events.len(), 2);
    assert!(relay.authed().contains(&s2.public_key()));
    assert_eq!(
        relay.connections(),
        1,
        "should reuse the existing connection"
    );

    // Registering again is a no-op.
    let before = relay.authed().len();
    pool.register_auth_keys(&relay.urls(), vec![s2.clone()]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(relay.authed().len(), before);
}

#[tokio::test]
async fn reconnect_resubscribes_with_since() {
    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    let newest = 1_700_000_000;
    let e1 = note(&author, 1, "old", newest - 2 * OVERLAP);
    let e2 = note(&author, 1, "newest", newest);
    relay.store(e1.clone());
    relay.store(e2.clone());

    let (pool, mut rx) = Pool::new(Keys::generate());
    let original_since = Timestamp::from_secs(1_600_000_000);
    pool.subscribe(
        "s",
        &relay.urls(),
        vec![
            Filter::new().kind(Kind::TextNote).since(original_since),
            Filter::new()
                .kind(Kind::TextNote)
                .since(Timestamp::from_secs(1_800_000_000)),
            Filter::new().kind(Kind::Reaction),
        ],
    );
    let events = collect_until_eose(&mut rx, "s", 1).await;
    assert_eq!(events.len(), 2);

    relay.drop_connections();
    loop {
        let ev = timeout(WAIT, rx.recv()).await.unwrap().unwrap();
        if matches!(ev, PoolEvent::Disconnected { .. }) {
            break;
        }
    }
    loop {
        let ev = timeout(WAIT, rx.recv()).await.unwrap().unwrap();
        if matches!(ev, PoolEvent::Connected { .. }) {
            break;
        }
    }
    // The relay resends e2 (inside the overlap window), but it was already delivered.
    let events = collect_until_eose(&mut rx, "s", 1).await;
    assert!(events.is_empty(), "redelivered {events:?}");

    let reqs = relay.standing_reqs();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0][0].since, Some(original_since));
    let raised = Timestamp::from_secs(newest - OVERLAP);
    assert_eq!(reqs[1][0].since, Some(raised));
    // Never lowered below the original.
    assert_eq!(reqs[1][1].since, Some(Timestamp::from_secs(1_800_000_000)));
    // Filters without since get one.
    assert_eq!(reqs[1][2].since, Some(raised));

    // Live events still flow after reconnect.
    let live = note(&author, 1, "live", newest + 10);
    relay.inject(live.clone());
    match next_sub_event(&mut rx, "s").await {
        PoolEvent::Event { event, .. } => assert_eq!(event.id, live.id),
        other => panic!("expected event, got {other:?}"),
    }
}

#[tokio::test]
async fn an_event_dated_ahead_does_not_silence_a_resent_req() {
    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    let now = Timestamp::now().as_secs();
    let ahead = note(&author, 1, "next year", now + 365 * 24 * 60 * 60);
    relay.store(ahead.clone());

    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);
    assert_eq!(collect_until_eose(&mut rx, "s", 1).await, [ahead]);

    relay.drop_connections();
    while !matches!(timeout(WAIT, rx.recv()).await.unwrap().unwrap(), PoolEvent::Connected { .. }) {}
    collect_until_eose(&mut rx, "s", 1).await;
    let since = relay.standing_reqs()[1][0].since.expect("resumes from what it has seen");
    assert!(since.as_secs() <= Timestamp::now().as_secs(), "resumed from {since}");

    let live = note(&author, 1, "today", now);
    relay.inject(live.clone());
    match next_sub_event(&mut rx, "s").await {
        PoolEvent::Event { event, .. } => assert_eq!(event.id, live.id),
        other => panic!("expected the message sent today, got {other:?}"),
    }
}

#[tokio::test]
async fn publish_any_returns_on_first_accept() {
    let relay = MockRelay::start(false).await;
    // A relay that accepts the TCP connection and then never speaks.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_url = format!("ws://{}", silent.local_addr().unwrap());
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = silent.accept().await {
            held.push(sock);
        }
    });

    let keys = Keys::generate();
    let (pool, _rx) = Pool::new(keys.clone());
    let started = Instant::now();
    let got = pool
        .publish_any(&[silent_url.clone(), relay.url.clone()], &note(&keys, 1, "hi", 1_700_000_000), Duration::from_secs(8))
        .await;
    assert_eq!(got, Ok(relay.url.clone()));
    assert!(started.elapsed() < Duration::from_secs(4), "waited on the silent relay");

    let refused = pool
        .publish_any(&relay.urls(), &note(&keys, 1, "reject", 1_700_000_000), Duration::from_secs(5))
        .await;
    assert_eq!(refused, Err(vec![(relay.url.clone(), "blocked: nope".to_string())]));
}

#[tokio::test]
async fn query_race_skips_empty_answers() {
    let empty = MockRelay::start(false).await;
    let holder = MockRelay::start(false).await;
    let author = Keys::generate();
    let stored = note(&author, 1, "bundle", 1_700_000_000);
    holder.store(stored.clone());

    let (pool, _rx) = Pool::new(Keys::generate());
    let filter = Filter::new().author(author.public_key());
    let got = pool
        .query_race(&[empty.url.clone(), holder.url.clone()], vec![filter.clone()], Duration::from_secs(5))
        .await;
    assert_eq!(got.iter().map(|e| e.id).collect::<Vec<_>>(), vec![stored.id]);

    let none = pool.query_race(&empty.urls(), vec![filter], Duration::from_secs(5)).await;
    assert!(none.is_empty());
}

/// Many subscriptions share a REQ, and each still hears only what its own
/// filters ask for: a REQ per subscription met the relays' cap of 20 per
/// connection, and their per-IP subscription limits (2026-10-16).
#[tokio::test]
async fn subscriptions_share_a_req_and_are_routed_by_their_own_filters() {
    let relay = MockRelay::start(false).await;
    let (pool, mut rx) = Pool::new(Keys::generate());
    let authors: Vec<Keys> = (0..40).map(|_| Keys::generate()).collect();
    for (i, a) in authors.iter().enumerate() {
        pool.subscribe(&format!("s{i}"), &relay.urls(), vec![Filter::new().kind(Kind::GiftWrap).author(a.public_key())]);
    }
    // Gathered and sent as one REQ, answered once per subscription.
    let mut answered = std::collections::BTreeSet::new();
    while answered.len() < 40 {
        if let PoolEvent::Eose { sub_id, .. } = timeout(WAIT, rx.recv()).await.unwrap().unwrap() {
            assert!(answered.insert(sub_id), "answered twice");
        }
    }
    assert_eq!(relay.open_standing(), 1);
    assert_eq!(relay.standing_reqs().len(), 1);

    relay.inject(note(&authors[7], 1059, "for seven", 1_700_000_000));
    match next_sub_event(&mut rx, "s7").await {
        PoolEvent::Event { event, sub_id, .. } => assert_eq!((sub_id.as_str(), event.content.as_str()), ("s7", "for seven")),
        other => panic!("expected the event, got {other:?}"),
    }
    assert_quiet(&mut rx, "s8", Duration::from_millis(300)).await;

    // Leaving re-sends the bin without it; the rest keep hearing.
    pool.unsubscribe("s7");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(relay.open_standing(), 1, "the replaced REQ was closed");
    let last = relay.standing_reqs().pop().unwrap();
    assert!(last.iter().all(|f| !f.authors.as_ref().unwrap().contains(&authors[7].public_key())));
    relay.inject(note(&authors[8], 1059, "for eight", 1_700_000_001));
    relay.inject(note(&authors[7], 1059, "for nobody", 1_700_000_002));
    loop {
        if let PoolEvent::Event { sub_id, event, .. } = timeout(WAIT, rx.recv()).await.unwrap().unwrap() {
            assert_ne!(sub_id, "s7", "delivered after unsubscribe");
            if sub_id == "s8" && event.content == "for eight" {
                break;
            }
        }
    }
}

/// A subscription naming an author this pool cannot AUTH as stays out of
/// the others' REQ: on a relay that gates reads, merged in, it would have
/// refused the REQ for all of them.
#[tokio::test]
async fn an_unauthable_author_does_not_silence_the_others() {
    let relay = MockRelay::start(true).await;
    let (pool, mut rx) = Pool::new(Keys::generate());
    let held = Keys::generate();
    pool.register_auth_keys(&relay.urls(), vec![held.clone()]);
    relay.store(note(&held, 1059, "readable", 1_700_000_000));
    let foreign = Keys::generate().public_key();
    pool.subscribe("control", &relay.urls(), vec![Filter::new().kind(Kind::GiftWrap).author(foreign)]);
    pool.subscribe("chat", &relay.urls(), vec![Filter::new().kind(Kind::GiftWrap).author(held.public_key())]);
    let events = collect_until_eose(&mut rx, "chat", 1).await;
    assert_eq!(events.iter().map(|e| e.content.as_str()).collect::<Vec<_>>(), ["readable"]);
}

/// A subscription that joins a live bin does not make the bin's other
/// subscriptions replay their history: they restart from the newest event.
#[tokio::test]
async fn joining_a_live_bin_replays_only_the_newcomer() {
    let relay = MockRelay::start(false).await;
    let (pool, mut rx) = Pool::new(Keys::generate());
    let (a, b) = (Keys::generate(), Keys::generate());
    relay.store(note(&a, 1059, "a old", 1_700_000_000));
    relay.store(note(&b, 1059, "b old", 1_600_000_000));
    pool.subscribe("a", &relay.urls(), vec![Filter::new().kind(Kind::GiftWrap).author(a.public_key())]);
    assert_eq!(collect_until_eose(&mut rx, "a", 1).await.len(), 1);
    pool.subscribe("b", &relay.urls(), vec![Filter::new().kind(Kind::GiftWrap).author(b.public_key())]);
    assert_eq!(collect_until_eose(&mut rx, "b", 1).await.len(), 1, "the newcomer gets its history");
    let reqs = relay.standing_reqs();
    assert_eq!(reqs.len(), 2);
    let floor = |pk: PublicKey| reqs[1].iter().find(|f| f.authors.as_ref().unwrap().contains(&pk)).unwrap().since;
    assert_eq!(floor(a.public_key()), Some(Timestamp::from_secs(1_700_000_000 - OVERLAP)));
    assert_eq!(floor(b.public_key()), None);
}

/// Queries past the per-connection cap wait for a slot instead of being
/// sent for the relay to refuse.
#[tokio::test]
async fn queries_past_the_cap_wait_their_turn() {
    let relay = MockRelay::start(false).await;
    relay.store(note(&Keys::generate(), 1, "x", 1_700_000_000));
    relay.answer_after(Duration::from_millis(20));
    let (pool, _rx) = Pool::new(Keys::generate());
    let urls = relay.urls();
    let queries = (0..40).map(|_| pool.query(&urls, vec![Filter::new().kind(Kind::TextNote)], Duration::from_secs(10)));
    let results = futures_util::future::join_all(queries).await;
    assert!(results.iter().all(|r| r.len() == 1));
    let most = relay.log.lock().unwrap().most_open;
    assert!((2..=18).contains(&most), "{most} REQs open at once");
}

/// A relay that takes REQs and never answers them (relay.dreamith.to under
/// load, 2026-11-11) costs settled queries the whole grace a few times, then
/// is no longer waited for; what the healthy relay holds still comes back.
#[tokio::test]
async fn settled_queries_stop_waiting_for_a_relay_that_never_answers() {
    let good = MockRelay::start(false).await;
    good.store(note(&Keys::generate(), 1, "here", 1_700_000_000));
    let mute = MockRelay::start(false).await;
    mute.store(note(&Keys::generate(), 2, "only there", 1_700_000_000));
    mute.answer_after(Duration::from_millis(2600));
    let (pool, _rx) = Pool::new(Keys::generate());
    let relays = [good.url.clone(), mute.url.clone()];
    let filters = || vec![notes()];
    let grace = Duration::from_millis(2500);
    for i in 0..3 {
        let start = Instant::now();
        let events = pool.query_settled(&relays, filters(), Duration::from_secs(10), grace).await.events;
        assert_eq!(events.len(), 1);
        assert!(start.elapsed() >= Duration::from_secs(2), "query {i} waited out the grace ({:?})", start.elapsed());
    }
    // The give-ups reach the relay's task asynchronously.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    let events = pool.query_settled(&relays, filters(), Duration::from_secs(10), grace).await.events;
    assert_eq!(events.len(), 1);
    assert!(start.elapsed() < Duration::from_secs(1), "the silent relay no longer holds a settled query ({:?})", start.elapsed());
    // A plain query still waits for every relay: its caller asked for all of them.
    let start = Instant::now();
    pool.query(&relays, filters(), Duration::from_millis(1500)).await;
    assert!(start.elapsed() >= Duration::from_millis(1400));

    // So does a whole read, unless another relay has sent all it holds.
    let start = Instant::now();
    assert!(pool.query_all(&relays, notes(), LIMITS).await.whole);
    assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    mute.answer_after(Duration::ZERO);
    let found = pool.query_all(&relays, Filter::new().kind(Kind::from(2)), LIMITS).await;
    assert_eq!((contents(&found.events), found.whole), (vec!["only there"], true));
}

#[tokio::test]
async fn a_resent_req_still_takes_a_backdated_gift_wrap() {
    // NIP-59 dates a gift wrap up to two days back. A re-sent REQ resumes its
    // live subscriptions from the bin's newest event, so a wrap sent after that
    // but dated before it would never be delivered.
    let relay = MockRelay::start(false).await;
    let (author, bot) = (Keys::generate(), Keys::generate());
    let now = Timestamp::now().as_secs();
    relay.store(note(&author, 1, "recent", now));

    // The pool's own key, as the bridge's is: its inbox shares a bin with the rest.
    let (pool, mut rx) = Pool::new(bot.clone());
    pool.subscribe("notes", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);
    pool.subscribe("inbox", &relay.urls(), vec![Filter::new().kind(Kind::GiftWrap).pubkey(bot.public_key())]);
    // Both answered: their stored events are in, so a re-send resumes them.
    let mut answered = std::collections::HashSet::new();
    while answered.len() < 2 {
        if let PoolEvent::Eose { sub_id, .. } = timeout(WAIT, rx.recv()).await.expect("timed out").expect("closed") {
            answered.insert(sub_id);
        }
    }

    // Another subscription joins the bin, which goes out again.
    let reqs = relay.standing_reqs().len();
    pool.subscribe("profiles", &relay.urls(), vec![Filter::new().kind(Kind::Metadata)]);
    let deadline = Instant::now() + WAIT;
    while relay.standing_reqs().len() == reqs {
        assert!(Instant::now() < deadline, "the bin was never re-sent");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    let wrap = EventBuilder::new(Kind::GiftWrap, "sealed")
        .tag(Tag::public_key(bot.public_key()))
        .custom_created_at(Timestamp::from_secs(now - 24 * 60 * 60))
        .finalize(&Keys::generate())
        .unwrap();
    relay.inject(wrap.clone());
    loop {
        // The re-sent REQ's own EOSE may come first.
        if let PoolEvent::Event { event, .. } = next_sub_event(&mut rx, "inbox").await {
            assert_eq!(event.id, wrap.id);
            break;
        }
    }
}

fn contents(events: &[Event]) -> Vec<&str> {
    events.iter().map(|e| e.content.as_str()).collect()
}

/// A relay that has sent `s` the event "first", and then lost its connection with
/// `missed` still to be heard, further apart than a re-sent REQ reaches back.
async fn away(missed: &[&str]) -> (MockRelay, Pool, UnboundedReceiver<PoolEvent>) {
    const AT: u64 = 1_700_000_000;
    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    relay.store(note(&author, 1, "first", AT));
    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);
    assert_eq!(contents(&collect_until_eose(&mut rx, "s", 1).await), ["first"]);
    relay.drop_connections();
    for (n, content) in missed.iter().enumerate() {
        relay.store(note(&author, 1, content, AT + 1000 * (n as u64 + 1)));
    }
    (relay, pool, rx)
}

/// A relay sends the newest first, but an edit, a reaction or a deletion that comes
/// before its message finds nothing to do.
#[tokio::test]
async fn what_was_missed_comes_oldest_first() {
    let (_relay, _pool, mut rx) = away(&["post", "edit", "deletion"]).await;
    assert_eq!(contents(&collect_until_eose(&mut rx, "s", 1).await), ["post", "edit", "deletion"]);
}

/// The rest of an answer is older than what came of it, so the next REQ must not
/// start from that.
#[tokio::test]
async fn an_answer_cut_short_is_asked_for_again() {
    let (relay, _pool, mut rx) = away(&["a", "b", "c"]).await;
    relay.fail_next_answer(Failure::Cut(1));
    assert_eq!(contents(&collect_until_eose(&mut rx, "s", 1).await), ["c", "a", "b"]);

    // Nor when another subscription joins while it comes in.
    let (relay, pool, mut rx) = away(&["a", "b", "c"]).await;
    relay.fail_next_answer(Failure::Stall(1));
    let deadline = Instant::now() + WAIT;
    while relay.standing_reqs().len() < 2 {
        assert!(Instant::now() < deadline, "the REQ was never re-sent");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    pool.subscribe("t", &relay.urls(), vec![Filter::new().kind(Kind::Reaction)]);
    assert_eq!(contents(&collect_until_eose(&mut rx, "s", 1).await), ["a", "b", "c"]);
}

/// A relay may never say that it is done. What it sends is held a few seconds for
/// that, once.
#[tokio::test]
async fn a_relay_that_never_says_it_is_done_is_heard() {
    let (relay, _pool, mut rx) = away(&["a", "b"]).await;
    relay.fail_next_answer(Failure::Stall(usize::MAX));
    let mut heard = vec![];
    while heard.len() < 2 {
        if let PoolEvent::Event { event, .. } = next_sub_event(&mut rx, "s").await {
            heard.push(event);
        }
    }
    assert_eq!(contents(&heard), ["a", "b"]);
    let live = Instant::now();
    relay.inject(note(&Keys::generate(), 1, "live", 1_700_010_000));
    assert!(matches!(next_sub_event(&mut rx, "s").await, PoolEvent::Event { event, .. } if event.content == "live"));
    assert!(live.elapsed() < Duration::from_secs(1), "held again ({:?})", live.elapsed());
}

/// More than is held for one answer is handed out in parts.
#[tokio::test]
async fn a_large_answer_comes_whole() {
    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    for n in 0..150 {
        relay.store(note(&author, 1, &"x".repeat(60_000), 1_700_000_000 + n));
    }
    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relay.urls(), vec![Filter::new().kind(Kind::TextNote)]);
    let events = collect_until_eose(&mut rx, "s", 1).await;
    let mut at: Vec<u64> = events.iter().map(|e| e.created_at.as_secs() - 1_700_000_000).collect();
    assert_eq!(at.windows(2).filter(|two| two[0] > two[1]).count(), 1, "in two parts: {at:?}");
    at.sort();
    assert_eq!(at, (0..150).collect::<Vec<_>>());
}

/// Were it taken for the event, the others' copies of it would count as seen.
#[tokio::test]
async fn a_false_copy_does_not_stand_in_for_an_event() {
    let (liar, honest) = (MockRelay::start(false).await, MockRelay::start(false).await);
    let author = Keys::generate();
    let (one, two) = (note(&author, 1, "one", 1_700_000_000), note(&author, 1, "two", 1_700_000_001));
    let (mut other, mut unsigned) = (one.clone(), two.clone());
    other.content = "other".into();
    unsigned.sig = one.sig;
    liar.store(other);
    liar.store(unsigned);
    honest.store(one);
    honest.store(two);
    honest.answer_after(Duration::from_millis(300));
    let relays = [liar.url.clone(), honest.url.clone()];
    let filter = || vec![Filter::new().kind(Kind::TextNote)];

    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relays, filter());
    assert_eq!(contents(&collect_until_eose(&mut rx, "s", 2).await), ["one", "two"]);
    let mut found = pool.query(&relays, filter(), WAIT).await;
    found.sort_by_key(|e| e.created_at);
    assert_eq!(contents(&found), ["one", "two"]);
    assert_eq!(pool.query_race(&relays, filter(), WAIT).await.len(), 2);
}

const LIMITS: Limits = Limits { page: Duration::from_secs(5), grace: None, total: Duration::from_secs(20), bytes: 1 << 20 };

fn notes() -> Filter {
    Filter::new().kind(Kind::TextNote)
}

/// Relays send a few hundred events at once at most. Paged together, what only one with
/// small pages holds would be passed over.
#[tokio::test]
async fn a_whole_read_reads_each_relay_to_its_end() {
    const AT: u64 = 1_700_000_000;
    let (small, large) = (MockRelay::start(false).await, MockRelay::start(false).await);
    small.behave(Manners { caps: Some((10, 60)), ..Default::default() });
    let author = Keys::generate();
    let store = |relay: &MockRelay, name: &str, n: u64, at: u64| relay.store(note(&author, 1, &format!("{name} {n}"), at));
    (0..10).for_each(|n| store(&small, "old", n, AT + n));
    // More of one second than a page holds: the rest of it can't be asked for.
    (0..100).for_each(|n| store(&small, "crowd", n, AT + 50));
    // Pages end in the middle of these seconds.
    (0..150).for_each(|n| store(&small, "new", n, AT + 100 + n / 7));
    store(&large, "ancient", 0, 1);
    store(&large, "newest", 0, AT + 1000);

    let (pool, _rx) = Pool::new(Keys::generate());
    let found = pool.query_all(&[small.url.clone(), large.url.clone()], notes(), LIMITS).await.events;
    let count = |name: &str| found.iter().filter(|e| e.content.starts_with(name)).count();
    assert_eq!([count("new "), count("old"), count("ancient"), count("newest")], [150, 10, 1, 1]);
    assert_eq!(count("crowd"), 60);

    let since = pool.query_all(&small.urls(), notes().since(Timestamp::from_secs(AT + 101)), LIMITS).await;
    assert_eq!((since.events.len(), since.whole), (143, true));
    // Nothing is left of what is less than any relay's page.
    let before = large.log.lock().unwrap().reqs.len();
    assert_eq!(pool.query_all(&large.urls(), notes(), LIMITS).await.events.len(), 2);
    assert_eq!(large.log.lock().unwrap().reqs.len(), before + 1);
}

#[tokio::test]
async fn a_whole_read_does_not_wait_for_a_relay_that_wont_answer() {
    let author = Keys::generate();
    let relays = [MockRelay::start(false).await, MockRelay::start(false).await];
    let [one, other] = &relays;
    one.store(note(&author, 1, "one", 1_700_000_000));
    other.store(note(&author, 1, "other", 1_700_000_000));
    let urls = [one.url.clone(), other.url.clone()];
    let (pool, _rx) = Pool::new(Keys::generate());

    // One that refuses is asked again, unless another has sent all it has.
    other.refuse_next_reqs(1, "rate-limited: slow down");
    let found = pool.query_all(&other.urls(), notes(), LIMITS).await;
    assert_eq!((contents(&found.events), found.whole), (vec!["other"], true));
    one.answer_after(Duration::from_millis(200));
    other.refuse_next_reqs(3, "rate-limited: slow down");
    let start = Instant::now();
    let found = pool.query_all(&urls, notes(), LIMITS).await;
    assert_eq!((contents(&found.events), found.whole), (vec!["one"], true));
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    other.refuse_next_reqs(0, "");

    // Once one relay has sent all it has, a page of another may take the grace.
    one.answer_after(Duration::from_millis(3000));
    let brief = Limits { grace: Some(Duration::from_millis(300)), ..LIMITS };
    let start = Instant::now();
    let found = pool.query_all(&urls, notes(), brief).await;
    assert_eq!((contents(&found.events), found.whole), (vec!["other"], true));
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    // Not once one has none, as that may be the only one that does.
    let bare = MockRelay::start(false).await;
    one.answer_after(Duration::from_millis(1000));
    let found = pool.query_all(&[one.url.clone(), bare.url.clone()], notes(), brief).await;
    assert_eq!((contents(&found.events), found.whole), (vec!["one"], true));

    // However many pages there are, it ends in time, with what has come.
    let long = MockRelay::start(false).await;
    long.behave(Manners { caps: Some((60, 60)), ..Default::default() });
    long.answer_after(Duration::from_millis(400));
    for n in 0..1000 {
        long.store(note(&author, 1, "x", 1_700_000_000 + n));
    }
    let start = Instant::now();
    let found = pool.query_all(&long.urls(), notes(), Limits { total: Duration::from_millis(1500), ..LIMITS }).await;
    assert!((60..=300).contains(&found.events.len()), "{}", found.events.len());
    assert!(!found.whole);
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
}

/// A caller that takes part of it for all would fold a Community without its oldest
/// Channels, or never ask again for what it missed.
#[tokio::test]
async fn a_whole_read_says_whether_it_was() {
    let author = Keys::generate();
    let (holder, bare) = (MockRelay::start(false).await, MockRelay::start(false).await);
    holder.behave(Manners { caps: Some((60, 60)), ..Default::default() });
    (0..100).for_each(|n| holder.store(note(&author, 1, &"x".repeat(1000), 1_700_000_000 + n)));
    let (pool, _rx) = Pool::new(Keys::generate());
    let read = async |relays: &[String], limits: Limits| {
        let read = pool.query_all(relays, notes(), limits).await;
        (read.events.len(), read.whole)
    };
    let quick = Limits { page: Duration::from_millis(500), ..LIMITS };
    let nowhere = "ws://127.0.0.1:9".to_string();
    assert_eq!(read(&holder.urls(), LIMITS).await, (100, true));
    // None of it is all there is, where a relay says so. One that can't be reached may
    // never be again.
    assert_eq!(read(&[bare.url.clone(), nowhere.clone()], quick).await, (0, true));
    assert_eq!(read(&[nowhere], quick).await, (0, false));
    assert_eq!(read(&[], quick).await, (0, false));

    // Not where one that holds some wasn't read to its end, whatever one that holds none
    // says: there was no room, or no time.
    let urls = [holder.url.clone(), bare.url.clone()];
    let room = |events: usize| Limits { bytes: events * (1000 + size_of::<Event>()), ..LIMITS };
    let (held, whole) = read(&urls, room(80)).await;
    assert!((79..=81).contains(&held) && !whole, "{held}");
    holder.answer_after(Duration::from_millis(400));
    assert_eq!(read(&urls, Limits { total: Duration::from_millis(600), ..LIMITS }).await, (60, false));
    // Nor where it never got to say so.
    assert_eq!(read(&urls, Limits { page: Duration::from_millis(100), ..LIMITS }).await, (0, false));
    assert_eq!(read(&urls, Limits { total: Duration::from_millis(100), ..LIMITS }).await, (0, false));
}

/// An empty string is three bytes on the wire, and eight times that here.
#[tokio::test]
async fn a_whole_read_holds_no_more_than_it_may() {
    let relay = MockRelay::start(false).await;
    let empty = Tag::parse(vec![""; 10_000]).unwrap();
    for n in 0..10 {
        let event = EventBuilder::new(Kind::TextNote, "x").tag(empty.clone()).custom_created_at(Timestamp::from_secs(1_700_000_000 + n));
        relay.store(event.finalize(&Keys::generate()).unwrap());
    }
    let (pool, _rx) = Pool::new(Keys::generate());
    let read = pool.query_all(&relay.urls(), notes(), LIMITS).await;
    assert_eq!((read.events.len(), read.whole), (5, false));
}

/// A page that stops halfway through a second has the rest of that second still to come.
#[tokio::test]
async fn a_page_cut_short_is_asked_for_again_from_where_it_stopped() {
    const AT: u64 = 1_700_000_000;
    let relay = MockRelay::start(false).await;
    relay.behave(Manners { caps: Some((60, 60)), ..Default::default() });
    let author = Keys::generate();
    let store = |name: &str, n: u64, at: u64| relay.store(note(&author, 1, &format!("{name} {n}"), at));
    (0..55).for_each(|n| store("new", n, AT + 1 + n));
    (0..20).for_each(|n| store("crowd", n, AT));
    (0..10).for_each(|n| store("old", n, AT - 1 - n));
    let (pool, _rx) = Pool::new(Keys::generate());
    relay.fail_page(1, Failure::Close(2));
    let read = pool.query_all(&relay.urls(), notes(), LIMITS).await;
    assert_eq!((read.events.len(), read.whole), (85, true));
    // One that stopped further back goes on from there.
    relay.fail_page(0, Failure::Close(30));
    let read = pool.query_all(&relay.urls(), notes(), LIMITS).await;
    assert_eq!((read.events.len(), read.whole), (85, true));
}

/// A relay may hold what isn't an event its author signed: strfry works out the id of one
/// with a control character otherwise than most. Passed over, it still fills a page.
#[tokio::test]
async fn false_events_do_not_end_a_whole_read() {
    const AT: u64 = 1_700_000_000;
    let relay = MockRelay::start(false).await;
    relay.behave(Manners { caps: Some((60, 60)), ..Default::default() });
    let author = Keys::generate();
    (0..100).for_each(|n| relay.store(note(&author, 1, &format!("true {n}"), AT + n)));
    for n in 0..130 {
        let mut event = note(&author, 1, &format!("false {n}"), AT + 100 + n);
        event.content.push('!');
        relay.store(event);
    }
    let (pool, _rx) = Pool::new(Keys::generate());
    let read = pool.query_all(&relay.urls(), notes(), LIMITS).await;
    assert_eq!((read.events.len(), read.whole), (100, true));
}

/// Callers take what comes for what they asked for: a profile, the bundle behind an invite.
#[tokio::test]
async fn what_was_not_asked_for_is_dropped() {
    let (deaf, honest) = (MockRelay::start(false).await, MockRelay::start(false).await);
    deaf.behave(Manners { deaf: true, ..Default::default() });
    let author = Keys::generate();
    deaf.store(note(&Keys::generate(), 1, "someone else's", 1_700_000_000));
    honest.store(note(&author, 1, "asked for", 1_700_000_000));
    honest.answer_after(Duration::from_millis(300));
    let relays = [deaf.url.clone(), honest.url.clone()];
    let filter = notes().author(author.public_key());
    let (pool, _rx) = Pool::new(Keys::generate());
    assert_eq!(contents(&pool.query(&relays, vec![filter.clone()], WAIT).await), ["asked for"]);
    assert_eq!(contents(&pool.query_race(&relays, vec![filter.clone()], WAIT).await), ["asked for"]);
    assert_eq!(contents(&pool.query_all(&relays, filter, LIMITS).await.events), ["asked for"]);
}

/// `match_event` takes an empty list for none: a subscription to nobody's events was
/// handed those of all that shared its REQ.
#[tokio::test]
async fn a_subscription_to_nobody_hears_nobody() {
    let relay = MockRelay::start(false).await;
    let author = Keys::generate();
    let (pool, mut rx) = Pool::new(Keys::generate());
    // Only those that can be read alike share a REQ.
    pool.register_auth_keys(&relay.urls(), vec![author.clone()]);
    pool.subscribe("nobody", &relay.urls(), vec![notes().authors(Vec::<PublicKey>::new())]);
    pool.subscribe("someone", &relay.urls(), vec![notes().author(author.public_key())]);
    collect_until_eose(&mut rx, "someone", 1).await;
    assert_eq!(relay.standing_reqs().concat().len(), 1, "nothing goes out for nobody");
    relay.inject(note(&author, 1, "hi", 1_700_000_000));
    // Were it to come, it would come first.
    match timeout(WAIT, rx.recv()).await.unwrap().unwrap() {
        PoolEvent::Event { sub_id, .. } => assert_eq!(sub_id, "someone"),
        other => panic!("expected the event, got {other:?}"),
    }
}

/// An answer to the REQ before says nothing of what a subscription asks for since.
#[tokio::test]
async fn a_subscription_changed_before_its_answer_misses_nothing() {
    let relay = MockRelay::start(false).await;
    let (first, second) = (Keys::generate(), Keys::generate());
    relay.store(note(&first, 1, "new", 1_700_000_000));
    relay.store(note(&second, 1, "old", 1_600_000_000));
    relay.answer_after(Duration::from_millis(600));
    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relay.urls(), vec![notes().author(first.public_key())]);
    // Another shares its REQ, which is so kept open for it.
    pool.subscribe("t", &relay.urls(), vec![notes().author(Keys::generate().public_key())]);
    // The REQ is out, and is answered before the one with both can be.
    let deadline = Instant::now() + WAIT;
    while relay.standing_reqs().is_empty() {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    pool.subscribe("s", &relay.urls(), vec![notes().authors([first.public_key(), second.public_key()])]);
    let mut heard = collect_until_eose(&mut rx, "s", 1).await;
    heard.sort_by_key(|e| e.created_at);
    assert_eq!(contents(&heard), ["old", "new"]);
}

/// What came for a subscription is its own, though it asks for something else by the
/// time all of the answer is in.
#[tokio::test]
async fn what_is_held_for_a_subscription_outlasts_a_change_of_it() {
    let (relay, pool, mut rx) = away(&["a", "b"]).await;
    relay.fail_next_answer(Failure::Stall(usize::MAX));
    let deadline = Instant::now() + WAIT;
    while relay.standing_reqs().len() < 2 {
        assert!(Instant::now() < deadline, "the REQ was never re-sent");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    pool.subscribe("s", &relay.urls(), vec![notes().since(Timestamp::from_secs(1_800_000_000))]);
    assert_eq!(contents(&collect_until_eose(&mut rx, "s", 1).await), ["a", "b"]);
}

/// Unasked, a relay sends the newest hundred of what was missed.
#[tokio::test]
async fn what_was_missed_is_asked_for_by_number() {
    let relay = MockRelay::start(false).await;
    relay.behave(Manners { caps: Some((100, 1000)), ..Default::default() });
    let author = Keys::generate();
    relay.store(note(&author, 1, "first", 1_700_000_000));
    let (pool, mut rx) = Pool::new(Keys::generate());
    pool.subscribe("s", &relay.urls(), vec![notes().author(author.public_key())]);
    assert_eq!(collect_until_eose(&mut rx, "s", 1).await.len(), 1);
    relay.drop_connections();
    for n in 0..300 {
        relay.store(note(&author, 1, "missed", 1_700_001_000 + n));
    }
    assert_eq!(collect_until_eose(&mut rx, "s", 1).await.len(), 300);
}

/// A caller may stop waiting on its own account. Its REQ would otherwise stay open, one
/// of the few a relay allows.
#[tokio::test]
async fn a_query_dropped_halfway_is_taken_back() {
    let relay = MockRelay::start(false).await;
    relay.answer_after(Duration::from_millis(2000));
    let (pool, _rx) = Pool::new(Keys::generate());
    let urls = relay.urls();
    assert!(timeout(Duration::from_millis(200), pool.query(&urls, vec![notes()], WAIT)).await.is_err());
    assert!(timeout(Duration::from_millis(200), pool.query_race(&urls, vec![notes()], WAIT)).await.is_err());
    assert!(timeout(Duration::from_millis(200), pool.query_all(&urls, notes(), LIMITS)).await.is_err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The relay is yet to answer any of them.
    let stats = pool.stats()[&relay.url].clone();
    assert_eq!((stats.reqs, stats.unanswered, stats.answered), (0, 3, 0), "{stats:?}");
}

/// Every key held for a relay signs its challenge whole.
#[tokio::test]
async fn an_oversized_challenge_is_not_signed() {
    let relay = MockRelay::start(true).await;
    relay.behave(Manners { challenge: Some("x".repeat(100_000)), ..Default::default() });
    relay.store(note(&Keys::generate(), 1, "hi", 1_700_000_000));
    let (pool, _rx) = Pool::new(Keys::generate());
    pool.register_auth_keys(&relay.urls(), vec![Keys::generate()]);
    assert_eq!(pool.query(&relay.urls(), vec![notes()], WAIT).await.len(), 1);
    assert_eq!(relay.log.lock().unwrap().auths, 0);
}
