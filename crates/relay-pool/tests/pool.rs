mod mock;

use std::time::Duration;

use mock::MockRelay;
use nostr::prelude::*;
use relay_pool::{AddressGuard, Pool, PoolEvent};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{Instant, timeout};

const WAIT: Duration = Duration::from_secs(10);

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
        .await;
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
    let events = pool
        .query_settled(&[dead, slow.url.clone()], vec![Filter::new()], Duration::from_secs(10), Duration::from_millis(200))
        .await;
    assert_eq!(events.len(), 1);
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
    let e1 = note(&author, 1, "old", newest - 500);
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
    let raised = Timestamp::from_secs(newest - 60);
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
    assert_eq!(floor(a.public_key()), Some(Timestamp::from_secs(1_700_000_000 - 60)));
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
}

/// A relay that takes REQs and never answers them (relay.dreamith.to under
/// load, 2026-11-11) costs settled queries the whole grace a few times, then
/// is no longer waited for; what the healthy relay holds still comes back.
#[tokio::test]
async fn settled_queries_stop_waiting_for_a_relay_that_never_answers() {
    let good = MockRelay::start(false).await;
    good.store(note(&Keys::generate(), 1, "here", 1_700_000_000));
    let mute = MockRelay::start(false).await;
    mute.answer_after(Duration::from_secs(60));
    let (pool, _rx) = Pool::new(Keys::generate());
    let relays = [good.url.clone(), mute.url.clone()];
    let grace = Duration::from_millis(2500);
    for i in 0..3 {
        let start = Instant::now();
        let events = pool.query_settled(&relays, vec![Filter::new()], Duration::from_secs(10), grace).await;
        assert_eq!(events.len(), 1);
        assert!(start.elapsed() >= Duration::from_secs(2), "query {i} waited out the grace ({:?})", start.elapsed());
    }
    // The give-ups reach the relay's task asynchronously.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = Instant::now();
    let events = pool.query_settled(&relays, vec![Filter::new()], Duration::from_secs(10), grace).await;
    assert_eq!(events.len(), 1);
    assert!(start.elapsed() < Duration::from_secs(1), "the silent relay no longer holds a settled query ({:?})", start.elapsed());
    // A plain query still waits for every relay: its caller asked for all of them.
    let start = Instant::now();
    pool.query(&relays, vec![Filter::new()], Duration::from_millis(1500)).await;
    assert!(start.elapsed() >= Duration::from_millis(1400));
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
