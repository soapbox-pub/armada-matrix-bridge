//! Outbound-fetch guard for URLs that arrive from outside the trust boundary.
//!
//! The bridge fetches URLs it did not choose: NIP-92 `imeta` attachments on
//! inbound rumors, Nickname pictures and community icons, kind-0 avatars, and
//! the Blossom server a blob it uploaded names. Unguarded, each is a request
//! primitive into the deployment's own network (the cloud metadata service,
//! Postgres, the homeserver's admin API), with the answer posted into a room.
//!
//! Three separate things have to hold, and each is a bypass on its own:
//!   - the scheme must be http(s), so `file:`/`data:`/`blob:` never resolve;
//!   - the host must not be loopback, link-local, or RFC1918/ULA, checked
//!     against the RESOLVED addresses rather than the spelling, so a public
//!     name pointing at 127.0.0.1 is caught too;
//!   - the check must be re-run on every redirect hop, or the first Location
//!     header undoes it.
//!
//! The address that is CHECKED is also the address that is CONNECTED to: the
//! guard resolves once and pins the result, because handing the name back to
//! the HTTP client would resolve a second, independent time and a 0-TTL record
//! that alternates public -> 127.0.0.1 (DNS rebinding) passes a check it never
//! has to honor.
//!
//! Ported from the Discord bridge's `net.rs`, which carries the history of each
//! rule; keep the two in step.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, LOCATION};
use reqwest::redirect::Policy;
use reqwest::{Method, StatusCode};
use tokio::time::Instant;
use url::{Host, Url};

/// Redirect hops honored before a fetch is abandoned.
const MAX_REDIRECTS: usize = 3;

/// How long a guarded fetch waits at most: DNS, every redirect hop, and the body
/// read share it. A body that comes at [`PACE`] isn't waited for, however large.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// Bytes a second.
const PACE: usize = 1_000_000;

/// How long this much may take to come or go.
pub fn at_pace(bytes: usize) -> Duration {
    Duration::from_secs_f64(bytes as f64 / PACE as f64)
}

/// How much longer a community waits for servers its members name. Its messages are
/// handled one after another, so one with a file on a server that never answers
/// holds up all that come after it. What is left is slowly earned back.
pub struct Patience {
    left: Duration,
    /// What each message has at least, so that a server that answers at once is
    /// heard whatever others did before.
    least: Duration,
    at: Instant,
}

impl Default for Patience {
    fn default() -> Self {
        Patience { left: Self::MOST, least: Duration::from_secs(2), at: Instant::now() }
    }
}

impl Patience {
    const MOST: Duration = Duration::from_secs(120);
    /// A second is earned back in this many.
    const EARNED_IN: u32 = 5;

    /// For the homeserver, which does answer, but may be slow to.
    pub fn of_homeserver() -> Self {
        Patience { least: Duration::from_secs(10), ..Default::default() }
    }

    /// To be called for each message.
    pub fn renew(&mut self) {
        let now = Instant::now();
        self.left = (self.left + (now - self.at) / Self::EARNED_IN).clamp(self.least, Self::MOST);
        self.at = now;
    }

    /// What `work` comes to, if it does in time, which is `most` at most.
    pub async fn wait<T>(&mut self, most: Duration, work: impl Future<Output = T>) -> Option<T> {
        let started = Instant::now();
        let done = tokio::time::timeout(self.left.min(most), work).await.ok();
        self.left = self.left.saturating_sub(started.elapsed());
        done
    }

    /// What `work` fetches, which is told how long to wait, `most` at most. The time a
    /// large file takes isn't waiting.
    pub async fn fetch<F: Future<Output = anyhow::Result<Fetched>>>(&mut self, most: Duration, work: impl FnOnce(Duration) -> F) -> anyhow::Result<Fetched> {
        let started = Instant::now();
        let fetched = work(self.left.min(most)).await;
        let bytes = fetched.as_ref().map_or(0, |fetched| fetched.body.len());
        self.left = self.left.saturating_sub(started.elapsed().saturating_sub(at_pace(bytes)));
        fetched
    }
}

/// Whether an IP literal is one we refuse to originate requests to: loopback,
/// link-local (including the cloud metadata service on 169.254.169.254),
/// private/CGNAT ranges, and their IPv6 equivalents.
///
/// Classified by parsed VALUE: a URL parser re-serializes an IPv6 host into the
/// canonical all-hex form, so `[::ffff:127.0.0.1]` arrives as `::ffff:7f00:1`.
#[cfg(test)]
fn is_private_address(ip: &str) -> bool {
    // Normalize before classifying: a bracketed literal and a zone id both fail
    // to parse, and an unparsed address must not be answered "not private".
    let lower = ip.to_ascii_lowercase();
    let bare = lower.strip_prefix('[').unwrap_or(&lower);
    let bare = bare.strip_suffix(']').unwrap_or(bare);
    let bare = bare.split('%').next().unwrap_or_default();
    if let Ok(v4) = bare.parse::<Ipv4Addr>() {
        return is_private_v4(v4);
    }
    if bare.contains(':') {
        // Looks like v6 and does not parse as v6: refuse rather than guess.
        return match bare.parse::<Ipv6Addr>() {
            Ok(v6) => is_private_v6(v6),
            Err(_) => true,
        };
    }
    false
}

/// [`is_private_address`] for an address that is already parsed.
fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if a == 0 || a == 10 || a == 127 {
        return true;
    }
    if a == 169 && b == 254 {
        return true; // link-local + metadata
    }
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    if a == 192 && b == 168 {
        return true;
    }
    // 192.0.0.0/16: broader than the two reserved /24s inside it, but not space
    // a media origin is ever reachable on.
    if a == 192 && b == 0 {
        return true;
    }
    if a == 192 && b == 88 && c == 99 {
        return true; // 6to4 relay anycast
    }
    if a == 100 && (64..=127).contains(&b) {
        return true; // CGNAT
    }
    if a == 198 && (b == 18 || b == 19) {
        return true; // benchmarking
    }
    if a == 198 && b == 51 && c == 100 {
        return true; // TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return true; // TEST-NET-3
    }
    a >= 224 // multicast + reserved
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let g = ip.segments();
    if let Some(embedded) = embedded_ipv4(&g) {
        return is_private_v4(embedded);
    }
    if ip.is_unspecified() || ip.is_loopback() {
        return true; // :: and ::1
    }
    if g[0] & 0xffc0 == 0xfe80 {
        return true; // fe80::/10 link-local
    }
    if g[0] & 0xfe00 == 0xfc00 {
        return true; // fc00::/7 ULA
    }
    g[0] & 0xff00 == 0xff00 // ff00::/8 multicast
}

/// The IPv4 address embedded in an IPv6 one, for every form that routes to a v4
/// destination: each is a way to spell "connect to 127.0.0.1" without writing
/// an IPv4 address, so each defers to the v4 rules.
fn embedded_ipv4(g: &[u16; 8]) -> Option<Ipv4Addr> {
    let quad = |hi: u16, lo: u16| {
        let [a, b] = hi.to_be_bytes();
        let [c, d] = lo.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    let zero_through = |n: usize| g[..n].iter().all(|&x| x == 0);
    if zero_through(5) && g[5] == 0xffff {
        return Some(quad(g[6], g[7])); // ::ffff:0:0/96, v4-mapped
    }
    // ::a.b.c.d (v4-compatible, deprecated but still routed). `::` and `::1` are
    // not v4 addresses and are handled as themselves by the caller.
    if zero_through(6) && !(g[6] == 0 && g[7] <= 1) {
        return Some(quad(g[6], g[7]));
    }
    if g[0] == 0x0064 && g[1] == 0xff9b {
        return Some(quad(g[6], g[7])); // 64:ff9b::/96, NAT64
    }
    if g[0] == 0x2002 {
        return Some(quad(g[1], g[2])); // 2002::/16, 6to4
    }
    None
}

/// Which addresses a guarded request may reach.
///
/// Production has exactly one answer, [`Reach::Public`]. The loopback variant
/// exists only under `cfg(test)`, so no build that ships can name it: it aims
/// the full guard at a server on 127.0.0.1 without the guard growing an off
/// switch.
#[derive(Clone, Copy, Debug)]
enum Reach {
    Public,
    /// Public addresses plus 127.0.0.1 exactly; every other private range stays
    /// refused, so a test can still watch a redirect to the metadata service die.
    #[cfg(test)]
    Loopback,
}

impl Reach {
    fn admits(self, ip: IpAddr) -> bool {
        match self {
            Reach::Public => !is_private_ip(ip),
            #[cfg(test)]
            Reach::Loopback => ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || !is_private_ip(ip),
        }
    }
}

/// Resolve `hostname`, vet every address it names, and return them to connect
/// to, or `None` if any of them is private or it doesn't resolve.
///
/// Returning the addresses rather than a flag is what closes DNS rebinding: the
/// fetch connects only to these. All of them, so a host whose first address is
/// unreachable from here (IPv6 on a host without it, one dead A record) is
/// reached on the next, as an unpinned client would. A name that fails to
/// resolve is refused, and dotless names ("localhost", "postgres", "synapse")
/// are refused outright: they resolve per host and never name a media origin.
async fn resolve_host(hostname: &str, reach: Reach) -> Option<Vec<IpAddr>> {
    match resolve(hostname, reach).await {
        Resolution::Admitted(addresses) => Some(addresses),
        Resolution::Refused | Resolution::Unresolved => None,
    }
}

/// What resolving a host found, keeping a name that didn't resolve apart from
/// one that resolved somewhere it may not go: the first says nothing about the
/// host, and is worth asking again.
enum Resolution {
    Admitted(Vec<IpAddr>),
    Refused,
    Unresolved,
}

async fn resolve(hostname: &str, reach: Reach) -> Resolution {
    let bare = hostname.strip_prefix('[').unwrap_or(hostname);
    let bare = bare.strip_suffix(']').unwrap_or(bare);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if reach.admits(ip) { Resolution::Admitted(vec![ip]) } else { Resolution::Refused };
    }
    // Something v6-shaped that does not parse (a zone id, a malformed group) is
    // not a name either; refuse it rather than hand it to the resolver.
    if bare.contains(':') || !bare.contains('.') {
        return Resolution::Refused;
    }
    let Ok(found) = tokio::net::lookup_host((bare, 0)).await else { return Resolution::Unresolved };
    let mut addresses: Vec<IpAddr> = found.map(|a| a.ip()).collect();
    if addresses.is_empty() {
        return Resolution::Unresolved;
    }
    if addresses.iter().any(|ip| !reach.admits(*ip)) {
        return Resolution::Refused;
    }
    addresses.dedup();
    Resolution::Admitted(addresses)
}

/// The relay pool's guard ([`relay_pool::Pool::guarded`]), judging the addresses
/// a connection is about to dial: one of the bridge's `configured` relays goes
/// wherever it resolves (the operator's own, local ones included), any other only
/// where every address is public. [`vet_relays`] judged the name before it was
/// dialled; this judges what it resolves to at each connect, after any change.
pub fn relay_guard(configured: Vec<String>) -> relay_pool::AddressGuard {
    std::sync::Arc::new(move |relay: &str, ips: &[IpAddr]| configured.iter().any(|c| c == relay) || ips.iter().all(|ip| !is_private_ip(*ip)))
}

/// What vetting one relay found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayVerdict {
    Public,
    Refused,
    /// Its name didn't resolve, or not in time: asked again later, not refused.
    Unresolved,
}

/// How long a relay's name gets to resolve.
const RELAY_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether a relay URL from outside the bridge's configuration may be dialled:
/// `ws`/`wss` to a host whose every address is public. A relay connection is a
/// WebSocket upgrade, an HTTP GET to a host, port and path of the URL's
/// choosing, so `ws://127.0.0.1:6379/` from an invite or a community's
/// metadata would be a request into the bridge's own network.
async fn vet_relay<F, Fut>(raw: &str, lookup: F) -> RelayVerdict
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Resolution>,
{
    let Ok(url) = Url::parse(raw) else { return RelayVerdict::Refused };
    if !matches!(url.scheme(), "ws" | "wss") {
        return RelayVerdict::Refused;
    }
    let Some(host) = url.host_str() else { return RelayVerdict::Refused };
    match tokio::time::timeout(RELAY_LOOKUP_TIMEOUT, lookup(host.to_owned())).await {
        Ok(Resolution::Admitted(_)) => RelayVerdict::Public,
        Ok(Resolution::Refused) => RelayVerdict::Refused,
        Ok(Resolution::Unresolved) | Err(_) => RelayVerdict::Unresolved,
    }
}

/// Relays from outside the bridge's configuration, vetted.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct VettedRelays {
    /// Those that may be dialled, in the order named.
    pub public: Vec<String>,
    /// Those whose names didn't resolve: neither dialled nor refused, and worth
    /// asking again.
    pub unresolved: Vec<String>,
}

impl VettedRelays {
    /// What to dial: those that passed, else `configured`, so the bridge always
    /// has somewhere to connect.
    pub fn dial(&self, configured: &[String]) -> Vec<String> {
        if self.public.is_empty() { configured.to_vec() } else { self.public.clone() }
    }
}

/// Vet relays a community or an invite names: one of the bridge's `configured`
/// relays is kept as it is (the operator's own, local ones included), any other
/// only if [`vet_relay`] passes it. Every name is looked up at once.
pub async fn vet_relays(relays: &[String], configured: &[String]) -> VettedRelays {
    vet_relays_with(relays, configured, |host| async move { resolve(&host, Reach::Public).await }).await
}

async fn vet_relays_with<F, Fut>(relays: &[String], configured: &[String], lookup: F) -> VettedRelays
where
    F: Fn(String) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Resolution> + Send,
{
    let mut lookups = tokio::task::JoinSet::new();
    for (i, relay) in relays.iter().enumerate() {
        let (relay, mine, lookup) = (relay.clone(), configured.contains(relay), lookup.clone());
        lookups.spawn(async move { (i, if mine { RelayVerdict::Public } else { vet_relay(&relay, lookup).await }) });
    }
    let mut verdicts = vec![RelayVerdict::Unresolved; relays.len()];
    while let Some(joined) = lookups.join_next().await {
        if let Ok((i, verdict)) = joined {
            verdicts[i] = verdict;
        }
    }
    let mut vetted = VettedRelays::default();
    for (relay, verdict) in relays.iter().zip(&verdicts) {
        match verdict {
            RelayVerdict::Public => vetted.public.push(relay.clone()),
            RelayVerdict::Refused => tracing::warn!(%relay, "refusing to dial a relay that isn't public"),
            RelayVerdict::Unresolved => {
                tracing::info!(%relay, "a relay's name didn't resolve; vetting it again later");
                vetted.unresolved.push(relay.clone());
            }
        }
    }
    vetted
}

/// Parse and vet a URL that came from untrusted input.
#[cfg(test)]
async fn assert_safe_http_url(raw: &str) -> anyhow::Result<Url> {
    Ok(vet_http_url(raw, Reach::Public).await?.0)
}

/// Parse and vet a URL, keeping the addresses the verdict was made about.
async fn vet_http_url(raw: &str, reach: Reach) -> anyhow::Result<(Url, Vec<IpAddr>)> {
    let url = Url::parse(raw).map_err(|_| anyhow!("refusing to fetch malformed URL"))?;
    vet_url(url, reach).await
}

async fn vet_url(url: Url, reach: Reach) -> anyhow::Result<(Url, Vec<IpAddr>)> {
    if !matches!(url.scheme(), "http" | "https") {
        bail!("refusing to fetch {}: URL", url.scheme());
    }
    // Classify the parsed host, not its spelling: the URL parser has already
    // turned `0x7f.1` and `[::ffff:127.0.0.1]` into the addresses they mean.
    let addresses = match url.host() {
        Some(Host::Ipv4(ip)) => reach.admits(ip.into()).then(|| vec![ip.into()]),
        Some(Host::Ipv6(ip)) => reach.admits(ip.into()).then(|| vec![ip.into()]),
        Some(Host::Domain(name)) => resolve_host(name, reach).await,
        None => None,
    };
    let Some(addresses) = addresses else {
        bail!("refusing to fetch non-public host {}", url.host_str().unwrap_or_default());
    };
    Ok((url, addresses))
}

/// The DNS override that aims a request for `url` at `addresses`, or `None` when
/// the URL's host is already a literal address.
///
/// The URL itself is not rewritten: `Host` keeps the original authority, and TLS
/// keeps the NAME as its server identity, so pinning the address never becomes
/// a way to accept the wrong certificate. Only the resolution is replaced.
fn pinned_override(url: &Url, addresses: &[IpAddr]) -> Option<(String, Vec<SocketAddr>)> {
    match url.host()? {
        Host::Domain(name) => {
            let port = url.port_or_known_default()?;
            Some((name.to_owned(), addresses.iter().map(|ip| SocketAddr::new(*ip, port)).collect()))
        }
        Host::Ipv4(_) | Host::Ipv6(_) => None,
    }
}

/// A resolver that answers nothing, installed under the pin so a name the
/// override does not cover fails instead of getting a second resolution.
struct RefuseResolve;

impl reqwest::dns::Resolve for RefuseResolve {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let error: Box<dyn std::error::Error + Send + Sync> = format!("{} was not vetted by the outbound guard", name.as_str()).into();
        Box::pin(std::future::ready(Err::<reqwest::dns::Addrs, _>(error)))
    }
}

/// A client that can only reach `addresses`, for one hop to `url`.
fn pinned_client(url: &Url, addresses: &[IpAddr]) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        // Redirects are walked by hand in `guarded_fetch` so each Location is
        // re-vetted; a client that followed them itself would undo the guard.
        .redirect(Policy::none())
        // A proxy from the environment would be handed the NAME and resolve it
        // itself, landing the socket wherever it decided.
        .no_proxy()
        .dns_resolver(RefuseResolve)
        .user_agent(concat!("armada-matrix-bridge/", env!("CARGO_PKG_VERSION")));
    if let Some((name, sockets)) = pinned_override(url, addresses) {
        builder = builder.resolve_to_addrs(&name, &sockets);
    }
    builder.build().context("building pinned HTTP client")
}

/// Walk an untrusted URL to its final response with the guard applied at every
/// hop, each connection pinned to the addresses the verdict was made about. The
/// one place the guard lives. Carries no deadline of its own.
async fn guarded_fetch(raw: &str, method: &Method, headers: &HeaderMap, reach: Reach, max_redirects: usize) -> anyhow::Result<reqwest::Response> {
    let (mut target, mut addresses) = vet_http_url(raw, reach).await?;
    let mut hop = 0;
    loop {
        let res = pinned_client(&target, &addresses)?
            .request(method.clone(), target.clone())
            .headers(headers.clone())
            .send()
            .await
            .with_context(|| format!("download {raw}"))?;
        let location = match res.headers().get(LOCATION) {
            Some(location) if res.status().is_redirection() && !location.is_empty() => location,
            _ => return Ok(res),
        };
        if hop >= max_redirects {
            bail!("download {raw}: too many redirects");
        }
        // Resolve relative Locations against the hop we are on, then re-vet: an
        // unchecked Location is how a public URL reaches a private host.
        let next = location.to_str().ok().and_then(|location| target.join(location).ok()).ok_or_else(|| anyhow!("refusing to fetch malformed URL"))?;
        (target, addresses) = vet_url(next, reach).await?;
        hop += 1;
    }
}

/// A fetched body and its media type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    pub body: Vec<u8>,
    /// `content-type` up to any parameters; `None` when the server sent none.
    pub mime: Option<String>,
}

/// GET an untrusted URL with the guard applied at every hop. `patience` is how long
/// to wait, on top of the time that what has come of the body takes at [`PACE`].
pub async fn safe_fetch(raw: &str, max_bytes: u64, patience: Duration) -> anyhow::Result<Fetched> {
    fetch_with(raw, max_bytes, patience, Reach::Public).await
}

async fn fetch_with(raw: &str, max_bytes: u64, patience: Duration, reach: Reach) -> anyhow::Result<Fetched> {
    let headers = HeaderMap::new();
    read_whole(guarded_fetch(raw, &Method::GET, &headers, reach, MAX_REDIRECTS), max_bytes, patience).await.with_context(|| format!("download {raw}"))
}

/// The body of the response to `request`, if it is a success, read through a running
/// byte counter: `content-length` is the server's word, and absent from a chunked
/// response. One limit for the whole operation, not one per hop.
pub async fn read_whole(request: impl Future<Output = anyhow::Result<reqwest::Response>>, max_bytes: u64, patience: Duration) -> anyhow::Result<Fetched> {
    let until = Instant::now() + patience;
    let late = |_| anyhow!("timed out");
    let mut res = tokio::time::timeout_at(until, request).await.map_err(late)??;
    if !res.status().is_success() {
        bail!("HTTP {}", res.status().as_u16());
    }
    let declared = res.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok());
    if let Some(declared) = declared.filter(|&d| d > max_bytes) {
        bail!("{declared} bytes exceeds cap");
    }
    let mime = mime_of(res.headers());
    let mut body = Vec::new();
    while let Some(chunk) = tokio::time::timeout_at(until + at_pace(body.len()), res.chunk()).await.map_err(late)?? {
        if (body.len() + chunk.len()) as u64 > max_bytes {
            bail!("body exceeds cap");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Fetched { body, mime })
}

/// Send one request to an untrusted URL's vetted, pinned address and answer its
/// status. No redirect is followed: what carries an authorization must not be
/// handed on to wherever a Location points.
pub async fn safe_request(raw: &str, method: Method, headers: HeaderMap, timeout: Duration) -> anyhow::Result<StatusCode> {
    request_with(raw, method, headers, timeout, Reach::Public).await
}

async fn request_with(raw: &str, method: Method, headers: HeaderMap, timeout: Duration, reach: Reach) -> anyhow::Result<StatusCode> {
    tokio::time::timeout(timeout, async { Ok(guarded_fetch(raw, &method, &headers, reach, 0).await?.status()) })
        .await
        .map_err(|_| anyhow!("{method} {raw}: timed out"))?
}

/// The media type of a response: `content-type` up to any parameters.
fn mime_of(headers: &HeaderMap) -> Option<String> {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

/// A one-shot HTTP/1.1 server on 127.0.0.1 for exercising the guard: one
/// request per connection, `connection: close`, and a record of every request
/// that reached it.
#[cfg(test)]
pub(crate) mod test_server {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::task::JoinHandle;

    pub(crate) struct Request {
        pub method: String,
        pub path: String,
        /// Names lowercased.
        pub headers: Vec<(String, String)>,
    }

    impl Request {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
    }

    pub(crate) enum Reply {
        /// A `content-length` matching the body is added unless one is given.
        Full { status: u16, headers: Vec<(&'static str, String)>, body: Vec<u8> },
        /// A 200 whose length is delimited only by the connection closing.
        Unsized(Vec<u8>),
        /// A 200 that streams 64 KiB chunks until the client goes away.
        Endless,
        /// A 200 that promises a body and never sends a byte of it.
        Stall,
        /// A 200 whose body comes a piece at a time, each after a while.
        Pieces(Vec<Vec<u8>>, std::time::Duration),
    }

    impl Reply {
        pub fn status(status: u16) -> Self {
            Reply::Full { status, headers: Vec::new(), body: Vec::new() }
        }

        pub fn body(content_type: &str, body: impl Into<Vec<u8>>) -> Self {
            Reply::Full { status: 200, headers: vec![("content-type", content_type.to_owned())], body: body.into() }
        }

        pub fn redirect(location: &str) -> Self {
            Reply::Full { status: 302, headers: vec![("location", location.to_owned())], body: Vec::new() }
        }
    }

    type Handler = dyn Fn(&Request) -> Reply + Send + Sync;

    pub(crate) struct Server {
        pub url: String,
        pub hits: Arc<Mutex<Vec<Request>>>,
        task: JoinHandle<()>,
    }

    impl Server {
        pub fn hit_count(&self) -> usize {
            self.hits.lock().unwrap().len()
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    pub(crate) async fn serve(handler: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);
        let task = tokio::spawn({
            let hits = hits.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (hits, handler) = (hits.clone(), handler.clone());
                    tokio::spawn(async move {
                        let _ = respond(stream, &*handler, &hits).await;
                    });
                }
            }
        });
        Server { url, hits, task }
    }

    async fn respond(mut stream: TcpStream, handler: &Handler, hits: &Mutex<Vec<Request>>) -> std::io::Result<()> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or_default().split(' ');
        let method = first.next().unwrap_or_default().to_owned();
        let path = first.next().unwrap_or_default().to_owned();
        let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned())).collect();

        let request = Request { method, path, headers };
        let reply = handler(&request);
        hits.lock().unwrap().push(request);

        match reply {
            Reply::Full { status, headers, body } => {
                let mut out = format!("HTTP/1.1 {status} X\r\nconnection: close\r\n");
                if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
                    out.push_str(&format!("content-length: {}\r\n", body.len()));
                }
                for (k, v) in &headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                stream.write_all(out.as_bytes()).await?;
                stream.write_all(&body).await?;
            }
            Reply::Unsized(body) => {
                stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n").await?;
                stream.write_all(&body).await?;
            }
            Reply::Endless => {
                stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n").await?;
                let block = vec![0u8; 64 * 1024];
                loop {
                    stream.write_all(format!("{:x}\r\n", block.len()).as_bytes()).await?;
                    stream.write_all(&block).await?;
                    stream.write_all(b"\r\n").await?;
                }
            }
            Reply::Pieces(pieces, pause) => {
                stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n").await?;
                for piece in pieces {
                    tokio::time::sleep(pause).await;
                    stream.write_all(&piece).await?;
                }
            }
            Reply::Stall => {
                stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n").await?;
                std::future::pending::<()>().await;
            }
        }
        stream.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::test_server::{Reply, Request, serve};
    use super::*;

    const BUDGET: Duration = Duration::from_secs(30);

    fn assert_err_contains<T: std::fmt::Debug>(result: anyhow::Result<T>, needle: &str) {
        let error = format!("{:#}", result.expect_err("expected an error"));
        assert!(error.contains(needle), "{error:?} does not mention {needle:?}");
    }

    #[test]
    fn names_the_ipv4_ranges_we_refuse_to_originate_to() {
        for ip in ["127.0.0.1", "0.0.0.0", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "224.0.0.1"] {
            assert!(is_private_address(ip), "{ip}");
        }
        for ip in ["192.0.0.1", "192.0.2.5", "198.18.0.1", "198.19.255.1", "198.51.100.7", "203.0.113.9", "192.88.99.1"] {
            assert!(is_private_address(ip), "{ip}");
        }
    }

    #[test]
    fn lets_real_public_addresses_through() {
        for ip in ["1.1.1.1", "8.8.8.8", "172.15.0.1", "172.32.0.1", "93.184.216.34", "2606:4700:4700::1111", "::ffff:808:808", "2002:808:808::"] {
            assert!(!is_private_address(ip), "{ip}");
        }
    }

    // A URL parser re-serializes an IPv6 host into the canonical all-hex form,
    // so `[::ffff:127.0.0.1]` reaches the guard spelled `::ffff:7f00:1`.
    #[test]
    fn classifies_ipv6_and_embedded_ipv4_by_value() {
        for ip in [
            "::1",
            "::",
            "fe80::1",
            "febf::1",
            "fd00::1",
            "fc00::1",
            "ff02::1",
            "::ffff:a00:1",            // 10.0.0.1
            "[::ffff:7f00:1]",
            "::ffff:7f00:1:2:3:4:5:6", // v6-shaped and unparseable
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "::ffff:a9fe:a9fe", // 169.254.169.254, the metadata service
            "0:0:0:0:0:ffff:7f00:1",
            "::7f00:1",        // v4-compatible
            "64:ff9b::7f00:1", // NAT64
            "2002:7f00:1::",   // 6to4
            "[::1]",
            "fe80::1%eth0",
            "1::2::3", // v6-shaped and unparseable
        ] {
            assert!(is_private_address(ip), "{ip}");
        }
    }

    #[test]
    fn pins_a_name_to_every_vetted_address_keeping_the_url_and_port() {
        let url = Url::parse("https://cdn.example.com:8443/a").unwrap();
        let (name, sockets) = pinned_override(&url, &["2606:4700::1111".parse().unwrap(), "93.184.216.34".parse().unwrap()]).unwrap();
        assert_eq!(name, "cdn.example.com");
        assert_eq!(sockets, ["[2606:4700::1111]:8443".parse().unwrap(), "93.184.216.34:8443".parse().unwrap()]);
        let literal = Url::parse("http://93.184.216.34/x").unwrap();
        assert_eq!(pinned_override(&literal, &["93.184.216.34".parse().unwrap()]), None);
    }

    // The pin end to end: a name nobody can resolve still reaches the server,
    // because the socket goes to the vetted address, and the request still
    // carries the name as its Host.
    #[tokio::test]
    async fn a_pinned_client_connects_to_the_address_and_sends_the_name() {
        let server = serve(|_| Reply::body("text/plain", "ok")).await;
        let port = Url::parse(&server.url).unwrap().port().unwrap();
        let url = Url::parse(&format!("http://pinned.example.invalid:{port}/x")).unwrap();
        let res = pinned_client(&url, &[IpAddr::V4(Ipv4Addr::LOCALHOST)]).unwrap().get(url.clone()).send().await.unwrap();
        assert_eq!(res.text().await.unwrap(), "ok");
        assert_eq!(server.hits.lock().unwrap()[0].header("host"), Some(format!("pinned.example.invalid:{port}").as_str()));
    }

    // A first address that doesn't answer (IPv6 on a host without it, one dead A
    // record) is passed over for the next, as an unpinned client would.
    #[tokio::test]
    async fn a_pinned_client_reaches_the_next_address_when_one_refuses() {
        let server = serve(|_| Reply::body("text/plain", "ok")).await;
        let port = Url::parse(&server.url).unwrap().port().unwrap();
        let url = Url::parse(&format!("http://pinned.example.invalid:{port}/x")).unwrap();
        let dead = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let res = pinned_client(&url, &[dead, IpAddr::V4(Ipv4Addr::LOCALHOST)]).unwrap().get(url.clone()).send().await.unwrap();
        assert_eq!(res.text().await.unwrap(), "ok");
    }

    // Any name the pin does not cover gets no resolution at all.
    #[tokio::test]
    async fn a_pinned_client_refuses_a_name_it_was_not_pinned_to() {
        let pinned = Url::parse("http://media.example.com/").unwrap();
        let client = pinned_client(&pinned, &["93.184.216.34".parse().unwrap()]).unwrap();
        assert!(client.get("http://localhost.example.com/").send().await.is_err());
    }

    #[tokio::test]
    async fn refuses_other_schemes_private_hosts_and_names_that_do_not_resolve() {
        for url in ["file:///proc/self/environ", "data:text/plain,hello", "blob:https://example.com/x"] {
            assert_err_contains(assert_safe_http_url(url).await, "refusing to fetch");
        }
        for url in [
            "http://127.0.0.1/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5:9200/",
            "http://[::1]/x",
            "http://0x7f.1/x", // the URL parser reads this as 127.0.0.1
            "http://[::ffff:127.0.0.1]/x",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[64:ff9b::7f00:1]/x",
            "http://localhost:8008/",
            "http://synapse/",
            "http://nothing.here.invalid/x",
        ] {
            assert_err_contains(assert_safe_http_url(url).await, "non-public host");
        }
        assert_err_contains(assert_safe_http_url("not a url").await, "malformed");
    }

    #[tokio::test]
    async fn keeps_only_public_relays_from_outside_the_configuration() {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let configured = list(&["wss://relay.configured.example"]);
        let vetted = vet_relays(&list(&["ws://127.0.0.1:6379/", "wss://[::1]:8080/", "wss://10.0.0.1/", "wss://[::ffff:10.0.0.5]/", "ws://localhost:7777", "wss://postgres", "https://1.1.1.1/", "not a url", "wss://1.1.1.1/", "ws://8.8.8.8:7777"]), &configured).await;
        assert_eq!(vetted, VettedRelays { public: list(&["wss://1.1.1.1/", "ws://8.8.8.8:7777"]), unresolved: vec![] });
        // Nothing left to dial: the bridge's own relays.
        assert_eq!(vet_relays(&list(&["ws://127.0.0.1:6379/"]), &configured).await.dial(&configured), configured);
    }

    #[test]
    fn the_pool_guard_admits_a_relay_only_where_every_address_is_public_but_the_operators_own() {
        let guard = relay_guard(vec!["ws://127.0.0.1:7777".into()]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(guard("ws://127.0.0.1:7777", &[ip("127.0.0.1")]));
        assert!(guard("wss://relay.example.com", &[ip("1.1.1.1"), ip("2606:4700::1111")]));
        // A rebinding: the name that was vetted now answers privately, wholly or in part.
        assert!(!guard("wss://relay.example.com", &[ip("10.0.0.5")]));
        assert!(!guard("wss://relay.example.com", &[ip("1.1.1.1"), ip("169.254.169.254")]));
        assert!(!guard("wss://relay.example.com", &[ip("64:ff9b::a00:5")]));
    }

    #[tokio::test]
    async fn keeps_a_configured_relay_a_community_names_though_it_is_local() {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let vetted = vet_relays(&list(&["ws://127.0.0.1:7777", "ws://127.0.0.1:6379/", "wss://1.1.1.1/"]), &list(&["ws://127.0.0.1:7777"])).await;
        assert_eq!(vetted.public, list(&["ws://127.0.0.1:7777", "wss://1.1.1.1/"]));
    }

    #[tokio::test]
    async fn tells_a_name_that_did_not_resolve_from_a_refused_one() {
        let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let configured = list(&["wss://relay.configured.example"]);
        // A resolver that has no answer for one name, nor for anything in time.
        let lookup = |host: String| async move {
            match host.as_str() {
                "down.example.com" => Resolution::Unresolved,
                "slow.example.com" => std::future::pending().await,
                "internal.example.com" => Resolution::Refused,
                _ => resolve(&host, Reach::Public).await,
            }
        };
        let named = list(&["wss://down.example.com", "wss://internal.example.com", "wss://1.1.1.1/"]);
        assert_eq!(vet_relays_with(&named, &configured, lookup).await, VettedRelays { public: list(&["wss://1.1.1.1/"]), unresolved: list(&["wss://down.example.com"]) });
        // Asked again later, and the bridge's own dialled meanwhile.
        let vetted = vet_relays_with(&list(&["wss://down.example.com"]), &configured, lookup).await;
        assert_eq!((vetted.dial(&configured), vetted.unresolved), (configured.clone(), list(&["wss://down.example.com"])));
        tokio::time::pause();
        assert_eq!(vet_relays_with(&list(&["wss://slow.example.com"]), &configured, lookup).await.unresolved, list(&["wss://slow.example.com"]));
    }

    #[tokio::test]
    async fn refuses_a_loopback_server_without_connecting() {
        let server = serve(|_| Reply::body("image/png", "png")).await;
        assert_err_contains(safe_fetch(&format!("{}/a.png", server.url), 1024, BUDGET).await, "non-public host");
        assert_err_contains(safe_request(&format!("{}/a.png", server.url), Method::DELETE, HeaderMap::new(), BUDGET).await, "non-public host");
        assert_eq!(server.hit_count(), 0);
    }

    // Everything below runs the real guard against a loopback server through
    // `Reach::Loopback`, which admits 127.0.0.1 and nothing else private.

    #[tokio::test]
    async fn returns_a_body_that_fits_intact_with_its_type() {
        let server = serve(|_| Reply::body("image/png; x=y", vec![7u8; 1024])).await;
        let got = fetch_with(&format!("{}/a", server.url), 64 * 1024, BUDGET, Reach::Loopback).await.unwrap();
        assert_eq!(got, Fetched { body: vec![7u8; 1024], mime: Some("image/png".into()) });
        let untyped = serve(|_| Reply::status(200)).await;
        assert_eq!(fetch_with(&untyped.url, 1024, BUDGET, Reach::Loopback).await.unwrap().mime, None);
    }

    #[tokio::test]
    async fn treats_a_non_2xx_status_as_an_error() {
        let server = serve(|_| Reply::status(404)).await;
        assert_err_contains(fetch_with(&server.url, 1024, BUDGET, Reach::Loopback).await, "HTTP 404");
    }

    // No content-length to compare against the cap: only the counter bounds it.
    #[tokio::test]
    async fn stops_a_body_over_the_cap_whether_or_not_it_declares_a_length() {
        let endless = serve(|_| Reply::Endless).await;
        assert_err_contains(fetch_with(&endless.url, 256 * 1024, BUDGET, Reach::Loopback).await, "body exceeds cap");
        let unsized_ = serve(|_| Reply::Unsized(vec![0u8; 200 * 1024])).await;
        assert_err_contains(fetch_with(&unsized_.url, 64 * 1024, BUDGET, Reach::Loopback).await, "body exceeds cap");
        let declared = serve(|_| Reply::Full { status: 200, headers: vec![("content-length", "10000000".into())], body: Vec::new() }).await;
        assert_err_contains(fetch_with(&declared.url, 64 * 1024, BUDGET, Reach::Loopback).await, "10000000 bytes exceeds cap");
    }

    #[tokio::test]
    async fn follows_a_relative_redirect_to_a_vetted_host() {
        let server = serve(|req| match req.path.as_str() {
            "/start" => Reply::redirect("/final"),
            _ => Reply::body("text/plain", "landed"),
        })
        .await;
        let got = fetch_with(&format!("{}/start", server.url), 1024, BUDGET, Reach::Loopback).await.unwrap();
        assert_eq!(got.body, b"landed");
        assert_eq!(server.hit_count(), 2);
    }

    // An unchecked Location is how a public URL reaches a private host.
    #[tokio::test]
    async fn re_vets_every_redirect_hop() {
        for (location, needle) in [
            ("http://169.254.169.254/latest/meta-data/", "non-public host"),
            ("http://[::ffff:10.0.0.5]:9200/", "non-public host"),
            ("http://postgres:5432/", "non-public host"),
            ("file:///proc/self/environ", "refusing to fetch file:"),
        ] {
            let server = serve(move |_| Reply::redirect(location)).await;
            assert_err_contains(fetch_with(&server.url, 1024, BUDGET, Reach::Loopback).await, needle);
        }
    }

    #[tokio::test]
    async fn gives_up_after_three_redirects() {
        let server = serve(|_| Reply::redirect("/again")).await;
        assert_err_contains(fetch_with(&server.url, 1024, BUDGET, Reach::Loopback).await, "too many redirects");
        assert_eq!(server.hit_count(), MAX_REDIRECTS + 1);
    }

    #[tokio::test]
    async fn abandons_a_fetch_that_outlives_its_budget() {
        let server = serve(|_| Reply::Stall).await;
        assert_err_contains(fetch_with(&server.url, 1024, Duration::from_millis(200), Reach::Loopback).await, "timed out");
    }

    // What a large file takes to send isn't waiting; a trickle is.
    #[tokio::test]
    async fn a_body_may_take_longer_than_the_patience_for_it_but_not_dawdle() {
        let pieces = |len: usize| move |_: &Request| Reply::Pieces(vec![vec![7; len]; 6], Duration::from_millis(100));
        let patience = Duration::from_millis(250);
        let large = serve(pieces(300_000)).await;
        assert_eq!(fetch_with(&large.url, 10_000_000, patience, Reach::Loopback).await.unwrap().body.len(), 1_800_000);
        let trickle = serve(pieces(1)).await;
        assert_err_contains(fetch_with(&trickle.url, 10_000_000, patience, Reach::Loopback).await, "timed out");
    }

    #[tokio::test(start_paused = true)]
    async fn servers_that_never_answer_are_waited_for_less_and_less() {
        async fn waited(patience: &mut Patience, most: u64) -> u64 {
            let started = Instant::now();
            assert!(patience.wait(Duration::from_secs(most), std::future::pending::<()>()).await.is_none());
            started.elapsed().as_secs()
        }
        let mut patience = Patience::default();
        for left in [50, 50, 20, 0, 0] {
            assert_eq!(waited(&mut patience, 50).await, left);
        }
        assert_eq!(patience.wait(DEFAULT_TIMEOUT, async { "at once" }).await, Some("at once"));
        // Each message earns back a fifth of the time since the one before, and has
        // a little at least.
        for left in [24, 4, 2, 2] {
            patience.renew();
            assert_eq!(waited(&mut patience, 200).await, left);
        }
        tokio::time::sleep(Duration::from_secs(100_000)).await;
        patience.renew();
        assert_eq!(waited(&mut patience, 200).await, 120);
    }

    // An authorized request goes to the vetted address with its headers, and is
    // never handed on to wherever a redirect points.
    #[tokio::test]
    async fn a_request_carries_its_headers_and_follows_no_redirect() {
        let server = serve(|req| match req.path.as_str() {
            "/moved" => Reply::redirect("/elsewhere"),
            _ => Reply::status(404),
        })
        .await;
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Nostr abc".parse().unwrap());
        let status = request_with(&format!("{}/blob", server.url), Method::DELETE, headers.clone(), BUDGET, Reach::Loopback).await.unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_err_contains(request_with(&format!("{}/moved", server.url), Method::DELETE, headers, BUDGET, Reach::Loopback).await, "too many redirects");
        let hits = server.hits.lock().unwrap();
        assert_eq!(hits.iter().map(|h| (h.method.as_str(), h.path.as_str())).collect::<Vec<_>>(), [("DELETE", "/blob"), ("DELETE", "/moved")]);
        assert_eq!(hits[0].header("authorization"), Some("Nostr abc"));
    }
}
