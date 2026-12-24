//! The client-server API, spoken as the appservice. Every call can act as any
//! user in the bridge's namespace (`?user_id=`), and with encryption, as a
//! specific device (MSC3202 device masquerading).

use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use axum::body::Bytes;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::net::{Fetched, read_whole};

/// How often a request is made that fails while the homeserver is up, and one that it
/// takes too long over.
const ATTEMPTS: u32 = 6;
const SLOW_ATTEMPTS: u32 = 2;
/// The wait before the second of them, which doubles from one to the next, and the longest.
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
#[error("{method} {path}: {status} {errcode}: {error}")]
pub struct MatrixError {
    pub method: Method,
    pub path: String,
    pub status: StatusCode,
    pub errcode: String,
    pub error: String,
}

impl MatrixError {
    pub fn is(&self, errcode: &str) -> bool {
        self.errcode == errcode
    }
}

/// Whether the homeserver said no with `errcode`.
pub fn refused_with(e: &anyhow::Error, errcode: &str) -> bool {
    e.downcast_ref::<MatrixError>().is_some_and(|e| e.is(errcode))
}

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    as_token: String,
    retry_min: Duration,
}

pub fn enc(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

/// Who a request acts as.
#[derive(Clone, Copy, Debug)]
pub struct As<'a> {
    pub user: Option<&'a str>,
    pub device: Option<&'a str>,
}

impl<'a> As<'a> {
    pub const BOT: As<'static> = As { user: None, device: None };

    pub fn user(user: &'a str) -> Self {
        As { user: Some(user), device: None }
    }
}

impl Client {
    pub fn new(base: &str, as_token: &str) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("armada-matrix-bridge/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Client { http, base: base.to_owned(), as_token: as_token.to_owned(), retry_min: RETRY_MIN }
    }

    fn builder(&self, method: Method, path: &str, who: As) -> reqwest::RequestBuilder {
        let mut req = self.http.request(method, format!("{}{}", self.base, path)).bearer_auth(&self.as_token);
        let mut query: Vec<(&str, &str)> = vec![];
        if let Some(user) = who.user {
            query.push(("user_id", user));
        }
        if let Some(device) = who.device {
            query.push(("org.matrix.msc3202.device_id", device));
            query.push(("device_id", device));
        }
        if !query.is_empty() {
            req = req.query(&query);
        }
        req
    }

    pub async fn call(&self, method: Method, path: &str, who: As<'_>, body: Option<&Value>) -> Result<Value> {
        let request = || {
            let request = self.builder(method.clone(), path, who);
            match body {
                Some(body) => request.json(body),
                None => request,
            }
        };
        self.answer(&method, path, request).await
    }

    /// The homeserver's answer to a request, which is made again after a rate limit or a
    /// passing failure. While the homeserver is down this waits for it, however long that
    /// is: whoever asks would lose what it was about, and everything after it.
    async fn answer(&self, method: &Method, path: &str, request: impl Fn() -> RequestBuilder) -> Result<Value> {
        let mut attempt = 0u32;
        let mut was_down = false;
        loop {
            attempt += 1;
            let answer = async {
                let res = request().send().await?;
                let status = res.status();
                Ok::<_, reqwest::Error>((status, res.bytes().await?))
            };
            let (error, enough, wait) = match answer.await {
                Err(e) => {
                    let enough = if e.is_timeout() { SLOW_ATTEMPTS } else { ATTEMPTS };
                    (anyhow::Error::from(e), enough, None)
                }
                Ok((status, bytes)) => {
                    let value: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
                    if status.is_success() {
                        return Ok(value);
                    }
                    let error = MatrixError {
                        method: method.clone(),
                        path: path.to_owned(),
                        status,
                        errcode: value["errcode"].as_str().unwrap_or("M_UNKNOWN").to_owned(),
                        error: value["error"].as_str().unwrap_or("").to_owned(),
                    };
                    if status != StatusCode::TOO_MANY_REQUESTS && !status.is_server_error() {
                        return Err(error.into());
                    }
                    (error.into(), ATTEMPTS, value["retry_after_ms"].as_u64().map(Duration::from_millis))
                }
            };
            let pause = wait.unwrap_or(self.retry_min * 2u32.pow((attempt - 1).min(10))).min(RETRY_MAX);
            if attempt >= enough {
                let is_up = self.is_up().await;
                if is_up && !was_down {
                    return Err(error);
                }
                // Now that it is back, the request may be made as often again.
                if is_up {
                    attempt = 0;
                }
                was_down = !is_up;
            }
            tracing::warn!(%path, attempt, error = %format!("{error:#}"), "a request to the homeserver failed; trying again");
            tokio::time::sleep(pause).await;
        }
    }

    /// Whether the homeserver answers at all.
    async fn is_up(&self) -> bool {
        let versions = self.http.get(format!("{}/_matrix/client/versions", self.base)).timeout(Duration::from_secs(10));
        versions.send().await.is_ok_and(|res| !res.status().is_server_error())
    }

    pub async fn get(&self, path: &str, who: As<'_>) -> Result<Value> {
        self.call(Method::GET, path, who, None).await
    }

    pub async fn post(&self, path: &str, who: As<'_>, body: &Value) -> Result<Value> {
        self.call(Method::POST, path, who, Some(body)).await
    }

    pub async fn put(&self, path: &str, who: As<'_>, body: &Value) -> Result<Value> {
        self.call(Method::PUT, path, who, Some(body)).await
    }

    // ── Users ───────────────────────────────────────────────────────────────

    /// Register a user in the appservice's namespace; already-registered is fine.
    pub async fn register(&self, localpart: &str) -> Result<()> {
        let body = json!({ "type": "m.login.application_service", "username": localpart, "inhibit_login": true });
        match self.post("/_matrix/client/v3/register", As::BOT, &body).await {
            Ok(_) => Ok(()),
            Err(e) if refused_with(&e, "M_USER_IN_USE") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn set_displayname(&self, user: &str, name: &str) -> Result<()> {
        self.put(&format!("/_matrix/client/v3/profile/{}/displayname", enc(user)), As::user(user), &json!({ "displayname": name })).await?;
        Ok(())
    }

    pub async fn set_avatar(&self, user: &str, mxc: &str) -> Result<()> {
        self.put(&format!("/_matrix/client/v3/profile/{}/avatar_url", enc(user)), As::user(user), &json!({ "avatar_url": mxc })).await?;
        Ok(())
    }

    pub async fn profile(&self, user: &str) -> Result<Value> {
        self.get(&format!("/_matrix/client/v3/profile/{}", enc(user)), As::BOT).await
    }

    // ── Rooms ───────────────────────────────────────────────────────────────

    pub async fn create_room(&self, who: As<'_>, body: &Value) -> Result<String> {
        let res = self.post("/_matrix/client/v3/createRoom", who, body).await?;
        res.get("room_id").and_then(Value::as_str).map(str::to_owned).ok_or_else(|| anyhow!("createRoom returned no room_id"))
    }

    pub async fn join(&self, user: &str, room: &str) -> Result<()> {
        self.post(&format!("/_matrix/client/v3/join/{}", enc(room)), As::user(user), &json!({})).await?;
        Ok(())
    }

    pub async fn invite(&self, who: As<'_>, room: &str, user: &str) -> Result<()> {
        match self.post(&format!("/_matrix/client/v3/rooms/{}/invite", enc(room)), who, &json!({ "user_id": user })).await {
            Ok(_) => Ok(()),
            // Already joined or invited.
            Err(e) if e.downcast_ref::<MatrixError>().is_some_and(|m| m.status == StatusCode::FORBIDDEN && m.error.contains("already")) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn leave(&self, user: &str, room: &str) -> Result<()> {
        self.post(&format!("/_matrix/client/v3/rooms/{}/leave", enc(room)), As::user(user), &json!({})).await?;
        Ok(())
    }

    pub async fn kick(&self, who: As<'_>, room: &str, user: &str, reason: &str) -> Result<()> {
        self.post(&format!("/_matrix/client/v3/rooms/{}/kick", enc(room)), who, &json!({ "user_id": user, "reason": reason })).await?;
        Ok(())
    }

    /// Send an event, dated `ts_ms` if given (appservice timestamp massaging), so that
    /// bridged history keeps Armada's times. One with a `name` is sent once, however often
    /// this is called with it.
    pub async fn send(&self, who: As<'_>, room: &str, event_type: &str, content: &Value, ts_ms: Option<u64>, name: Option<&str>) -> Result<String> {
        let txn = name.map_or_else(|| hex::encode(rand::random::<[u8; 16]>()), str::to_owned);
        let mut path = format!("/_matrix/client/v3/rooms/{}/send/{}/{}", enc(room), enc(event_type), enc(&txn));
        if let Some(ts) = ts_ms {
            path.push_str(&format!("?ts={}", ts.min(crate::bridge::now_ms())));
        }
        let res = self.put(&path, who, content).await?;
        res.get("event_id").and_then(Value::as_str).map(str::to_owned).ok_or_else(|| anyhow!("send returned no event_id"))
    }

    /// Redact an event; one the homeserver doesn't have needs none.
    pub async fn redact(&self, who: As<'_>, room: &str, event_id: &str, reason: &str) -> Result<()> {
        let txn = hex::encode(rand::random::<[u8; 16]>());
        let path = format!("/_matrix/client/v3/rooms/{}/redact/{}/{}", enc(room), enc(event_id), txn);
        match self.put(&path, who, &json!({ "reason": reason })).await {
            Err(e) if !refused_with(&e, "M_NOT_FOUND") => Err(e),
            _ => Ok(()),
        }
    }

    pub async fn set_state(&self, who: As<'_>, room: &str, event_type: &str, state_key: &str, content: &Value) -> Result<String> {
        let path = format!("/_matrix/client/v3/rooms/{}/state/{}/{}", enc(room), enc(event_type), enc(state_key));
        let res = self.put(&path, who, content).await?;
        Ok(res.get("event_id").and_then(Value::as_str).unwrap_or_default().to_owned())
    }

    /// A state event's content, or `None` if absent.
    pub async fn get_state(&self, who: As<'_>, room: &str, event_type: &str, state_key: &str) -> Result<Option<Value>> {
        let path = format!("/_matrix/client/v3/rooms/{}/state/{}/{}", enc(room), enc(event_type), enc(state_key));
        match self.get(&path, who).await {
            Ok(v) => Ok(Some(v)),
            Err(e) if refused_with(&e, "M_NOT_FOUND") => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn typing(&self, user: &str, room: &str, typing: bool) -> Result<()> {
        let body = if typing { json!({ "typing": true, "timeout": 8000 }) } else { json!({ "typing": false }) };
        self.put(&format!("/_matrix/client/v3/rooms/{}/typing/{}", enc(room), enc(user)), As::user(user), &body).await?;
        Ok(())
    }

    // ── Media ───────────────────────────────────────────────────────────────

    pub async fn upload(&self, who: As<'_>, bytes: Vec<u8>, content_type: &str, filename: Option<&str>) -> Result<String> {
        let path = "/_matrix/media/v3/upload";
        let bytes = Bytes::from(bytes);
        let name: Vec<(&str, &str)> = filename.map(|name| ("filename", name)).into_iter().collect();
        let request = || self.builder(Method::POST, path, who).query(&name).header("Content-Type", content_type).body(bytes.clone());
        let res = self.answer(&Method::POST, path, request).await?;
        res.get("content_uri").and_then(Value::as_str).map(str::to_owned).ok_or_else(|| anyhow!("upload returned no content_uri"))
    }

    /// Download an `mxc://` URI through authenticated media, capped at `max_bytes`,
    /// waiting `patience` for it: the homeserver may have to ask another for it.
    pub async fn download(&self, mxc: &str, max_bytes: u64, patience: Duration) -> Result<Fetched> {
        self.media("download", mxc, &[], max_bytes, patience).await
    }

    /// The homeserver's thumbnail of an `mxc://` image, scaled to fit `size`
    /// pixels square, through authenticated media, capped at `max_bytes`.
    pub async fn thumbnail(&self, mxc: &str, size: u32, max_bytes: u64, patience: Duration) -> Result<Fetched> {
        let size = size.to_string();
        self.media("thumbnail", mxc, &[("width", &size), ("height", &size), ("method", "scale")], max_bytes, patience).await
    }

    async fn media(&self, endpoint: &str, mxc: &str, query: &[(&str, &str)], max_bytes: u64, patience: Duration) -> Result<Fetched> {
        let rest = mxc.strip_prefix("mxc://").ok_or_else(|| anyhow!("not an mxc URI: {mxc}"))?;
        let (server, media) = rest.split_once('/').ok_or_else(|| anyhow!("malformed mxc URI"))?;
        let path = format!("/_matrix/client/v1/media/{endpoint}/{}/{}", enc(server), enc(media));
        let started = Instant::now();
        loop {
            let left = patience.saturating_sub(started.elapsed());
            // Its own limit is for a whole request, which for a large file may be more.
            let request = self.builder(Method::GET, &path, As::BOT).query(query).timeout(patience + Duration::from_secs(600));
            let fetched = read_whole(async { Ok(request.send().await?) }, max_bytes, left).await;
            // A homeserver that restarts is waited for, but for no longer than that.
            if fetched.is_ok() || started.elapsed() + self.retry_min >= patience || self.is_up().await {
                return fetched.with_context(|| format!("media {endpoint} of {mxc}"));
            }
            tokio::time::sleep(self.retry_min).await;
        }
    }

    pub async fn ping(&self, appservice_id: &str) -> Result<()> {
        self.post(&format!("/_matrix/client/v1/appservice/{}/ping", enc(appservice_id)), As::BOT, &json!({})).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::net::test_server::{Reply, Request, Server, serve};

    async fn homeserver(answer: impl Fn(&Request) -> u16 + Send + Sync + 'static) -> (Server, Client) {
        let server = serve(move |req| Reply::Full { status: answer(req), headers: vec![], body: br#"{"event_id":"$e","errcode":"M_X"}"#.to_vec() }).await;
        let client = Client { retry_min: Duration::from_millis(1), ..Client::new(&server.url, "token") };
        (server, client)
    }

    fn made(server: &Server) -> usize {
        server.hits.lock().unwrap().iter().filter(|req| !req.path.ends_with("/versions")).count()
    }

    #[tokio::test]
    async fn what_is_sent_while_the_homeserver_is_down_arrives_once_it_is_back() {
        let asked = AtomicUsize::new(0);
        let (server, client) = homeserver(move |_| if asked.fetch_add(1, Ordering::Relaxed) < 30 { 502 } else { 200 }).await;
        assert_eq!(client.send(As::BOT, "!r", "m.room.message", &json!({}), Some(5), None).await.unwrap(), "$e");
        let hits = server.hits.lock().unwrap();
        let sent: Vec<&str> = hits.iter().map(|req| req.path.as_str()).filter(|path| !path.ends_with("/versions")).collect();
        assert!(sent.len() > ATTEMPTS as usize, "{}", sent.len());
        assert!(sent.iter().all(|path| *path == sent[0] && path.ends_with("?ts=5")), "one transaction, so that it arrives once: {sent:?}");
    }

    #[tokio::test]
    async fn a_request_the_homeserver_cannot_take_is_given_up_on() {
        let (server, client) = homeserver(|req| if req.path.ends_with("/versions") { 200 } else { 500 }).await;
        assert!(client.join("@a:b", "!r").await.is_err());
        assert_eq!(made(&server), ATTEMPTS as usize);
    }

    #[tokio::test]
    async fn a_refusal_is_final() {
        let (server, client) = homeserver(|_| 403).await;
        assert!(refused_with(&client.join("@a:b", "!r").await.unwrap_err(), "M_X"));
        assert_eq!(server.hit_count(), 1);
    }
}
