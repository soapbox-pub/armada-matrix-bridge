//! Media in both directions: Blossom blobs (client-encrypted, as Armada sends
//! them) and the Matrix media repository.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord::emoji::{EMOJI_IMAGE_READ_MAX, EMOJI_PER_MESSAGE_MAX, SealedEmoji, read_rumor_emoji, shortcodes};
use concord::guestbook::{self, Picture};
use concord::media::{self, Imeta};
use nostr::prelude::{Keys, Kind, Tag, Timestamp, UnsignedEvent};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use tokio::task::JoinSet;

use super::Bridge;
use crate::matrix::As;
use crate::net;

/// Fetch a URL someone else named, capped at `max` bytes, through the outbound
/// guard: never from the bridge's own network, at any redirect hop.
pub async fn fetch(raw: &str, max: u64) -> Result<(Vec<u8>, Option<String>)> {
    let fetched = net::safe_fetch(raw, max, net::DEFAULT_TIMEOUT).await?;
    Ok((fetched.body, fetched.mime))
}

fn lock<T>(cache: &Mutex<T>) -> MutexGuard<'_, T> {
    cache.lock().unwrap_or_else(|e| e.into_inner())
}

/// Copy a public image (an avatar) into the Matrix media repository.
pub async fn rehost_url(b: &Bridge, url: &str) -> Result<String> {
    let (bytes, mime) = fetch(url, 5 * 1024 * 1024).await?;
    let mime = mime.filter(|m| m.starts_with("image/")).ok_or_else(|| anyhow!("not an image"))?;
    b.mx.upload(As::BOT, bytes, &mime, None).await
}

/// A downloaded Armada attachment, decrypted.
pub struct Attachment {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub name: String,
    pub dim: Option<(u32, u32)>,
    pub duration: Option<f64>,
    pub alt: Option<String>,
}

/// Download (and decrypt, if client-encrypted) an `imeta` attachment, checking
/// the stored hash so a swapped blob fails closed.
pub async fn download_imeta(b: &Bridge, imeta: &Imeta) -> Result<Attachment> {
    let (blob, served_mime) = fetch(&imeta.url, b.config.bridge.max_media_bytes).await?;
    if let Some(x) = &imeta.x
        && !x.eq_ignore_ascii_case(&media::sha256_hex(&blob))
    {
        bail!("blob hash does not match its imeta");
    }
    let bytes = match &imeta.encryption {
        Some(key) => media::decrypt(&blob, key).ok_or_else(|| anyhow!("attachment failed to decrypt"))?,
        None => blob,
    };
    if let Some(ox) = &imeta.ox
        && imeta.encryption.is_some()
        && !ox.eq_ignore_ascii_case(&media::sha256_hex(&bytes))
    {
        bail!("decrypted attachment does not match its hash");
    }
    let mime = imeta.mime.clone().or(served_mime.filter(|_| imeta.encryption.is_none())).unwrap_or_else(|| "application/octet-stream".into());
    // Blossom URLs are hashes; name the file from its type instead.
    let (kind, ext) = mime.split_once('/').unwrap_or(("file", "bin"));
    let ext = ext.split(['+', ';']).next().unwrap_or("bin").replace("jpeg", "jpg");
    let name = format!("{}.{ext}", if kind == "application" { "file" } else { kind });
    Ok(Attachment { bytes, mime, name, dim: imeta.dim, duration: imeta.duration, alt: imeta.alt.clone() })
}

/// The BUD-01/02 authorization for `verb` (`upload` or `delete`) of one blob:
/// a kind-24242 event, base64 in the header.
fn blossom_auth(keys: &Keys, verb: &str, sha256: &str) -> Result<String> {
    let expiration = Timestamp::now().as_secs() + 300;
    let tags = [
        Tag::parse(["t", verb])?,
        Tag::parse(["x", sha256])?,
        Tag::parse(["expiration".to_string(), expiration.to_string()])?,
    ];
    let content = if verb == "delete" { "Delete" } else { "Upload" };
    let event = nostr::event::FinalizeEvent::finalize(UnsignedEvent::new(keys.public_key(), Timestamp::now(), Kind::Custom(24242), tags, content), keys)?;
    Ok(format!("Nostr {}", STANDARD.encode(event.as_json())))
}

/// The sha256 a Blossom URL names: its last path segment, less any extension.
pub fn blob_hash(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next()?;
    let last = path.rsplit('/').next()?;
    let hash = last.split('.').next()?.to_lowercase();
    (hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hash)
}

/// Delete a blob `keys` uploaded from the server its URL names (BUD-02
/// `DELETE /<sha256>`). A server that no longer holds it has nothing to delete.
pub async fn delete_blob(keys: &Keys, url: &str) -> Result<()> {
    let hash = blob_hash(url).ok_or_else(|| anyhow!("not a Blossom URL"))?;
    let origin = url::Url::parse(url)?.origin().ascii_serialization();
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_str(&blossom_auth(keys, "delete", &hash)?)?);
    // The URL is the server's word from an upload, so it goes through the guard.
    let status = net::safe_request(&format!("{origin}/{hash}"), Method::DELETE, headers, Duration::from_secs(30)).await?;
    anyhow::ensure!(status.is_success() || status == StatusCode::NOT_FOUND, "{origin}: {status}");
    Ok(())
}

/// Upload a blob to the first Blossom server that takes it, authorized by
/// `keys`. Returns its URL.
pub async fn upload_blob(b: &Bridge, keys: &Keys, blob: Vec<u8>) -> Result<String> {
    let x = media::sha256_hex(&blob);
    let mut last_err = anyhow!("no Blossom servers configured");
    for server in &b.config.bridge.blossom_servers {
        let endpoint = format!("{}/upload", server.trim_end_matches('/'));
        let res = b
            .http
            .put(&endpoint)
            .header("Authorization", blossom_auth(keys, "upload", &x)?)
            .header("Content-Type", "application/octet-stream")
            .timeout(Duration::from_secs(120))
            .body(blob.clone())
            .send()
            .await;
        match res {
            Ok(r) if r.status().is_success() => {
                let desc: serde_json::Value = r.json().await.unwrap_or_default();
                return Ok(desc
                    .get("url")
                    .and_then(|u| u.as_str())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{}/{x}", server.trim_end_matches('/'))));
            }
            Ok(r) => last_err = anyhow!("{server}: {}", r.status()),
            Err(e) => last_err = anyhow!("{server}: {e}"),
        }
    }
    Err(last_err)
}

/// Encrypt a file the way Armada does, upload it, and describe it as an imeta.
pub async fn upload_attachment(b: &Bridge, keys: &Keys, plain: &[u8], mime: &str, dim: Option<(u32, u32)>, alt: Option<&str>) -> Result<Imeta> {
    let (blob, key) = media::encrypt(plain);
    let x = media::sha256_hex(&blob);
    let url = upload_blob(b, keys, blob).await?;
    Ok(Imeta {
        url,
        mime: Some(mime.to_owned()),
        x: Some(x),
        ox: Some(media::sha256_hex(plain)),
        size: Some(plain.len() as u64),
        dim,
        alt: alt.map(str::to_owned),
        encryption: Some(key),
        ..Default::default()
    })
}

/// Encrypt an image as a Community's icon is and put it on Blossom, as a
/// Nickname's picture (CORD-04 §10).
pub async fn upload_picture(b: &Bridge, keys: &Keys, image: &[u8], mime: &str) -> Result<Picture> {
    let (blob, key) = media::encrypt(image);
    let x = media::sha256_hex(&blob);
    let url = upload_blob(b, keys, blob).await?;
    Ok(Picture::new(&url, mime, &x, &media::sha256_hex(image), &key, &[]))
}

/// A member's Nickname picture copied into the Matrix media repository:
/// fetched from where it's served, decrypted, and matched to its `ox`, so a
/// swapped blob fails closed (CORD-04 §10).
pub async fn picture_mxc(b: &Bridge, picture: &Picture) -> Result<String> {
    if let Some(mxc) = picture_cached(b, picture) {
        return Ok(mxc);
    }
    if !picture.mime.starts_with("image/") {
        bail!("a picture that isn't an image");
    }
    // The budget is for the sources the member names; the upload is to our own homeserver.
    let image = tokio::time::timeout(PICTURE_BUDGET, fetch_picture(picture)).await.map_err(|_| anyhow!("fetching a picture took too long"))??;
    let mxc = b.mx.upload(As::BOT, image, &picture.mime, None).await?;
    lock(&b.copies).put(picture.ox.clone(), mxc.clone());
    Ok(mxc)
}

/// A picture already in the media repository.
pub fn picture_cached(b: &Bridge, picture: &Picture) -> Option<String> {
    lock(&b.copies).get(&picture.ox).cloned()
}

/// The sources of a picture tried, and the time they get between them: a member
/// names as many fallbacks as they like, and a source that never answers would
/// otherwise hold whoever is waiting for a minute each.
const PICTURE_SOURCES: usize = 3;
const PICTURE_BUDGET: Duration = Duration::from_secs(15);

/// The picture, decrypted and matched, from the first of its sources to serve it.
async fn fetch_picture(picture: &Picture) -> Result<Vec<u8>> {
    let mut failed = anyhow!("no source");
    for source in picture.sources().take(PICTURE_SOURCES) {
        match net::safe_fetch(source, guestbook::PICTURE_MAX_BYTES as u64, PICTURE_BUDGET).await {
            Ok(fetched) => match picture.open(&fetched.body) {
                Some(image) => return Ok(image),
                None => failed = anyhow!("{source}: not the picture"),
            },
            Err(e) => failed = e,
        }
    }
    Err(failed)
}

/// The time a message's emoji get between them to be copied, how many are at
/// once, and how long one that failed stays text before it is asked for again: a
/// server that is down would otherwise hold up every message naming its emoji.
const EMOJI_BUDGET: Duration = Duration::from_secs(10);
const EMOJI_AT_ONCE: usize = 8;
const EMOJI_RETRY: Duration = Duration::from_secs(600);

/// Where a custom emoji's image is.
enum EmojiImage {
    Sealed(SealedEmoji),
    Plain(String),
}

impl EmojiImage {
    /// What its copy is kept by ([`Bridge::copies`]).
    fn key(&self) -> &str {
        match self {
            EmojiImage::Sealed(emoji) => &emoji.ox,
            EmojiImage::Plain(url) => url,
        }
    }

    async fn copy(&self, b: &Bridge) -> Result<String> {
        match self {
            EmojiImage::Plain(url) => rehost_url(b, url).await,
            EmojiImage::Sealed(emoji) => {
                let blob = net::safe_fetch(&emoji.url, EMOJI_IMAGE_READ_MAX as u64, EMOJI_BUDGET).await?;
                let image = emoji.open(&blob.body).ok_or_else(|| anyhow!("not the emoji"))?;
                b.mx.upload(As::BOT, image, &emoji.mime, None).await
            }
        }
    }
}

/// The custom emoji `text` names, by shortcode, as images in the media
/// repository: `tags` say where each is, and how to open one that is encrypted
/// (CORD-04 §11). One that can't be had stays text.
pub async fn emoji_images(b: &Arc<Bridge>, tags: &[Vec<String>], text: &str) -> HashMap<String, String> {
    let emoji = read_rumor_emoji(tags);
    let named: HashSet<&str> = shortcodes(text).into_iter().map(|(_, code)| code).collect();
    let sealed = emoji.sealed.into_iter().map(|e| (e.shortcode.clone(), EmojiImage::Sealed(e)));
    let plain = emoji.plain.into_iter().map(|(code, url)| (code, EmojiImage::Plain(url)));
    let mut images = HashMap::new();
    let mut missing = Vec::new();
    for (code, image) in sealed.chain(plain).filter(|(code, _)| named.contains(code.as_str())).take(EMOJI_PER_MESSAGE_MAX) {
        let copy = lock(&b.copies).get(image.key()).cloned();
        let tried = lock(&b.emoji_tried).get(image.key()).copied();
        if let Some(mxc) = copy {
            images.insert(code, mxc);
        } else if tried.is_none_or(|at| at.elapsed() > EMOJI_RETRY) {
            missing.push((code, image));
        }
    }
    let mut missing = missing.into_iter();
    let mut copying = JoinSet::new();
    let copied = async {
        loop {
            while copying.len() < EMOJI_AT_ONCE
                && let Some((code, image)) = missing.next()
            {
                let b = b.clone();
                copying.spawn(async move { copy_emoji(&b, &image).await.map(|mxc| (code, mxc)) });
            }
            let Some(done) = copying.join_next().await else { break };
            images.extend(done.ok().flatten());
        }
    };
    let _ = tokio::time::timeout(EMOJI_BUDGET, copied).await;
    images
}

async fn copy_emoji(b: &Bridge, image: &EmojiImage) -> Option<String> {
    // Before asking, so that one cut off when the time is up counts as tried.
    lock(&b.emoji_tried).put(image.key().to_owned(), Instant::now());
    match image.copy(b).await {
        Ok(mxc) => {
            lock(&b.copies).put(image.key().to_owned(), mxc.clone());
            Some(mxc)
        }
        Err(e) => {
            tracing::debug!(emoji = %image.key(), error = %format!("{e:#}"), "custom emoji not bridged");
            None
        }
    }
}

/// The Matrix msgtype for a MIME type.
pub fn msgtype(mime: &str) -> &'static str {
    match mime.split('/').next() {
        Some("image") => "m.image",
        Some("video") => "m.video",
        Some("audio") => "m.audio",
        _ => "m.file",
    }
}

#[cfg(test)]
mod tests {
    use super::blob_hash;

    #[test]
    fn a_blob_url_names_its_hash() {
        let h = "ab".repeat(32);
        assert_eq!(blob_hash(&format!("https://blossom.example/{h}")), Some(h.clone()));
        assert_eq!(blob_hash(&format!("https://blossom.example/{}.png?x=1", h.to_uppercase())), Some(h));
        assert_eq!(blob_hash("https://blossom.example/not-a-hash.png"), None);
    }
}
