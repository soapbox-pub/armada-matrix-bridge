//! Media in both directions: Blossom blobs (client-encrypted, as Armada sends
//! them) and the Matrix media repository.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord::emoji::{EMOJI_IMAGE_READ_MAX, EMOJI_PER_MESSAGE_MAX, SealedEmoji, read_rumor_emoji};
use concord::guestbook::{self, Picture};
use concord::media::{self, Imeta};
use nostr::prelude::{Keys, Kind, Tag, Timestamp, UnsignedEvent};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use tokio::task::JoinSet;

use super::{Bridge, lock};
use crate::matrix::As;
use crate::net::{self, Fetched, Patience};

/// The most an avatar or a custom emoji may weigh.
const IMAGE_MAX: u64 = 5 * 1024 * 1024;

/// What was fetched as an image and its type, if it is one.
fn image(fetched: Fetched) -> Result<(Vec<u8>, String)> {
    let mime = fetched.mime.filter(|mime| mime.starts_with("image/")).context("not an image")?;
    Ok((fetched.body, mime))
}

/// Copy a public image into the Matrix media repository, waiting `patience` for it.
pub async fn rehost_url(b: &Bridge, url: &str, patience: Duration) -> Result<String> {
    let (image, mime) = image(net::safe_fetch(url, IMAGE_MAX, patience).await?)?;
    b.mx.upload(As::BOT, image, &mime, None).await
}

/// The places an attachment is asked for at.
const FILE_SOURCES: usize = 3;

/// Download (and decrypt, if client-encrypted) an attachment from the first place that
/// has it. Returns it with its type.
pub async fn download_imeta(patience: &mut Patience, imeta: &Imeta, max: u64) -> Result<(Vec<u8>, String)> {
    if !imeta.can_open() {
        bail!("it is encrypted in a way that can't be read");
    }
    let mut failed = anyhow!("no source");
    for source in imeta.sources().take(FILE_SOURCES) {
        match download_from(source, patience, imeta, max).await {
            Ok(file) => return Ok(file),
            Err(e) => failed = e.context(source.to_owned()),
        }
    }
    Err(failed)
}

/// Checks the stored hash, so that a swapped blob fails closed.
async fn download_from(source: &str, patience: &mut Patience, imeta: &Imeta, max: u64) -> Result<(Vec<u8>, String)> {
    let blob = patience.fetch(net::DEFAULT_TIMEOUT, |wait| net::safe_fetch(source, max, wait)).await?;
    if let Some(x) = &imeta.x
        && !x.eq_ignore_ascii_case(&media::sha256_hex(&blob.body))
    {
        bail!("the blob isn't the one its sender named");
    }
    let served = blob.mime.filter(|_| imeta.encryption.is_none());
    let mime = mime_type(imeta.mime.as_deref().or(served.as_deref()));
    Ok((imeta.open(blob.body).context("it doesn't open as what its sender named")?, mime))
}

/// A file's type as its sender or its server gave it, if that is one.
pub fn mime_type(given: Option<&str>) -> String {
    let is_token = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    let is_type = |mime: &&str| mime.len() <= 127 && mime.split_once('/').is_some_and(|(kind, of)| is_token(kind) && is_token(of));
    let mime = given.and_then(|mime| mime.split(';').next()).map(str::trim).filter(is_type);
    mime.unwrap_or("application/octet-stream").to_owned()
}

/// What a file is called on the other side: its sender's own name for it, which is no
/// path there, or else one from its type.
pub fn file_name(name: Option<&str>, mime: &str) -> String {
    let name: String = name.unwrap_or_default().chars().filter(|c| !c.is_control()).map(|c| if matches!(c, '/' | '\\') { '_' } else { c }).collect();
    let name: String = name.trim().trim_start_matches('.').trim().chars().take(200).collect();
    if !name.is_empty() {
        return name;
    }
    let (kind, of) = mime.split_once('/').unwrap_or(("file", "bin"));
    let ext = match (kind, of.split('+').next().unwrap_or(of)) {
        (_, "jpeg") => "jpg",
        (_, "quicktime") => "mov",
        (_, "plain") => "txt",
        (_, "octet-stream") => "bin",
        ("audio", "mpeg") => "mp3",
        (_, of) => of,
    };
    format!("{}.{ext}", if kind == "application" { "file" } else { kind })
}

/// How a covered file is named where nothing else covers one, as on Discord.
pub const COVERED: &str = "SPOILER_";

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
            .timeout(net::DEFAULT_TIMEOUT + net::at_pace(blob.len()))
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

/// Encrypt a file the way Armada does, and upload it. `about` is what else its
/// `imeta` says of it.
pub async fn upload_attachment(b: &Bridge, keys: &Keys, plain: &[u8], about: Imeta) -> Result<Imeta> {
    let (blob, key) = media::encrypt(plain);
    let (x, ox) = (media::sha256_hex(&blob), media::sha256_hex(plain));
    let url = upload_blob(b, keys, blob).await?;
    Ok(Imeta { url, x: Some(x), ox: Some(ox), size: Some(plain.len() as u64), encryption: Some(key), ..about })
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
    lock(&b.pictures).put(picture.ox.clone(), mxc.clone());
    Ok(mxc)
}

/// A picture already in the media repository.
pub fn picture_cached(b: &Bridge, picture: &Picture) -> Option<String> {
    lock(&b.pictures).get(&picture.ox).cloned()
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
/// The longest address a custom emoji's image may have, on the web and on Matrix.
const EMOJI_URL_MAX: usize = 2048;
const EMOJI_MXC_MAX: usize = 512;

/// A custom emoji's image as Armada has it.
enum EmojiImage {
    Sealed(SealedEmoji),
    Plain(String),
}

impl EmojiImage {
    /// What tells it from any other.
    fn source(&self) -> &str {
        match self {
            EmojiImage::Sealed(emoji) => &emoji.ox,
            EmojiImage::Plain(url) => url,
        }
    }

    fn tags(&self, code: &str) -> Vec<Vec<String>> {
        match self {
            EmojiImage::Sealed(emoji) => emoji.to_tags().into(),
            EmojiImage::Plain(url) => vec![vec!["emoji".into(), code.to_owned(), url.clone()]],
        }
    }

    /// Copies it into the media repository.
    async fn copy(&self, b: &Bridge) -> Result<String> {
        match self {
            EmojiImage::Plain(url) => rehost_url(b, url, EMOJI_BUDGET).await,
            EmojiImage::Sealed(emoji) => {
                let blob = net::safe_fetch(&emoji.url, EMOJI_IMAGE_READ_MAX as u64, EMOJI_BUDGET).await?;
                let image = emoji.open(&blob.body).ok_or_else(|| anyhow!("not the emoji"))?;
                b.mx.upload(As::BOT, image, &emoji.mime, None).await
            }
        }
    }
}

/// The custom emoji of `named`, by shortcode, as images in the media repository:
/// `tags` say where each is, and how to open one that is encrypted (CORD-04 §11).
/// One that can't be had stays text.
pub async fn emoji_images(b: &Arc<Bridge>, patience: &mut Patience, tags: &[Vec<String>], named: &HashSet<&str>) -> HashMap<String, String> {
    let emoji = read_rumor_emoji(tags);
    let sealed = emoji.sealed.into_iter().map(|e| (e.shortcode.clone(), EmojiImage::Sealed(e)));
    let is_url = |url: &str| url.len() <= EMOJI_URL_MAX && (url.starts_with("https://") || url.starts_with("http://"));
    let plain = emoji.plain.into_iter().filter(|(_, url)| is_url(url)).map(|(code, url)| (code, EmojiImage::Plain(url)));
    let wanted: Vec<_> = sealed.chain(plain).filter(|(code, _)| named.contains(code.as_str())).take(EMOJI_PER_MESSAGE_MAX).collect();
    if wanted.is_empty() {
        return HashMap::new();
    }
    let sources: Vec<&str> = wanted.iter().map(|(_, image)| image.source()).collect();
    let copies = b.db.emoji_images(&sources).await.unwrap_or_default();
    let mut images = HashMap::new();
    let mut missing = Vec::new();
    for (code, image) in wanted {
        if let Some(mxc) = copies.get(image.source()) {
            images.insert(code, mxc.clone());
            continue;
        }
        // Not only its hash, by which another could have it fail for everyone.
        let (tags, b) = (image.tags(&code), b.clone());
        missing.push((tags.concat().join(" "), async move {
            let mxc = image.copy(&b).await?;
            b.db.insert_emoji_copy(&mxc, image.source(), &tags).await?;
            Ok((code, mxc))
        }));
    }
    images.extend(copied(b, patience, missing).await);
    images
}

/// The tags of a Matrix message's custom emoji, each a shortcode and an image in the
/// media repository, which is copied to Blossom. One that came from Armada is there
/// what it was: encrypted, if it was that.
pub async fn emoji_tags(b: &Arc<Bridge>, patience: &mut Patience, keys: &Keys, mut emoji: Vec<(String, String)>) -> Vec<Vec<String>> {
    emoji.retain(|(_, mxc)| mxc.len() <= EMOJI_MXC_MAX);
    if emoji.is_empty() {
        return vec![];
    }
    let mxcs: Vec<&str> = emoji.iter().map(|(_, mxc)| mxc.as_str()).collect();
    let copies = b.db.emoji_tags(&mxcs).await.unwrap_or_default();
    let mut found = HashMap::new();
    let mut missing = Vec::new();
    for (code, mxc) in &emoji {
        if let Some(tags) = copies.get(mxc) {
            found.insert(mxc.clone(), tags.clone());
            continue;
        }
        let (code, mxc, keys, b) = (code.clone(), mxc.clone(), keys.clone(), b.clone());
        missing.push((mxc.clone(), async move {
            let (image, _) = image(b.mx.download(&mxc, IMAGE_MAX, EMOJI_BUDGET).await?)?;
            let copy = EmojiImage::Plain(upload_blob(&b, &keys, image).await?);
            let tags = copy.tags(&code);
            b.db.insert_emoji_copy(&mxc, copy.source(), &tags).await?;
            Ok((mxc, tags))
        }));
    }
    found.extend(copied(b, patience, missing).await);
    let mut out: Vec<Vec<String>> = vec![];
    for (code, mxc) in emoji {
        for mut tag in found.get(&mxc).cloned().unwrap_or_default() {
            if tag.first().is_some_and(|name| name == "emoji") && tag.len() > 1 {
                tag[1].clone_from(&code);
            }
            if !out.contains(&tag) {
                out.push(tag);
            }
        }
    }
    out
}

/// What comes of `work`, a few at a time and for as long as there is patience for.
/// Each has a name by which it is known when it fails, and isn't tried again soon.
async fn copied<T: Send + 'static>(b: &Bridge, patience: &mut Patience, work: Vec<(String, impl Future<Output = Result<T>> + Send + 'static)>) -> Vec<T> {
    let mut done = Vec::new();
    let mut work = work.into_iter().filter(|(name, _)| {
        let tried = lock(&b.emoji_tried).get(name).copied();
        tried.is_none_or(|at| at.elapsed() > EMOJI_RETRY)
    });
    let mut running = JoinSet::new();
    let all = async {
        loop {
            while running.len() < EMOJI_AT_ONCE
                && let Some((name, copy)) = work.next()
            {
                // Before it is, so that one cut off when the time is up counts as tried.
                lock(&b.emoji_tried).put(name.clone(), Instant::now());
                running.spawn(async move { copy.await.inspect_err(|e| tracing::debug!(emoji = %name, error = %format!("{e:#}"), "custom emoji not bridged")).ok() });
            }
            let Some(copy) = running.join_next().await else { break };
            done.extend(copy.ok().flatten());
        }
    };
    patience.wait(EMOJI_BUDGET, all).await;
    done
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
    use super::{blob_hash, file_name, mime_type};

    #[test]
    fn a_blob_url_names_its_hash() {
        let h = "ab".repeat(32);
        assert_eq!(blob_hash(&format!("https://blossom.example/{h}")), Some(h.clone()));
        assert_eq!(blob_hash(&format!("https://blossom.example/{}.png?x=1", h.to_uppercase())), Some(h));
        assert_eq!(blob_hash("https://blossom.example/not-a-hash.png"), None);
    }

    #[test]
    fn a_file_keeps_its_name_unless_it_is_none() {
        assert_eq!(file_name(Some("a cat.png"), "image/png"), "a cat.png");
        assert_eq!(file_name(Some("../../etc/\u{0}pass\nwd"), "text/plain"), "_.._etc_passwd");
        assert_eq!(file_name(Some(&"é".repeat(300)), "text/plain").chars().count(), 200);
        for none in [None, Some(""), Some(" .. "), Some("\u{0}")] {
            assert_eq!(file_name(none, "image/jpeg"), "image.jpg", "{none:?}");
        }
        assert_eq!(file_name(None, "application/pdf"), "file.pdf");
        assert_eq!(file_name(None, "image/svg+xml"), "image.svg");
    }

    #[test]
    fn a_type_that_is_none_is_not_sent_on() {
        for (given, mime) in [("image/svg+xml", "image/svg+xml"), ("text/html; charset=utf-8", "text/html"), ("application/vnd.android.package-archive", "application/vnd.android.package-archive")] {
            assert_eq!(mime_type(Some(given)), mime);
        }
        for not in [None, Some(""), Some("image"), Some("image/"), Some("image/png\r\nx: y"), Some("a/b/c")] {
            assert_eq!(mime_type(not), "application/octet-stream", "{not:?}");
        }
    }
}
