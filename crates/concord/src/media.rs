//! Attachments: NIP-92 `imeta` tags and the Vector/0xChat client-side encryption
//! Armada uses (AES-256-GCM, 16-byte nonce, blob = `ciphertext || tag`).

use std::collections::HashSet;
use std::ops::Range;

use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::aes::Aes256;
use aes_gcm::{Aes256Gcm, AesGcm, Nonce};
use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::drawn::is_loose;
use crate::emoji::attachment_imetas;
use crate::markdown::{is_space, within};
use crate::reader::{apart, hidden, hides, links};

type Aes256Gcm16 = AesGcm<Aes256, U16>;

/// One parsed `imeta` tag.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Imeta {
    pub url: String,
    /// Where else the same blob is.
    pub fallbacks: Vec<String>,
    pub mime: Option<String>,
    /// What its sender calls the file.
    pub name: Option<String>,
    /// Covered until its reader uncovers it (`content-warning`, with a reason or without).
    pub spoiler: bool,
    /// sha256 of the blob as stored (ciphertext when encrypted).
    pub x: Option<String>,
    /// sha256 of the plaintext.
    pub ox: Option<String>,
    pub size: Option<u64>,
    pub dim: Option<(u32, u32)>,
    pub blurhash: Option<String>,
    pub alt: Option<String>,
    pub thumb: Option<String>,
    pub encryption: Option<MediaKey>,
    pub duration: Option<f64>,
    pub waveform: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaKey {
    pub key: [u8; 32],
    /// 16 bytes from Armada and 0xChat, 12 from some others.
    pub nonce: Vec<u8>,
}

impl MediaKey {
    /// The key an `imeta` carries. One that can't be read, or is another cipher's, is
    /// kept as one that opens nothing: without any, the ciphertext would pass for the file.
    fn read(algorithm: &str, key: &str, nonce: &str) -> MediaKey {
        let aes = algorithm.eq_ignore_ascii_case("aes-gcm");
        let read = || Some(MediaKey { key: key_material(key)?.try_into().ok()?, nonce: key_material(nonce)? });
        aes.then(read).flatten().unwrap_or(MediaKey { key: [0; 32], nonce: vec![] })
    }
}

/// A `decryption-key` or `-nonce`, in hex or in base64 of either alphabet: senders
/// write both. What could be either is hex; read as the wrong one, its length is wrong.
fn key_material(value: &str) -> Option<Vec<u8>> {
    const BASE64: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent).with_decode_allow_trailing_bits(true),
    );
    let value = value.trim();
    let standard = || value.trim_end_matches('=').replace('-', "+").replace('_', "/");
    hex::decode(value).ok().or_else(|| BASE64.decode(standard()).ok()).filter(|bytes| !bytes.is_empty())
}

impl Imeta {
    /// Parse an `["imeta", "url …", "m …", …]` tag, of a file that is on the web.
    pub fn parse(tag: &[String]) -> Option<Imeta> {
        if tag.first().map(String::as_str) != Some("imeta") {
            return None;
        }
        let mut m = Imeta::default();
        let (mut algorithm, mut key, mut nonce) = ("", "", "");
        for part in &tag[1..] {
            let Some((name, value)) = part.split_once(' ') else {
                m.spoiler |= part == "content-warning";
                continue;
            };
            let text = || Some(value.to_owned());
            match name {
                "url" => m.url = value.to_owned(),
                "fallback" => m.fallbacks.push(value.to_owned()),
                "m" => m.mime = text(),
                "name" => m.name = text(),
                "content-warning" => m.spoiler = true,
                "x" => m.x = text(),
                "ox" => m.ox = Some(value.to_lowercase()).filter(|ox| crate::is_hex64(ox)),
                "size" => m.size = value.parse().ok(),
                "dim" => {
                    m.dim = value.split_once('x').and_then(|(w, h)| Some((w.parse().ok()?, h.parse().ok()?)));
                }
                "blurhash" => m.blurhash = text(),
                "alt" => m.alt = text(),
                "thumb" => m.thumb = text(),
                "duration" => m.duration = value.parse().ok().filter(|seconds: &f64| seconds.is_finite() && *seconds >= 0.0),
                "waveform" => m.waveform = text(),
                "encryption-algorithm" => algorithm = value,
                "decryption-key" => key = value,
                "decryption-nonce" => nonce = value,
                _ => {}
            }
        }
        m.encryption = (!algorithm.is_empty()).then(|| MediaKey::read(algorithm, key, nonce));
        url::Url::parse(&m.url).is_ok_and(|url| matches!(url.scheme(), "https" | "http")).then_some(m)
    }

    /// Whether it may open: not if it is encrypted in a way that can't be read.
    pub fn can_open(&self) -> bool {
        self.encryption.as_ref().is_none_or(|key| matches!(key.nonce.len(), 12 | 16))
    }

    /// Whether Armada covers it for its own `content-warning`, as it does a picture or a
    /// video that it plays. Any other file is covered only in a spoiler of the text.
    pub fn covers_itself(&self) -> bool {
        const NOT_PLAYED: [&str; 11] =
            ["x-msvideo", "vnd.avi", "avi", "msvideo", "x-ms-wmv", "x-ms-asf", "x-flv", "flv", "mpeg", "vnd.rn-realvideo", "divx"];
        const NOT_PLAYED_EXTENSIONS: [&str; 10] = ["avi", "flv", "wmv", "asf", "mpg", "mpeg", "vob", "rm", "rmvb", "divx"];
        let mime = self.mime.as_deref().unwrap_or_default().to_lowercase();
        let path = url::Url::parse(&self.url).map(|url| url.path().to_lowercase()).unwrap_or_default();
        let extension = path.rsplit('/').next().and_then(|name| name.rsplit_once('.')).map_or("", |(_, extension)| extension);
        match mime.split_once('/') {
            Some(("image", _)) => true,
            Some(("video", kind)) => !NOT_PLAYED.contains(&kind) && !NOT_PLAYED_EXTENSIONS.contains(&extension),
            _ => false,
        }
    }

    /// Where its blob is: each place to ask, in order.
    pub fn sources(&self) -> impl Iterator<Item = &str> {
        std::iter::once(&*self.url).chain(self.fallbacks.iter().map(|url| &**url))
    }

    /// The file in the blob served at its URL. An encrypted one only once it opens and
    /// matches its `ox`: a blob swapped for another is not its sender's file.
    pub fn open(&self, blob: Vec<u8>) -> Option<Vec<u8>> {
        let Some(key) = &self.encryption else { return Some(blob) };
        decrypt(&blob, key).filter(|file| self.ox.as_ref().is_none_or(|ox| sha256_hex(file) == *ox))
    }

    pub fn to_tag(&self) -> Vec<String> {
        let mut t = vec!["imeta".to_owned(), format!("url {}", self.url)];
        let mut push = |name: &str, v: Option<String>| {
            if let Some(v) = v {
                t.push(format!("{name} {v}"));
            }
        };
        push("m", self.mime.clone());
        push("x", self.x.clone());
        push("size", self.size.map(|s| s.to_string()));
        push("name", self.name.clone());
        push("dim", self.dim.map(|(w, h)| format!("{w}x{h}")));
        push("blurhash", self.blurhash.clone());
        push("alt", self.alt.clone());
        push("content-warning", self.spoiler.then(|| "spoiler".into()));
        push("duration", self.duration.map(|d| d.to_string()));
        if let Some(enc) = &self.encryption {
            push("encryption-algorithm", Some("aes-gcm".into()));
            push("decryption-key", Some(hex::encode(enc.key)));
            push("decryption-nonce", Some(hex::encode(&enc.nonce)));
        }
        push("ox", self.ox.clone());
        self.fallbacks.iter().for_each(|url| push("fallback", Some(url.clone())));
        t
    }
}

/// The files of a message, none of them an emoji, each as the last tag of its URL has it.
/// One is covered too where a spoiler of the text has its link.
pub fn files(content: &str, tags: &[Vec<String>]) -> Vec<Imeta> {
    let mut files: Vec<Imeta> = Vec::new();
    for file in attachment_imetas(tags).into_iter().filter_map(|tag| Imeta::parse(tag)) {
        match files.iter_mut().find(|known| known.url == file.url) {
            Some(known) => *known = file,
            None => files.push(file),
        }
    }
    if !files.is_empty() {
        let hidden = hidden(content, is_loose(content, tags));
        let covered: HashSet<&str> = links(content).into_iter().filter(|(at, _)| within(&hidden, at.start)).map(|(_, url)| url).collect();
        files.iter_mut().for_each(|file| file.spoiler |= covered.contains(&*file.url));
    }
    files
}

/// `text`, which may be `loose`, without its links to `files`, which are shown apart
/// from it, nor a spoiler that has nothing else in it. All else that it hides stays so: a
/// link may be what keeps the marks of two spoilers apart, or a line from being a list's.
pub fn without_links<'a>(text: &str, files: impl IntoIterator<Item = &'a str>, loose: bool) -> String {
    let files: HashSet<&str> = files.into_iter().collect();
    let mut gone: Vec<Range<usize>> = links(text).into_iter().filter(|(_, url)| files.contains(url)).map(|(at, _)| at).collect();
    if gone.is_empty() {
        return text.to_owned();
    }
    let says = |at: &Range<usize>| text[at.clone()].char_indices().any(|(i, c)| !is_space(c) && !matches!(c, '|' | '\\') && !within(&gone, at.start + i));
    let (kept, empty): (Vec<_>, Vec<_>) = hidden(text, loose).into_iter().partition(says);
    // In a table a backslash is before each mark.
    gone.extend(empty.into_iter().map(|at| at.start - usize::from(text[..at.start].ends_with('\\'))..at.end));
    let gone = apart(gone);

    for instead in ["", "\u{200B}"] {
        let (mut out, mut meant) = (String::with_capacity(text.len()), Vec::with_capacity(kept.len()));
        let mut last = 0;
        for at in gone.iter().cloned().chain(std::iter::once(text.len()..text.len())) {
            let moved = |i: usize| out.len() + i.clamp(last, at.start) - last;
            let first = kept.partition_point(|hidden| hidden.end <= last);
            meant.extend(kept[first..].iter().take_while(|hidden| hidden.start < at.start).map(|hidden| moved(hidden.start)..moved(hidden.end)));
            out.push_str(&text[last..at.start]);
            out.push_str(if at.is_empty() { "" } else { instead });
            last = at.end;
        }
        if hides(&hidden(&out, loose), &out, &meant) {
            return out;
        }
    }
    text.to_owned()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Encrypt a blob under a fresh key: returns `(ciphertext||tag, key)`.
pub fn encrypt(plain: &[u8]) -> (Vec<u8>, MediaKey) {
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut key);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm16::new(&key.into());
    let ct = cipher.encrypt(&nonce.into(), plain).expect("AES-GCM encryption is infallible for in-memory buffers");
    (ct, MediaKey { key, nonce: nonce.to_vec() })
}

pub fn decrypt(blob: &[u8], k: &MediaKey) -> Option<Vec<u8>> {
    match k.nonce.len() {
        16 => Aes256Gcm16::new(&k.key.into()).decrypt(Nonce::from_slice(&k.nonce), blob).ok(),
        12 => Aes256Gcm::new(&k.key.into()).decrypt(Nonce::from_slice(&k.nonce), blob).ok(),
        _ => None,
    }
}

/// Decrypt a community icon/banner pointer's blob (hex key and nonce).
pub fn decrypt_pointer(blob: &[u8], key_hex: &str, nonce_hex: &str) -> Option<Vec<u8>> {
    decrypt(blob, &MediaKey { key: hex::decode(key_hex).ok()?.try_into().ok()?, nonce: hex::decode(nonce_hex).ok()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imeta(fields: &[&str]) -> Imeta {
        Imeta::parse(&["imeta", "url https://b.example/1"].iter().chain(fields).map(|f| f.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn a_file_opens_only_with_its_key_and_as_itself() {
        let (blob, key) = encrypt(b"a file");
        let (sealed, nonce, ox) = (format!("decryption-key {}", hex::encode(key.key)), format!("decryption-nonce {}", hex::encode(&key.nonce)), format!("ox {}", sha256_hex(b"a file")));
        let open = |fields: &[&str]| imeta(fields).open(blob.clone());
        assert_eq!(open(&["encryption-algorithm aes-gcm", &sealed, &nonce, &ox]).unwrap(), b"a file");
        assert_eq!(open(&["encryption-algorithm aes-gcm", &sealed, &nonce]).unwrap(), b"a file", "an `ox` is optional");
        assert_eq!(open(&["encryption-algorithm aes-gcm", &sealed, &nonce, &format!("ox {}", "0".repeat(64))]), None, "another file");
        // Encrypted in a way that can't be read isn't the same as not encrypted.
        for unreadable in [["encryption-algorithm chacha20", &sealed, &nonce], ["encryption-algorithm aes-gcm", "decryption-key ?", &nonce], ["encryption-algorithm aes-gcm", &sealed, "decryption-nonce 00"]] {
            assert_eq!(open(&unreadable), None, "{unreadable:?}");
            assert!(!imeta(&unreadable).can_open(), "{unreadable:?}");
        }
        assert_eq!(open(&[&sealed, &nonce]).unwrap(), blob, "nothing says it is encrypted");
    }

    #[test]
    fn armada_covers_only_pictures_and_what_it_plays() {
        let file = |mime: &str, url: &str| Imeta { url: url.into(), mime: Some(mime.into()), ..Default::default() };
        for (mime, url) in [("image/png", "https://b.example/1"), ("IMAGE/SVG+XML", "https://b.example/1.svg"), ("video/mp4", "https://b.example/1.mp4"), ("video/quicktime", "https://b.example/a.avi/1")] {
            assert!(file(mime, url).covers_itself(), "{mime} {url}");
        }
        for (mime, url) in [("application/pdf", "https://b.example/1.pdf"), ("audio/ogg", "https://b.example/1"), ("video/x-msvideo", "https://b.example/1"), ("video/mp4", "https://b.example/1.AVI"), ("", "https://b.example/1.png")] {
            assert!(!file(mime, url).covers_itself(), "{mime} {url}");
        }
        assert!(!Imeta { url: "https://b.example/1.png".into(), ..Default::default() }.covers_itself(), "nothing says what it is");
    }

    #[test]
    fn a_nonce_of_twelve_bytes_opens_too() {
        let (key, nonce) = ([3u8; 32], [4u8; 12]);
        let blob = Aes256Gcm::new(&key.into()).encrypt(&nonce.into(), &b"twelve"[..]).unwrap();
        assert_eq!(decrypt(&blob, &MediaKey { key, nonce: nonce.to_vec() }).unwrap(), b"twelve");
    }

    #[test]
    fn an_imeta_reads_back_as_it_was_written() {
        let (_, key) = encrypt(b"");
        let file = Imeta {
            url: "https://b.example/1".into(),
            mime: Some("image/png".into()),
            name: Some("a cat.png".into()),
            spoiler: true,
            x: Some("1".repeat(64)),
            ox: Some("2".repeat(64)),
            size: Some(3),
            dim: Some((4, 5)),
            alt: Some("a cat, asleep".into()),
            fallbacks: vec!["https://c.example/1".into(), "https://d.example/1".into()],
            encryption: Some(key),
            ..Default::default()
        };
        assert!(file.can_open());
        assert_eq!(Imeta::parse(&file.to_tag()), Some(file));
    }

    fn tag(fields: &[&str]) -> Vec<String> {
        ["imeta"].iter().chain(fields).map(|field| (*field).to_owned()).collect()
    }

    #[test]
    fn a_file_is_covered_by_its_tag_or_by_the_text() {
        let tags = [tag(&["url https://b.example/1"]), tag(&["url https://b.example/2"]), tag(&["url https://b.example/3", "content-warning"])];
        for (text, covered) in [
            ("https://b.example/1 ||https://b.example/2||", [false, true, true]),
            ("https://b.example/12 https://b.example/1 ||a ![b](https://b.example/1)||", [true, false, true]),
            ("||a|| https://b.example/1 ||b|| `||https://b.example/2||`", [false, false, true]),
            ("| a |\n|-|\n| \\|\\|<https://b.example/1>\\|\\| |\n\n||\n> https://b.example/2\n||", [true, true, true]),
        ] {
            assert_eq!(files(text, &tags).iter().map(|file| file.spoiler).collect::<Vec<_>>(), covered, "{text:?}");
        }
        // A colour could have the emphasis go on to the one in the spoiler.
        let text = "_a ||b_c|| https://b.example/1 ||d";
        for (color, covered) in [("3", false), ("7", true)] {
            let tags = [tag(&["url https://b.example/1"]), ["color", "2", color, "rainbow"].map(str::to_owned).to_vec()];
            assert_eq!(files(text, &tags)[0].spoiler, covered, "{color}");
        }
    }

    #[test]
    fn a_message_has_each_file_once_and_only_from_the_web() {
        let urls = ["https://b.example/1", "https://b.example/2", "https://b.example/1", "||", "a", "file:///etc/passwd", "HTTP://b.example/3"];
        let mut tags: Vec<_> = urls.iter().map(|url| tag(&[&format!("url {url}")])).collect();
        tags[0].push("content-warning".to_owned());
        let files = files("", &tags);
        assert_eq!(files.iter().map(|file| (&*file.url, file.spoiler)).collect::<Vec<_>>(), [(urls[0], false), (urls[1], false), (urls[6], false)], "of two the last counts");
        let copied = Imeta::parse(&tag(&["fallback https://c.example/1", "url https://b.example/1", "fallback https://d.example/1", "duration inf"])).unwrap();
        assert_eq!(copied.sources().collect::<Vec<_>>(), ["https://b.example/1", "https://c.example/1", "https://d.example/1"]);
        assert_eq!(copied.duration, None);
    }

    #[test]
    fn a_link_leaves_with_a_spoiler_of_nothing_else() {
        let files = ["https://x.example/a", "https://x.example/b"];
        for (text, left) in [
            ("look A", "look "),
            ("a ||A|| b", "a  b"),
            ("||\nA\nB ||", ""),
            ("|||A|||", ""),
            ("||look A||", "||look ||"),
            ("||a|| A B b", "||a||   b"),
            ("A", ""),
            ("a ![b](A) <B>.", "a  ."),
            ("| a |\n|-|\n| \\|\\|A\\|\\| b |", "| a |\n|-|\n|  b |"),
            // Not one it only starts, is only the name of, or is in code.
            ("Ab [A](A) `A` c", "Ab [A](A) `A` c"),
            // What is hidden stays so.
            ("||a||||A||", "||a||||||"), // all after `a` is one mark to Armada, before as after
            ("||a||A|| b", "||a|||| b"),
            ("||a|| A ||b||", "||a||  ||b||"),
            ("||a||A||b||", "||a||\u{200B}||b||"),
            ("A - b ||c\nd||", "\u{200B} - b ||c\nd||"),
            ("||a||`A` `||b||` ||A c||", "||a||`A` `||b||` || c||"),
        ] {
            let full = |text: &str| text.replace('A', files[0]).replace('B', files[1]);
            assert_eq!(without_links(&full(text), files, false), full(left), "{text:?}");
        }
        assert_eq!(without_links("||a|| https://x.example/a ||b|| ||https://x.example/b||", files, true), "||a||  ||b|| ||||", "it may all be hidden");
    }
}
