//! Custom emoji in a rumor (NIP-30, CORD-04 §11): which are encrypted, with the
//! keys to open each, and which `imeta` tags describe one rather than an
//! attachment. The rumor alone decides how its emoji look, so reading a message
//! needs no Emoji Set. A port of that half of Armada's `emojiSet.ts`.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::media::{MediaKey, decrypt, sha256_hex};

/// The formats an Emoji Set's images come in.
pub const EMOJI_MIMES: [&str; 4] = ["image/png", "image/gif", "image/webp", "image/jpeg"];
/// A reader stops reading an emoji's blob past this.
pub const EMOJI_IMAGE_READ_MAX: usize = 512 * 1024;
/// At most this many encrypted emoji are read from one message; the rest stay text.
pub const EMOJI_PER_MESSAGE_MAX: usize = 64;
const EMOJI_URL_MAX: usize = 2048;

/// An encrypted emoji a rumor carries the keys to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEmoji {
    pub shortcode: String,
    /// Where the encrypted blob is served.
    pub url: String,
    pub mime: String,
    pub key: MediaKey,
    /// sha256 of the image itself.
    pub ox: String,
}

impl SealedEmoji {
    /// The image in the blob served at `url`: only once it decrypts and matches `ox`.
    pub fn open(&self, blob: &[u8]) -> Option<Vec<u8>> {
        decrypt(blob, &self.key).filter(|image| sha256_hex(image) == self.ox)
    }

    /// The NIP-30 tag and the `imeta` with its keys.
    pub fn to_tags(&self) -> [Vec<String>; 2] {
        [
            vec!["emoji".into(), self.shortcode.clone(), self.url.clone()],
            vec![
                "imeta".into(),
                format!("url {}", self.url),
                format!("m {}", self.mime),
                "encryption-algorithm aes-gcm".into(),
                format!("decryption-key {}", hex::encode(self.key.key)),
                format!("decryption-nonce {}", hex::encode(&self.key.nonce)),
                format!("ox {}", self.ox),
            ],
        ]
    }
}

/// A rumor's emoji, each by the first `emoji` tag naming its shortcode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RumorEmoji {
    pub sealed: Vec<SealedEmoji>,
    /// Ordinary NIP-30 emoji, public at their URL: (shortcode, url).
    pub plain: Vec<(String, String)>,
    /// Shortcodes an `imeta` describes without opening. These stay the text as
    /// written, so a reader must not fill them from elsewhere either.
    pub rejected: Vec<String>,
}

/// A shortcode in the Emoji Set's alphabet: 1 to 32 of `0-9A-Za-z_-`.
pub fn is_shortcode(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(is_shortcode_byte)
}

/// A shortcode for an emoji that is called `name` elsewhere, and that is none of those
/// `taken`. Armada looks for styles before it does for emoji, and finds none at a `_`
/// between two letters or digits.
pub fn shortcode(name: &str, taken: impl Fn(&str) -> bool) -> String {
    let words = name.split(|c: char| !c.is_ascii_alphanumeric() && c != '-').map(|word| word.trim_matches('-')).filter(|word| !word.is_empty());
    let name = words.collect::<Vec<_>>().join("_");
    let name = if name.is_empty() { "emoji" } else { &name };
    let cut = |len: usize| name[..name.len().min(len)].trim_end_matches(['_', '-']);
    // Two of one name are told apart by a number.
    let mut code = cut(32).to_owned();
    let mut n = 1;
    while taken(&code) {
        n += 1;
        code = format!("{}_{n}", cut(28));
    }
    code
}

/// A byte of a shortcode as Armada finds one between colons.
fn is_shortcode_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// `N` bytes of lowercase hex: §11 pointers are written no other way.
fn lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let ok = s.len() == N * 2 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then(|| hex::decode(s).ok()?.try_into().ok()).flatten()
}

/// An `imeta` tag's fields, the first of each name.
fn imeta_fields(tag: &[String]) -> HashMap<&str, &str> {
    let mut fields = HashMap::new();
    for part in tag.iter().skip(1) {
        if let Some((name, value)) = part.split_once(' ').filter(|(name, _)| !name.is_empty()) {
            fields.entry(name).or_insert(value);
        }
    }
    fields
}

fn is_named(tag: &[String], name: &str) -> bool {
    tag.first().is_some_and(|n| n == name)
}

fn imeta_url(tag: &[String]) -> &str {
    imeta_fields(tag).get("url").copied().unwrap_or_default()
}

/// A rumor's emoji by shortcode. One whose URL no `imeta` describes is plain
/// NIP-30; one a single `imeta` describes with every field is sealed; any other
/// an `imeta` names is rejected (CORD-04 §11).
pub fn read_rumor_emoji(tags: &[Vec<String>]) -> RumorEmoji {
    let mut out = RumorEmoji::default();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut described: Option<HashMap<&str, Vec<HashMap<&str, &str>>>> = None;
    for tag in tags.iter().filter(|t| is_named(t, "emoji")) {
        let (Some(shortcode), Some(url)) = (tag.get(1).filter(|s| !s.is_empty()), tag.get(2).filter(|u| !u.is_empty())) else { continue };
        if !seen.insert(shortcode) {
            continue;
        }
        let described = described.get_or_insert_with(|| {
            let mut by_url: HashMap<&str, Vec<HashMap<&str, &str>>> = HashMap::new();
            for fields in tags.iter().filter(|t| is_named(t, "imeta")).map(|t| imeta_fields(t)) {
                if let Some(url) = fields.get("url").copied().filter(|u| !u.is_empty()) {
                    by_url.entry(url).or_default().push(fields);
                }
            }
            by_url
        });
        let Some(metas) = described.get(url.as_str()) else {
            out.plain.push((shortcode.clone(), url.clone()));
            continue;
        };
        match sealed(shortcode, url, metas).filter(|_| out.sealed.len() < EMOJI_PER_MESSAGE_MAX) {
            Some(emoji) => out.sealed.push(emoji),
            None => out.rejected.push(shortcode.clone()),
        }
    }
    out
}

/// The encrypted emoji `metas`, every `imeta` naming its URL, describe.
fn sealed(shortcode: &str, url: &str, metas: &[HashMap<&str, &str>]) -> Option<SealedEmoji> {
    let [fields] = metas else { return None };
    let field = |name: &str| fields.get(name).copied();
    let mime = field("m").filter(|m| EMOJI_MIMES.contains(m))?;
    let (key, nonce, ox) = (lower_hex(field("decryption-key")?)?, lower_hex::<16>(field("decryption-nonce")?)?.to_vec(), field("ox")?);
    lower_hex::<32>(ox)?;
    if field("encryption-algorithm") != Some("aes-gcm") || !is_shortcode(shortcode) || url.encode_utf16().count() > EMOJI_URL_MAX {
        return None;
    }
    Some(SealedEmoji { shortcode: shortcode.to_owned(), url: url.to_owned(), mime: mime.to_owned(), key: MediaKey { key, nonce }, ox: ox.to_owned() })
}

impl RumorEmoji {
    /// Whether `tag` is an `imeta` describing one of these: never an attachment
    /// (CORD-04 §11). Only an emoji that reads as encrypted takes its `imeta` out,
    /// or an `emoji` tag could hide a real attachment by naming its URL.
    fn describes(&self, tag: &[String]) -> bool {
        is_named(tag, "imeta") && self.sealed.iter().any(|e| e.url == imeta_url(tag))
    }

    /// Whether `tag`, beside these, is an `imeta` naming an attachment.
    fn attaches(&self, tag: &[String]) -> bool {
        is_named(tag, "imeta") && imeta_fields(tag).contains_key("url") && !self.describes(tag)
    }
}

/// The `imeta` tags describing a rumor's attachments, none of them an emoji's.
pub fn attachment_imetas(tags: &[Vec<String>]) -> Vec<&Vec<String>> {
    let emoji = read_rumor_emoji(tags);
    tags.iter().filter(|t| emoji.attaches(t)).collect()
}

/// Every `:shortcode:` in `text` and where, as Armada finds them: left to
/// right, no two sharing a colon.
pub fn shortcodes(text: &str) -> Vec<(Range<usize>, &str)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(open) = b[at..].iter().position(|c| *c == b':').map(|i| at + i) {
        at = open + 1 + b[open + 1..].iter().take_while(|c| is_shortcode_byte(**c)).count();
        if at > open + 1 && b.get(at) == Some(&b':') {
            at += 1;
            out.push((open..at, &text[open + 1..at - 1]));
        }
    }
    out
}

/// A message's tags once an edit to `text`, tagged `edit`, applies. A message's edits
/// apply in order, each to what the last left. Its colours and times are the edit's alone:
/// they say where in its text each is.
pub fn edited_tags(original: &[Vec<String>], edit: &[Vec<String>], text: &str) -> Vec<Vec<String>> {
    let is_span = |tag: &&Vec<String>| is_named(tag, "color") || is_named(tag, "time");
    let mut tags = with_edited_emoji(&with_edited_attachments(original, edit), edit, text);
    tags.retain(|tag| !is_span(&tag));
    tags.extend(edit.iter().filter(is_span).cloned());
    tags
}

/// Its attachments: those the edit names, `["imeta"]` alone being none at all, or the
/// original's when it doesn't name any.
fn with_edited_attachments(original: &[Vec<String>], edit: &[Vec<String>]) -> Vec<Vec<String>> {
    let named = attachment_imetas(edit);
    if named.is_empty() && !edit.iter().any(|t| t.len() == 1 && is_named(t, "imeta")) {
        return original.to_vec();
    }
    let before = read_rumor_emoji(original);
    original.iter().filter(|t| !before.attaches(t)).chain(named).cloned().collect()
}

/// Its emoji (CORD-04 §11): the edit's, then the original's for each shortcode the edit
/// doesn't name and the text still shows, so an edit from a client that tags none loses
/// none. The rest stays as sent. Only emoji that read are taken from the edit, none whose
/// image is one of the message's attachments, and none past a message's cap, whose
/// `imeta` would read as an attachment.
fn with_edited_emoji(original: &[Vec<String>], edit: &[Vec<String>], text: &str) -> Vec<Vec<String>> {
    let changed = read_rumor_emoji(edit);
    let named: HashSet<&str> =
        changed.sealed.iter().map(|e| &e.shortcode).chain(changed.plain.iter().map(|(code, _)| code)).chain(&changed.rejected).map(String::as_str).collect();
    if named.is_empty() {
        return original.to_vec();
    }
    let before = read_rumor_emoji(original);
    let mut out: Vec<Vec<String>> = original.iter().filter(|t| !is_named(t, "emoji") && !before.describes(t)).cloned().collect();
    let attachments: HashSet<&str> = attachment_imetas(original).into_iter().map(|t| imeta_url(t)).collect();
    let shown: HashSet<&str> = shortcodes(text).into_iter().map(|(_, code)| code).collect();
    let carried = |code: &str| !named.contains(code) && shown.contains(code);

    let plain = changed.plain.iter().filter(|(_, url)| !attachments.contains(url.as_str())).chain(before.plain.iter().filter(|(code, _)| carried(code)));
    out.extend(plain.map(|(code, url)| vec!["emoji".to_owned(), code.clone(), url.clone()]));
    let sealed = changed.sealed.iter().filter(|e| !attachments.contains(e.url.as_str())).chain(before.sealed.iter().filter(|e| carried(&e.shortcode)));
    // One `imeta` per image: two for one URL read as ambiguous.
    let mut described = HashSet::new();
    for emoji in sealed.take(EMOJI_PER_MESSAGE_MAX) {
        let [tag, imeta] = emoji.to_tags();
        out.push(tag);
        if described.insert(emoji.url.as_str()) {
            out.push(imeta);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shortcode_is_no_style_and_no_others() {
        let long = "x".repeat(40);
        for (name, code) in [
            ("party_parrot", "party_parrot"),
            (":toad hype:", "toad_hype"),
            ("cat-1", "cat-1"),
            ("pepe__sad", "pepe_sad"),
            (":(wave):", "wave"),
            ("_a-_b_", "a_b"),
            ("___", "emoji"),
            (&long, &long[..32]),
            (&format!("{}_y", &long[..31]), &long[..31]),
        ] {
            assert_eq!(shortcode(name, |_| false), code);
            assert!(is_shortcode(code));
        }
        let taken = ["cat", "cat_2"];
        assert_eq!(shortcode("cat", |code| taken.contains(&code)), "cat_3");
        assert_eq!(shortcode(&format!("{}_y", &long[..27]), |code| !code.contains("_2")), format!("{}_2", &long[..27]));
    }
}
