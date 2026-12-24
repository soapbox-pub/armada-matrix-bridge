//! Text conversion. Armada messages are markdown with NIP-21 `nostr:` mentions,
//! `:shortcode:` emoji and shared times; Matrix messages carry a plain `body` and
//! optional HTML, with matrix.to pills and emoji as inline images. The other way
//! is in [`super::html`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use concord::drawn::{Drawn, drawn};
use concord::markdown::code_ranges;
use concord::reader::{self, Block, Inline, List, Style, place};
use concord::times::utc_text;
use nostr::nips::nip19::{FromBech32, Nip19Profile, ToBech32};
use nostr::prelude::PublicKey;
use serde_json::{Value, json};

/// A mention resolved for Matrix.
pub struct Pill {
    pub mxid: String,
    pub name: String,
}

/// What an Armada message says, for Matrix.
pub struct Rendered {
    pub body: String,
    /// None when it is plain text.
    pub html: Option<String>,
    /// The Matrix users it mentions.
    pub mentioned: Vec<String>,
}

/// The most people a message pings. Naming them takes room in it, which is limited.
const PINGS_MAX: usize = 50;

impl Rendered {
    /// The content of a message that says it, and pings who it mentions.
    pub fn message(&self, msgtype: &str) -> Value {
        let mut content = self.content(msgtype);
        let mut named = HashSet::new();
        let pinged: Vec<&String> = self.mentioned.iter().filter(|mxid| named.insert(*mxid)).take(PINGS_MAX).collect();
        content["m.mentions"] = json!({ "user_ids": pinged });
        content
    }

    /// The content of an event that says it.
    pub fn content(&self, msgtype: &str) -> Value {
        let mut content = json!({ "msgtype": msgtype, "body": self.body });
        if let Some(html) = &self.html {
            content["format"] = json!("org.matrix.custom.html");
            content["formatted_body"] = json!(html);
        }
        content
    }
}

/// Where the body has what the HTML hides.
const SPOILER: &str = "[Spoiler]";

/// `content` as it fits in `max` bytes: without its HTML if need be, since an emoji
/// is two characters in a message and a whole image tag there. What an edit says to
/// clients that know none is the first to go.
pub fn fitting(content: &Value, max: usize) -> Cow<'_, Value> {
    let fits = |content: &Value| content.to_string().len() <= max;
    if fits(content) {
        return Cow::Borrowed(content);
    }
    let mut less = content.clone();
    drop_html(&mut less);
    if content["m.new_content"].is_object() && !fits(&less) {
        let start: String = less["body"].as_str().unwrap_or_default().chars().take(100).collect();
        less["body"] = json!(start + "…");
        if !fits(&less) {
            drop_html(&mut less["m.new_content"]);
        }
    }
    // The names of who is mentioned can make its text longer than any on Armada.
    if !fits(&less) {
        cut(&mut less, max / 8);
        if less["m.new_content"].is_object() {
            cut(&mut less["m.new_content"], max / 8);
        }
    }
    Cow::Owned(less)
}

/// Leaves of what is `said` that many characters, of which none is over six bytes.
fn cut(said: &mut Value, chars: usize) {
    if let Some(Value::String(body)) = said.get_mut("body")
        && let Some((at, _)) = body.char_indices().nth(chars)
    {
        body.truncate(at);
        body.push('…');
    }
}

/// Leaves of what is `said` its body, which is where to tell that text is missing.
fn drop_html(said: &mut Value) {
    let Some(said) = said.as_object_mut() else { return };
    said.remove("format");
    let html = said.remove("formatted_body");
    if html.as_ref().and_then(Value::as_str).is_some_and(|html| html.contains("data-mx-spoiler"))
        && let Some(Value::String(body)) = said.get_mut("body")
    {
        *body = body.replace(SPOILER, "[Spoiler, too long to show here]");
    }
}

/// Every pubkey mentioned as `nostr:npub1…` / `nostr:nprofile1…` in `content`, with
/// the byte range of the mention.
pub fn find_mentions(content: &str) -> Vec<(std::ops::Range<usize>, PublicKey)> {
    let mut out = Vec::new();
    let mut start = 0;
    while let Some(i) = content[start..].find("nostr:") {
        let at = start + i;
        let rest = &content[at + 6..];
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(rest.len());
        let word = &rest[..end];
        let pk = if word.starts_with("npub1") {
            PublicKey::from_bech32(word).ok()
        } else if word.starts_with("nprofile1") {
            Nip19Profile::from_bech32(word).ok().map(|p| p.public_key)
        } else {
            None
        };
        if let Some(pk) = pk {
            out.push((at..at + 6 + end, pk));
        }
        start = at + 6 + end;
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Render Armada markdown, which may be `loose` ([`concord::drawn::is_loose`]), for
/// Matrix: a mention as its pill, a shared time as its UTC text, an emoji as its image in
/// the media repository (`emoji`, by shortcode) and a spoiler hidden. `tags` say where the
/// times in `content` are.
pub fn armada_to_matrix(content: &str, tags: &[Vec<String>], loose: bool, pills: &HashMap<PublicKey, Pill>, emoji: &HashMap<String, String>) -> Rendered {
    let mut writer = Writer { content, shown: shown(content, tags, pills, emoji), html: String::new(), rich: false, body: Vec::new(), hidden: false, mentioned: Vec::new() };
    writer.blocks(&reader::read(content, loose));
    let Writer { html, rich, body: instead, mentioned, .. } = writer;

    let mut body = String::new();
    let mut last = 0;
    for (at, text) in instead {
        body.push_str(&content[last..at.start]);
        body.push_str(&text);
        last = at.end;
    }
    body.push_str(&content[last..]);
    // A single paragraph is a line like any other.
    let html = match html.strip_prefix("<p>").and_then(|html| html.strip_suffix("</p>")).filter(|html| !html.contains("<p>")) {
        Some(line) => line.to_owned(),
        None => html,
    };
    Rendered { body: body.trim_start().to_owned(), html: rich.then_some(html), mentioned }
}

/// What a stretch of a message is shown as on Matrix.
struct Shown {
    at: Range<usize>,
    text: String,
    /// None when that text is all it is.
    markup: Option<String>,
    mentions: Option<String>,
}

/// The mentions, times and emoji in `content`, in order.
fn shown(content: &str, tags: &[Vec<String>], pills: &HashMap<PublicKey, Pill>, emoji: &HashMap<String, String>) -> Vec<Shown> {
    let mentions = find_mentions(content).into_iter().map(|(at, pk)| match pills.get(&pk) {
        Some(Pill { mxid, name }) => {
            let markup = format!("<a href=\"https://matrix.to/#/{}\">{}</a>", escape_html(mxid), escape_html(name));
            Shown { at, text: name.clone(), markup: Some(markup), mentions: Some(mxid.clone()) }
        }
        None => Shown { at, text: pk.to_bech32().map(|npub| format!("{}…", &npub[..12])).unwrap_or_default(), markup: None, mentions: None },
    });
    let drawn = drawn(content, tags).into_iter().filter_map(|(at, what)| {
        let (text, markup) = match what {
            Drawn::Time(time) => (utc_text(time.unix)?, None),
            Drawn::Emoji(code) => {
                let image = escape_html(emoji.get(code)?);
                (format!(":{code}:"), Some(format!("<img data-mx-emoticon src=\"{image}\" alt=\":{code}:\" title=\":{code}:\" height=\"32\" />")))
            }
        };
        Some(Shown { at, text, markup, mentions: None })
    });
    let mut all: Vec<Shown> = mentions.chain(drawn).collect();
    all.sort_by_key(|shown| shown.at.start);
    all
}

struct Writer<'a> {
    content: &'a str,
    shown: Vec<Shown>,
    html: String,
    /// Whether the HTML says more than the text would.
    rich: bool,
    /// What the body says in place of parts of `content`, in order.
    body: Vec<(Range<usize>, String)>,
    /// Whether what is being written is in a spoiler.
    hidden: bool,
    mentioned: Vec<String>,
}

impl<'a> Writer<'a> {
    fn blocks(&mut self, blocks: &[Block<'a>]) {
        // Text and the small print under it are one paragraph.
        let mut paragraph = false;
        for block in blocks {
            let text = matches!(block, Block::Text(_) | Block::Subtext(_));
            self.html.push_str(match (paragraph, text) {
                (false, true) => "<p>",
                (true, true) => "<br />",
                (true, false) => "</p>",
                (false, false) => "",
            });
            paragraph = text;
            match block {
                Block::Text(said) => self.paragraphs(said),
                Block::Subtext(said) => self.element("sub", |w| w.line(said)),
                Block::Heading(level, said) => self.element(&format!("h{level}"), |w| w.line(said)),
                Block::Quote(blocks) => self.element("blockquote", |w| w.blocks(blocks)),
                Block::List(list) => self.list(list),
                Block::Table(rows) => self.element("table", |w| w.rows(rows)),
                Block::Code { language, code } => self.element("pre", |w| {
                    let class = if language.is_empty() { String::new() } else { format!(" class=\"language-{language}\"") };
                    w.element(&format!("code{class}"), |w| w.push(code));
                }),
                Block::Rule => {
                    self.rich = true;
                    self.html.push_str("<hr />");
                }
            }
        }
        if paragraph {
            self.html.push_str("</p>");
        }
    }

    /// Writes `tag`, with its attributes, around what `inner` writes.
    fn element(&mut self, tag: &str, inner: impl FnOnce(&mut Self)) {
        self.rich = true;
        self.html.push_str(&format!("<{tag}>"));
        inner(self);
        self.html.push_str(&format!("</{}>", tag.split(' ').next().unwrap_or(tag)));
    }

    /// Text on its own, where an empty line starts a new paragraph. One in a style
    /// can't, and is left empty.
    fn paragraphs(&mut self, mut said: &[Inline<'a>]) {
        let breaks = |said: &[Inline]| said.iter().filter(|said| matches!(said, Inline::Break)).count();
        let mut at = 0;
        while at < said.len() {
            let len = said[at..].iter().take_while(|said| said.is_blank()).count();
            if breaks(&said[at..at + len]) > 1 {
                self.line(&said[..at]);
                self.html.push_str("</p><p>");
                said = &said[at + len..];
                at = 0;
            } else {
                at += len.max(1);
            }
        }
        self.line(said);
    }

    fn list(&mut self, list: &List<'a>) {
        let tag = match list.start {
            None => "ul".to_owned(),
            Some(1) => "ol".to_owned(),
            Some(first) => format!("ol start=\"{first}\""),
        };
        self.element(&tag, |w| {
            for (said, under) in &list.items {
                w.element("li", |w| {
                    w.line(said);
                    under.iter().for_each(|under| w.list(under));
                });
            }
        });
    }

    fn rows(&mut self, rows: &[Vec<Vec<Inline<'a>>>]) {
        let (head, body) = rows.split_at(1);
        let width = head[0].len();
        for (part, cell, rows) in [("thead", "th", head), ("tbody", "td", body)] {
            if rows.is_empty() {
                continue;
            }
            self.element(part, |w| {
                for row in rows {
                    w.element("tr", |w| row[..width].iter().for_each(|said| w.element(cell, |w| w.line(said))));
                    // Armada leaves the others out, but the body doesn't, nor may it tell what is hidden there.
                    let written = w.html.len();
                    row[width..].iter().for_each(|said| w.line(said));
                    w.html.truncate(written);
                }
            });
        }
    }

    fn line(&mut self, said: &[Inline<'a>]) {
        for said in said {
            match said {
                Inline::Text(text) => self.text(text),
                Inline::Token(token) => self.token(token),
                Inline::Escaped(text) => {
                    self.rich = true;
                    self.push(text);
                }
                Inline::Break => self.html.push_str("<br />"),
                Inline::Styled(style, at, inner) => self.styled(*style, at, inner),
                Inline::Code(code) => self.element("code", |w| w.push(code)),
                Inline::Named(name, url) => self.element(&format!("a href=\"{}\"", escape_html(url)), |w| w.push(name)),
                Inline::Bracketed(url) if url.contains("://") && !url.starts_with(['w', 'W']) => {
                    self.element(&format!("a href=\"{}\"", escape_html(url)), |w| w.push(url));
                }
                Inline::Bracketed(url) => self.push(url),
            }
        }
    }

    fn styled(&mut self, style: Style, at: &Range<usize>, inner: &[Inline<'a>]) {
        let hides = style == Style::Spoiler && !self.hidden;
        if hides {
            // Notifications show the body, so it doesn't say what is hidden: once, wherever
            // that goes on.
            if self.body.last().is_none_or(|(last, _)| last != at) {
                self.body.push((at.clone(), SPOILER.to_owned()));
            }
            self.hidden = true;
        }
        let tag = match style {
            Style::Strong => "strong",
            Style::Under => "u",
            Style::Strike => "del",
            Style::Spoiler => "span data-mx-spoiler",
            Style::Emphasis => "em",
        };
        self.element(tag, |w| w.line(inner));
        self.hidden &= !hides;
    }

    fn push(&mut self, text: &str) {
        self.html.push_str(&escape_html(text));
    }

    /// Text of the message, with what is shown in place of parts of it.
    fn text(&mut self, text: &'a str) {
        let at = place(self.content, text);
        let mut last = at.start;
        for i in self.shown.partition_point(|shown| shown.at.start < at.start)..self.shown.len() {
            let part = self.shown[i].at.clone();
            if part.end > at.end {
                break;
            }
            self.push(&self.content[last..part.start]);
            self.show(i);
            last = part.end;
        }
        self.push(&self.content[last..at.end]);
    }

    /// A mention, or something else that is written as it stands.
    fn token(&mut self, token: &'a str) {
        let at = place(self.content, token);
        match self.shown.binary_search_by_key(&at.start, |shown| shown.at.start) {
            Ok(i) if self.shown[i].at == at => self.show(i),
            _ => self.push(token),
        }
    }

    fn show(&mut self, i: usize) {
        let Shown { at, text, markup, mentions } = &self.shown[i];
        self.rich |= markup.is_some();
        self.html.push_str(&markup.clone().unwrap_or_else(|| escape_html(text)));
        if !self.hidden {
            self.body.push((at.clone(), text.clone()));
        }
        self.mentioned.extend(mentions.clone());
    }
}

/// Whether `text` names a Role as `@name` standing alone: not inside a word nor code,
/// and not the start of a longer name (`@Mod` in `@Moderators` names nothing).
/// Armada's composer tags the Roles picked from its list; plain text is all a
/// Matrix message has, so this is what picking one looks like.
pub fn names_role(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let needle = format!("@{name}");
    let word = |c: char| c.is_alphanumeric() || c == '_';
    let code = code_ranges(text);
    text.match_indices(&needle).any(|(i, _)| {
        let is_code = code.iter().any(|code| code.contains(&i));
        !is_code && text[..i].chars().next_back().is_none_or(|c| !word(c)) && text[i + needle.len()..].chars().next().is_none_or(|c| !word(c))
    })
}

/// `body` without the message it replies to, if that is quoted before it: in `> ` lines, the
/// first of which begins with who said it (`> <@bob:hs> …`, or `> * <@bob:hs> …`).
pub fn strip_reply_fallback(body: &str) -> String {
    if !["> <@", "> * <@"].iter().any(|quoted| body.starts_with(quoted)) {
        return body.to_owned();
    }
    let mut lines = body.lines().peekable();
    while lines.peek().is_some_and(|l| l.starts_with('>')) {
        lines.next();
    }
    if lines.peek().is_some_and(|l| l.is_empty()) {
        lines.next();
    }
    lines.collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use concord::drawn::is_loose;

    use super::*;

    const NPUB: &str = "npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m";
    const ALICE: &str = "<a href=\"https://matrix.to/#/@armada_x:hs\">Alice</a>";

    fn image(code: &str) -> String {
        format!("<img data-mx-emoticon src=\"mxc://hs/{code}\" alt=\":{code}:\" title=\":{code}:\" height=\"32\" />")
    }

    /// `content` with Alice to mention and `emoji` copied.
    fn render(content: &str, tags: &[Vec<String>], emoji: &[&str]) -> Rendered {
        let pills = HashMap::from([(PublicKey::from_bech32(NPUB).unwrap(), Pill { mxid: "@armada_x:hs".into(), name: "Alice".into() })]);
        let emoji = emoji.iter().map(|code| ((*code).to_owned(), format!("mxc://hs/{code}"))).collect();
        armada_to_matrix(content, tags, is_loose(content, tags), &pills, &emoji)
    }

    /// The body and the HTML of `content`, in which `:cat:` is an emoji.
    fn said(content: &str) -> (String, String) {
        let said = render(content, &[], &["cat"]);
        (said.body, said.html.unwrap_or_default())
    }

    fn hidden(html: &str) -> String {
        format!("<span data-mx-spoiler>{html}</span>")
    }

    #[test]
    fn markdown_and_mentions_render() {
        let said = render(&format!("hi nostr:{NPUB} **bold** <b>x</b>"), &[], &[]);
        assert_eq!(said.body, "hi Alice **bold** <b>x</b>");
        assert_eq!(said.html.as_deref(), Some(&*format!("hi {ALICE} <strong>bold</strong> &lt;b&gt;x&lt;/b&gt;")));
        let content = said.message("m.text");
        assert_eq!((&content["msgtype"], &content["m.mentions"]), (&json!("m.text"), &json!({ "user_ids": ["@armada_x:hs"] })));
    }

    #[test]
    fn plain_text_needs_no_html_and_lines_break_where_they_did() {
        assert!(render("just \"text\" & <more>\non two lines", &[], &[]).html.is_none());
        assert_eq!(said("one\n**two**\nthree").1, "one<br /><strong>two</strong><br />three");
        assert_eq!(said("a\n\nb **c\n\nd**").1, "<p>a</p><p>b <strong>c<br /><br />d</strong></p>");
    }

    #[test]
    fn blocks_are_those_armada_shows() {
        let (body, html) = said("# T\n> q\n3. a\n   - b\n\n|a|b|\n|-|-|\n|1|\n---\n-# s\n```js\n<x>\n```");
        assert_eq!(body, "# T\n> q\n3. a\n   - b\n\n|a|b|\n|-|-|\n|1|\n---\n-# s\n```js\n<x>\n```", "the body stays as typed");
        let table = "<table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td></td></tr></tbody></table>";
        let list = "<ol start=\"3\"><li>a<ul><li>b</li></ul></li></ol>";
        let code = "<pre><code class=\"language-js\">&lt;x&gt;</code></pre>";
        assert_eq!(html, format!("<h1>T</h1><blockquote><p>q</p></blockquote>{list}{table}<hr /><p><sub>s</sub></p>{code}"));
    }

    #[test]
    fn emoji_are_images_and_times_text() {
        let said = render("**:party_time:**:cat-1:\n:gone: `:cat-1:` https://x.example/:cat-1:", &[], &["party_time", "cat-1"]);
        assert_eq!(said.body, "**:party_time:**:cat-1:\n:gone: `:cat-1:` https://x.example/:cat-1:");
        let (party, cat) = (image("party_time"), image("cat-1"));
        assert_eq!(said.html.unwrap(), format!("<strong>{party}</strong>{cat}<br />:gone: <code>:cat-1:</code> https://x.example/:cat-1:"));

        let said = render("at <t:1618953630:R> `<t:0>`", &[], &["20"]);
        assert_eq!(said.body, "at 2021-04-20 21:20:30 UTC `<t:0>`", "no client here shows Discord's codes");
        assert_eq!(said.html.unwrap(), "at 2021-04-20 21:20:30 UTC <code>&lt;t:0&gt;</code>", "nor is its `:20:` an emoji");
    }

    #[test]
    fn a_links_name_and_code_stay_as_typed() {
        let mention = format!("nostr:{NPUB}");
        let (body, html) = said(&format!("[{mention} :cat:](https://e.example/{mention}) `{mention}` {mention}:cat:"));
        assert_eq!(body, format!("[{mention} :cat:](https://e.example/{mention}) `{mention}` Alice:cat:"));
        assert_eq!(html, format!("<a href=\"https://e.example/{mention}\">{mention} :cat:</a> <code>{mention}</code> {ALICE}{}", image("cat")));
        assert_eq!(render(&format!("https://njump.me/{mention} `{mention}`"), &[], &[]).mentioned, [""; 0]);
        // An address with a space in it makes no link.
        assert_eq!(said("[x](<https://e.example/a :cat:>)").1, format!("[x](&lt;https://e.example/a {}&gt;)", image("cat")));
        // Characters that stand for something nowhere but in the reader.
        assert_eq!(said("\u{E000}1\u{E001}||a||").1, format!("\u{E000}1\u{E001}{}", hidden("a")));
    }

    #[test]
    fn a_spoiler_is_hidden_and_the_body_doesnt_tell() {
        assert_eq!(said("it was ||**him** :cat:\nall along||!"), ("it was [Spoiler]!".into(), format!("it was {}!", hidden(&format!("<strong>him</strong> {}<br />all along", image("cat"))))));
        for (text, body, html) in [
            ("||a|| b ||https://x.example/c||", "[Spoiler] b [Spoiler]", format!("{} b {}", hidden("a"), hidden("https://x.example/c"))),
            ("- ||a||\n- b", "- [Spoiler]\n- b", format!("<ul><li>{}</li><li>b</li></ul>", hidden("a"))),
            ("|||a|||", "[Spoiler]", hidden("|a|")),
            ("||a|||", "[Spoiler]", hidden("a|")),
            ("||a\n\nb||", "[Spoiler]", hidden("a<br /><br />b")),
            ("||a **b|| c**", "[Spoiler] c**", format!("{} c**", hidden("a **b"))),
            ("||_a_||", "[Spoiler]", hidden("<em>a</em>")),
            ("||a||_b_", "[Spoiler]_b_", format!("{}<em>b</em>", hidden("a"))),
            ("**||a||**", "**[Spoiler]**", format!("<strong>{}</strong>", hidden("a"))),
            ("```js\n||a||", "```js\n[Spoiler]", format!("```js<br />{}", hidden("a"))),
            // None of these is one on Armada.
            ("a || b", "a || b", String::new()),
            ("`||a||` ||", "`||a||` ||", "<code>||a||</code> ||".into()),
            ("\\||a||", "\\||a||", "||a||".into()),
            ("| a || b |\n|-|-|", "| a || b |\n|-|-|", String::new()),
            ("# ||a\nb||", "# ||a\nb||", "<h1>||a</h1><p>b||</p>".into()),
            ("- a || b\n\nc || d", "- a || b\n\nc || d", "<ul><li>a || b</li></ul><p>c || d</p>".into()),
            // Nor does it show a cell past the last of the header's.
            ("|a|\n|-|\n|b| \\|\\|c\\|\\| |", "|a|\n|-|\n|b| \\[Spoiler] |", "<table><thead><tr><th>a</th></tr></thead><tbody><tr><td>b</td></tr></tbody></table>".into()),
        ] {
            assert_eq!(said(text), (body.to_owned(), html), "{text:?}");
        }
    }

    #[test]
    fn a_spoiler_around_blocks_is_one_in_each_line() {
        for (text, body, html) in [
            ("a ||b\n- c|| d", "a [Spoiler] d", format!("<p>a {}</p><ul><li>{} d</li></ul>", hidden("b"), hidden("c"))),
            ("||\n# a\n> - **b**\n||\nc", "[Spoiler]\nc", format!("<h1>{}</h1><blockquote><ul><li>{}</li></ul></blockquote><p>c</p>", hidden("a"), hidden("<strong>b</strong>"))),
            ("||```js\na\n\n  b\n```|| c", "[Spoiler] c", format!("{}<br /> c", hidden("<code>a</code><br /><code>  b</code>"))),
            ("||\n|a|b|\n|-|-|\n|c||\n||", "[Spoiler]", format!("<table><thead><tr><th>{}</th><th>{}</th></tr></thead><tbody><tr><td>{}</td><td></td></tr></tbody></table>", hidden("a"), hidden("b"), hidden("c"))),
            ("**a ||b** :cat:|| c", "**a [Spoiler] c", format!("**a {} c", hidden(&format!("b** {}", image("cat"))))),
            ("||a\n> ||b||\n\nc||", "[Spoiler]", format!("<p>{}</p><blockquote><p>{}</p></blockquote><p>{}</p>", hidden("a"), hidden("b"), hidden("c"))),
            // A magnet link that is a card or not, which pairs the marks one way or the other.
            ("||a magnet:?xt=a*|| *||b|| c", "[Spoiler] c", format!("{} c", hidden("a magnet:?xt=a* *b"))),
            ("- ||a|| magnet:?xt=a* *b\n- ||c|| d", "- [Spoiler] d", format!("<ul><li>{}</li><li>{} d</li></ul>", hidden("a magnet:?xt=a* *b"), hidden("c"))),
        ] {
            assert_eq!(said(text), (body.to_owned(), html), "{text:?}");
        }
    }

    #[test]
    fn a_link_isnt_styled_from_within() {
        let main = "https://docs.python.org/3/library/__main__.html";
        assert_eq!(said(&format!("**see** {main}, x.co/_a_/*b*")).1, format!("<strong>see</strong> {main}, x.co/_a_/*b*"));
        assert_eq!(said(&format!("**{main}** and __{main}__")).1, format!("<strong>{main}</strong> and <u>{main}</u>"));
        assert_eq!(said(&format!("[docs]({main}) <{main}>")).1, format!("<a href=\"{main}\">docs</a> <a href=\"{main}\">{main}</a>"));
        assert_eq!(said(&format!("`{main}` *x*")).1, format!("<code>{main}</code> <em>x</em>"));
    }

    #[test]
    fn an_event_too_large_goes_without_its_html() {
        let content = render(&":cat: ".repeat(1_000), &[], &["cat"]).message("m.text");
        assert_eq!(*fitting(&content, 200_000), content);
        let fitted = fitting(&content, 60_000);
        assert_eq!((&fitted["formatted_body"], &fitted["format"], &fitted["body"]), (&Value::Null, &Value::Null, &content["body"]));

        // An edit says it all twice: first what stands for it elsewhere goes.
        let edit = json!({ "body": format!("* {}", "é".repeat(5_000)), "format": "f", "formatted_body": "y".repeat(50_000), "m.new_content": content });
        let (short, new) = (json!(format!("* {}…", "é".repeat(98))), content.to_string().len());
        for (max, body, says) in [(new + 11_000, &edit["body"], &content), (new + 1_000, &short, &content), (10_000, &short, &*fitted)] {
            let fits = fitting(&edit, max);
            assert!(fits.to_string().len() <= max && fits["formatted_body"].is_null(), "{max}");
            assert!((&fits["body"], &fits["m.new_content"]) == (body, says), "{max}");
        }
        // What was hidden is missing from the body, which then says so.
        let long = render("||a|| b", &[], &[]).message("m.text");
        assert_eq!(fitting(&long, 100)["body"], "[Spoiler, too long to show here] b");
        let typed = json!({ "body": "[Spoiler]", "formatted_body": "<b>[Spoiler]</b>" });
        assert_eq!(fitting(&typed, 50)["body"], "[Spoiler]");
    }

    #[test]
    fn a_message_is_sent_however_much_it_names() {
        let mentioned = (0..1_000).map(|n| format!("@{}:hs", n % 60)).collect();
        let said = Rendered { body: "\u{1}é".repeat(40_000), html: None, mentioned }.message("m.text");
        let pinged = said["m.mentions"]["user_ids"].as_array().unwrap();
        assert_eq!((pinged.len(), &pinged[49]), (PINGS_MAX, &json!("@49:hs")), "each once, the first there are");
        let edit = json!({ "body": "* a", "m.new_content": said });
        for content in [&said, &edit] {
            let fits = fitting(content, 45_000);
            let body = fits.get("m.new_content").unwrap_or(&fits)["body"].as_str().unwrap();
            assert!(fits.to_string().len() <= 45_000 && body.ends_with('…'), "{}", fits.to_string().len());
        }
    }

    #[test]
    fn a_role_is_named_only_standing_alone() {
        assert!(names_role("@Mods help", "Mods"));
        assert!(names_role("ping @Core Team, please", "Core Team"));
        assert!(names_role("(@Mods)", "Mods"));
        assert!(!names_role("@Moderators", "Mod"), "the start of a longer name");
        assert!(!names_role("mail@Mods", "Mods"), "inside a word");
        assert!(!names_role("`@Mods` and\n```\n@Mods\n```", "Mods"), "in code");
        assert!(names_role("`@Mods` @Mods", "Mods"));
        assert!(!names_role("@", ""));
    }
}
