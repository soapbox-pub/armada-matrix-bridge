//! Text conversion. Armada messages are markdown with NIP-21 `nostr:` mentions,
//! `:shortcode:` emoji and shared times; Matrix messages carry a plain `body` and
//! optional HTML, with matrix.to pills and emoji as inline images.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;
use std::time::{Duration, Instant};

use concord::drawn::{Drawn, drawn, links};
use concord::markdown::{code_ranges, within};
use concord::times::utc_text;
use htmd::element_handler::{HandlerResult, Handlers};
use html5ever::tendril::TendrilSink;
use html5ever::{ParseOpts, parse_document};
use htmd::{Element, HtmlToMarkdown};
use markup5ever_rcdom::{Node, NodeData, RcDom};
use nostr::nips::nip19::{FromBech32, Nip19Profile, ToBech32};
use nostr::prelude::PublicKey;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd, TextMergeStream, html};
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

impl Rendered {
    /// The content of a message that says it, and pings who it mentions.
    pub fn message(mut self) -> Value {
        self.mentioned.sort();
        self.mentioned.dedup();
        let mut content = self.content("m.text");
        content["m.mentions"] = json!({ "user_ids": self.mentioned });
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

/// `content`, without its HTML if that would take it over `max` bytes: an emoji is
/// two characters in a message and a whole image tag in HTML.
pub fn fitting(content: &Value, max: usize) -> Cow<'_, Value> {
    if content.to_string().len() <= max {
        return Cow::Borrowed(content);
    }
    let mut plain = content.clone();
    for at in ["", "/m.new_content"] {
        if let Some(said) = plain.pointer_mut(at).and_then(Value::as_object_mut) {
            said.retain(|name, _| name != "format" && name != "formatted_body");
        }
    }
    Cow::Owned(plain)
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

/// Around the number of a token: private-use characters, which markdown leaves alone.
const OPEN: char = '\u{E000}';
const CLOSE: char = '\u{E001}';

/// What a stretch of a message is in HTML and in text. A token goes through
/// markdown for it, and it takes the token's place after.
#[derive(Clone, Default)]
struct Token {
    markup: String,
    text: String,
    /// Where the `||` that may start or end a spoiler is in the body.
    bars: Option<usize>,
}

/// The token `text` starts with, by number, and what follows it.
fn token(text: &str) -> Option<(usize, &str)> {
    let text = text.strip_prefix(OPEN)?;
    let (n, after) = text.split_at(text.bytes().take_while(u8::is_ascii_digit).count());
    Some((n.parse().ok()?, after.strip_prefix(CLOSE)?))
}

/// Render Armada markdown for Matrix: a mention as its pill, a shared time as its
/// UTC text, an emoji as its image in the media repository (`emoji`, by
/// shortcode) and a spoiler hidden. `tags` say where the times in `content` are.
pub fn armada_to_matrix(content: &str, tags: &[Vec<String>], pills: &HashMap<PublicKey, Pill>, emoji: &HashMap<String, String>) -> Rendered {
    enum Piece<'a> {
        Mention(PublicKey),
        Drawn(Drawn<'a>),
        Link,
        Bars,
    }
    let (code, links) = (code_ranges(content), links(content));
    let in_text = |at: &Range<usize>| !within(&code, at.start) && !within(&links, at.start);
    let mut pieces: Vec<(Range<usize>, Piece)> = find_mentions(content).into_iter().map(|(at, pk)| (at, Piece::Mention(pk))).collect();
    pieces.extend(bars(content).into_iter().map(|at| (at, Piece::Bars)));
    pieces.retain(|(at, _)| in_text(at));
    pieces.extend(drawn(content, tags).into_iter().map(|(at, what)| (at, Piece::Drawn(what))));
    pieces.extend(links.iter().map(|at| (at.clone(), Piece::Link)));
    pieces.sort_by_key(|(at, _)| at.start);

    let (mut body, mut md) = (String::new(), String::new());
    let mut tokens: Vec<Token> = Vec::new();
    let mut mentioned = Vec::new();
    let mut last = 0;
    for (at, piece) in pieces {
        let mut markup = None;
        let mut bars = None;
        let text = match piece {
            _ if at.start < last => continue,
            Piece::Mention(pk) => match pills.get(&pk) {
                Some(Pill { mxid, name }) => {
                    mentioned.push(mxid.clone());
                    markup = Some(format!("<a href=\"https://matrix.to/#/{}\">{}</a>", escape_html(mxid), escape_html(name)));
                    name.clone()
                }
                None => pk.to_bech32().map(|n| format!("{}…", &n[..12])).unwrap_or_default(),
            },
            Piece::Drawn(Drawn::Time(time)) => utc_text(time.unix).unwrap_or_default(),
            Piece::Drawn(Drawn::Emoji(code)) => match emoji.get(code) {
                Some(mxc) => {
                    markup = Some(format!("<img data-mx-emoticon src=\"{}\" alt=\":{code}:\" title=\":{code}:\" height=\"32\" />", escape_html(mxc)));
                    format!(":{code}:")
                }
                None => continue,
            },
            Piece::Link => content[at.clone()].to_owned(),
            Piece::Bars => {
                markup = Some("||".to_owned());
                bars = Some(body.len() + at.start - last);
                "||".to_owned()
            }
        };
        for out in [&mut body, &mut md] {
            out.push_str(&content[last..at.start]);
        }
        body.push_str(&text);
        match markup {
            Some(markup) => {
                md.push_str(&format!("{OPEN}{}{CLOSE}", tokens.len()));
                tokens.push(Token { markup, text, bars });
            }
            // Between `<` and `>` a link is read as it stands.
            None if links.contains(&at) && !md.ends_with('<') => md.push_str(&unstyled(&text)),
            None => md.push_str(&text),
        }
        last = at.end;
    }
    body.push_str(&content[last..]);
    md.push_str(&content[last..]);

    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TABLES);
    let underlined = |at: &Range<usize>| md[at.start..].starts_with("__");
    let events = Parser::new_ext(&md, opts).into_offset_iter().map(|(event, at)| match event {
        // Raw HTML in a message is text, never markup.
        Event::Html(s) | Event::InlineHtml(s) => Event::Text(s),
        // Armada breaks a line wherever its writer did.
        Event::SoftBreak => Event::HardBreak,
        // Two underscores underline there.
        Event::Start(Tag::Strong) if underlined(&at) => Event::InlineHtml("<u>".into()),
        Event::End(TagEnd::Strong) if underlined(&at) => Event::InlineHtml("</u>".into()),
        event => event,
    });
    let events: Vec<Event> = TextMergeStream::new(events).collect();
    let spoilers = spoilers(&events, &tokens);
    for (open, close) in &spoilers {
        tokens[*open].markup = "<span data-mx-spoiler>".to_owned();
        tokens[*close].markup = "</span>".to_owned();
    }
    let mut out = String::new();
    html::push_html(&mut out, events.into_iter());
    let mut out = out.trim_end().to_owned();
    if let Some(inner) = out.strip_prefix("<p>").and_then(|s| s.strip_suffix("</p>"))
        && !inner.contains("<p>")
    {
        out = inner.to_owned();
    }
    let out = fill_tokens(&out, &tokens);
    let plain = escape_html(&body).replace("&quot;", "\"");
    let html = (out.replace("<br />\n", "\n") != plain).then_some(out);
    // Notifications show the body, so it doesn't say what is hidden.
    for (open, close) in spoilers.into_iter().rev() {
        if let (Some(from), Some(to)) = (tokens[open].bars, tokens[close].bars) {
            body.replace_range(from..to + 2, "[Spoiler]");
        }
    }
    Rendered { body, html, mentioned }
}

/// Each `||` in `text`, but not one within a longer run.
fn bars(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(start) = text[at..].find("||").map(|i| at + i) {
        at = start + text[start..].bytes().take_while(|b| *b == b'|').count();
        if at == start + 2 {
            out.push(start..at);
        }
    }
    out
}

/// A link for the markdown parser, which would take `__main__` in one for bold.
/// What follows the link may be the end of the style around it.
fn unstyled(link: &str) -> String {
    let end = link.trim_end_matches(['*', '_', '~', '.', ',', ';', ':', '!', '?', ')', ']']).len();
    let mut out = String::with_capacity(link.len());
    for c in link[..end].chars() {
        if matches!(c, '*' | '_' | '~') {
            out.push('\\');
        }
        out.push(c);
    }
    out + &link[end..]
}

/// The `||` tokens that open and close a spoiler: two that stand in the same
/// block and the same style, as nothing else can be hidden whole.
fn spoilers(events: &[Event], tokens: &[Token]) -> Vec<(usize, usize)> {
    // The one still open in each element we are in.
    let mut open: Vec<Option<usize>> = vec![None];
    let mut out = Vec::new();
    for event in events {
        match event {
            Event::Start(_) => open.push(None),
            Event::End(_) => drop(open.pop()),
            Event::InlineHtml(tag) if tag.starts_with("</") => drop(open.pop()),
            Event::InlineHtml(_) => open.push(None),
            Event::Text(text) => {
                for (at, _) in text.match_indices(OPEN) {
                    let Some((n, _)) = token(&text[at..]).filter(|(n, _)| tokens.get(*n).is_some_and(|t| t.bars.is_some())) else { continue };
                    let Some(before) = open.last_mut() else { continue };
                    match before.take() {
                        Some(first) => out.push((first, n)),
                        None => *before = Some(n),
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// `html` with each token as the markup it stands for, or as text where markup
/// can't go: inside a tag, as in a link's title.
fn fill_tokens(html: &str, tokens: &[Token]) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    let mut rest = html;
    while let Some(i) = rest.find(['<', '>', OPEN]) {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some((token, after)) = token(rest).and_then(|(n, after)| Some((tokens.get(n)?, after))) {
            out.push_str(&if in_tag { escape_html(&token.text) } else { token.markup.clone() });
            rest = after;
        } else {
            let first = rest.chars().next().unwrap_or_default();
            in_tag = if first == OPEN { in_tag } else { first == '<' };
            out.push(first);
            rest = &rest[first.len_utf8()..];
        }
    }
    out.push_str(rest);
    out
}

/// Convert a Matrix message to Armada markdown. `resolve` maps an MXID (from a pill)
/// to the pubkey that should be mentioned; returns `(content, mentioned pubkeys)`.
pub fn matrix_to_armada(body: &str, html: Option<&str>, is_reply: bool, resolve: &dyn Fn(&str) -> Option<PublicKey>) -> (String, Vec<PublicKey>) {
    let mut mentioned = Vec::new();
    let formatted = html.and_then(|html| to_markdown(&replace_pills(&strip_mx_reply(html), resolve, &mut mentioned)));
    let text = formatted.unwrap_or_else(|| if is_reply { strip_reply_fallback(body) } else { body.to_owned() });
    (text.trim().to_owned(), mentioned)
}

/// The tree of a message's HTML, or None for one made to be costly. The parser
/// writes a style left open anew into every block after it, so a few KB can come
/// to gigabytes, and what reads the tree calls itself for each level.
fn parsed(html: &str) -> Option<Rc<Node>> {
    const TIME: Duration = Duration::from_millis(250);
    /// As deep as the specification has a client's messages go.
    const DEPTH: usize = 100;
    let started = Instant::now();
    let mut parser = parse_document(RcDom::default(), ParseOpts::default());
    for tag in html.split_inclusive('>') {
        parser.process(tag.into());
        if started.elapsed() > TIME {
            return None;
        }
    }
    let root = parser.finish().document;
    let mut level = vec![root.clone()];
    for _ in 0..DEPTH {
        level = level.iter().flat_map(|node| node.children.borrow().clone()).collect();
    }
    level.is_empty().then_some(root)
}

/// Matrix HTML as Armada's markdown, unless it can't be read.
fn to_markdown(html: &str) -> Option<String> {
    let marked = |mark: &'static str| move |handlers: &dyn Handlers, element: Element| Some(between(mark, &handlers.walk_children(element.node).content).into());
    let md = HtmlToMarkdown::builder()
        .add_handler(vec!["del", "s", "strike"], marked("~~"))
        .add_handler(vec!["u"], marked("__"))
        .add_handler(vec!["span"], spoiler)
        .add_handler(vec!["a"], link)
        .build()
        .tree_to_markdown(&parsed(html)?);
    Some(unescaped(&md))
}

/// `inner` with `mark` on both sides of what it says, not of the space around it.
fn between(mark: &str, inner: &str) -> String {
    let said = inner.trim();
    let at = inner.len() - inner.trim_start().len();
    if said.is_empty() { inner.to_owned() } else { format!("{}{mark}{said}{mark}{}", &inner[..at], &inner[at + said.len()..]) }
}

fn attr(element: &Element, name: &str) -> Option<String> {
    element.attrs.iter().find(|a| &*a.name.local == name).map(|a| a.value.to_string())
}

/// A Matrix spoiler (`<span data-mx-spoiler="why">`), its reason before it.
fn spoiler(handlers: &dyn Handlers, element: Element) -> Option<HandlerResult> {
    let Some(reason) = attr(&element, "data-mx-spoiler") else { return handlers.fallback(element) };
    let hidden = between("||", &handlers.walk_children(element.node).content);
    Some(if reason.is_empty() { hidden } else { format!("({reason}) {hidden}") }.into())
}

/// A web link as Armada reads one: named by plain text on one line with no
/// bracket in it, and its address between `<` and `>` if that has parentheses.
fn link(handlers: &dyn Handlers, element: Element) -> Option<HandlerResult> {
    fn text(node: &Node) -> String {
        match &node.data {
            NodeData::Text { contents } => contents.borrow().to_string(),
            _ => node.children.borrow().iter().map(|child| text(child)).collect(),
        }
    }
    let Some(url) = attr(&element, "href").filter(|url| url.starts_with("https://") || url.starts_with("http://")) else { return handlers.fallback(element) };
    let name = text(element.node).replace(['\n', '\r'], " ").replace('[', "(").replace(']', ")");
    Some(match name.trim() {
        "" => url,
        name if url.contains(['(', ')']) => format!("[{name}](<{url}>)"),
        name => format!("[{name}]({url})"),
    }.into())
}

/// Converted markdown without the backslashes Armada would show or follow: a
/// link keeps one as part of its address, `<` needs none, and `_` needs none
/// between letters.
fn unescaped(md: &str) -> String {
    let (code, links, bytes) = (code_ranges(md), links(md), md.as_bytes());
    let letter = |at: Option<usize>| at.and_then(|at| bytes.get(at)).is_some_and(u8::is_ascii_alphanumeric);
    let mut out = String::with_capacity(md.len());
    let (mut last, mut at) = (0, 0);
    while let Some(slash) = md[at..].find('\\').map(|i| at + i) {
        let next = bytes.get(slash + 1).copied().unwrap_or_default();
        // Past both, since what is escaped may be a backslash.
        at = slash + 1 + usize::from(next.is_ascii() && slash + 1 < md.len());
        let needless = match next {
            _ if within(&code, slash) => false,
            b'<' => true,
            b'_' if letter(slash.checked_sub(1)) && letter(Some(slash + 2)) => true,
            b'\\' | b'*' | b'_' | b'`' | b'[' | b']' => within(&links, slash),
            _ => false,
        };
        if needless {
            out.push_str(&md[last..slash]);
            last = slash + 1;
        }
    }
    out + &md[last..]
}

/// Whether `text` names a Role as `@name` standing alone: not inside a word,
/// and not the start of a longer name (`@Mod` in `@Moderators` names nothing).
/// Armada's composer tags the Roles picked from its list; plain text is all a
/// Matrix message has, so this is what picking one looks like.
pub fn names_role(text: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let needle = format!("@{name}");
    let word = |c: char| c.is_alphanumeric() || c == '_';
    text.match_indices(&needle).any(|(i, _)| {
        text[..i].chars().next_back().is_none_or(|c| !word(c)) && text[i + needle.len()..].chars().next().is_none_or(|c| !word(c))
    })
}

/// A NIP-30 shortcode from a Matrix one (`:party_parrot:` or `party parrot`):
/// letters, digits, `_` and `-` only.
pub fn shortcode(s: &str) -> String {
    let code: String = s.trim().trim_matches(':').chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    if code.trim_matches('_').is_empty() { "emoji".into() } else { code }
}

/// Matrix custom emoji (`<img data-mx-emoticon src="mxc://…" alt=":code:">`)
/// become `:code:` in the HTML; returns it and each (shortcode, mxc).
pub fn take_emoticons(html: &str) -> (String, Vec<(String, String)>) {
    let mut out = String::new();
    let mut found: Vec<(String, String)> = vec![];
    let mut rest = html;
    while let Some(i) = rest.find("<img") {
        out.push_str(&rest[..i]);
        let Some(end) = rest[i..].find('>') else {
            rest = &rest[i..];
            break;
        };
        let tag = &rest[i..i + end + 1];
        rest = &rest[i + end + 1..];
        let attr = |name: &str| {
            let at = tag.find(&format!(" {name}=\""))? + name.len() + 3;
            tag[at..].find('"').map(|len| tag[at..at + len].to_owned())
        };
        match (tag.contains("data-mx-emoticon"), attr("src").filter(|s| s.starts_with("mxc://"))) {
            (true, Some(src)) => {
                let code = shortcode(&attr("alt").or_else(|| attr("title")).unwrap_or_default());
                out.push_str(&format!(":{code}:"));
                if !found.iter().any(|(c, _)| *c == code) {
                    found.push((code, src));
                }
            }
            _ => out.push_str(tag),
        }
    }
    out.push_str(rest);
    (out, found)
}

fn strip_mx_reply(html: &str) -> String {
    match (html.find("<mx-reply>"), html.find("</mx-reply>")) {
        (Some(a), Some(b)) if b > a => format!("{}{}", &html[..a], &html[b + "</mx-reply>".len()..]),
        _ => html.to_owned(),
    }
}

/// Plain-text reply fallbacks are `> ` lines followed by a blank line.
pub fn strip_reply_fallback(body: &str) -> String {
    if !body.starts_with("> ") {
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

fn replace_pills(html: &str, resolve: &dyn Fn(&str) -> Option<PublicKey>, mentioned: &mut Vec<PublicKey>) -> String {
    const OPEN: &str = "<a href=\"https://matrix.to/#/";
    let mut out = String::new();
    let mut rest = html;
    while let Some(i) = rest.find(OPEN) {
        out.push_str(&rest[..i]);
        let after = &rest[i + OPEN.len()..];
        let (Some(q), Some(close)) = (after.find('"'), after.find("</a>")) else {
            out.push_str(&rest[i..]);
            return out;
        };
        let target = percent_encoding::percent_decode_str(&after[..q]).decode_utf8_lossy().to_string();
        let target = target.split(['?', '/']).next().unwrap_or("").to_owned();
        match target.starts_with('@').then(|| resolve(&target)).flatten() {
            Some(pk) => {
                out.push_str(&format!("nostr:{}", pk.to_bech32().unwrap_or_default()));
                mentioned.push(pk);
                rest = &after[close + 4..];
            }
            None => {
                out.push_str(OPEN);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPUB: &str = "npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m";

    #[test]
    fn emoticons_become_shortcodes() {
        let html = r#"hi <img data-mx-emoticon src="mxc://hs/abc" alt=":toad hype:" title=":toad hype:" height="32" /> and <img src="mxc://hs/pic" alt="pic">"#;
        let (out, found) = take_emoticons(html);
        assert_eq!(out, r#"hi :toad_hype: and <img src="mxc://hs/pic" alt="pic">"#);
        assert_eq!(found, vec![("toad_hype".to_owned(), "mxc://hs/abc".to_owned())]);
        assert_eq!(shortcode("dave"), "dave");
        assert_eq!(shortcode("::"), "emoji");
    }

    const ALICE: &str = "<a href=\"https://matrix.to/#/@armada_x:hs\">Alice</a>";

    fn image(code: &str) -> String {
        format!("<img data-mx-emoticon src=\"mxc://hs/{code}\" alt=\":{code}:\" title=\":{code}:\" height=\"32\" />")
    }

    /// `content` with Alice to mention and `emoji` copied.
    fn render(content: &str, tags: &[Vec<String>], emoji: &[&str]) -> Rendered {
        let pills = HashMap::from([(PublicKey::from_bech32(NPUB).unwrap(), Pill { mxid: "@armada_x:hs".into(), name: "Alice".into() })]);
        let emoji = emoji.iter().map(|code| ((*code).to_owned(), format!("mxc://hs/{code}"))).collect();
        armada_to_matrix(content, tags, &pills, &emoji)
    }

    #[test]
    fn markdown_and_mentions_render() {
        let said = render(&format!("hi nostr:{NPUB} **bold** <b>x</b>"), &[], &[]);
        assert_eq!(said.body, "hi Alice **bold** <b>x</b>");
        assert_eq!(said.html.unwrap(), format!("hi {ALICE} <strong>bold</strong> &lt;b&gt;x&lt;/b&gt;"));
        assert_eq!(said.mentioned, ["@armada_x:hs"]);
    }

    #[test]
    fn plain_text_needs_no_html_and_lines_break_where_they_did() {
        assert!(render("just \"text\" & <more>\non two lines", &[], &[]).html.is_none());
        assert_eq!(render("one\n**two**\nthree", &[], &[]).html.unwrap(), "one<br />\n<strong>two</strong><br />\nthree");
    }

    #[test]
    fn emoji_are_images_and_times_text() {
        let said = render("**:party_time:**:cat-1:\n:gone: `:cat-1:` https://x.example/:cat-1:", &[], &["party_time", "cat-1"]);
        assert_eq!(said.body, "**:party_time:**:cat-1:\n:gone: `:cat-1:` https://x.example/:cat-1:", "the body stays as typed");
        let (party, cat) = (image("party_time"), image("cat-1"));
        assert_eq!(said.html.unwrap(), format!("<strong>{party}</strong>{cat}<br />\n:gone: <code>:cat-1:</code> https://x.example/:cat-1:"));

        let said = render("at <t:1618953630:R> `<t:0>`", &[], &["20"]);
        assert_eq!(said.body, "at 2021-04-20 21:20:30 UTC `<t:0>`", "no client here shows Discord's codes");
        assert_eq!(said.html.unwrap(), "at 2021-04-20 21:20:30 UTC <code>&lt;t:0&gt;</code>", "nor is its `:20:` an emoji");
    }

    #[test]
    fn markup_never_lands_inside_a_tag() {
        let said = render(&format!("[x](https://e.example \"by nostr:{NPUB} :cat:\") :cat:"), &[], &["cat"]);
        assert_eq!(said.html.unwrap(), format!("<a href=\"https://e.example\" title=\"by Alice :cat:\">x</a> {}", image("cat")));
        // A token someone typed names none, or one that was there anyway.
        assert_eq!(render("\u{E000}7\u{E001} \u{E000}\u{E000}1 :cat:", &[], &["cat"]).html.unwrap(), format!("\u{E000}7\u{E001} \u{E000}\u{E000}1 {}", image("cat")));
    }

    #[test]
    fn a_spoiler_is_hidden_and_the_body_doesnt_tell() {
        let said = |text: &str| {
            let said = render(text, &[], &["cat"]);
            (said.body, said.html.unwrap_or_default())
        };
        let hidden = |html: &str| format!("<span data-mx-spoiler>{html}</span>");
        assert_eq!(said("it was ||**him** :cat:\nall along||!"), ("it was [Spoiler]!".into(), format!("it was {}!", hidden(&format!("<strong>him</strong> {}<br />\nall along", image("cat"))))));
        assert_eq!(said("||a|| b ||https://x.example/c||"), ("[Spoiler] b [Spoiler]".into(), format!("{} b {}", hidden("a"), hidden("https://x.example/c"))));
        assert_eq!(said("- ||a||\n- b").1, format!("<ul>\n<li>{}</li>\n<li>b</li>\n</ul>", hidden("a")));
        // Half of one hides nothing, and neither do two in different blocks or styles.
        for open in ["a || b", "`||a||` ||", "|||a|||"] {
            assert_eq!(said(open).0, open);
            assert!(!said(open).1.contains("spoiler"), "{open}");
        }
        assert_eq!(said("||a\n\nb||"), ("||a\n\nb||".into(), "<p>||a</p>\n<p>b||</p>".into()));
        assert_eq!(said("||a **b|| c**").1, "||a <strong>b|| c</strong>");
        assert_eq!(said("||a __b|| c__").1, "||a <u>b|| c</u>");
    }

    #[test]
    fn a_link_isnt_styled_from_within() {
        let html = |text: &str| render(text, &[], &[]).html.unwrap_or_default();
        let main = "https://docs.python.org/3/library/__main__.html";
        assert_eq!(html(&format!("**see** {main}, x.example/_a_/*b*")), format!("<strong>see</strong> {main}, x.example/_a_/*b*"));
        assert_eq!(html(&format!("**{main}** and __{main}__")), format!("<strong>{main}</strong> and <u>{main}</u>"));
        assert_eq!(html(&format!("[docs]({main}) <{main}>")), format!("<a href=\"{main}\">docs</a> <a href=\"{main}\">{main}</a>"));
        assert_eq!(html(&format!("`{main}` *x*")), format!("<code>{main}</code> <em>x</em>"));
        // Who a link or code names isn't mentioned.
        let said = render(&format!("https://njump.me/nostr:{NPUB} `nostr:{NPUB}`"), &[], &[]);
        assert_eq!((said.body, said.mentioned.len()), (format!("https://njump.me/nostr:{NPUB} `nostr:{NPUB}`"), 0));
    }

    #[test]
    fn an_event_too_large_goes_without_its_html() {
        let content = render(&":cat: ".repeat(1_000), &[], &["cat"]).message();
        assert!(fitting(&content, 60_000)["formatted_body"].is_null());
        assert_eq!(fitting(&content, 60_000)["body"], content["body"]);
        assert_eq!(*fitting(&content, 200_000), content);
        let edit = json!({ "body": "* x", "format": "f", "formatted_body": "y".repeat(100), "m.new_content": content });
        let fitted = fitting(&edit, 10_000);
        assert_eq!((&fitted["m.new_content"]["format"], &fitted["format"]), (&Value::Null, &Value::Null));
        assert_eq!(fitted["m.new_content"]["m.mentions"], json!({ "user_ids": [] }));
    }

    #[test]
    fn matrix_pills_become_mentions() {
        let pk = PublicKey::from_bech32(NPUB).unwrap();
        let resolve = |m: &str| (m == "@bob:hs").then_some(pk);
        let html = "<mx-reply><blockquote>old</blockquote></mx-reply>hey <a href=\"https://matrix.to/#/@bob:hs\">Bob</a> <em>yes</em>";
        let (text, mentioned) = matrix_to_armada("> old\n\nhey Bob yes", Some(html), true, &resolve);
        assert_eq!(text, format!("hey nostr:{NPUB} *yes*"));
        assert_eq!(mentioned, [pk]);
        assert_eq!(strip_reply_fallback("> <@a:b> old\n> more\n\nnew"), "new");
    }

    #[test]
    fn matrix_formatting_reads_right_on_armada() {
        let said = |html: &str| matrix_to_armada("", Some(html), false, &|_| None).0;
        for (html, want) in [
            ("<strong>see</strong> https://x.example/foo_bar_?a=*b*&amp;c=[1]", "**see** https://x.example/foo_bar_?a=*b*&c=[1]"),
            ("<em>at</em> x.example/_next/a_b", "*at* x.example/_next/a_b"),
            ("snake_case _x_ *y* @Mod_Team a__b", r"snake_case \_x\_ \*y\* @Mod_Team a\_\_b"),
            (r"a &lt;b&gt; \&lt;c :toad_hype: &lt;t:1618953600:R&gt; &lt;3 é_b", r"a <b> \\<c :toad_hype: <t:1618953600:R> <3 é\_b"),
            (r"<code>a_b \_ &lt;c&gt; https://x.example/\_</code>", r"`a_b \_ <c> https://x.example/\_`"),
            ("<del>gone</del> <s> two </s><u>under</u>", "~~gone~~ ~~two~~ __under__"),
            ("<span data-mx-spoiler>a <b>b</b></span> <span data-mx-spoiler=\"end\">c</span> <span>d</span>", "||a **b**|| (end) ||c|| d"),
            ("<a href=\"https://x.example/a_(b)\">a_b <b>[c]</b></a>", "[a_b (c)](<https://x.example/a_(b)>)"),
            ("<a href=\"https://x.example/a_b\"><code>a_b</code>\n*c*</a>", "[a_b *c*](https://x.example/a_b)"),
            ("<a href=\"https://x.example/\"><img src=\"mxc://a/b\"></a> <a href=\"mailto:a@x.example\">a</a>", "https://x.example/ [a](mailto:a@x.example)"),
            ("end\\", r"end\\"),
            ("\\é", r"\\é"),
        ] {
            assert_eq!(said(html), want, "{html}");
        }
    }

    #[test]
    fn html_made_to_be_costly_is_read_as_its_plain_text() {
        let said = |html: &str| matrix_to_armada("plain", Some(html), false, &|_| None).0;
        assert_eq!(said(&format!("{}deep{}", "<div>".repeat(90), "</div>".repeat(90))), "deep");
        for deep in ["<b>a", "<span data-mx-spoiler>a", "<ul><li>", "<blockquote>", "<a href=\"https://x.example\"><object>"] {
            assert_eq!(said(&deep.repeat(60_000 / deep.len())), "plain", "{deep}");
        }
        // Each paragraph would hold every one of the styles.
        let styles: String = (0..3_000).map(|i| format!("<b a={i}>")).collect();
        let started = Instant::now();
        assert_eq!(said(&format!("<p>{styles}</p>{}", "<p>x</p>".repeat(4_000))), "plain");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(matrix_to_armada("> <@a:hs> old\n\nplain", Some(&"<b>a".repeat(9_000)), true, &|_| None).0, "plain");
    }

    #[test]
    fn a_role_is_named_only_standing_alone() {
        assert!(names_role("@Mods help", "Mods"));
        assert!(names_role("ping @Core Team, please", "Core Team"));
        assert!(names_role("(@Mods)", "Mods"));
        assert!(!names_role("@Moderators", "Mod"), "the start of a longer name");
        assert!(!names_role("mail@Mods", "Mods"), "inside a word");
        assert!(!names_role("@", ""));
    }
}
