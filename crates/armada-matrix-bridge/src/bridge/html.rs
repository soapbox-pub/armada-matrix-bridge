//! A Matrix message's HTML in the markdown Armada reads. Each line is read back
//! once written, so that plain text stays plain and nothing hidden shows.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;

use concord::emoji::{EMOJI_PER_MESSAGE_MAX, shortcode};
use concord::markdown::is_space;
use concord::reader::{self, ESCAPED, Inline, MAX_LIST_DEPTH, MAX_QUOTE_DEPTH, MAX_TABLE_CELLS, MAX_TABLE_COLUMNS, Style, is_address, unpunctuated};
use html5ever::LocalName;
use html5ever::tokenizer::{BufferQueue, Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts};
use nostr::nips::nip19::ToBech32;
use nostr::prelude::PublicKey;
use percent_encoding::percent_decode_str;

use super::format::strip_reply_fallback;

/// What a Matrix message says, for Armada.
#[derive(Default)]
pub struct Said {
    pub text: String,
    /// Who its pills name.
    pub mentioned: Vec<PublicKey>,
    /// Its custom emoji: each shortcode, and the image in the media repository.
    pub emoji: Vec<(String, String)>,
}

/// Convert a Matrix message to Armada markdown. `resolve` maps an MXID (from a pill)
/// to the pubkey that should be mentioned.
pub fn matrix_to_armada(body: &str, html: Option<&str>, is_reply: bool, resolve: &dyn Fn(&str) -> Option<PublicKey>) -> Said {
    let said = html.map(|html| read(html, resolve)).filter(|said| !said.text.is_empty());
    said.unwrap_or_else(|| {
        let text = if is_reply { strip_reply_fallback(body) } else { body.to_owned() };
        // HTML may hide what only the body has a name for, as a picture without one.
        let hides = html.is_some_and(|html| html.to_ascii_lowercase().contains("data-mx-spoiler")) && !text.trim().is_empty();
        Said { text: if hides { hidden_whole(&text) } else { text.trim().to_owned() }, ..Said::default() }
    })
}

/// Styles by bit, those that are written around the others first.
type Styles = u8;
const SPOILER: Styles = 1;
const STRONG: Styles = 1 << 1;
const UNDER: Styles = 1 << 2;
const STRIKE: Styles = 1 << 3;
const EMPHASIS: Styles = 1 << 4;
/// The marks of each but the last, which has two to choose from.
const MARKS: [(Styles, &str); 4] = [(SPOILER, "||"), (STRONG, "**"), (UNDER, "__"), (STRIKE, "~~")];

#[derive(Clone, Debug, PartialEq, Eq)]
enum What {
    Text(String),
    /// White space, as many of the kinds that don't collapse as there were.
    Space(char),
    Break,
    Code(String),
    /// A web address, shown as it is.
    Url(String),
    /// A link's name and its address.
    Named(String, String),
    /// What is written just so: a mention, an emoji, or another token that is no web address.
    Verbatim(String),
}

#[derive(Clone, Debug)]
struct Piece {
    what: What,
    styles: Styles,
}

#[derive(Clone, Debug)]
enum Block {
    Text(Vec<Piece>),
    Heading(usize, Vec<Piece>),
    Quote(Vec<Block>),
    /// The first item's number, if they have one, and what is in each.
    List(Option<usize>, Vec<Vec<Block>>),
    Table(Vec<Vec<Vec<Piece>>>),
    Code { language: String, code: String },
    Rule,
}

/// How deep a Matrix message's elements may be nested.
const DEPTH_MAX: usize = 100;

/// What `html` says: nothing if it is deeper than that.
fn read(html: &str, resolve: &dyn Fn(&str) -> Option<PublicKey>) -> Said {
    let sink = Sink(RefCell::new(Reader {
        resolve,
        said: Said::default(),
        open: Vec::new(),
        named: HashMap::new(),
        styled: [0; 5],
        codes: 0,
        frames: vec![(Ends::Nothing, Frame::Blocks(Vec::new()))],
        line: Vec::new(),
        link: None,
        code: None,
        pre: None,
        skipping: None,
        raised: false,
        too_deep: false,
    }));
    let tokenizer = Tokenizer::new(sink, TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(html.into());
    let _ = tokenizer.feed(&input);
    tokenizer.end();

    let mut reader = tokenizer.sink.0.into_inner();
    if reader.too_deep {
        return Said::default();
    }
    reader.close(0, true);
    let Some((_, Frame::Blocks(blocks))) = reader.frames.pop() else { return Said::default() };
    Said { text: written(&blocks).trim().to_owned(), ..reader.said }
}

// ── Reading ─────────────────────────────────────────────────────────────────

struct Sink<'r>(RefCell<Reader<'r>>);

impl TokenSink for Sink<'_> {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        let mut reader = self.0.borrow_mut();
        match token {
            _ if reader.too_deep => {}
            Token::TagToken(tag) if tag.kind == TagKind::StartTag => reader.start(&tag),
            Token::TagToken(tag) => reader.end(&tag.name),
            Token::CharacterTokens(text) => reader.text(&text),
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// An open element. Reading goes from tag to tag, each of which is looked for in those, and
/// keeps no tree.
struct Open {
    name: LocalName,
    styles: Styles,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A style, which goes on past the end of the block it was begun in.
    Format,
    Inline,
    Block(Ends),
}

/// What ends with a block, besides the line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    Nothing,
    Quote,
    List,
    Item,
    Heading(usize),
    Table,
    Caption,
    Cell,
    Pre,
}

/// What is being filled.
enum Frame {
    Blocks(Vec<Block>),
    List(Option<usize>, Vec<Vec<Block>>),
    Table(Vec<Vec<Vec<Piece>>>),
}

/// Text that is taken together: code, or a link's name.
#[derive(Default)]
struct Raw {
    text: String,
    styles: Styles,
}

impl Raw {
    /// Adds `text`, all of it styled as the first is, and hidden if any is.
    fn push(&mut self, text: &str, styles: Styles) {
        self.styles = if self.text.trim().is_empty() { styles } else { self.styles | styles & SPOILER };
        self.text.push_str(text);
    }
}

struct Reader<'r> {
    resolve: &'r dyn Fn(&str) -> Option<PublicKey>,
    said: Said,
    open: Vec<Open>,
    /// How many of the open elements have each name.
    named: HashMap<LocalName, usize>,
    /// How many of them have each style, and how many are code.
    styled: [usize; 5],
    codes: usize,
    /// The message, and in it each open element that is to be a block of its own.
    frames: Vec<(Ends, Frame)>,
    line: Vec<Piece>,
    /// The open link's address, and its name so far.
    link: Option<(String, Raw)>,
    code: Option<Raw>,
    /// The open code block's language, and its code so far.
    pre: Option<(String, Raw)>,
    /// The element whose content isn't read, and how many of its name are open.
    skipping: Option<(LocalName, usize)>,
    /// Whether what comes next is the first in a `<sup>`.
    raised: bool,
    too_deep: bool,
}

const CELLS: [&str; 4] = ["td", "th", "caption", "table"];
const HEADINGS: [&str; 6] = ["h1", "h2", "h3", "h4", "h5", "h6"];

/// The blocks that the start of one called `name` ends the innermost of.
fn started_over<'a>(name: &'a &'a str) -> &'a [&'a str] {
    match *name {
        "td" | "th" => &["td", "th"],
        "thead" | "tbody" | "tfoot" => &["thead", "tbody", "tfoot"],
        _ => std::slice::from_ref(name),
    }
}

/// The blocks that the end of one called `name` ends none outside of.
fn bounds(name: &str) -> &'static [&'static str] {
    match name {
        "li" => &["ul", "ol", "td", "th", "caption", "table"],
        "table" => &[],
        "td" | "th" | "caption" | "tr" | "thead" | "tbody" | "tfoot" => &["table"],
        _ => &CELLS,
    }
}

impl Reader<'_> {
    fn is_open(&self, name: &str) -> bool {
        self.named.get(&LocalName::from(name)).is_some_and(|open| *open > 0)
    }

    fn styles(&self) -> Styles {
        self.styled.iter().enumerate().filter(|(_, open)| **open > 0).map(|(bit, _)| 1 << bit).sum()
    }

    fn start(&mut self, tag: &Tag) {
        let name = &*tag.name;
        if let Some((skipped, open)) = &mut self.skipping {
            *open += usize::from(*skipped == tag.name);
            return;
        }
        let attr = |name: &str| tag.attrs.iter().find(|attr| &*attr.name.local == name).map(|attr| &*attr.value);
        match name {
            "mx-reply" | "script" | "style" | "title" | "textarea" | "select" | "template" => return self.skipping = Some((tag.name.clone(), 1)),
            "br" => return self.break_line(),
            "img" => return self.image(attr("alt").or(attr("title")).unwrap_or_default(), attr("src").filter(|_| attr("data-mx-emoticon").is_some())),
            "hr" => {
                self.close_nearest(&["p"]);
                self.flush();
                return self.put(Block::Rule);
            }
            "sup" => self.raised = true,
            "area" | "base" | "col" | "embed" | "input" | "link" | "meta" | "param" | "source" | "track" | "wbr" => return,
            "caption" | "td" | "th" | "tr" | "thead" | "tbody" | "tfoot" if !self.is_open("table") => return,
            _ => {}
        }

        let mut styles = match name {
            "b" | "strong" => STRONG,
            "i" | "em" => EMPHASIS,
            "u" | "ins" => UNDER,
            "s" | "strike" | "del" => STRIKE,
            _ => 0,
        };
        if let Some(reason) = attr("data-mx-spoiler") {
            styles |= SPOILER;
            if !reason.trim().is_empty() && self.styles() & SPOILER == 0 {
                self.text(&format!("({}) ", reason.trim()));
            }
        }
        let kind = match name {
            "a" | "b" | "big" | "code" | "em" | "font" | "i" | "s" | "small" | "strike" | "strong" | "tt" | "u" => Kind::Format,
            _ if is_block(name) => Kind::Block(self.begin(name, attr("start"))),
            _ => Kind::Inline,
        };
        match name {
            "a" if self.pre.is_none() => {
                self.close_nearest_inline("a");
                self.end_link();
                self.end_code();
                self.link = attr("href").map(|href| (href.trim().to_owned(), Raw { styles: styles | self.styles(), ..Raw::default() }));
            }
            "code" => {
                let language = attr("class").and_then(|class| class.split_whitespace().find_map(|class| class.strip_prefix("language-")));
                if let (Some((known, _)), Some(language)) = (&mut self.pre, language) {
                    *known = language.to_owned();
                }
            }
            _ => {}
        }
        for (bit, open) in self.styled.iter_mut().enumerate() {
            *open += usize::from(styles >> bit & 1);
        }
        self.codes += usize::from(name == "code");
        *self.named.entry(tag.name.clone()).or_default() += 1;
        self.open.push(Open { name: tag.name.clone(), styles, kind });
        self.too_deep = self.open.len() > DEPTH_MAX;
    }

    /// Begins a block, and what will be of it. One nested deeper than Armada reads,
    /// or in a code block, is only a line of its own.
    fn begin(&mut self, name: &str, first: Option<&str>) -> Ends {
        self.close_nearest(&["p"]);
        match name {
            "td" | "th" | "tr" | "thead" | "tbody" | "tfoot" => self.close_nearest(started_over(&name)),
            _ if HEADINGS.contains(&name) && self.open.last().is_some_and(|open| HEADINGS.contains(&&*open.name)) => self.close_nearest(&HEADINGS),
            "li" => {
                // The item before it ends, unless a block has been begun in it.
                let nearest = self.open.iter().rposition(|open| matches!(open.kind, Kind::Block(_)) && !matches!(&*open.name, "p" | "div" | "address"));
                if let Some(at) = nearest.filter(|at| &*self.open[*at].name == "li") {
                    self.close(at, false);
                }
            }
            _ => {}
        }
        self.flush();
        if self.pre.is_some() {
            return Ends::Nothing;
        }
        let deep = |ends: Ends| self.frames.iter().filter(|(of, _)| *of == ends).count();
        let in_heading = self.frames.iter().any(|(of, _)| matches!(of, Ends::Heading(_)));
        let ends = match name {
            "blockquote" if deep(Ends::Quote) < MAX_QUOTE_DEPTH => Ends::Quote,
            "ul" | "ol" if deep(Ends::List) < MAX_LIST_DEPTH => Ends::List,
            "table" if deep(Ends::Table) == 0 => Ends::Table,
            "pre" => Ends::Pre,
            _ if HEADINGS.contains(&name) && !in_heading => Ends::Heading(name[1..].parse().unwrap_or(3).min(3)),
            _ => match self.frames.last_mut() {
                Some((_, Frame::List(..))) if name == "li" => Ends::Item,
                Some((_, Frame::Table(_))) if name == "td" || name == "th" => Ends::Cell,
                Some((_, Frame::Table(_))) if name == "caption" => Ends::Caption,
                Some((_, Frame::Table(rows))) if name == "tr" => {
                    rows.push(Vec::new());
                    Ends::Nothing
                }
                _ => Ends::Nothing,
            },
        };
        let frame = match ends {
            Ends::Nothing => return ends,
            Ends::Pre => {
                self.pre = Some(Default::default());
                return ends;
            }
            Ends::List => Frame::List((name == "ol").then(|| first.and_then(|first| first.trim().parse().ok()).unwrap_or(1)), Vec::new()),
            Ends::Table => Frame::Table(Vec::new()),
            _ => Frame::Blocks(Vec::new()),
        };
        self.frames.push((ends, frame));
        ends
    }

    fn end(&mut self, name: &LocalName) {
        if let Some((skipped, open)) = &mut self.skipping {
            *open -= usize::from(skipped == name);
            if *open == 0 {
                self.skipping = None;
            }
            return;
        }
        let name = &**name;
        self.raised = false;
        if name == "br" {
            self.break_line();
        } else if is_block(name) {
            // One that ends nothing is nothing, but `</p>`, which is then a paragraph.
            if name == "p" {
                self.flush();
            }
            self.close_nearest(if HEADINGS.contains(&name) { &HEADINGS } else { std::slice::from_ref(&name) });
        } else {
            self.close_nearest_inline(name);
        }
    }

    /// Closes the innermost open block called one of `names`, which are alike.
    fn close_nearest(&mut self, names: &[&str]) {
        if !names.iter().any(|name| self.is_open(name)) {
            return;
        }
        let bounds = bounds(names[0]);
        let nearest = self.open.iter().rposition(|open| matches!(open.kind, Kind::Block(_)) && (names.contains(&&*open.name) || bounds.contains(&&*open.name)));
        if let Some(at) = nearest.filter(|at| names.contains(&&*self.open[*at].name)) {
            self.close(at, CELLS.contains(&names[0]));
        }
    }

    /// Ends the innermost element `name`, which is within a line. A style does even
    /// from another block than it was begun in, as in a browser.
    fn close_nearest_inline(&mut self, name: &str) {
        if !self.is_open(name) {
            return;
        }
        let nearest = self.open.iter().rposition(|open| &*open.name == name || matches!(open.kind, Kind::Block(_)) && CELLS.contains(&&*open.name));
        let Some(at) = nearest.filter(|at| &*self.open[*at].name == name) else { return };
        if self.open[at].kind == Kind::Format || !self.open[at..].iter().any(|open| matches!(open.kind, Kind::Block(_))) {
            self.remove(at);
        }
    }

    /// Closes the elements from `at` on, but not the styles unless `all`.
    fn close(&mut self, at: usize, all: bool) {
        for i in (at..self.open.len()).rev() {
            if i > at && !all && self.open[i].kind == Kind::Format {
                continue;
            }
            self.remove(i);
        }
        if at == 0 {
            self.flush();
        }
    }

    fn remove(&mut self, at: usize) {
        if let Kind::Block(_) = self.open[at].kind {
            self.flush();
        }
        let Open { name, styles, kind } = self.open.remove(at);
        self.named.entry(name.clone()).and_modify(|open| *open -= 1);
        for (bit, open) in self.styled.iter_mut().enumerate() {
            *open -= usize::from(styles >> bit & 1);
        }
        match kind {
            Kind::Block(ends) => self.ended(ends),
            _ if &*name == "a" => self.end_link(),
            _ if &*name == "code" => {
                self.codes -= 1;
                if self.codes == 0 {
                    self.end_code();
                }
            }
            _ => {}
        }
    }

    fn ended(&mut self, ends: Ends) {
        if ends == Ends::Pre {
            return self.end_pre();
        }
        if ends == Ends::Nothing {
            return;
        }
        match (ends, self.frames.pop().map(|(_, frame)| frame)) {
            (Ends::Quote, Some(Frame::Blocks(blocks))) if !blocks.is_empty() => self.put(Block::Quote(blocks)),
            (Ends::Heading(level), Some(Frame::Blocks(blocks))) => blocks.into_iter().for_each(|block| {
                self.put(match block {
                    Block::Text(said) => Block::Heading(level, said),
                    block => block,
                });
            }),
            (Ends::Item, Some(Frame::Blocks(blocks))) => {
                if let Some((_, Frame::List(_, items))) = self.frames.last_mut() {
                    items.push(blocks);
                }
            }
            (Ends::Cell, Some(Frame::Blocks(blocks))) => {
                if let Some((_, Frame::Table(rows))) = self.frames.last_mut() {
                    if rows.is_empty() {
                        rows.push(Vec::new());
                    }
                    rows.last_mut().into_iter().for_each(|row| row.push(on_one_line(&blocks)));
                }
            }
            (_, Some(Frame::Blocks(blocks))) => blocks.into_iter().for_each(|block| self.put(block)),
            (_, Some(Frame::List(first, items))) if !items.is_empty() => self.put(Block::List(first, items)),
            (_, Some(Frame::Table(mut rows))) => {
                rows.retain(|row| !row.is_empty());
                if !rows.is_empty() {
                    self.put(Block::Table(rows));
                }
            }
            _ => {}
        }
    }

    fn put(&mut self, block: Block) {
        let Some(((_, last), outer)) = self.frames.split_last_mut() else { return };
        match (last, outer.last_mut().map(|(_, frame)| frame)) {
            (Frame::Blocks(blocks), _) => blocks.push(block),
            (Frame::List(_, items), _) => match items.last_mut().filter(|_| matches!(block, Block::List(..))) {
                // A list that isn't in an item belongs to the one before it.
                Some(item) => item.push(block),
                None => items.push(vec![block]),
            },
            // What is in none of a table's cells is shown before it.
            (Frame::Table(_), Some(Frame::Blocks(blocks))) => blocks.push(block),
            (Frame::Table(_), Some(Frame::List(_, items))) => items.push(vec![block]),
            (Frame::Table(_), _) => {}
        }
    }

    /// Ends the line, and with it what has been read of a link's name or of code.
    fn flush(&mut self) {
        if let Some((_, code)) = self.pre.as_mut().filter(|(_, code)| !code.text.is_empty() && !code.text.ends_with('\n')) {
            code.text.push('\n');
        }
        self.end_code();
        if self.link.as_ref().is_some_and(|(_, name)| !name.text.trim().is_empty()) {
            self.end_link();
        }
        let line = std::mem::take(&mut self.line);
        if line.iter().any(|piece| !matches!(piece.what, What::Space(_) | What::Break)) {
            self.put(Block::Text(line));
        }
    }

    fn text(&mut self, text: &str) {
        if self.skipping.is_some() {
            return;
        }
        let styles = self.styles();
        // It isn't seen, but Armada takes it for a space.
        let text = &*text.replace('\u{FEFF}', "");
        if let Some((_, raw)) = self.pre.as_mut().or(self.link.as_mut()) {
            raw.push(text, styles);
        } else if self.codes > 0 {
            self.code.get_or_insert_default().push(text, styles);
        } else {
            // `10<sup>6</sup>` isn't 106, but `1<sup>st</sup>` is 1st.
            let is_ending = text.chars().take(2).filter(|c| c.is_alphabetic()).count() == 2;
            let after_text = self.line.last().is_some_and(|piece| !matches!(piece.what, What::Break | What::Space(_)));
            if std::mem::take(&mut self.raised) && after_text && !is_ending && !text.trim().is_empty() {
                self.words("^", styles);
            }
            self.words(text, styles);
        }
    }

    fn words(&mut self, text: &str, styles: Styles) {
        for c in text.chars() {
            match self.line.last_mut() {
                _ if c.is_whitespace() && !c.is_ascii_whitespace() => self.line.push(Piece { what: What::Space(c), styles }),
                None | Some(Piece { what: What::Break | What::Space(' '), .. }) if c.is_ascii_whitespace() => {}
                _ if c.is_ascii_whitespace() => self.line.push(Piece { what: What::Space(' '), styles }),
                Some(Piece { what: What::Text(word), styles: same }) if *same == styles => word.push(c),
                _ => self.line.push(Piece { what: What::Text(c.into()), styles }),
            }
        }
    }

    fn break_line(&mut self) {
        if self.skipping.is_some() {
            return;
        }
        if self.pre.is_some() {
            self.text("\n");
        } else if self.link.is_some() {
            self.text(" ");
        } else {
            self.end_code();
            self.line.push(Piece { what: What::Break, styles: 0 });
        }
    }

    /// An image: a custom emoji if it has an `emoticon`'s source, else its description.
    fn image(&mut self, alt: &str, emoticon: Option<&str>) {
        let Some(mxc) = emoticon.filter(|src| src.starts_with("mxc://") && self.pre.is_none() && self.link.is_none() && self.codes == 0) else { return self.text(alt) };
        let emoji = &mut self.said.emoji;
        let code = match emoji.iter().find(|(_, src)| src == mxc) {
            Some((code, _)) => code.clone(),
            None if emoji.len() == EMOJI_PER_MESSAGE_MAX => return self.text(alt),
            None => {
                let code = shortcode(alt, |code| emoji.iter().any(|(known, _)| known == code));
                emoji.push((code.clone(), mxc.to_owned()));
                code
            }
        };
        self.line.push(Piece { what: What::Verbatim(format!(":{code}:")), styles: self.styles() });
    }

    fn end_code(&mut self) {
        let Some(Raw { text, styles }) = self.code.take() else { return };
        self.code_piece(text.replace(['\n', '\r', '\t'], " "), styles);
    }

    /// Code in a line, or text if it can't be in one.
    fn code_piece(&mut self, code: String, styles: Styles) {
        if code.contains('`') || code.trim().is_empty() {
            self.words(&code, styles);
        } else {
            self.line.push(Piece { what: What::Code(code), styles });
        }
    }

    fn end_pre(&mut self) {
        let Some((language, Raw { text, styles })) = self.pre.take() else { return };
        let code = text.strip_prefix('\n').unwrap_or(&text).trim_end();
        if code.is_empty() {
            return;
        }
        if styles & SPOILER == 0 {
            return self.put(Block::Code { language, code: code.to_owned() });
        }
        // Not every client hides a block, but each does code in a line.
        for (i, line) in code.lines().enumerate() {
            if i > 0 {
                self.line.push(Piece { what: What::Break, styles: 0 });
            }
            self.code_piece(line.to_owned(), styles);
        }
        self.flush();
    }

    fn end_link(&mut self) {
        let Some((href, Raw { text, styles })) = self.link.take() else { return };
        let page = |start: &str| href.strip_prefix(start).and_then(|page| page.split('?').next()).map(|page| percent_decode_str(page).decode_utf8_lossy());
        let user = page("https://matrix.to/#/").map(Cow::into_owned).or_else(|| page("matrix:u/").map(|user| format!("@{user}"))).filter(|user| user.starts_with('@'));
        let user = user.and_then(|user| (self.resolve)(&user));
        if let Some(npub) = user.as_ref().and_then(|pk| pk.to_bech32().ok()) {
            self.said.mentioned.extend(user.filter(|user| !self.said.mentioned.contains(user)));
            return self.line.push(Piece { what: What::Verbatim(format!("nostr:{npub}")), styles });
        }
        let name = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let decoded = |url: &str| percent_decode_str(url).decode_utf8_lossy().into_owned();
        // Armada links to the web alone.
        let Some(url) = web_address(&href) else {
            let address = decoded(href.strip_prefix("mailto:").unwrap_or(&href));
            let said = if name.contains(&address) { name } else { format!("{name} ({address})") };
            return self.words(&said, styles);
        };
        let bare = |url: &str| decoded(url.split_once("://").map_or(url, |(_, rest)| rest).trim_end_matches('/'));
        if name.is_empty() || bare(&name) == bare(&url) {
            self.line.push(Piece { what: What::Url(url), styles });
        } else if reader::names_another_host(&name, &url) {
            // As a link's name, Armada would show it with its marks.
            self.words(&format!("{name} ("), styles);
            self.line.push(Piece { what: What::Url(url), styles });
            self.words(")", styles);
        } else {
            // A name ends at the first bracket, or in code.
            let name = name.replace('[', "(").replace(']', ")").replace('`', "'");
            self.line.push(Piece { what: What::Named(name, url), styles });
        }
    }
}

fn is_block(name: &str) -> bool {
    matches!(
        name,
        "address" | "article" | "aside" | "blockquote" | "caption" | "center" | "dd" | "details" | "dialog" | "div" | "dl" | "dt" | "figcaption" | "figure" | "footer"
            | "form" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "header" | "li" | "main" | "nav" | "ol" | "p" | "pre" | "section" | "summary" | "table" | "tbody" | "td"
            | "tfoot" | "th" | "thead" | "tr" | "ul"
    )
}

/// `href` as Armada can have it in a message, if it goes to a website.
fn web_address(href: &str) -> Option<String> {
    let (scheme, rest) = href.split_once("://").map(|(scheme, rest)| (scheme.to_ascii_lowercase(), rest))?;
    if rest.is_empty() || scheme != "https" && scheme != "http" {
        return None;
    }
    let mut out = format!("{scheme}://");
    for c in rest.chars() {
        if is_space(c) || c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '[' | ']' | '"' | '|' | '`') {
            out.push_str(&encoded(c));
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// A heading where none can be.
fn strong(said: &[Piece]) -> Vec<Piece> {
    said.iter().map(|piece| Piece { styles: piece.styles | STRONG, ..piece.clone() }).collect()
}

/// What `blocks` say, on a single line.
fn on_one_line(blocks: &[Block]) -> Vec<Piece> {
    let space = || Piece { what: What::Space(' '), styles: 0 };
    let mut out: Vec<Piece> = Vec::new();
    for block in blocks {
        let said = match block {
            Block::Heading(_, said) => on_one_line(&[Block::Text(strong(said))]),
            Block::Text(said) => said.iter().map(|piece| if piece.what == What::Break { space() } else { piece.clone() }).collect(),
            Block::Quote(blocks) => on_one_line(blocks),
            Block::List(_, items) => items.iter().map(|item| on_one_line(item)).collect::<Vec<_>>().join(&space()),
            Block::Table(rows) => rows.iter().flatten().cloned().collect::<Vec<_>>().join(&space()),
            Block::Code { code, .. } => {
                let what = |line: &str| if line.contains('`') { What::Text(line.trim().to_owned()) } else { What::Code(line.trim().to_owned()) };
                code.lines().filter(|line| !line.trim().is_empty()).map(|line| vec![Piece { what: what(line), styles: 0 }]).collect::<Vec<_>>().join(&space())
            }
            Block::Rule => continue,
        };
        if !out.is_empty() {
            out.push(space());
        }
        out.extend(said);
    }
    out
}

// ── Writing ─────────────────────────────────────────────────────────────────

/// How something is written, each for when it would be misread as the one before.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Care {
    /// Only what is surely a mark is escaped.
    Little,
    /// Whatever could be one is.
    Marks,
    /// So, and every address says where it ends, or is none if Armada may take it for text.
    Addresses,
    /// So, and only what is hidden is styled.
    Plain,
}
const CARES: [Care; 4] = [Care::Little, Care::Marks, Care::Addresses, Care::Plain];

/// `blocks` in markdown.
fn written(blocks: &[Block]) -> String {
    let shown = |said: &Meant| said.iter().filter(|(_, styles)| styles & SPOILER == 0).map(|(c, _)| *c).collect::<String>();
    let mut text = String::new();
    let mut shows = false;
    for care in CARES {
        let mut writer = Writer { care, meant: Meant::new(), cells: MAX_TABLE_CELLS, quotes: 0 };
        text = writer.lines(blocks).join("\n");
        let read = reader::read_surely(&text).map(|blocks| {
            let mut read = Meant::new();
            blocks.iter().for_each(|block| say_block(block, &mut read));
            read
        });
        if read.as_ref() == Some(&writer.meant) {
            return text;
        }
        shows = writer.meant.iter().any(|(_, styles)| styles & SPOILER != 0) && read.is_none_or(|read| shown(&read) != shown(&writer.meant));
    }
    if !shows {
        return text;
    }
    // Rather all of it hidden than some of what was.
    let said = on_one_line(blocks).into_iter().map(|piece| match piece.what {
        What::Text(text) | What::Code(text) | What::Url(text) | What::Verbatim(text) => text,
        What::Space(_) | What::Break => " ".to_owned(),
        What::Named(name, url) => format!("{name} ({url})"),
    });
    hidden_whole(&said.collect::<String>())
}

/// All of `said` hidden, as text on a single line, where nothing ends that.
fn hidden_whole(said: &str) -> String {
    let said: String = said.trim().chars().map(|c| if c.is_whitespace() { ' ' } else if c == '`' { '\'' } else { c }).collect();
    let mut out = "||".to_owned();
    push_text(&mut out, &said, None, Care::Plain);
    // Some addresses go on to the next space.
    out + " ||"
}

/// `text` as it is, on a single line of markdown, and bold if `strong`.
pub fn as_it_is(text: &str, strong: bool) -> String {
    let styles = if strong { STRONG } else { 0 };
    let words: Vec<_> = text.split_whitespace().map(|word| [Piece { what: What::Text(word.to_owned()), styles }]).collect();
    written(&[Block::Text(words.join(&Piece { what: What::Space(' '), styles }))])
}

/// What is said, to compare what is read with what was meant: each character that
/// isn't a space, and how it is styled, with links and code between characters of
/// their own.
type Meant = Vec<(char, Styles)>;
/// A space that isn't seen, to keep apart what would be read as one.
const BREAKER: char = '\u{200B}';
const FENCE: char = '\u{E001}';
const LINK: char = '\u{E002}';
const NAMED: char = '\u{E003}';
const CODE: char = '\u{E004}';
const MENTION: char = '\u{E005}';

fn say(text: &str, styles: Styles, out: &mut Meant) {
    out.extend(text.chars().filter(|c| !c.is_whitespace() && *c != BREAKER).map(|c| (c, styles)));
}

fn say_between(mark: char, text: &str, styles: Styles, out: &mut Meant) {
    out.push((mark, styles));
    say(text, styles, out);
    out.push((mark, styles));
}

fn say_block(block: &reader::Block, out: &mut Meant) {
    match block {
        reader::Block::Text(said) | reader::Block::Heading(_, said) | reader::Block::Subtext(said) => say_line(said, 0, out),
        reader::Block::Quote(blocks) => blocks.iter().for_each(|block| say_block(block, out)),
        reader::Block::List(list) => say_list(list, out),
        reader::Block::Table(rows) => rows.iter().flatten().for_each(|cell| say_line(cell, 0, out)),
        reader::Block::Code { code, .. } => say_between(FENCE, code, 0, out),
        reader::Block::Rule => {}
    }
}

fn say_list(list: &reader::List, out: &mut Meant) {
    for (said, under) in &list.items {
        say_line(said, 0, out);
        under.iter().for_each(|under| say_list(under, out));
    }
}

fn say_line(said: &[Inline], styles: Styles, out: &mut Meant) {
    for said in said {
        match said {
            Inline::Token(url) if is_address(url) => say_between(LINK, url, styles, out),
            Inline::Bracketed(url) => say_between(LINK, url, styles, out),
            Inline::Token(mention) if begins_with(mention, "nostr:") => say_between(MENTION, mention, styles, out),
            Inline::Text(text) | Inline::Token(text) | Inline::Escaped(text) => say(text, styles, out),
            Inline::Break => {}
            Inline::Code(code) => say_between(CODE, code, styles, out),
            Inline::Named(name, url) if with_scheme(name) == *url => say_between(LINK, name, styles, out),
            Inline::Named(name, url) => {
                say_between(NAMED, name, styles, out);
                say(url, styles, out);
            }
            Inline::Styled(style, _, inner) => {
                let style = match style {
                    Style::Spoiler => SPOILER,
                    Style::Strong => STRONG,
                    Style::Under => UNDER,
                    Style::Strike => STRIKE,
                    Style::Emphasis => EMPHASIS,
                };
                say_line(inner, styles | style, out);
            }
        }
    }
}

/// Adds a block's `lines` with an empty one before them.
fn add_apart(out: &mut Vec<String>, lines: Vec<String>) {
    if !lines.is_empty() && out.last().is_some_and(|last| !last.is_empty()) {
        out.push(String::new());
    }
    out.extend(lines);
}

/// A list as it is written.
#[derive(Default)]
struct List {
    lines: Vec<String>,
    /// Whether something else has ended it, so that the next item begins another.
    ended: bool,
    /// Whether that was a block, which might take in the next line.
    block: bool,
    /// How much less far in its items are than they would be.
    less: usize,
}

impl List {
    fn line(&mut self, line: String) {
        if std::mem::take(&mut self.block) {
            self.lines.push(String::new());
        }
        self.lines.push(line);
        self.ended = true;
    }

    fn block(&mut self, lines: Vec<String>) {
        add_apart(&mut self.lines, lines);
        self.ended = true;
        self.block = true;
    }

    fn item(&mut self, indent: usize, marker: &str, said: &str) {
        if self.ended {
            // The first item may be only so far in.
            self.less = indent.saturating_sub(3);
        }
        let indent = indent.saturating_sub(self.less);
        self.line(format!("{:indent$}{marker}{said}", ""));
        self.ended = false;
    }
}

struct Writer {
    care: Care,
    /// What is to be read in what it has written.
    meant: Meant,
    /// Table cells the message has left.
    cells: usize,
    /// How many quotes deep it is.
    quotes: usize,
}

impl Writer {
    /// `blocks` with an empty line between any two, which Armada shows only between
    /// two of text.
    fn lines(&mut self, blocks: &[Block]) -> Vec<String> {
        let mut out = Vec::new();
        for block in blocks {
            add_apart(&mut out, self.block(block));
        }
        out
    }

    fn block(&mut self, block: &Block) -> Vec<String> {
        match block {
            Block::Text(said) => self.text(said),
            Block::Heading(level, said) => {
                let title = self.line(&on_one_line(&[Block::Text(said.clone())]));
                // Armada takes a `#` at the end for the heading's own.
                let open = title.trim_end_matches('#');
                let kept = if open.len() < title.len() && open.ends_with(char::is_whitespace) { format!("{open}\\{}", &title[open.len()..]) } else { title };
                vec![format!("{} {kept}", "#".repeat(*level))]
            }
            Block::Quote(blocks) => {
                self.quotes += 1;
                let lines = self.lines(blocks);
                self.quotes -= 1;
                lines.into_iter().map(|line| if line.is_empty() { ">".to_owned() } else { format!("> {line}") }).collect()
            }
            Block::List(first, items) => {
                let mut list = List::default();
                self.items(*first, items, 0, &mut list);
                list.lines
            }
            Block::Table(rows) => self.table(rows),
            Block::Code { language, code } => self.code(language, code),
            Block::Rule => vec!["---".to_owned()],
        }
    }

    /// `said` in lines, none of which begins a block of another kind.
    fn text(&mut self, said: &[Piece]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for said in said.split(|piece| piece.what == What::Break) {
            let mut line = self.line(said);
            // The line before it may make a heading or a table of it. Any space it
            // starts with may be dropped.
            let before = out.last().filter(|line| !line.is_empty()).map_or("x", String::as_str);
            if !line.is_empty() && !matches!(reader::read(&format!("{before}\n{}", line.trim_start()), false)[..], [reader::Block::Text(_)]) {
                let mark = line.find(['>', '#', '-', '+', '*', '_', '=', '.', ')', '|']).unwrap_or(0);
                line.insert(mark, '\\');
            }
            out.push(line);
        }
        let says = |line: &String| !line.is_empty();
        let last = out.iter().rposition(says).map_or(0, |last| last + 1);
        out.truncate(last);
        out.drain(..out.iter().position(says).unwrap_or(0));
        out
    }

    /// A list's `items`, which are a line each on Armada. What more one says is lines
    /// of its own, which end the list. An item of a list within a list has it on its
    /// line, or if other lists are between, in an item below.
    fn items(&mut self, first: Option<usize>, items: &[Vec<Block>], indent: usize, out: &mut List) {
        for (i, item) in items.iter().enumerate() {
            let marker = first.map_or_else(|| "- ".to_owned(), |first| format!("{}. ", first.saturating_add(i) % 1_000_000_000));
            let below = indent + marker.len();
            let mut begun = false;
            let is_text = |block: &Block| matches!(block, Block::Text(_) | Block::Heading(..));
            for blocks in item.chunk_by(|a, b| is_text(a) && is_text(b)) {
                match &blocks[0] {
                    Block::List(first, items) => self.items(*first, items, if begun { below } else { indent }, out),
                    block if !is_text(block) => out.block(self.block(block)),
                    _ => {
                        let lines = if indent > 0 {
                            self.text(&on_one_line(blocks))
                        } else {
                            blocks.iter().flat_map(|block| if let Block::Heading(_, said) = block { self.text(&strong(said)) } else { self.block(block) }).collect()
                        };
                        for line in lines {
                            if !std::mem::replace(&mut begun, true) {
                                out.item(indent, &marker, &line);
                            } else if indent > 0 {
                                out.item(below, "- ", &line);
                            } else {
                                out.line(format!("{:below$}{line}", ""));
                            }
                        }
                    }
                }
            }
        }
    }

    /// A table, or lines if Armada would read none in it.
    fn table(&mut self, rows: &[Vec<Vec<Piece>>]) -> Vec<String> {
        let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
        if columns > MAX_TABLE_COLUMNS || columns * rows.len() > self.cells {
            let bar = [Piece { what: What::Space(' '), styles: 0 }, Piece { what: What::Text("|".into()), styles: 0 }, Piece { what: What::Space(' '), styles: 0 }];
            return rows.iter().flat_map(|row| self.text(&row.join(&bar[..]))).collect();
        }
        self.cells -= columns * rows.len();
        let line = |cells: Vec<String>| format!("| {} |", cells.join(" | "));
        let mut out: Vec<String> = Vec::with_capacity(rows.len() + 1);
        for row in rows {
            let row = without_ticks(row);
            out.push(line((0..columns).map(|i| row.get(i).map_or_else(String::new, |cell| self.line(cell).replace('|', r"\|"))).collect()));
        }
        out.insert(1, line(vec!["---".to_owned(); columns]));
        out
    }

    /// Code between marks it doesn't have. Armada looks for `` ``` `` in a message
    /// before it looks for quotes, so code in one is between `~~~`.
    fn code(&mut self, language: &str, code: &str) -> Vec<String> {
        say_between(FENCE, code, 0, &mut self.meant);
        let language = if language.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-')) { language } else { "" };
        let ticks = code.contains("```");
        let mark = if ticks || self.quotes > 0 { "~~~" } else { "```" };
        let code = if ticks && self.quotes > 0 { code.replace("``", "``\u{200B}") } else { code.to_owned() };
        let code = code.lines().map(|line| if line == mark { format!("{line} ") } else { line.to_owned() });
        std::iter::once(format!("{mark}{language}")).chain(code).chain(std::iter::once(mark.to_owned())).collect()
    }

    /// `said`, which has no break.
    fn line(&mut self, said: &[Piece]) -> String {
        let mut line = String::new();
        for care in CARES.into_iter().filter(|care| *care >= self.care) {
            let mut meant = Meant::new();
            line = write(&laid_out(said, care), care, &mut meant);
            let read = reader::read_line_surely(&line).map(|said| {
                let mut read = Meant::new();
                say_line(&said, 0, &mut read);
                read
            });
            if read.as_ref() == Some(&meant) || care == Care::Plain {
                self.meant.extend(meant);
                break;
            }
        }
        line
    }
}

/// A table's `row` without the backticks that would be taken for code's, which goes
/// on from one cell into another.
fn without_ticks(row: &[Vec<Piece>]) -> Vec<Vec<Piece>> {
    let is_tick = |piece: &Piece| matches!(&piece.what, What::Text(text) if text.contains('`'));
    let mut row = row.to_vec();
    if row.iter().flatten().any(is_tick) && row.iter().filter(|cell| cell.iter().any(|piece| is_tick(piece) || matches!(piece.what, What::Code(_)))).count() > 1 {
        for piece in row.iter_mut().flatten() {
            if let What::Text(text) = &mut piece.what {
                *text = text.replace('`', "'");
            }
        }
    }
    row
}

/// `address`, which may be without a scheme as in `x.example/a`, with one.
fn with_scheme(address: &str) -> Cow<'_, str> {
    if reader::scheme(address).is_some() { Cow::Borrowed(address) } else { Cow::Owned(format!("https://{address}")) }
}

/// `c` as it may be in an address, whatever it is.
fn encoded(c: char) -> String {
    c.encode_utf8(&mut [0; 4]).bytes().map(|b| format!("%{b:02X}")).collect()
}

/// What an address begins with that Armada looks at closer, and may take for text.
const UNSURE: [&str; 5] = ["magnet:", "nsite:", "bitcoin:", "lightning:", "cashu"];

fn begins_with(text: &str, start: &str) -> bool {
    text.get(..start.len()).is_some_and(|text| text.eq_ignore_ascii_case(start))
}

/// `said` with its addresses and ids told from the text, and no style that begins or
/// ends with a space.
fn laid_out(said: &[Piece], care: Care) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::with_capacity(said.len());
    for Piece { what, styles } in said {
        let styles = if care == Care::Plain { styles & SPOILER } else { *styles };
        let What::Text(text) = what else {
            out.push(Piece { what: what.clone(), styles });
            continue;
        };
        let mut text = Cow::Borrowed(text.as_str());
        if care >= Care::Addresses {
            let mut apart = String::new();
            let mut last = 0;
            for at in reader::tokens(&text).into_iter().map(|at| at.start).filter(|at| UNSURE.iter().any(|start| begins_with(&text[*at..], start))) {
                apart.push_str(&text[last..=at]);
                apart.push(BREAKER);
                last = at + 1;
            }
            if last > 0 {
                apart.push_str(&text[last..]);
                text = Cow::Owned(apart);
            }
        }
        let mut last = 0;
        for at in reader::tokens(&text) {
            if last < at.start {
                out.push(Piece { what: What::Text(text[last..at.start].to_owned()), styles });
            }
            last = at.end;
            let token = text[at].to_owned();
            if is_address(&token) {
                out.push(Piece { what: What::Url(token), styles });
            } else {
                // Armada may show it as a card, over which no style goes on.
                let is_name = token.rsplit([':', '@']).next().is_some_and(|id| begins_with(id, "npub1") || begins_with(id, "nprofile1"));
                out.push(Piece { what: What::Verbatim(token), styles: if is_name { styles } else { styles & SPOILER } });
            }
        }
        if last < text.len() {
            out.push(Piece { what: What::Text(text[last..].to_owned()), styles });
        }
    }
    // A letter right after a mention would be read as part of it, and anything but a space
    // right after some addresses.
    let runs_on = |i: &usize| match &out[i - 1].what {
        What::Verbatim(token) if begins_with(token, "nostr:") => {
            matches!(&out[*i].what, What::Text(next) | What::Url(next) | What::Verbatim(next) if next.starts_with(|c: char| c.is_ascii_alphanumeric()))
        }
        What::Verbatim(token) => !token.starts_with(':') && token.contains(':') && !ends(&out[*i..]),
        _ => false,
    };
    let apart: Vec<usize> = (1..out.len()).filter(runs_on).collect();
    if !apart.is_empty() {
        let mut apart = apart.into_iter().peekable();
        let mut spaced: Vec<Piece> = Vec::with_capacity(out.len() + apart.len());
        for (i, piece) in out.into_iter().enumerate() {
            if let Some(before) = spaced.last().filter(|_| apart.next_if_eq(&i).is_some()) {
                spaced.push(Piece { what: What::Space(' '), styles: before.styles & piece.styles });
            }
            spaced.push(piece);
        }
        out = spaced;
    }

    let is_space = |piece: &Piece| matches!(piece.what, What::Space(_));
    let last = out.iter().rposition(|piece| !is_space(piece)).map_or(0, |last| last + 1);
    out.truncate(last);
    out.drain(..out.iter().position(|piece| piece.what != What::Space(' ')).unwrap_or(0));
    let mut at = 0;
    while at < out.len() {
        let len = out[at..].iter().take_while(|piece| is_space(piece)).count();
        if len > 0 {
            let around = |i: Option<usize>| i.and_then(|i| out.get(i)).map_or(0, |piece| piece.styles);
            let (before, after) = (around(at.checked_sub(1)), around(Some(at + len)));
            let own = out[at..at + len].iter().fold(Styles::MAX, |all, piece| all & piece.styles);
            // Those that stay open from one side to the other.
            let mut styles = 0;
            for style in [SPOILER, STRONG, UNDER, STRIKE, EMPHASIS] {
                if before & style != after & style || before & style & !own != 0 {
                    break;
                }
                styles |= before & style;
            }
            out[at..at + len].iter_mut().for_each(|piece| piece.styles = styles);
        }
        at += len.max(1);
    }
    out
}

/// What is on one side of a style.
#[derive(Clone, Copy)]
enum Beside {
    /// Where the line or the style around it starts or ends, by the mark there.
    Edge(Option<char>),
    Char(char),
}

/// The marks that close the styles of `from` that don't stay open in `to`, and
/// those that open the others of `to`.
fn turn(from: Styles, to: Styles) -> (String, String) {
    let marks = &MARKS[MARKS.iter().take_while(|(style, _)| from & style == to & style).count()..];
    let of = |styles: Styles| marks.iter().filter(move |(style, _)| styles & style != 0).map(|(_, mark)| *mark);
    (of(from).rev().collect(), of(to).collect())
}

/// Whether `text` ends in what a `mark` began: a hashtag, which goes on through a
/// `_` after it, or a shortcode, which ends at the next `:`.
fn runs_on(text: &str, mark: char) -> bool {
    text.chars().rev().take(100).find(|c| !c.is_alphanumeric() && !matches!(c, '_' | '-')) == Some(mark)
}

/// `said` in markdown. What is to be read in it goes to `meant`.
fn write(said: &[Piece], care: Care, meant: &mut Meant) -> String {
    /// The first character of a piece, or its last, as read by a mark next to it.
    fn edge(piece: &Piece, last: bool) -> char {
        match &piece.what {
            What::Text(text) => if last { text.chars().next_back() } else { text.chars().next() }.unwrap_or(LINK),
            What::Space(c) => *c,
            // Neither a letter nor a space.
            _ => LINK,
        }
    }

    let mut out = String::new();
    let mut last = 0;
    for run in said.chunk_by(|a, b| a.styles == b.styles) {
        let styles = run[0].styles;
        let before = said[..last].last();
        last += run.len();
        let after = said.get(last);
        let (closed, opened) = turn(before.map_or(0, |piece| piece.styles), styles);
        let (closes, opens) = turn(styles, after.map_or(0, |piece| piece.styles));
        let left = match before {
            Some(piece) if closed.is_empty() && opened.is_empty() => Beside::Char(edge(piece, true)),
            _ => Beside::Edge(opened.chars().next_back().or(closed.chars().next_back())),
        };
        let right = match after {
            Some(piece) if closes.is_empty() => Beside::Char(opens.chars().next().unwrap_or(edge(piece, false))),
            _ => Beside::Edge(closes.chars().next()),
        };

        // Emphasis has two marks, neither of which works next to a letter or itself,
        // nor around its like. Where none does, it is left out.
        let fits = |mark: char, beside: Beside| match beside {
            Beside::Edge(edge) => edge != Some(mark),
            Beside::Char(c) => c != mark && c != '_' && !c.is_ascii_alphanumeric(),
        };
        let has = |mark: char, fixed: bool| {
            run.iter().any(|piece| match &piece.what {
                What::Text(text) => !fixed && text.contains(mark),
                What::Verbatim(text) => text.contains(mark),
                _ => false,
            })
        };
        // A hashtag takes in a `_` that follows it.
        let choice = if care == Care::Little { ['_', '*'] } else { ['*', '_'] };
        let emphasis = choice.into_iter().filter(|mark| styles & EMPHASIS != 0 && fits(*mark, left) && fits(*mark, right) && !has(*mark, true)).min_by_key(|mark| has(*mark, false));
        let styles = if emphasis.is_some() { styles } else { styles & !EMPHASIS };

        let mark = |out: &mut String, marks: &str| {
            if care > Care::Little && marks.starts_with('_') && runs_on(out, '#') {
                out.push(BREAKER);
            }
            out.push_str(marks);
        };
        mark(&mut out, &opened);
        out.extend(emphasis);
        for (i, piece) in run.iter().enumerate() {
            match &piece.what {
                What::Text(text) => {
                    say(text, styles, meant);
                    push_text(&mut out, text, emphasis, care);
                }
                What::Space(c) => out.push(*c),
                What::Break => {}
                What::Code(code) => {
                    say_between(CODE, code, styles, meant);
                    out.push_str(&format!("`{code}`"));
                }
                What::Url(url) => {
                    // In a style, a picture would be shown there and end it.
                    let bare = styles == 0 && care < Care::Addresses && ends(&said[last - run.len() + i + 1..]) && unpunctuated(url) == url;
                    let shown = push_address(&mut out, url, bare);
                    if bare && url.find('/') == Some(url.len() - 1) {
                        // Only the name of a site, which Armada links to if more follows.
                        say(url, styles, meant);
                    } else {
                        say_between(LINK, &shown, styles, meant);
                    }
                }
                What::Named(name, url) => {
                    say_between(NAMED, name, styles, meant);
                    say(url, styles, meant);
                    push_named(&mut out, name, url);
                }
                What::Verbatim(text) => {
                    if begins_with(text, "nostr:") {
                        say_between(MENTION, text, styles, meant);
                    } else {
                        say(text, styles, meant);
                    }
                    if runs_on(&out, if text.starts_with(':') { ':' } else { '#' }) {
                        out.push(BREAKER);
                    }
                    out.push_str(text);
                }
            }
        }
        if let Some(emphasis) = emphasis {
            mark(&mut out, emphasis.encode_utf8(&mut [0; 4]));
        }
        if !closes.is_empty() && matches!(run.last(), Some(Piece { what: What::Text(text), .. }) if text.starts_with("?invite=")) {
            // An older Armada has a group's invite go on to the next space.
            out.push(' ');
        }
        mark(&mut out, &closes);
    }
    out
}

/// Whether an address that `after` follows ends there: at a space or the line's end,
/// punctuation aside.
fn ends(after: &[Piece]) -> bool {
    let space = |piece: Option<&Piece>| piece.is_none_or(|piece| matches!(piece.what, What::Space(_)));
    match after.first() {
        Some(Piece { what: What::Text(text), styles: 0 }) => space(after.get(1)) && text.chars().all(|c| matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']')),
        first => space(first),
    }
}

/// Writes the address `url`, so that it surely ends where it does unless `bare`.
/// Returns what is shown of it.
fn push_address<'a>(out: &mut String, url: &'a str, bare: bool) -> Cow<'a, str> {
    let whole = with_scheme(url);
    let clear = unpunctuated(&whole) == whole && !whole.ends_with(['*', '_', '~']);
    if bare {
        out.push_str(url);
        return Cow::Borrowed(url);
    }
    if !url.contains(['[', ']']) && !(clear && whole == url) && !reader::names_another_host(url, &whole) {
        push_named(out, url, &whole);
        return Cow::Borrowed(url);
    }
    let end = whole.chars().next_back().filter(|_| !clear);
    // A bracket might be paired with those of a link after it.
    let start = whole[..whole.len() - end.map_or(0, char::len_utf8)].replace('[', "%5B").replace(']', "%5D");
    let whole = start + end.map(encoded).as_deref().unwrap_or_default();
    out.push_str(&format!("<{whole}>"));
    Cow::Owned(whole)
}

fn push_named(out: &mut String, name: &str, url: &str) {
    if out.ends_with('!') {
        // It would make an image of the link.
        out.insert(out.len() - 1, '\\');
    }
    out.push_str(&if url.contains(['(', ')']) { format!("[{name}](<{url}>)") } else { format!("[{name}]({url})") });
}

/// Writes `text`, in the emphasis of the mark `within` if any. A mark that is a pair
/// is always kept from being one, as it could be of one with a later line's.
fn push_text(out: &mut String, text: &str, within: Option<char>, care: Care) {
    let letter = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    let careful = care > Care::Little;
    let mut before = None;
    for (at, c) in text.char_indices() {
        let next = text[at + c.len_utf8()..].chars().next();
        let needed = match c {
            // At the end of the text, what follows may be a mark.
            '\\' => next.is_none_or(|next| ESCAPED.contains(next)),
            '*' | '_' => next == Some(c) || within == Some(c) || careful && !(letter(before) && letter(next)),
            '~' | '|' | '`' => next == Some(c) || careful,
            '[' => careful,
            _ => false,
        };
        if needed {
            out.push('\\');
        }
        out.push(c);
        before = Some(c);
    }
}

#[cfg(test)]
mod tests {
    use nostr::nips::nip19::FromBech32;

    use super::*;

    const NPUB: &str = "npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m";
    const NADDR: &str = "naddr1qqxnzd3cxqmrzv3exgmr2wfeqgsxu35yyt0mwjjh8pcz4zprhxegz69t4wr9t74vk6zne58wzh0waycrqsqqqa28pjfdhz";

    /// `html` for Armada, where `@bob:hs` is known.
    fn convert(html: &str) -> Said {
        matrix_to_armada("plain", Some(html), false, &|mxid| (mxid == "@bob:hs").then(|| PublicKey::from_bech32(NPUB).unwrap()))
    }

    /// Checks what each HTML is on Armada.
    fn check(cases: &[(&str, &str)]) {
        for (html, want) in cases {
            assert_eq!(convert(html).text, *want, "{html}");
        }
    }

    #[test]
    fn pills_become_mentions_and_emoticons_shortcodes() {
        let said = convert("<mx-reply><blockquote>old</blockquote></mx-reply>hey <a href=\"https://matrix.to/#/@bob:hs?via=hs\">Bob</a> <em>yes</em>");
        assert_eq!(said.text, format!("hey nostr:{NPUB} _yes_"));
        assert_eq!(said.mentioned, [PublicKey::from_bech32(NPUB).unwrap()]);
        let slashed = matrix_to_armada("", Some("<a href=\"https://matrix.to/#/%40bob%2F1%3Ahs?via=hs\">Bob</a>"), false, &|mxid| (mxid == "@bob/1:hs").then(|| PublicKey::from_bech32(NPUB).unwrap()));
        assert_eq!(slashed.text, format!("nostr:{NPUB}"));
        let bob = "<a href=\"matrix:u/bob:hs\">Bob</a>";
        assert_eq!(convert(&format!("{bob}s, {bob}:")).text, format!("nostr:{NPUB} s, nostr:{NPUB}:"), "a letter would be read as part of it");
        assert_eq!(convert("<a href=\"https://matrix.to/#/@eve:hs\">Eve</a> <a href=\"https://matrix.to/#/!room:hs\">Room</a>").text, "[Eve](https://matrix.to/#/@eve:hs) [Room](https://matrix.to/#/!room:hs)");

        let said = convert(r#"hi <img data-mx-emoticon src="mxc://hs/abc" alt=":toad hype:" title=":toad hype:" height="32" />: <img src="mxc://hs/pic" alt="pic">"#);
        assert_eq!(said.text, "hi :toad_hype:: pic");
        assert_eq!(said.emoji, [("toad_hype".to_owned(), "mxc://hs/abc".to_owned())]);
        let said = convert(r#"<b>a <img data-mx-emoticon src="mxc://hs/abc" alt=":(cat__1_):"> b</b>"#);
        assert_eq!((said.text.as_str(), said.emoji[0].0.as_str()), ("**a :cat_1: b**", "cat_1"), "Armada would take more for marks");
    }

    #[test]
    fn emoji_of_one_name_are_told_apart_and_too_many_are_text() {
        let image = |name: &str, src: usize| format!("<img data-mx-emoticon src=\"mxc://hs/{src}\" alt=\":{name}:\">");
        let said = convert(&[image("cat", 1), image("cat", 2), image("cat_2", 3), image("kitty", 1)].join(" "));
        assert_eq!(said.text, ":cat: :cat_2: :cat_2_2: :cat:", "one image is one emoji");
        assert_eq!(said.emoji.iter().map(|(code, src)| format!("{code} {src}")).collect::<Vec<_>>(), ["cat mxc://hs/1", "cat_2 mxc://hs/2", "cat_2_2 mxc://hs/3"]);

        let long = "x".repeat(40);
        let said = convert(&(0..70).map(|src| image(&long, src)).collect::<Vec<_>>().join(" "));
        assert_eq!(said.emoji.len(), EMOJI_PER_MESSAGE_MAX);
        assert!(said.emoji.iter().all(|(code, _)| concord::emoji::is_shortcode(code)), "{:?}", said.emoji);
        assert_eq!(said.text.split(' ').count(), 70);
    }

    #[test]
    fn without_html_the_body_is_said() {
        let said = |body: &str, html: Option<&str>, is_reply: bool| matrix_to_armada(body, html, is_reply, &|_| None).text;
        assert_eq!(said("> <@a:b> old\n> more\n\n*new*", None, true), "*new*");
        assert_eq!(said("> quoted", None, false), "> quoted");
        assert_eq!(said("> quoted by its sender\n\n*new*", None, true), "> quoted by its sender\n\n*new*");
        assert_eq!(said("a", Some("<p> </p><style>b</style>"), false), "a", "nor when it says nothing");
        for hides in ["data-mx-spoiler", "DATA-MX-Spoiler"] {
            let html = format!("<span {hides}><img src=\"mxc://hs/x\"></span>");
            assert_eq!(said("the *end*.png\n`||`", Some(&html), false), r"||the \*end\*.png '\|\|' ||", "unless it hides it");
        }
    }

    #[test]
    fn formatting_reads_right_on_armada() {
        check(&[
            ("<del>gone</del> <s> two </s><u>under</u> <b><i>x</i></b>", "~~gone~~ ~~two~~ __under__ **_x_**"),
            ("<b>a <i>b</i></b><i> c</i>", "**a _b_** _c_"),
            ("a<b>b</b>c <i>d</i>e", "a**b**c de"),
            ("<code>a_b \\_ &lt;c&gt; https://x.example/\\_</code> <code>a`b</code>", r"`a_b \_ <c> https://x.example/\_` a`b"),
            ("<h1>a #</h1><h5>b</h5><blockquote>q<br>r</blockquote><hr>", "# a \\#\n\n### b\n\n> q\n> r\n\n---"),
            ("<p>a</p>\n<p>b<br/>c</p>", "a\n\nb\nc"),
            ("<pre><code class=\"language-js\">if (a) {\n  b\n}\n</code></pre>", "```js\nif (a) {\n  b\n}\n```"),
            ("<pre>a ``` b</pre>", "~~~\na ``` b\n~~~"),
            ("<pre><div>a</div>b<pre>c</pre>d</pre>e", "```\na\nb\nc\nd\n```\n\ne"),
            ("<blockquote><pre>a</pre></blockquote>", "> ~~~\n> a\n> ~~~"),
            ("<ul><li>a<ul><li>b</li></ul></li><li>c<br>d</li></ul><p>e</p>", "- a\n  - b\n- c\n  d\n\ne"),
            ("<ol start=\"3\"><li><p>a</p></li><li><pre>b</pre></li></ol>", "3. a\n\n```\nb\n```"),
            ("<table><tr><th>a</th></tr><tr><td>1|<b>2</b></td><td><span data-mx-spoiler>3</span></td></tr></table>", "| a |  |\n| --- | --- |\n| 1\\|**2** | \\|\\|3\\|\\| |"),
            ("<table><thead><caption>x", "x"),
            ("<h1>a<ul><li><h2>b</h2></li></ul>c</h1>", "# a\n\n- b\n\n# c"),
            ("<b>a<p>b</p>c</b>", "**a**\n\n**b**\n\n**c**"),
            ("10<sup>6</sup> x<sup>n</sup>y 1<sup>st</sup> H<sub>2</sub>O <sup>1</sup> 2<sup></sup>3", "10^6 x^ny 1st H2O 1 23"),
        ]);
    }

    #[test]
    fn plain_text_stays_plain() {
        check(&[
            ("snake_case _x_ *y* @Mod_Team a__b 2*3*4", r"snake_case \_x\_ \*y\* @Mod_Team a\_\_b 2*3*4"),
            (r"a &lt;b&gt; \&lt;c :toad_hype: &lt;t:1618953600:R&gt; &lt;3 é_b", r"a <b> \<c :toad_hype: <t:1618953600:R> <3 é_b"),
            ("- a<br># b<br>&gt; c<br>1. d<br>===<br>-# e", "\\- a\n\\# b\n\\> c\n1\\. d\n\\===\n\\-# e"),
            ("a|b<br>-|-", "a|b\n\\-|-"),
            ("`a` ``` [a](https://x.example/)", r"\`a\` \`\`\` \[a](https://x.example/)"),
            (r"end\", r"end\\"),
            (r"\é \*", r"\é \\*"),
            // As typed on Discord, which Armada takes for the face too.
            (r"&gt;:D ¯\_(ツ)_/¯", r">:D ¯\\_(ツ)_/¯"),
        ]);
    }

    #[test]
    fn a_title_is_what_it_says() {
        for (title, want) in [("a  title ", "**a title**"), ("**Big** news || more", r"**\*\*Big\*\* news \|\| more**"), ("- `a` _b_", r"**- \`a\` \_b\_**"), ("", "")] {
            assert_eq!(as_it_is(title, true), want);
        }
        assert_eq!(as_it_is("# a\n- b", false), r"\# a - b");
    }

    #[test]
    fn addresses_end_where_they_did() {
        check(&[
            ("<strong>see</strong> https://x.example/foo_bar_?a=*b*&amp;c=[1]", "**see** https://x.example/foo_bar_?a=*b*&c=[1]"),
            ("<em>at</em> x.co/_next/a_b, https://x.example/a.", "_at_ x.co/_next/a_b, https://x.example/a."),
            ("<b>https://x.example/a</b>", "**<https://x.example/a>**"),
            ("<a href=\"https://x.example/a_(b)\">a_b <b>[c]</b></a>", "[a_b (c)](<https://x.example/a_(b)>)"),
            ("<a href=\"https://x.example/a_b\"><code>a_b</code>\n*c*</a>", "[a_b *c*](https://x.example/a_b)"),
            ("<a href=\"https://x.example/\"><img src=\"mxc://a/b\"></a> <a href=\"mailto:a@x.example\">a</a>", "https://x.example/ a (a@x.example)"),
            ("<a href=\"https://good.example/\">https://evil.example</a>", "https://evil.example (https://good.example/)"),
            ("<a href=\"https://x.example/a%20b\">https://x.example/a b</a>", "https://x.example/a%20b"),
            ("<a href=\"https://x.example/a.\">https://x.example/a.</a>", "[https://x.example/a.](https://x.example/a.)"),
            ("<a href=\"https://x.example/a]\">b</a>", "[b](https://x.example/a%5D)"),
            ("<a href=\"https://good.example/\">ev&shy;il.com</a>", "ev\u{AD}il.com (https://good.example/)"),
            ("<a href=\"https://x.example/a&#xFEFF;b\">c</a>", "[c](https://x.example/a%EF%BB%BFb)"),
            ("<a href=\"javascript:alert(1)\">a</a>", "a (javascript:alert(1))"),
            ("wow!<a href=\"https://x.example/a\">b</a>", r"wow\![b](https://x.example/a)"),
        ]);
    }

    // Each is an address or an id of its own on Armada, and some are shown as a card, where
    // every style ends.
    #[test]
    fn what_armada_reads_as_a_whole_is_left_as_it_is() {
        let note = "nostr:note1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqsxthhhz";
        let mention = format!("nostr:{NPUB}");
        for (html, want) in [
            (format!("<b>Read {note} now</b> <i>a</i>"), format!("**Read** {note} **now** _a_")),
            (format!("<b>Ask {mention} now</b> <i>a</i>"), format!("**Ask {mention} now** _a_")),
            ("<b>pay lnbc1qqqqqq now</b> <span data-mx-spoiler><b>Snape</b> did it</span>".into(), "**pay** lnbc1qqqqqq **now** ||**Snape** did it||".into()),
            ("wss://x.example/a_b_c <i>nsite://a_b_c</i>".into(), "wss://x.example/a_b_c nsite://a_b_c".into()),
            ("magnet:?xt=a&amp;tr=https://x.example/_b_, <b>c</b>".into(), "magnet:?xt=a&tr=https://x.example/_b_, **c**".into()),
            ("cashuAeyJ0b2tlb__iOlt7InByb29mcyI6W3s".into(), "cashuAeyJ0b2tlb__iOlt7InByb29mcyI6W3s".into()),
        ] {
            assert_eq!(convert(&html).text, want, "{html}");
        }
    }

    #[test]
    fn a_spoiler_stays_one() {
        check(&[
            ("<span data-mx-spoiler>a <b>b</b></span> <span data-mx-spoiler=\"end\">c</span> <span>d</span>", "||a **b**|| (end) ||c|| d"),
            ("if (a || b) <span data-mx-spoiler>the end</span>", r"if (a \|| b) ||the end||"),
            ("<span data-mx-spoiler><p>a</p><p>b|</p></span>", "||a||\n\n||b|||"),
            // All of what can't be hidden in part.
            ("<a href=\"https://x.example/\"><span data-mx-spoiler>s</span> n</a>", "||[s n](https://x.example/)||"),
            ("<code>a <span data-mx-spoiler>b</span></code>", "||`a b`||"),
            ("<span data-mx-spoiler><pre>a\nb`c</pre></span>", "||`a`||\n||b`c||"),
            ("<pre>a\n<div data-mx-spoiler>b</div></pre>", "||`a`||\n||`b`||"),
            // An end tag ends nothing outside of the block it is in.
            ("<pre><span data-mx-spoiler><ol></span>a</ol></span> b</pre>c", "||`a`||\n||` b`||\n\nc"),
            ("<ul><li><pre><span data-mx-spoiler>a</li><li>b</li></ul>", "- ||`a`||\n- b"),
            ("<span data-mx-spoiler>https://x.example/a</span>", "||<https://x.example/a>||"),
            ("<table><th><span data-mx-spoiler>\u{FEFF}<br>a</span>", "| \\|\\|a\\|\\| |\n| --- |"),
            // What a link or a pill without a name shows.
            ("<span data-mx-spoiler><a href=\"https://x.example/a\"></a> <a href=\"https://matrix.to/#/@bob:hs\"></a></span> b", &format!("||<https://x.example/a> nostr:{NPUB}|| b")),
            ("<span data-mx-spoiler><a href=\"https://x.example/a\"><pre>b</pre></a></span>", "||`b`||\n\n||<https://x.example/a>||"),
            // Marks that Armada may read in a magnet link, or not.
            ("*a <span data-mx-spoiler>b magnet:?xt=c*</span> d", "\\*a ||b m\u{200B}agnet:?xt=c\\*|| d"),
            (&format!("<span data-mx-spoiler>a nostr:{NADDR}?invite=b</span> c"), &format!("||a nostr:{NADDR}?invite=b || c")),
            // A cell ends at an end tag of its own kind, or where another begins.
            ("<table><th>a<th><span data-mx-spoiler>b</td>c</th><td>d</table>", "| a | \\|\\|bc\\|\\| | d |\n| --- | --- | --- |"),
        ]);
    }

    /// HTML made at random, with each word in it and whether that is hidden.
    struct Random {
        state: u32,
        html: String,
        open: Vec<&'static str>,
        words: Vec<(String, bool)>,
    }

    impl Random {
        fn below(&mut self, max: usize) -> usize {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 17;
            self.state ^= self.state << 5;
            self.state as usize % max
        }

        fn write(&mut self, depth: usize, hidden: bool) {
            const TEXT: [&str; 20] = ["|", "||", "||", "*", "**", "_", "__", "~~", "`", "```", "[", "](https://x.example/a)", "\\", " ", " ", "\n", "<br>", "https://x.example/a", "#a", "- "];
            const ELEMENTS: [&str; 18] = [
                "span data-mx-spoiler", "span data-mx-spoiler", "span data-mx-spoiler", "b", "i", "u", "del", "code", "a href=\"https://x.example/a_b\"", "p", "h2", "blockquote", "ul><li",
                "ol><li", "table><tr><td", "table><tr><td", "pre", "div data-mx-spoiler",
            ];
            for _ in 0..=self.below(4) {
                if self.below(2) == 0 {
                    let text = TEXT[self.below(TEXT.len())];
                    self.html.push_str(text);
                }
                if depth == 0 || self.below(3) == 0 {
                    let word = format!("w{}q", self.words.len());
                    self.html.push_str(&word);
                    self.words.push((word, hidden));
                    continue;
                }
                // A block ends a paragraph, and what may not be in itself its like.
                let kinds = if self.open.contains(&"p") { 9 } else { ELEMENTS.len() };
                let element = ELEMENTS[self.below(kinds)];
                if self.open.contains(&element) && matches!(&element[..1], "a" | "h") {
                    continue;
                }
                self.html.push_str(&format!("<{element}>"));
                self.open.push(element);
                self.write(depth - 1, hidden || element.ends_with("spoiler"));
                self.open.pop();
                for name in element.split('>').rev() {
                    self.html.push_str(&format!("</{}>", name.trim_start_matches('<').split(' ').next().unwrap()));
                }
            }
        }
    }

    #[test]
    fn whatever_is_hidden_is_hidden_on_armada_and_nothing_is_lost() {
        for seed in 1..=1_500 {
            let mut random = Random { state: seed * 0x9E37, html: String::new(), open: Vec::new(), words: Vec::new() };
            random.write(4, false);
            let text = convert(&random.html).text;
            let mut read = Meant::new();
            reader::read(&text, false).iter().for_each(|block| say_block(block, &mut read));
            let all: Vec<char> = read.iter().map(|(c, _)| *c).collect();
            for (word, hidden) in random.words {
                let chars: Vec<char> = word.chars().collect();
                let at = all.windows(chars.len()).position(|there| *there == chars);
                let at = at.unwrap_or_else(|| panic!("{word} is lost\n{}\n{text}", random.html));
                let covered = read[at..at + chars.len()].iter().all(|(_, styles)| styles & SPOILER != 0);
                assert!(covered || !hidden, "{word} shows\n{}\n{text}", random.html);
            }
            let whole = hidden_whole(&random.html);
            assert!(matches!(&reader::hidden(&whole, false)[..], [all] if *all == (0..whole.len())), "{whole}");
        }
    }

    #[test]
    fn html_too_deep_is_read_as_its_plain_text() {
        for (deep, plain) in [("<div>", "plain"), ("<b>a", "plain"), ("<SPAN DATA-MX-SPOILER>a", "||plain ||"), ("<ul><li>a", "plain"), ("<blockquote>a", "plain"), ("<h1><div>a", "plain")] {
            let times = |elements: usize| convert(&format!("{}end", deep.repeat(elements / deep.matches('<').count()))).text;
            assert!(times(DEPTH_MAX).contains("end"), "{deep}");
            assert_eq!((times(DEPTH_MAX + 2), times(5_000)), (plain.into(), plain.into()), "{deep}");
        }
        let styles: String = (0..DEPTH_MAX - 1).map(|i| format!("<b a={i}>")).collect();
        assert_eq!(convert(&format!("<p>{styles}</p>{}", "<p>x</p>".repeat(1_000))).text.matches("**x**").count(), 1_000);
    }

    #[test]
    fn a_space_ends_each_address_that_would_go_on() {
        let addresses = r#"nsite://a|<b>nsite://b</b>, nsite://c. <a href="matrix:u/bob:hs">Bob</a>s"#;
        assert_eq!(convert(addresses).text, format!("nsite://a |nsite://b, nsite://c. nostr:{NPUB} s"));
    }
}
