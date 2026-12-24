//! A message as Armada reads it, block by block and style by style: a port of
//! `splitMarkdownBlocks` and `parseInlineRun` in its `markdown.ts`, and of how
//! `ChatContent` finds links and spoilers. It is Discord's markdown rather than
//! CommonMark: `2*3*4` is no emphasis, `>text` no quote, and two underscores underline.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Checksum};
use regex::Regex;

use crate::markdown::{SPACE, fences, inline_code, is_blank, is_space, named_links, within};

#[derive(Debug, PartialEq, Eq)]
pub enum Block<'a> {
    Text(Vec<Inline<'a>>),
    /// Its level, 1 to 3.
    Heading(usize, Vec<Inline<'a>>),
    /// Discord's `-# ` small print.
    Subtext(Vec<Inline<'a>>),
    Quote(Vec<Block<'a>>),
    List(List<'a>),
    /// Rows of cells, of which Armada shows no more than the first has, the header. The
    /// others have as many at least.
    Table(Vec<Vec<Vec<Inline<'a>>>>),
    Code { language: String, code: String },
    Rule,
}

#[derive(Debug, PartialEq, Eq)]
pub struct List<'a> {
    /// The first item's number, if they have one.
    pub start: Option<u32>,
    /// Each item, and the list under it.
    pub items: Vec<(Vec<Inline<'a>>, Option<List<'a>>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inline<'a> {
    /// Text, emoji and times: the message there.
    Text(&'a str),
    /// The message there, which no style is read in: a link, a mention, a hashtag.
    Token(&'a str),
    /// What an escape stands for.
    Escaped(&'a str),
    Break,
    /// A style, and where in the message it is, marks and all. A spoiler that goes on in
    /// other blocks is one in each, all of them where the whole of it is.
    Styled(Style, Range<usize>, Vec<Inline<'a>>),
    Code(String),
    /// A link's name and its address.
    Named(String, String),
    /// A link in `<…>`, which is shown without them.
    Bracketed(&'a str),
}

impl Inline<'_> {
    /// Whether it is only spaces or a line's end.
    pub fn is_blank(&self) -> bool {
        matches!(self, Inline::Break) || matches!(self, Inline::Text(text) if is_blank(text))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    Strong,
    Under,
    Strike,
    Spoiler,
    Emphasis,
}

/// Quotes deeper than this are text, which bounds the recursion.
pub const MAX_QUOTE_DEPTH: usize = 8;
pub const MAX_LIST_DEPTH: usize = 5;
pub const MAX_TABLE_COLUMNS: usize = 32;
/// Across all of a message's tables: a short row is filled up to the header's width.
pub const MAX_TABLE_CELLS: usize = 2_000;
/// Styles deeper than this are text, and `||||` is two already.
const MAX_STYLE_DEPTH: usize = 32;

/// The blocks of `src`. If it is `loose` ([`crate::drawn::is_loose`]), all that may be
/// hidden is.
pub fn read(src: &str, loose: bool) -> Vec<Block<'_>> {
    let lines: Vec<&str> = src.split('\n').collect();
    Reader::read(src, loose, |reader| reader.blocks(&lines, 0)).0
}

/// The blocks of `src`, if there is no telling them another way: a link that Armada may
/// take for text could have marks in it, and with them hide something else.
pub fn read_surely(src: &str) -> Option<Vec<Block<'_>>> {
    let lines: Vec<&str> = src.split('\n').collect();
    let (blocks, sure) = Reader::read(src, false, |reader| reader.blocks(&lines, 0));
    sure.then_some(blocks)
}

/// What `line`, which is in no block of its own, says, if that is as sure.
pub fn read_line_surely(line: &str) -> Option<Vec<Inline<'_>>> {
    let (mut blocks, sure) = Reader::read(line, false, |reader| vec![Block::Text(reader.inline(&[line]))]);
    let Some(Block::Text(said)) = blocks.pop().filter(|_| sure) else { return None };
    Some(said)
}

/// Has `see` look at all that `blocks` say, and at a style before what is in it.
fn each<'a>(blocks: &[Block<'a>], see: &mut impl FnMut(&Inline<'a>)) {
    fn in_line<'a>(said: &[Inline<'a>], see: &mut impl FnMut(&Inline<'a>)) {
        for said in said {
            see(said);
            if let Inline::Styled(_, _, inner) = said {
                in_line(inner, see);
            }
        }
    }
    fn in_list<'a>(list: &List<'a>, see: &mut impl FnMut(&Inline<'a>)) {
        for (said, under) in &list.items {
            in_line(said, see);
            under.iter().for_each(|list| in_list(list, see));
        }
    }
    for block in blocks {
        match block {
            Block::Text(said) | Block::Heading(_, said) | Block::Subtext(said) => in_line(said, see),
            Block::Quote(blocks) => each(blocks, see),
            Block::List(list) => in_list(list, see),
            Block::Table(rows) => rows.iter().flatten().for_each(|cell| in_line(cell, see)),
            Block::Code { .. } | Block::Rule => {}
        }
    }
}

/// What of `src` is hidden until its reader uncovers it, marks and all, in order: all that
/// may be, if it is `loose`.
pub fn hidden(src: &str, loose: bool) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    if src.matches('|').nth(3).is_some() {
        each(&read(src, loose), &mut |said| {
            if let Inline::Styled(Style::Spoiler, at, _) = said {
                out.push(at.clone());
            }
        });
    }
    apart(out)
}

/// Whether all that `text` says in `meant` is in one of the `hidden` ranges, which are in order.
pub fn hides(hidden: &[Range<usize>], text: &str, meant: &[Range<usize>]) -> bool {
    let unseen = |at: usize, c: char| is_space(c) || c == '\u{200B}' || within(hidden, at);
    meant.iter().all(|part| text[part.clone()].char_indices().all(|(at, c)| unseen(part.start + at, c)))
}

/// Where `src` shows one of `marks` as it was typed, in order, but for web addresses.
pub fn shown(src: &str, marks: &[char]) -> Vec<usize> {
    let mut out = Vec::new();
    if src.contains(marks) {
        each(&read(src, false), &mut |said| {
            let text = match said {
                Inline::Text(text) => text,
                Inline::Token(token) if !is_address(token) => token,
                _ => return,
            };
            let from = place(src, text).start;
            out.extend(text.match_indices(marks).map(|(at, _)| from + at));
        });
        out.sort_unstable();
    }
    out
}

/// The links of `src` that show their address: where each is, with the `<…>` or the
/// `![…](…)` around it, and that.
pub fn links(src: &str) -> Vec<(Range<usize>, &str)> {
    let mut out = Vec::new();
    if src.contains("://") {
        each(&read(src, false), &mut |said| {
            let (Inline::Token(url) | Inline::Bracketed(url)) = said else { return };
            let at = place(src, url);
            let image = src[..at.start].strip_suffix("](").filter(|_| src[at.end..].starts_with(')')).and_then(|before| before.rfind('['));
            out.push(match image.filter(|open| src[..*open].ends_with('!')) {
                Some(open) => (open - 1..at.end + 1, *url),
                None if matches!(said, Inline::Bracketed(_)) => (at.start - 1..at.end + 1, *url),
                None => (at, *url),
            });
        });
    }
    out
}

/// `ranges` in order, those that overlap as one.
pub(crate) fn apart(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_by_key(|at| at.start);
    ranges.dedup_by(|next, last| {
        let one = next.start < last.end;
        last.end = if one { last.end.max(next.end) } else { last.end };
        one
    });
    ranges
}

/// Where in `src` a `part` of it is.
pub fn place(src: &str, part: &str) -> Range<usize> {
    let at = part.as_ptr() as usize - src.as_ptr() as usize;
    at..at + part.len()
}

/// Parts of a message as one text: lines without what marks their block, or a cell.
struct Joined<'a> {
    src: &'a str,
    text: String,
    /// Each part, and where in the text it starts.
    parts: Vec<(usize, &'a str)>,
}

impl<'a> Joined<'a> {
    fn new(src: &'a str, parts: &[&'a str], between: &str) -> Self {
        let mut joined = Self { src, text: String::new(), parts: Vec::with_capacity(parts.len()) };
        for part in parts {
            if !joined.parts.is_empty() {
                joined.text.push_str(between);
            }
            joined.parts.push((joined.text.len(), part));
            joined.text.push_str(part);
        }
        joined
    }

    /// A table's cell, in which `\|` is a `|`.
    fn cell(src: &'a str, cell: &'a str) -> Self {
        let mut last = 0;
        let mut parts: Vec<&str> = cell.match_indices(r"\|").map(|(at, _)| &cell[std::mem::replace(&mut last, at + 1)..at]).collect();
        parts.push(&cell[last..]);
        Self::new(src, &parts, "")
    }

    /// The message where the text has `at`, which is all on one line.
    fn part(&self, at: Range<usize>) -> &'a str {
        let place = |i: usize, at: usize| place(self.src, self.parts[i].1).start + at - self.parts[i].0;
        let first = self.parts.partition_point(|(from, _)| *from <= at.start) - 1;
        let last = self.parts.partition_point(|(from, _)| *from < at.end).max(first + 1) - 1;
        &self.src[place(first, at.start)..place(last, at.end)]
    }

    fn lines(&self, at: Range<usize>) -> Vec<&'a str> {
        let mut from = at.start;
        let line = |line: &str| {
            let start = from;
            from += line.len() + 1;
            self.part(start..start + line.len())
        };
        self.text[at].split('\n').map(line).collect()
    }
}

/// A block, or lines of text. Those of two parts are one text if no block is between
/// them, as around a fence with nothing in it: it is text, but no block goes past it.
enum Part<'a> {
    Block(Block<'a>),
    Text(Vec<&'a str>),
}

/// Where a message hides what no single text of it does.
#[derive(Default)]
struct Hidden {
    /// In order, once it is known whole.
    at: Vec<Range<usize>>,
    /// Each `|` of the marks around those, which are no text.
    marks: HashSet<usize>,
}

struct Reader<'a> {
    src: &'a str,
    /// Table cells the message has left.
    cells: usize,
    /// Where the message hides what no single text of it does.
    hidden: Hidden,
    /// Whether its marks may pair one way or another.
    loose: bool,
    /// The cells of tables whose marks may.
    unsure: Vec<Range<usize>>,
    /// Whether the marks of a text may, which then is so for all of the message's.
    all_unsure: bool,
}

impl<'a> Reader<'a> {
    /// What `read` makes of `src`: twice, if the first time tells of more to hide. And
    /// whether that is sure.
    fn read(src: &'a str, loose: bool, read: impl Fn(&mut Self) -> Vec<Block<'a>>) -> (Vec<Block<'a>>, bool) {
        let new = |hidden| Self { src, cells: MAX_TABLE_CELLS, hidden, loose, unsure: Vec::new(), all_unsure: loose };
        let mut first = new(Hidden::default());
        let blocks = read(&mut first);
        let sure = !first.all_unsure && first.unsure.is_empty();
        let mut hidden = Hidden { at: first.unsure, ..Hidden::default() };
        if first.all_unsure {
            hidden.at.extend(src.find("||").zip(src.rfind("||")).filter(|(open, close)| open + 2 < *close).map(|(open, close)| open..close + 2));
        } else {
            let mut crossing = Crossing { src, hidden: Vec::new(), own: Vec::new(), texts: 0 };
            crossing.pair(&blocks);
            if crossing.hidden.is_empty() {
                crossing.own.clear();
            }
            for at in crossing.hidden.into_iter().chain(crossing.own) {
                hidden.marks.extend([at.start, at.start + 1, at.end - 2, at.end - 1]);
                hidden.at.push(at);
            }
        }
        if hidden.at.is_empty() {
            return (blocks, sure);
        }
        // One within another is hidden with it.
        hidden.at = apart(hidden.at);
        (read(&mut new(hidden)), sure)
    }

    /// Where what is at `at` in the message is hidden with more than its own text.
    fn hiding(&self, at: usize) -> Option<&Range<usize>> {
        let all = &self.hidden.at;
        all.get(all.partition_point(|hidden| hidden.end <= at)).filter(|hidden| hidden.start <= at)
    }

    fn blocks(&mut self, lines: &[&'a str], depth: usize) -> Vec<Block<'a>> {
        if depth == 0 && lines.iter().any(|line| line.starts_with(">>>")) {
            let all = Joined::new(self.src, lines, "\n");
            let fences: Vec<_> = fences(&all.text).into_iter().map(|(at, _)| at).collect();
            // `>>> ` quotes all that follows.
            let rest = all.parts.iter().position(|(at, line)| {
                line.strip_prefix(">>>").is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t'])) && !within(&fences, *at)
            });
            if let Some(at) = rest {
                let mut out = self.fenced(&lines[..at], depth);
                let mut quoted = lines[at..].to_vec();
                quoted[0] = quoted[0][3..].trim_start_matches([' ', '\t']);
                out.push(Block::Quote(self.blocks(&quoted, 1)));
                return out;
            }
        }
        self.fenced(lines, depth)
    }

    fn fenced(&mut self, lines: &[&'a str], depth: usize) -> Vec<Block<'a>> {
        let mut out = Vec::new();
        if lines.is_empty() {
            return out;
        }
        let all = Joined::new(self.src, lines, "\n");
        let mut parts = Vec::new();
        let mut last = 0;
        for (fence, body) in fences(&all.text) {
            self.quoted(&all.lines(last..fence.start), depth, &mut parts);
            last = fence.end;
            let (language, code) = (all.text[fence.start + 3..body.start].trim_end_matches('\n'), &all.text[body]);
            let hidden = self.hiding(place(self.src, all.part(fence.start..fence.start + 3)).start);
            parts.push(if is_blank(code) {
                Part::Text(all.lines(fence))
            } else if let Some(hidden) = hidden {
                // Code in a line can be hidden anywhere, a block of it not.
                let lines = code.lines().filter(|line| !is_blank(line)).map(|line| [Inline::Code(line.to_owned())]);
                Part::Block(Block::Text(vec![Inline::Styled(Style::Spoiler, hidden.clone(), lines.collect::<Vec<_>>().join(&Inline::Break))]))
            } else {
                Part::Block(Block::Code { language: language.to_owned(), code: code.strip_suffix('\n').unwrap_or(code).to_owned() })
            });
        }
        self.quoted(&all.lines(last..all.text.len()), depth, &mut parts);

        let mut text = Vec::new();
        for part in parts {
            match part {
                Part::Text(lines) => text.push(Joined::new(self.src, &lines, "\n")),
                Part::Block(block) => {
                    out.extend(self.said(std::mem::take(&mut text)));
                    out.push(block);
                }
            }
        }
        out.extend(self.said(text));
        out
    }

    /// The block that `parts` of a text are, if they say anything.
    fn said(&mut self, parts: Vec<Joined<'a>>) -> Option<Block<'a>> {
        let mut said = self.styled(parts, false);
        let last = said.iter().rposition(|said| !said.is_blank())?;
        said.truncate(last + 1);
        said.drain(..said.iter().position(|said| !said.is_blank())?);
        Some(Block::Text(said))
    }

    fn quoted(&mut self, lines: &[&'a str], depth: usize, out: &mut Vec<Part<'a>>) {
        /// Without the space it is none, as in `>:D`.
        fn quoted(line: &str) -> bool {
            line.starts_with('>') && line.trim_start_matches('>').chars().next().is_none_or(|c| matches!(c, ' ' | '\t'))
        }
        for lines in lines.chunk_by(|a, b| quoted(a) == quoted(b)) {
            if !quoted(lines[0]) {
                self.listed(lines, out);
                continue;
            }
            let inner: Vec<&str> = lines.iter().map(|line| line[1..].strip_prefix([' ', '\t']).unwrap_or(&line[1..])).collect();
            out.push(Part::Block(Block::Quote(if depth < MAX_QUOTE_DEPTH { self.blocks(&inner, depth + 1) } else { vec![Block::Text(self.inline(&inner))] })));
        }
    }

    /// Headings, small print, rules, lists, tables, and the text between them.
    fn listed(&mut self, lines: &[&'a str], out: &mut Vec<Part<'a>>) {
        let first = out.len();
        let mut text: Vec<&str> = Vec::new();
        let mut list: Option<List> = None;
        // How far in the open list is, and those it is nested in, outermost first.
        let mut indents: Vec<usize> = Vec::new();
        let mut at = 0;
        while let Some(line) = lines.get(at) {
            at += 1;
            if let Some(level) = underline(line) {
                let from = text.iter().rposition(|line| is_blank(line)).map_or(0, |blank| blank + 1);
                if from < text.len() {
                    let title: Vec<&str> = text.drain(from..).map(trimmed).collect();
                    out.extend([Part::Text(std::mem::take(&mut text)), Part::Block(Block::Heading(level, self.inline(&title)))]);
                    continue;
                }
            }
            let item = item(line).filter(|(indent, ..)| list.is_some() || *indent <= 3);
            let line_block = if rule(line) {
                Some(Block::Rule)
            } else if let Some((level, title)) = heading(line) {
                Some(Block::Heading(level, self.inline(&[title])))
            } else {
                line.strip_prefix("-#").and_then(after_space).map(|said| Block::Subtext(self.inline(&[said])))
            };
            if let Some(block) = line_block {
                out.push(Part::Text(std::mem::take(&mut text)));
                out.extend(list.take().map(Block::List).into_iter().chain([block]).map(Part::Block));
                indents.clear();
            } else if let Some((indent, number, said)) = item {
                out.push(Part::Text(std::mem::take(&mut text)));
                while indents.len() > 1 && indents.last().is_some_and(|open| indent < *open) {
                    indents.pop();
                }
                let nested = indents.len() < MAX_LIST_DEPTH && indents.last().is_some_and(|open| indent >= open + 2);
                if !nested && indents.len() == 1 && list.as_ref().is_some_and(|list| list.start.is_some() != number.is_some()) {
                    out.extend(list.take().map(Block::List).map(Part::Block));
                    indents.clear();
                }
                let mut open = list.get_or_insert_with(|| List { start: number, items: Vec::new() });
                for _ in 1..indents.len() + usize::from(nested) {
                    let Some(last) = open.items.len().checked_sub(1) else { break };
                    open = open.items[last].1.get_or_insert_with(|| List { start: number, items: Vec::new() });
                }
                open.items.push((self.inline(&[said]), None));
                if nested || indents.is_empty() {
                    indents.push(indent);
                }
            } else {
                out.extend(list.take().map(Block::List).map(Part::Block));
                indents.clear();
                match lines.get(at).and_then(|next| table_header(line, next)).filter(|header| header.len() <= self.cells) {
                    Some(header) => {
                        at += 1;
                        out.extend([Part::Text(std::mem::take(&mut text)), Part::Block(self.table(&header, &lines[at..], &mut at))]);
                    }
                    None => text.push(line),
                }
            }
        }
        out.push(Part::Text(text));
        out.extend(list.map(Block::List).map(Part::Block));
        if out[first..].iter().any(|part| matches!(part, Part::Block(_))) {
            // A line's end next to a block is part of neither.
            for part in &mut out[first..] {
                if let Part::Text(lines) = part {
                    lines.drain(..usize::from(lines.first() == Some(&"")));
                    lines.truncate(lines.len() - usize::from(lines.last() == Some(&"")));
                }
            }
        }
    }

    /// A table under `header`, its rows the first of `lines`; `at` goes past them.
    fn table(&mut self, header: &[&'a str], lines: &[&'a str], at: &mut usize) -> Block<'a> {
        let width = header.len();
        let mut rows = vec![header.iter().map(|cell| self.cell(cell)).collect()];
        self.cells -= width;
        // A `||` alone closes a spoiler around the table.
        for line in lines.iter().take_while(|line| !matches!(trimmed(line), "" | "||")) {
            let Some(cells) = table_row(line).filter(|_| self.cells >= width) else { break };
            rows.push((0..width.max(cells.len())).map(|i| cells.get(i).map_or_else(Vec::new, |cell| self.cell(cell))).collect());
            self.cells -= width;
            *at += 1;
        }
        Block::Table(rows)
    }

    /// The styles, code and links in `lines`.
    fn inline(&mut self, lines: &[&'a str]) -> Vec<Inline<'a>> {
        self.styled(vec![Joined::new(self.src, lines, "\n")], false)
    }

    fn cell(&mut self, cell: &'a str) -> Vec<Inline<'a>> {
        self.styled(vec![Joined::cell(self.src, cell)], true)
    }

    /// The styles in the `parts` of a text, or of a table's cell, and all that isn't text.
    fn styled(&mut self, parts: Vec<Joined<'a>>, in_table: bool) -> Vec<Inline<'a>> {
        let (cells, unsure) = Run::read(parts);
        if (unsure || self.loose) && cells.windows(2).any(|two| two[0].c == '|' && two[1].c == '|') {
            if in_table {
                self.unsure.push(cells[0].at.start..cells[cells.len() - 1].at.end);
            } else {
                self.all_unsure = true;
            }
        }
        styled(self.src, &self.covered(cells), 0)
    }

    /// `cells` with those that are hidden with more than this text as one.
    fn covered(&self, cells: Vec<Cell<'a>>) -> Vec<Cell<'a>> {
        if self.hidden.at.is_empty() {
            return cells;
        }
        let mut out: Vec<Cell> = Vec::with_capacity(cells.len());
        // Whether there is more than white space in that yet.
        let mut says = false;
        for cells in cells.chunk_by(|a, b| self.hiding(a.at.start) == self.hiding(b.at.start)) {
            let Some(hidden) = self.hiding(cells[0].at.start) else {
                says = says || cells.iter().any(|cell| !is_space(cell.c));
                out.extend_from_slice(cells);
                continue;
            };
            let mut said: Vec<_> = cells.iter().filter(|cell| !self.hidden.marks.contains(&cell.at.start)).cloned().collect();
            if !says {
                // No text starts with an empty line.
                said.drain(..said.iter().take_while(|cell| is_space(cell.c)).count());
            }
            if said.iter().all(|cell| is_space(cell.c)) {
                out.extend(said);
            } else {
                let said = Inline::Styled(Style::Spoiler, hidden.clone(), without_spoilers(styled(self.src, &said, 0)));
                out.push(Cell { c: ATOM, at: hidden.clone(), atom: Some(said) });
                says = true;
            }
        }
        out
    }
}

/// `said`, all of which is hidden, without what hides parts of it.
fn without_spoilers(said: Vec<Inline>) -> Vec<Inline> {
    let mut out = Vec::with_capacity(said.len());
    for said in said {
        match said {
            Inline::Styled(Style::Spoiler, _, inner) => out.extend(without_spoilers(inner)),
            Inline::Styled(style, at, inner) => out.push(Inline::Styled(style, at, without_spoilers(inner))),
            said => out.push(said),
        }
    }
    out
}

/// Finds where a message hides what no single text of it has both marks of.
struct Crossing<'a> {
    src: &'a str,
    hidden: Vec<Range<usize>>,
    /// The spoilers of one text. Its styles read otherwise without the marks of others,
    /// but those stay.
    own: Vec<Range<usize>>,
    /// How many texts there have been, which is what tells them apart.
    texts: usize,
}

/// What there is to pair in a message, or to hide.
enum Seen {
    /// A `||` its text doesn't pair: where it is, and in which text.
    Bars(usize, usize),
    /// A spoiler, and where it ends.
    Spoiler(usize),
    /// Anything else but white space.
    Said,
    /// Where one text ends and another begins.
    Edge,
}

impl Crossing<'_> {
    /// Pairs what the `blocks` of the message or of a quote leave, two by two, and returns
    /// what that leaves. As on Discord a `||` opens a spoiler only in the text of the message
    /// or quote itself, not in a list or a heading, and the next closes it wherever it is.
    /// Discord pairs them all in order, so one that is left alone may have been meant for a
    /// mark of a spoiler after it: all up to the last of those is hidden.
    fn pair(&mut self, blocks: &[Block]) -> Vec<Seen> {
        let own = self.text();
        let mut all = Vec::new();
        for block in blocks {
            let mut seen = Vec::new();
            match block {
                Block::Text(said) => {
                    self.see(said, own, &mut all);
                    continue;
                }
                Block::Heading(_, said) | Block::Subtext(said) => {
                    let text = self.text();
                    self.see(said, text, &mut seen);
                }
                Block::Quote(blocks) => seen = self.pair(blocks),
                Block::List(list) => self.see_list(list, &mut seen),
                // A cell's `||` is what escapes left of it, so it closes nothing.
                Block::Table(_) | Block::Code { .. } | Block::Rule => {}
            }
            // One without a mark is hidden whole, even if it is empty.
            if !seen.iter().any(|seen| matches!(seen, Seen::Bars(..))) {
                seen.push(Seen::Said);
            }
            all.push(Seen::Edge);
            all.append(&mut seen);
            all.push(Seen::Edge);
        }

        let bars = all.iter().rposition(|seen| matches!(seen, Seen::Bars(..))).unwrap_or(0);
        let apart = bars + all[bars..].iter().take_while(|seen| !matches!(seen, Seen::Edge)).count();
        let last = all[apart..].iter().rev().find_map(|seen| if let Seen::Spoiler(end) = seen { Some(*end) } else { None });

        let mut left = all.iter().filter(|seen| matches!(seen, Seen::Bars(..))).count();
        let mut out = Vec::with_capacity(all.len());
        let mut may_open = vec![own];
        // The mark that opened a spoiler, and whether there is anything in it.
        let mut open: Option<(usize, bool)> = None;
        for seen in all {
            match (seen, open) {
                (Seen::Bars(at, text), Some((from, hides))) => {
                    left -= 1;
                    open = None;
                    // Discord reads the rest of this line as the message's own text, in a list too.
                    may_open.push(text);
                    if hides {
                        self.hidden.push(from..at + 2);
                        out.push(Seen::Spoiler(at + 2));
                    } else {
                        out.extend([Seen::Said, Seen::Bars(at, text)]);
                    }
                }
                (Seen::Bars(at, text), None) => {
                    left -= 1;
                    if may_open.contains(&text) && (left > 0 || last.is_some()) {
                        open = Some((at, false));
                    } else {
                        out.push(Seen::Bars(at, text));
                    }
                }
                (Seen::Spoiler(end), Some((from, _))) if Some(end) == last => {
                    open = None;
                    self.hidden.push(from..end);
                    out.push(Seen::Spoiler(end));
                }
                (Seen::Edge, _) => out.push(Seen::Edge),
                (seen, _) => {
                    open = open.map(|(from, _)| (from, true));
                    out.push(seen);
                }
            }
        }
        out
    }

    /// A text that is none of those before it.
    fn text(&mut self) -> usize {
        self.texts += 1;
        self.texts
    }

    fn see(&mut self, said: &[Inline], in_text: usize, out: &mut Vec<Seen>) {
        for said in said {
            match said {
                Inline::Text(text) => {
                    let mut from = place(self.src, text).start;
                    for (i, text) in text.split("||").enumerate() {
                        if i > 0 {
                            out.push(Seen::Bars(from - 2, in_text));
                        }
                        if !is_blank(text) {
                            out.push(Seen::Said);
                        }
                        from += text.len() + 2;
                    }
                }
                Inline::Break => {}
                Inline::Styled(Style::Spoiler, at, _) => {
                    self.own.push(at.clone());
                    out.push(Seen::Spoiler(at.end));
                }
                // Its marks are text once a spoiler ends in it.
                Inline::Styled(_, _, inner) => {
                    out.push(Seen::Said);
                    self.see(inner, in_text, out);
                    out.push(Seen::Said);
                }
                _ => out.push(Seen::Said),
            }
        }
    }

    fn see_list(&mut self, list: &List, out: &mut Vec<Seen>) {
        for (said, under) in &list.items {
            let text = self.text();
            self.see(said, text, out);
            out.push(Seen::Edge);
            if let Some(under) = under {
                self.see_list(under, out);
            }
        }
    }
}

fn trimmed(text: &str) -> &str {
    text.trim_matches(is_space)
}

/// What follows the spaces that follow a mark, which there must be. It is one line, and
/// more than `\n` ends one.
fn after_space(text: &str) -> Option<&str> {
    let ends = |c| matches!(c, '\r' | '\u{2028}' | '\u{2029}');
    let said = text.trim_start_matches(is_space);
    if said.is_empty() {
        return (text.chars().nth(1).is_some() && !text.ends_with(ends)).then_some("");
    }
    (said.len() < text.len() && !said.contains(ends)).then(|| trimmed(said))
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let title = line.trim_start_matches('#');
    let level = line.len() - title.len();
    let title = after_space(title).filter(|_| (1..=3).contains(&level))?;
    // It may be closed as it was opened: `## Title ##`.
    let open = title.trim_end_matches('#');
    Some((level, if open.ends_with(is_space) { trimmed(open) } else { title }))
}

/// `line` without the up to three spaces a mark may stand after, if no more.
fn unindented(line: &str) -> Option<&str> {
    let text = line.trim_start_matches(' ');
    (line.len() - text.len() <= 3).then_some(text)
}

/// The level of the heading that `line` makes of the text above it.
fn underline(line: &str) -> Option<usize> {
    let marks = unindented(line)?.trim_end_matches([' ', '\t']);
    let all = |c| marks.len() >= 3 && marks.bytes().all(|b| b == c);
    if all(b'=') { Some(1) } else { all(b'-').then_some(2) }
}

/// Whether `line` is a thematic break: `---`, `* * *`.
fn rule(line: &str) -> bool {
    let Some(marks) = unindented(line).map(str::as_bytes) else { return false };
    let Some(mark @ (b'-' | b'*' | b'_')) = marks.first() else { return false };
    marks.iter().filter(|b| *b == mark).count() >= 3 && marks.iter().all(|b| b == mark || matches!(b, b' ' | b'\t'))
}

/// A list item: how far in it is, its number if it has one, and what it says.
fn item(line: &str) -> Option<(usize, Option<u32>, &str)> {
    let text = line.trim_start_matches([' ', '\t']);
    let indent = line[..line.len() - text.len()].bytes().map(|b| if b == b'\t' { 4 } else { 1 }).sum();
    if let Some(said) = text.strip_prefix(['-', '*', '+']) {
        return Some((indent, None, after_space(said)?));
    }
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let number = text[..digits].parse().ok().filter(|_| digits <= 9)?;
    Some((indent, Some(number), after_space(text[digits..].strip_prefix(['.', ')'])?)?))
}

/// The cells of the table header `line` is, `next` being the row that says so.
fn table_header<'a>(line: &'a str, next: &str) -> Option<Vec<&'a str>> {
    if !line.contains('|') || !next.bytes().all(|b| matches!(b, b' ' | b'\t' | b':' | b'|' | b'-')) {
        return None;
    }
    let dashes = |cell: &&str| {
        let cell = cell.strip_prefix(':').unwrap_or(cell);
        let cell = cell.strip_suffix(':').unwrap_or(cell);
        !cell.is_empty() && cell.bytes().all(|b| b == b'-')
    };
    let columns = table_row(next).filter(|cells| cells.iter().all(dashes))?.len();
    table_row(line).filter(|cells| cells.len() == columns && columns <= MAX_TABLE_COLUMNS)
}

/// The cells of a table row, split at the `|` that aren't escaped or in code.
fn table_row(line: &str) -> Option<Vec<&str>> {
    let bytes = line.as_bytes();
    let ticks = |at: usize| bytes[at..].iter().take_while(|b| **b == b'`').count();
    // Where the last run of each number of backticks is, which alone tells if one is closed.
    let mut last_run = HashMap::new();
    let mut at = 0;
    while at < bytes.len() {
        let run = ticks(at);
        if run > 0 {
            last_run.insert(run, at);
        }
        at += run.max(1);
    }

    let mut cells = Vec::new();
    let (mut from, mut at, mut code) = (0, 0, 0);
    while at < bytes.len() {
        match bytes[at] {
            b'\\' if bytes.get(at + 1) == Some(&b'|') => at += 2,
            b'`' => {
                let run = ticks(at);
                if code == run {
                    code = 0;
                } else if code == 0 && last_run[&run] > at {
                    code = run;
                }
                at += run;
            }
            b'|' if code == 0 => {
                cells.push(&line[from..at]);
                at += 1;
                from = at;
            }
            _ => at += 1,
        }
    }
    if cells.is_empty() {
        return None;
    }
    cells.push(&line[from..]);
    if trimmed(line).starts_with('|') {
        cells.remove(0);
    }
    if cells.len() > 1 && trimmed(line).ends_with('|') && cells.last().is_some_and(|cell| is_blank(cell)) {
        cells.pop();
    }
    Some(cells.into_iter().map(trimmed).collect())
}

/// What a backslash before it makes text.
pub const ESCAPED: &str = "\\`*_~|#>-+=.!()[]";

/// A character that is neither a letter nor a space, as which styles see all
/// they don't look into.
const ATOM: char = '\u{E000}';

/// A character of a run of text, or what stands there in its place.
#[derive(Clone)]
struct Cell<'a> {
    c: char,
    /// Where in the message it is.
    at: Range<usize>,
    atom: Option<Inline<'a>>,
}

/// Part of a text, whose code and links are being told from the rest.
struct Run<'a> {
    all: Joined<'a>,
    /// The styles open where it has been read to.
    open: Open,
    /// What has been read, of the parts before it too.
    cells: Vec<Cell<'a>>,
    /// Whether that has a link which may be text to Armada, with marks in or around
    /// it that a style would then begin or end at.
    unsure: bool,
}

impl<'a> Run<'a> {
    /// The `parts` of a text, and whether that is `unsure`. Styles go on from one part
    /// into the next, but neither code nor links do.
    fn read(parts: Vec<Joined<'a>>) -> (Vec<Cell<'a>>, bool) {
        let (mut cells, mut unsure) = (Vec::new(), false);
        for all in parts {
            let mut code = Vec::new();
            inline_code(&all.text, 0..all.text.len(), &mut code);
            let mut run = Self { all, open: Open::default(), cells, unsure };
            let mut last = 0;
            for code in code {
                run.links(last..code.start);
                let said = run.all.text[code.start + 1..code.end - 1].to_owned();
                run.atom(&code, Inline::Code(said));
                last = code.end;
            }
            run.links(last..run.all.text.len());
            (cells, unsure) = (run.cells, run.unsure);
        }
        (cells, unsure)
    }

    /// Puts `atom` where the text has `at`.
    fn atom(&mut self, at: &Range<usize>, atom: Inline<'a>) {
        self.cells.push(Cell { c: ATOM, at: place(self.all.src, self.all.part(at.clone())), atom: Some(atom) });
    }

    /// Reads part of the text, which has no code: first its links with a name.
    fn links(&mut self, part: Range<usize>) {
        let mut last = part.start;
        for link in named_links(&self.all.text, part.clone()) {
            self.tokens(last..link.at.start);
            last = link.at.end;
            let (name, url) = (&self.all.text[link.name.clone()], &self.all.text[link.url.clone()]);
            if link.image {
                self.tokens(link.url);
            } else if names_another_host(name, url) {
                // Shown as it was written, or it would say one place and go to another.
                self.text(link.at.start..link.name.start);
                self.tokens(link.name.clone());
                self.text(link.name.end..link.name.end + 2);
                let address = Inline::Token(self.all.part(link.url.clone()));
                self.atom(&link.url, address);
                self.text(link.at.end - 1..link.at.end);
            } else {
                let named = Inline::Named(name.to_owned(), url.to_owned());
                self.atom(&link.at, named);
            }
        }
        self.tokens(last..part.end);
    }

    /// Reads part of the text, which has neither code nor links with a name.
    fn tokens(&mut self, part: Range<usize>) {
        let mut last = part.start;
        while let Some(Token { kind, whole, mut at }) = find_token(&self.all.text[..part.end], last) {
            self.text(last..whole.start);
            at.end = at.start + kind.ended(&self.all.text[at.clone()], &self.open).len();
            let from = std::mem::replace(&mut last, if kind == Kind::Image { whole.end } else { at.end });
            let token = self.all.part(at.clone());
            if !kind.is_one(token) {
                // Its marks open nothing for a link after it.
                let open = self.open;
                self.text(at);
                self.open = open;
            } else if kind == Kind::Link && at.start > from && self.all.text[..at.start].ends_with('<') && self.all.text[at.end..part.end].starts_with('>') {
                self.cells.pop();
                self.atom(&at, Inline::Bracketed(token));
                last += 1;
            } else {
                let beside = |c: Option<char>| matches!(c, Some('*' | '_'));
                self.unsure |= kind == Kind::Uri
                    && (token.contains(['*', '_', '~']) || beside(self.cells.last().map(|cell| cell.c)) || beside(self.all.text[at.end..].chars().next()));
                self.atom(&at, Inline::Token(token));
            }
        }
        self.text(last..part.end);
    }

    /// Reads part of the text, which is only that.
    fn text(&mut self, part: Range<usize>) {
        const SHRUG: &str = "¯\\_(ツ)_/¯";
        self.open.track(&self.all.text[part.clone()]);
        let mut at = part.start;
        while let Some(c) = self.all.text[at..part.end].chars().next() {
            let rest = &self.all.text[at..part.end];
            let next = rest[c.len_utf8()..].chars().next();
            // A shrug is a face, not an escape and an underscore: neither as
            // Armada sends it nor as Discord has it typed.
            let shrug = [SHRUG, "¯\\\\_(ツ)_/¯"].into_iter().find(|face| rest.starts_with(face));
            let from = at;
            at += c.len_utf8();
            if let Some(face) = shrug {
                at = from + face.len();
                let there = self.all.part(from..at);
                self.atom(&(from..at), if face == SHRUG { Inline::Token(there) } else { Inline::Escaped(SHRUG) });
            } else if c == '\\' && next.is_some_and(|next| ESCAPED.contains(next)) {
                at += 1;
                let there = self.all.part(from + 1..at);
                self.atom(&(from..at), Inline::Escaped(there));
            } else if c == '\n' {
                let end = place(self.all.src, self.all.part(from..from));
                self.cells.push(Cell { c, at: end, atom: Some(Inline::Break) });
            } else {
                self.cells.push(Cell { c, at: place(self.all.src, self.all.part(from..at)), atom: None });
            }
        }
    }
}

/// What a token is found as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The address in an `![…](…)`.
    Image,
    /// A web address or a relay's, with a scheme or without as in `x.example/a`.
    Link,
    Id,
    Hashtag,
    /// What Armada looks at closer, and may take for text.
    Uri,
    Invoice,
}

/// A token, as far as it may go on: all of it, and what of that it is.
struct Token {
    kind: Kind,
    whole: Range<usize>,
    at: Range<usize>,
}

/// The first token that `text` has from `from` on.
fn find_token(text: &str, from: usize) -> Option<Token> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        let bech32 = "[02-9ac-hj-np-z]+";
        Regex::new(&[
            format!(r"(?i)!\[[^\[\]]*\]\((?P<image>https?://[^{SPACE})]+)\)"),
            format!("(?P<invoice>(?:lightning:)?ln(?:bcrt|bc|tbs|tb)[0-9]*[munp]?1{bech32})"),
            format!(r#"(?P<link>(?:(?:https?|wss?)://|(?:[a-z0-9_-]{{1,63}}\.){{1,10}}[a-z]{{2,24}}/)[^{SPACE}<>|"]+)"#),
            format!("(?P<id>(?:nostr:|@)?(?:npub1|note1|nprofile1|nevent1|naddr1){bech32})"),
            r"(?P<hashtag>#[\p{L}\p{N}_](?:[\p{L}\p{N}_-]*[\p{L}\p{N}_])?)".to_owned(),
            "(?P<cashu>(?:cashu:)?cashu[AB][a-z0-9_-]{20,}={0,2})".to_owned(),
            format!(r#"(?P<uri>(?:magnet:\?|nsite://)[^{SPACE}<>|]+|(?:bitcoin|lightning):[^{SPACE}<>|"]+)"#),
        ].join("|"))
        .expect("a valid pattern")
    });
    const KINDS: [(&str, Kind); 7] =
        [("image", Kind::Image), ("invoice", Kind::Invoice), ("link", Kind::Link), ("id", Kind::Id), ("hashtag", Kind::Hashtag), ("cashu", Kind::Uri), ("uri", Kind::Uri)];
    let found = TOKEN.captures_at(text, from)?;
    let (kind, at) = KINDS.iter().find_map(|(name, kind)| Some((*kind, found.name(name)?.range())))?;
    Some(Token { kind, whole: found.get(0)?.range(), at })
}

impl Kind {
    /// The token that `found`, which goes on to the next space, begins with. `open` are the
    /// styles open there.
    fn ended<'a>(self, found: &'a str, open: &Open) -> &'a str {
        match self {
            Kind::Link => address(found, open),
            Kind::Uri => found.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '"', '\'']),
            _ => found,
        }
    }

    /// Whether `token` is what it was found as: `package.json/x` is a path.
    fn is_one(self, token: &str) -> bool {
        match self {
            Kind::Link => scheme(token).is_some() || token.split('/').next().is_some_and(is_domain),
            Kind::Id => is_id(token.rsplit([':', '@']).next().unwrap_or(token)),
            _ => true,
        }
    }
}

/// Where `text`, which has no code, has what Armada reads as a whole and not as text: web
/// addresses, relays', what is paid or shared by a link of its own, and ids. Not a hashtag,
/// which is written as text is. Each is less the punctuation after it.
pub fn tokens(text: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut from = 0;
    // What begins code ends one.
    for part in text.split_inclusive('`') {
        let to = from + part.trim_end_matches('`').len();
        let mut last = from;
        while let Some(Token { kind, at, .. }) = find_token(&text[..to], last) {
            let token = kind.ended(&text[at.clone()], &Open::default());
            last = at.start + token.len();
            if kind != Kind::Hashtag && !token.ends_with("://") && kind.is_one(token) {
                out.push(at.start..last);
            }
        }
        from += part.len();
    }
    out
}

/// The scheme of `address`, which may be without one as in `x.example/a`.
pub fn scheme(address: &str) -> Option<&str> {
    address.split_once("://").map(|(scheme, _)| scheme).filter(|scheme| scheme.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Whether `token`, one that Armada reads no style in, is a web address.
pub fn is_address(token: &str) -> bool {
    match scheme(token) {
        Some(scheme) => scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"),
        None => token.split_once('/').is_some_and(|(host, _)| !host.contains(':')),
    }
}

/// Whether a link's name has the address of another site than it goes to.
pub fn names_another_host(name: &str, url: &str) -> bool {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(https?://)?((?:[\p{L}\p{N}-]+[.．。｡])+\p{L}{2,})").expect("a valid pattern"));
    // As it looks: a soft hyphen or a joiner would part it unseen.
    static UNSEEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\p{Default_Ignorable_Code_Point}").expect("a valid pattern"));
    let name = &UNSEEN.replace_all(name, "");
    let host = |url: &str| {
        let url = url::Url::parse(url).ok()?;
        let host = url.host_str()?;
        Some(host.strip_prefix("www.").unwrap_or(host).to_owned())
    };
    let Some(real) = host(url) else { return true };
    ADDRESS.captures_iter(name).any(|named| match host(&format!("http://{}", &named[2])) {
        // `package.json` is a file.
        Some(host) => host != real && (named.get(1).is_some() || is_domain(&host)),
        None => true,
    })
}

/// Whether `host` ends as a site's does, and is a name that one may have.
fn is_domain(host: &str) -> bool {
    let valid = host.len() <= 255 && !host.starts_with('-') && !host.split('.').any(|label| label.len() > 63 || label.ends_with(['-', '_']));
    valid && psl::suffix(host.to_lowercase().as_bytes()).is_some_and(|suffix| suffix.typ() == Some(psl::Type::Icann))
}

/// Whether `id`, an `npub1…` or one like it, names something to Armada, as its
/// `nip19.decode` has it.
fn is_id(id: &str) -> bool {
    /// Bech32, but as long as nostr has it.
    enum Id {}
    impl Checksum for Id {
        type MidstateRepr = <Bech32 as Checksum>::MidstateRepr;
        type CorrectionField = <Bech32 as Checksum>::CorrectionField;
        const ROOT_GENERATOR: Self::CorrectionField = Bech32::ROOT_GENERATOR;
        const ROOT_EXPONENTS: std::ops::RangeInclusive<usize> = Bech32::ROOT_EXPONENTS;
        const CODE_LENGTH: usize = 5_000;
        const CHECKSUM_LENGTH: usize = Bech32::CHECKSUM_LENGTH;
        const GENERATOR_SH: [Self::MidstateRepr; 5] = Bech32::GENERATOR_SH;
        const TARGET_RESIDUE: Self::MidstateRepr = Bech32::TARGET_RESIDUE;
    }
    let Some(id) = CheckedHrpstring::new::<Id>(id).ok().filter(|id| id.validate_segwit_padding().is_ok()) else { return false };
    let name = id.hrp().to_lowercase();
    if matches!(&*name, "npub" | "note") {
        return true;
    }
    // Each value after its kind and length; what counts is how long the first of a kind is.
    let mut lengths = [None; 4];
    let mut data = id.byte_iter();
    while let Some(kind) = data.next() {
        let Some(length) = data.next().map(usize::from).filter(|length| data.by_ref().take(*length).count() == *length) else { return false };
        if let Some(first) = lengths.get_mut(usize::from(kind)) {
            first.get_or_insert(length);
        }
    }
    match (&*name, lengths) {
        ("nprofile", [Some(32), ..]) | ("nevent", [Some(32), _, None | Some(32), None | Some(4)]) => true,
        (name, [Some(_), _, Some(32), Some(4)]) => name == "naddr",
        _ => false,
    }
}

/// The marks of the styles that may be open where a link is, the longer first.
const MARKS: [&str; 5] = ["**", "__", "~~", "*", "_"];

/// Which of [`MARKS`] are open, as far as a link needs to know to end before
/// the one that closes the style around it.
#[derive(Clone, Copy, Default)]
struct Open([bool; MARKS.len()]);

impl Open {
    /// Opens and closes the styles `text` does. A lone `*` or `_` does only at
    /// a word's edge.
    fn track(&mut self, text: &str) {
        let mut before = None;
        let mut at = 0;
        while let Some(c) = text[at..].chars().next() {
            let mark = MARKS.iter().position(|mark| text[at..].starts_with(mark)).filter(|i| {
                let after = text[at + 1..].chars().next();
                let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
                let space = |c: Option<char>| c.is_some_and(is_space);
                MARKS[*i].len() == 2 || !word(before) && !space(after) || !space(before) && !word(after)
            });
            if let Some(i) = mark {
                self.0[i] = !self.0[i];
            }
            at += mark.map_or(c.len_utf8(), |i| MARKS[i].len());
            before = Some(c);
        }
    }
}

/// The address a link is, which was found up to the next space: without the
/// punctuation after it and the marks that close an open style.
fn address<'a>(link: &'a str, open: &Open) -> &'a str {
    let mut left = *open;
    let mut url = unpunctuated(link);
    while let Some(i) = (0..MARKS.len()).find(|i| left.0[*i] && url.ends_with(MARKS[*i])) {
        left.0[i] = false;
        url = unpunctuated(&url[..url.len() - MARKS[i].len()]);
    }
    url
}

/// A link without the punctuation after it. A `)` that closes one in it is its own.
pub fn unpunctuated(url: &str) -> &str {
    let mut end = url.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']']).len();
    let count = |c| url[..end].bytes().filter(|b| *b == c).count();
    let mut unclosed = count(b'(').saturating_sub(count(b')'));
    while unclosed > 0 && url[end..].starts_with(')') {
        end += 1;
        unclosed -= 1;
    }
    if url[..end].chars().count() > 10 { &url[..end] } else { url }
}

/// A style found in a run: from its first mark to its last, and what is in it.
#[derive(Clone)]
struct Found {
    at: Range<usize>,
    inner: Range<usize>,
    /// Whether that is nothing but spaces, around which it is no style.
    blank: bool,
}

impl Found {
    fn new(cells: &[Cell], at: Range<usize>, inner: Range<usize>) -> Self {
        let blank = cells[inner.clone()].iter().all(|cell| is_space(cell.c));
        Self { at, inner, blank }
    }
}

/// The styles that may be found, in the order they are tried in, and their marks.
const STYLES: [(Style, char, usize); 6] = [
    (Style::Strong, '*', 2),
    (Style::Under, '_', 2),
    (Style::Strike, '~', 2),
    (Style::Spoiler, '|', 2),
    (Style::Emphasis, '*', 1),
    (Style::Emphasis, '_', 1),
];

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The first text from `from` on between two pairs of `mark`, the second not
/// one of three: `**bold *and more***` ends with the last two.
fn paired(cells: &[Cell], mark: char, from: usize) -> Option<Found> {
    let is = |at: usize| cells.get(at).is_some_and(|cell| cell.c == mark);
    let open = (from..cells.len()).find(|at| is(*at) && is(at + 1))?;
    let close = (open + 3..cells.len()).find(|at| is(*at) && is(at + 1) && !is(at + 2))?;
    Some(Found::new(cells, open..close + 2, open + 2..close))
}

/// The text between the single `mark` at `at` and the next, if both stand at a
/// word's edge. `from` is where the text being read starts.
fn single(cells: &[Cell], mark: char, at: usize, from: usize) -> Option<Found> {
    let c = |at: usize| cells.get(at).map(|cell| cell.c);
    let close = (at + 1..cells.len()).find(|at| matches!(cells[*at].c, c if c == mark || c == '\n')).filter(|close| c(*close) == Some(mark) && *close > at + 1)?;
    let edges = (at == from || !c(at - 1).is_some_and(is_word)) && !c(close + 1).is_some_and(|c| is_word(c) || c == mark);
    let spaced = mark == '*' && (is_space(cells[at + 1].c) || is_space(cells[close - 1].c));
    (edges && !spaced).then(|| Found::new(cells, at..close + 1, at + 1..close))
}

/// `cells` with the styles in them: always the first that is found, and then
/// from its end on.
fn styled<'a>(src: &'a str, cells: &[Cell<'a>], depth: usize) -> Vec<Inline<'a>> {
    let mut out = Vec::new();
    if depth == MAX_STYLE_DEPTH {
        plain(src, cells, &mut out);
        return out;
    }
    let find = |i: usize, from: usize| match STYLES[i] {
        (_, mark, 2) => paired(cells, mark, from),
        (_, mark, _) => (from..cells.len()).filter(|at| cells[*at].c == mark).find_map(|at| single(cells, mark, at, from)),
    };
    let mut found: [Option<Found>; STYLES.len()] = std::array::from_fn(|i| find(i, 0));
    let mut from = 0;
    loop {
        for (i, found) in found.iter_mut().enumerate() {
            if found.as_ref().is_some_and(|found| found.at.start < from) {
                *found = find(i, from);
            } else if let (_, mark, 1) = STYLES[i]
                && cells.get(from).is_some_and(|cell| cell.c == mark)
            {
                // What stood before it no longer counts.
                *found = single(cells, mark, from, from).or(found.take());
            }
        }
        let first = (0..STYLES.len()).filter_map(|i| Some((i, found[i].clone().filter(|found| !found.blank)?))).min_by_key(|(i, found)| (found.at.start, *i));
        let Some((i, Found { at, inner, .. })) = first else { break };
        plain(src, &cells[from..at.start], &mut out);
        out.push(Inline::Styled(STYLES[i].0, cells[at.start].at.start..cells[at.end - 1].at.end, styled(src, &cells[inner], depth + 1)));
        from = at.end;
    }
    plain(src, &cells[from..], &mut out);
    out
}

/// `cells` without styles, as text where they follow one another in the message.
fn plain<'a>(src: &'a str, cells: &[Cell<'a>], out: &mut Vec<Inline<'a>>) {
    for run in cells.chunk_by(|a, b| a.atom.is_none() && b.atom.is_none() && a.at.end == b.at.start) {
        out.push(run[0].atom.clone().unwrap_or_else(|| Inline::Text(&src[run[0].at.start..run[run.len() - 1].at.end])));
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// A line as `tools/vectors/markdown.ts` has it: text without its white space, and
    /// all else by name.
    fn line(said: &[Inline]) -> Vec<Value> {
        let mut out: Vec<Value> = Vec::new();
        for said in said {
            let text = match said {
                Inline::Token(token) if !token.starts_with('¯') => {
                    out.push(json!([if token.starts_with('#') { "hashtag" } else { "url" }, token]));
                    continue;
                }
                Inline::Bracketed(url) => {
                    out.push(json!(["url", url]));
                    continue;
                }
                Inline::Code(code) => {
                    out.push(json!(["code", code]));
                    continue;
                }
                Inline::Named(name, url) => {
                    out.push(json!(["link", name, url]));
                    continue;
                }
                Inline::Styled(style, _, inner) => {
                    let style = match style {
                        Style::Strong => "strong",
                        Style::Under => "u",
                        Style::Strike => "s",
                        Style::Spoiler => "spoiler",
                        Style::Emphasis => "em",
                    };
                    out.push(with(style, line(inner)));
                    continue;
                }
                Inline::Break => continue,
                Inline::Text(text) | Inline::Token(text) | Inline::Escaped(text) => text.replace(is_space, ""),
            };
            match out.last_mut() {
                Some(Value::String(before)) => before.push_str(&text),
                _ if text.is_empty() => {}
                _ => out.push(json!(text)),
            }
        }
        out
    }

    fn with(name: &str, mut rest: Vec<Value>) -> Value {
        rest.insert(0, json!(name));
        json!(rest)
    }

    fn list(list: &List) -> Value {
        let items = list.items.iter().map(|(said, under)| Value::Array(std::iter::once(json!(line(said))).chain(under.iter().map(self::list)).collect()));
        with("list", std::iter::once(json!(list.start)).chain(items).collect())
    }

    fn shape(block: &Block) -> Value {
        match block {
            Block::Text(said) => with("text", line(said)),
            Block::Heading(level, said) => with(&format!("h{level}"), line(said)),
            Block::Subtext(said) => with("subtext", line(said)),
            Block::Quote(blocks) => with("quote", blocks.iter().map(shape).collect()),
            Block::List(items) => list(items),
            Block::Table(rows) => with("table", rows.iter().map(|row| row.iter().take(rows[0].len()).map(|cell| line(cell)).collect()).collect()),
            Block::Code { language, code } => json!(["code", language, code]),
            Block::Rule => json!(["rule"]),
        }
    }

    #[test]
    fn a_message_reads_as_it_does_on_armada() {
        let cases: Vec<Value> = serde_json::from_str(include_str!("../tests/vectors/markdown.json")).unwrap();
        let wrong = cases.iter().filter_map(|case| {
            let text = case["text"].as_str().unwrap();
            let is = Value::Array(read(text, false).iter().map(shape).collect());
            (is != case["read"]).then(|| format!("{text:?}\n  reads: {is}\n  not:   {}", case["read"]))
        });
        let wrong: Vec<_> = wrong.collect();
        assert!(wrong.is_empty(), "{} of {}:\n{}", wrong.len(), cases.len(), wrong.join("\n"));
    }

    #[test]
    fn a_message_is_sure_unless_a_link_may_be_text_with_marks() {
        for (text, sure) in [
            ("||a|| magnet:?xt=b nsite://c", true),
            ("||a|| magnet:?xt=b_c", false),
            ("||a|| *bitcoin:b*", false),
            ("magnet:?xt=b_c | d", true), // it could only be styled otherwise
            ("| a |\n|-|\n| \\|\\|b\\|\\| magnet:?xt=c* |", false),
        ] {
            assert_eq!(read_surely(text).is_some(), sure, "{text:?}");
        }
        assert!(read_line_surely("- ||a|| b").is_some() && read_line_surely("||a|| magnet:?xt=b_c").is_none());
    }

    #[test]
    fn a_token_ends_where_armada_ends_it() {
        let npub = "npub1sg6plzptd64u62a878hep2kev88swjh3tw00gjsfl8f237lmu63q0uf63m";
        let id = [format!("nostr:{npub}"), format!("@{npub}")];
        for (text, found) in [
            ("see https://x.example/a_(b). example.com/c, package.json/d a.b", &["https://x.example/a_(b)", "example.com/c"][..]),
            ("wss://x.example/a?b=*c*! `https://x.example/a`b", &["wss://x.example/a?b=*c*", "https://x.example/a"]),
            ("![a](https://x.example/b)c <https://x.example/d>", &["https://x.example/b", "https://x.example/d"]),
            (&format!("{} {}, {npub}x nostr:npub1abc", id[0], id[1]), &[&*id[0], &*id[1]]),
            ("magnet:?xt=urn:btih:a&tr=https://x.example/_b_. (bitcoin:a)", &["magnet:?xt=urn:btih:a&tr=https://x.example/_b_", "bitcoin:a"]),
            ("#a_b lnbc1qqqqqq #https://`a", &["lnbc1qqqqqq"]),
        ] {
            assert_eq!(tokens(text).into_iter().map(|at| &text[at]).collect::<Vec<_>>(), found, "{text:?}");
        }
    }

    #[test]
    fn no_text_takes_long_to_look_for_tokens() {
        for unit in ["https://a`", "https://x.example/a` ", "x.example/a`", "@npub1`", "a.b.c.d.", "https://", "ln", "magnet:?`"] {
            let text = unit.repeat(60_000 / unit.len());
            let started = std::time::Instant::now();
            tokens(&text);
            assert!(started.elapsed().as_secs() < 5, "{unit:?} took {:?}", started.elapsed());
        }
    }

    #[test]
    fn a_mark_is_shown_unless_it_makes_a_style() {
        for (text, at) in [
            ("5*4*3 *a* \\* \\: b_c", &[1, 3, 13, 17][..]),
            ("**a** a* ~~b~~ `*` https://x.example/a_b", &[7]),
            ("*||a* b|| c", &[0, 4]),
            ("> 2*3*4\n- _a_ _", &[3, 5, 14]),
            ("*a\nb*", &[0, 4]),
            ("magnet:?a_b #c_d wss://a*b x.com/a_b", &[9, 14, 24]),
        ] {
            assert_eq!(shown(text, &['*', '_', '~', '\\']), at, "{text:?}");
        }
    }

    #[test]
    fn a_name_is_another_hosts_however_it_is_spelled() {
        let good = "https://good.example/";
        for name in ["good.example", "www.Good.example/a", "a file.txt", "go\u{200B}od.example"] {
            assert!(!names_another_host(name, good), "{name:?}");
        }
        for name in ["evil.com", "https://evil.example", "ev\u{AD}il.c\u{200D}om", "evil。com"] {
            assert!(names_another_host(name, good), "{name:?}");
        }
    }

    #[test]
    fn what_is_hidden_is_told_by_where_it_stands() {
        for (text, hides) in [
            ("a ||b|| c **||d||** e || f", &["||b||", "||d||"][..]),
            ("||a ||b|| c||", &["||a ||", "|| c||"]),
            ("- a ||b||\n  - ||c||\n> # ||d||", &["||b||", "||c||", "||d||"]),
            ("||a\n> b\n```\nc\n```\nd|| e", &["||a\n> b\n```\nc\n```\nd||"]),
            ("| a |\n| - |\n| \\|\\|b\\|\\| c |", &["|\\|b\\|\\|"]),
            ("| a |\n| - |\n| b | \\|\\|c\\|\\| |", &["|\\|c\\|\\|"]), // which Armada leaves out
            ("`||a||` \\||b|| c", &[]),
        ] {
            assert_eq!(hidden(text, false).into_iter().map(|at| &text[at]).collect::<Vec<_>>(), hides, "{text:?}");
        }
        for (text, hides) in [
            ("_a ||b_c d|| e ||f", &["||b_c d|| e ||"][..]),
            ("a ||b|| c `||d||`", &["||b|| c `||d||"]),
            ("| a |\n| - |\n| b \\|\\|c\\|\\| d |", &["b \\|\\|c\\|\\| d"]),
            ("a || `||b||`", &["|| `||b||"]),
            ("a `||b||`", &[]),
        ] {
            assert_eq!(hidden(text, true).into_iter().map(|at| &text[at]).collect::<Vec<_>>(), hides, "{text:?}, loose");
        }
    }
}
