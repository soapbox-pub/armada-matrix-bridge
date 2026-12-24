//! Which parts of a message render as code, and which as links with a name. Emoji
//! and times are read only outside them, since a reader is shown both as written.
//! A port of `withoutCode` and `splitMarkdownLinks` in Armada's `markdown.ts`.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

/// The byte ranges of `src` that render as code, fences and inline code, in order.
pub fn code_ranges(src: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut last = 0;
    for (fence, _) in fences(src).into_iter().filter(|(_, body)| !is_blank(&src[body.clone()])) {
        inline_code(src, last..fence.start, &mut out);
        last = fence.end;
        out.push(fence);
    }
    inline_code(src, last..src.len(), &mut out);
    out
}

/// The fences of `src`, and what is in each. One with nothing in it renders as text.
pub fn fences(src: &str) -> Vec<(Range<usize>, Range<usize>)> {
    let tildes = tilde_closes(src);
    let mut at = 0;
    let next = || {
        let found = next_fence(src, at, &tildes)?;
        at = found.0.end;
        Some(found)
    };
    std::iter::from_fn(next).collect()
}

/// Whether `at` is in one of `ranges`, which are in order.
pub fn within(ranges: &[Range<usize>], at: usize) -> bool {
    ranges.get(ranges.partition_point(|r| r.end <= at)).is_some_and(|r| r.start <= at)
}

/// `[name](address)`, or an image, `![alt](address)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedLink {
    /// All of it.
    pub at: Range<usize>,
    pub name: Range<usize>,
    /// Its address, without the `<…>` that may be around it.
    pub url: Range<usize>,
    pub image: bool,
}

/// The links with a name in `part` of `src`, which has no code, in order. An
/// opening bracket after an odd run of backslashes is escaped.
pub fn named_links(src: &str, part: Range<usize>) -> Vec<NamedLink> {
    static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"^\]\((?:<(https?://[^{SPACE}<>]+)>|(https?://(?:[^{SPACE}()]|\([^{SPACE}()]*\))+))\)")).expect("a valid pattern")
    });
    let b = &src.as_bytes()[..part.end];
    let mut out = Vec::new();
    // Where a name begun here would end, and the end and address of its link. Kept
    // from one bracket to the next, or a run of them would each read to the end.
    let (mut close, mut address) = (part.start, None);
    let mut bang = None;
    let mut at = part.start;
    while at < part.end {
        let here = at;
        at += 1;
        match b[here] {
            b'\\' => at += 1,
            b'!' => bang = Some(here),
            b'[' => {
                if close <= here {
                    close = b[here..].iter().position(|c| matches!(c, b']' | b'\n')).map_or(part.end, |i| here + i);
                    let found = ADDRESS.captures(&src[close..part.end]);
                    address = found.and_then(|found| Some((close + found.get(0)?.end(), found.get(1).or(found.get(2))?.range())));
                }
                let Some((end, url)) = address.clone().filter(|_| close > here + 1) else { continue };
                let image = here > part.start && bang == Some(here - 1);
                out.push(NamedLink { at: here - usize::from(image)..end, name: here + 1..close, url: close + url.start..close + url.end, image });
                at = end;
            }
            _ => {}
        }
    }
    out
}

/// The next fence at or after `from`, and its body: ` ```lang\n … ``` ` anywhere,
/// or `~~~` on lines of its own.
fn next_fence(src: &str, from: usize, tildes: &[usize]) -> Option<(Range<usize>, Range<usize>)> {
    let b = src.as_bytes();
    (from..b.len()).find_map(|at| {
        let rest = b.get(at..at + 3)?;
        if rest == b"```" {
            let close = at + 3 + src[at + 3..].find("```")?;
            Some((at..close + 3, at + 3 + language_line(&b[at + 3..]).unwrap_or(0)..close))
        } else if rest == b"~~~" && (at == 0 || b[at - 1] == b'\n') {
            let body = at + 3 + language_line(&b[at + 3..])?;
            // One closed by its very next line would be empty, so it goes on if it can.
            let next = tildes.get(tildes.partition_point(|c| *c <= body)).copied();
            let close = next.or_else(|| tildes.binary_search(&body).is_ok().then_some(body))?;
            Some((at..close + 3, body..close))
        } else {
            None
        }
    })
}

/// Where each line that is exactly `~~~` starts.
fn tilde_closes(src: &str) -> Vec<usize> {
    let mut at = 0;
    let mut out = Vec::new();
    for line in src.split('\n') {
        if line == "~~~" {
            out.push(at);
        }
        at += line.len() + 1;
    }
    out
}

/// The length of a fence's language and its newline, when that is what follows it.
fn language_line(b: &[u8]) -> Option<usize> {
    let len = b.iter().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'+' | b'-')).count();
    (b.get(len) == Some(&b'\n')).then_some(len + 1)
}

/// `` `inline code` `` within `part`, which has no fence; an opening backtick after
/// an odd run of backslashes is escaped.
pub fn inline_code(src: &str, part: Range<usize>, out: &mut Vec<Range<usize>>) {
    let b = &src.as_bytes()[..part.end];
    let mut at = part.start;
    while let Some(open) = b[at..].iter().position(|c| *c == b'`').map(|i| at + i) {
        let escapes = b[part.start..open].iter().rev().take_while(|c| **c == b'\\').count();
        let close = open + 1 + b[open + 1..].iter().take_while(|c| !matches!(c, b'`' | b'\n')).count();
        at = open + 1;
        if escapes % 2 == 0 && close > open + 1 && b.get(close) == Some(&b'`') {
            out.push(open..close + 1);
            at = close + 1;
        }
    }
}

/// White space as JavaScript has it, which is not quite Unicode's, for within the
/// `[…]` of a pattern.
pub const SPACE: &str = r"[\s--\x{85}]\x{FEFF}";

/// Whether `c` is white space to JavaScript.
pub fn is_space(c: char) -> bool {
    c == '\u{FEFF}' || c.is_whitespace() && c != '\u{85}'
}

/// Whether `text` is nothing but white space.
pub fn is_blank(text: &str) -> bool {
    text.chars().all(is_space)
}
