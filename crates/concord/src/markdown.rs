//! Which parts of a message render as code. Emoji and times are read only
//! outside it, since a reader is shown code as written. A port of `withoutCode`
//! in Armada's `markdown.ts`.

use std::ops::Range;

/// The byte ranges of `src` that render as code, fences and inline code, in order.
pub fn code_ranges(src: &str) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let tildes = tilde_closes(src);
    let (mut last, mut at) = (0, 0);
    while let Some((fence, body)) = next_fence(src, at, &tildes) {
        at = fence.end;
        // An empty fence renders as text.
        if src[body].chars().all(is_js_space) {
            continue;
        }
        inline_code(src, last..fence.start, &mut out);
        last = fence.end;
        out.push(fence);
    }
    inline_code(src, last..src.len(), &mut out);
    out
}

/// Whether `at` is in one of `ranges`, which are in order.
pub fn within(ranges: &[Range<usize>], at: usize) -> bool {
    ranges.get(ranges.partition_point(|r| r.end <= at)).is_some_and(|r| r.start <= at)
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
            // Closed by its very next line it would be an empty fence, which is text.
            let close = *tildes.get(tildes.partition_point(|c| *c <= body))?;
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

/// `` `inline code` `` within `part`; an opening backtick after an odd run of
/// backslashes is escaped.
fn inline_code(src: &str, part: Range<usize>, out: &mut Vec<Range<usize>>) {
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

/// Whitespace as JavaScript's `trim` has it.
fn is_js_space(c: char) -> bool {
    c == '\u{FEFF}' || (c.is_whitespace() && c != '\u{85}')
}
