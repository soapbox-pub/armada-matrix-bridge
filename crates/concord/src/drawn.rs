//! What a message shows over its text: custom emoji, shared times and colours, wherever
//! Armada draws them, which is in plain text alone.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::emoji::shortcodes;
use crate::markdown::{SPACE, code_ranges, named_links};
use crate::reader::apart;
use crate::times::{Time, read_times, time_codes};

/// What stands in place of a stretch of text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Drawn<'a> {
    /// A `:shortcode:`, drawn if the rumor has an emoji of that name.
    Emoji(&'a str),
    /// A moment its `tags` mark, or a `<t:…>` code its sender's client left in.
    Time(Time),
}

/// Where `content` has a link, as Armada finds one outside code: with a name, with
/// a scheme, or a bare `domain.tld/path`. Punctuation after it is still in the
/// range, but nothing after the `)` that ends one with a name.
pub fn links(content: &str) -> Vec<Range<usize>> {
    static LINK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r#"(?i)(?:(?:https?|wss?)://|(?:[a-z0-9_-]{{1,63}}\.){{1,10}}[a-z]{{2,24}}/)[^{SPACE}<>|"]+"#)).expect("a valid pattern")
    });
    let mut out = Vec::new();
    let mut last = 0;
    let mut bare = |part: Range<usize>, named: Option<Range<usize>>| {
        out.extend(LINK.find_iter(&content[part.clone()]).map(|m| part.start + m.start()..part.start + m.end()));
        out.extend(named);
    };
    for code in code_ranges(content).into_iter().chain(std::iter::once(content.len()..content.len())) {
        for link in named_links(content, last..code.start) {
            let from = std::mem::replace(&mut last, link.at.end);
            bare(from..link.at.start, Some(link.at));
        }
        bare(last..code.start, None);
        last = code.end;
    }
    out
}

/// The shared times in `content` and every `:shortcode:` in the text around
/// them, in order. Code, links and mentions stay as written.
pub fn drawn<'a>(content: &'a str, tags: &[Vec<String>]) -> Vec<(Range<usize>, Drawn<'a>)> {
    static MENTION: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?i)nostr:[a-z0-9]+").expect("a valid pattern"));
    // Everything that isn't plain text. Of two that overlap the first stands: a
    // time in a link or in code is part of it.
    let mut pieces: Vec<(Range<usize>, Option<Time>)> = code_ranges(content).into_iter().chain(links(content)).map(|at| (at, None)).collect();
    pieces.extend(MENTION.find_iter(content).map(|m| (m.range(), None)));
    pieces.extend(read_times(tags, content).into_iter().chain(time_codes(content)).map(|time| (time.at.clone(), Some(time))));
    pieces.sort_by_key(|(at, _)| at.start);
    pieces.push((content.len()..content.len(), None));

    let mut out = Vec::new();
    let mut last = 0;
    for (at, time) in pieces {
        if at.start < last {
            continue;
        }
        out.extend(shortcodes(&content[last..at.start]).into_iter().map(|(r, code)| (last + r.start..last + r.end, Drawn::Emoji(code))));
        last = at.end;
        out.extend(time.map(|time| (at, Drawn::Time(time))));
    }
    out
}

/// Whether `content` may hide something else than it seems to, for its colours and times.
/// Armada puts a mark at both ends of each, a colour's maybe further in than its tag says.
/// Beside one a word ends, and with it may emphasis; a style that has one in it isn't blank;
/// and with one in them two lines may no longer begin a table, or the second underline the
/// first.
pub fn is_loose(content: &str, tags: &[Vec<String>]) -> bool {
    static BLANK: LazyLock<Regex> = LazyLock::new(|| {
        let said = format!("[{SPACE}0-9>#*+.)-]+");
        Regex::new(&format!(r"\|\|{said}\|\||~~{said}~~")).expect("a valid pattern")
    });
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("[^{SPACE}]*[*_][^{SPACE}]*")).expect("a valid pattern"));
    static LINES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^.*\n[ \t>:|=-]*[|=][ \t:|=-]*$").expect("a valid pattern"));

    let places: Vec<usize> = content.char_indices().map(|(at, _)| at).chain([content.len()]).collect();
    let place = |at: &str| places.get(at.parse::<usize>().ok()?).copied();
    let spans: Vec<_> = tags
        .iter()
        .filter_map(|tag| match tag.as_slice() {
            [name, from, to, ..] if name == "color" || name == "time" => Some((place(from)?, place(to)?)),
            _ => None,
        })
        .collect();
    if spans.is_empty() {
        return false;
    }
    let mut loose: Vec<_> = WORD.find_iter(content).chain(LINES.find_iter(content)).map(|found| found.range()).collect();
    let mut from = 0;
    while let Some(blank) = BLANK.find_at(content, from) {
        // Its last mark may be another's first.
        from = blank.end() - 2;
        loose.push(blank.start() + 1..blank.end() - 1);
    }
    let loose = apart(loose);
    spans.into_iter().any(|(from, to)| loose.get(loose.partition_point(|at| at.end <= from)).is_some_and(|at| at.start < to))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `content` with each emoji in brackets and each time as its code.
    fn shown(content: &str, tags: &[Vec<String>]) -> String {
        let mut out = String::new();
        let mut last = 0;
        for (at, what) in drawn(content, tags) {
            out.push_str(&content[last..at.start]);
            match what {
                Drawn::Emoji(code) => out.push_str(&format!("[{code}]")),
                Drawn::Time(time) => out.push_str(&time.code()),
            }
            last = at.end;
        }
        out + &content[last..]
    }

    fn time(from: usize, unix: i64, len: usize) -> Vec<String> {
        ["time".into(), from.to_string(), (from + len).to_string(), unix.to_string(), "R".into()].to_vec()
    }

    #[test]
    fn emoji_and_times_are_drawn_in_plain_text_alone() {
        let utc = "2021-04-20 21:20:30 UTC";
        let draw = |text: &str, from: usize| shown(text, &[time(from, 1_618_953_630, 23)]);
        assert_eq!(draw(&format!("é {utc}:20:"), 2), "é <t:1618953630:R>[20]", "a time's own `:20:` is no emoji");
        assert_eq!(draw(&format!("`{utc} :20:` :20:"), 1), format!("`{utc} :20:` [20]"));
        assert_eq!(shown(":a: <t:20>:b:", &[]), "[a] <t:20:f>[b]", "a code left as typed is a time too");
        for as_written in ["https://x.example/:20:/a", "x.example/:20:", "`<t:20:R>`", "```\n:20:\n```", "HTTPS://x.example/2021-04-20"] {
            assert_eq!(shown(&format!("{as_written} :20:"), &[]), format!("{as_written} [20]"));
        }
        assert_eq!(shown("nostr:npub1qqq:20:", &[]), "nostr:npub1qqq[20]");
        // A link takes the date of a time written onto its end.
        let linked = format!("https://x.example/{utc}");
        assert_eq!(shown(&linked, &[time(18, 1_618_953_630, 23)]), "https://x.example/2021-04-20 21[20]30 UTC");
    }

    #[test]
    fn a_link_ends_where_code_begins() {
        let found = |text: &str| links(text).into_iter().map(|at| text[at].to_owned()).collect::<Vec<_>>();
        assert_eq!(found("https://x.example/a_b, `https://x.example/code` (wss://y.example) or z.example/c"), ["https://x.example/a_b,", "wss://y.example)", "z.example/c"]);
        assert_eq!(found("https://x.example/`:a:` ||https://x.example/b||"), ["https://x.example/", "https://x.example/b"]);
        assert_eq!(shown("https://x.example/`:a:`:b:", &[]), "https://x.example/`:a:`[b]");
        assert_eq!(shown("[:a:](https://x.example/b):a:!![:a:](<https://x.example/(b>),:a:", &[]), "[:a:](https://x.example/b)[a]!![:a:](<https://x.example/(b>),[a]");
        assert_eq!(found(r"\[a](https://x.example/b)c d"), ["https://x.example/b)c"], "escaped, it has no name");
    }

    #[test]
    fn a_mark_in_or_beside_a_colour_is_loose() {
        let span = |name: &str, from: usize, to: usize| vec![[name.to_owned(), from.to_string(), to.to_string(), "rainbow".to_owned()].to_vec()];
        // Counted in characters, as the tags do.
        for (from, to, loose) in [(0, 3, false), (0, 4, true), (4, 5, true), (5, 6, false), (0, 9, true), (8, 9, true), (9, 11, false), (0, 12, false)] {
            assert_eq!(is_loose("éa _b c*d e", &span("color", from, to)), loose, "{from} to {to}");
        }
        for (text, from, to, loose) in [
            ("a|| || ||b", 0, 3, true),
            ("a|| || ||b", 6, 10, true),
            ("a|| ||b", 0, 1, false),
            ("a||b||c", 0, 7, false),
            ("a ||\n> || b", 0, 4, true),
            ("a ~~ ~~", 0, 5, true),
            ("a | b\n---|---\nc", 6, 13, true),
            ("a|b||\n> ---|---\nc", 3, 5, true),
            ("a|b||\nc|---", 3, 5, false),
            ("a\n===", 0, 5, true),
        ] {
            assert_eq!(is_loose(text, &span("color", from, to)), loose, "{text:?} from {from} to {to}");
        }
        assert!(is_loose("é_2021-04-20 21:20:30 UTC", &[time(2, 1_618_953_630, 23)]));
        assert!(!is_loose("é_a", &span("emoji", 0, 3)) && !is_loose("é_a", &[]) && !is_loose("éa", &span("color", 0, 2)));
    }

    #[test]
    fn a_time_tag_over_other_text_says_nothing() {
        let utc = "2021-04-20 21:20 UTC";
        assert_eq!(shown(utc, &[time(0, 1_618_953_600, 20)]), "<t:1618953600:R>");
        for tags in [vec![], vec![time(1, 1_618_953_600, 20)], vec![time(0, 1_618_953_660, 20)]] {
            assert_eq!(shown(utc, &tags), utc);
        }
    }
}
