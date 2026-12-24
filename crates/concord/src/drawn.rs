//! What a message shows over its text: custom emoji and shared times, wherever
//! Armada draws them, which is in plain text alone.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::emoji::shortcodes;
use crate::markdown::code_ranges;
use crate::times::{Time, read_times, time_codes};

/// What stands in place of a stretch of text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Drawn<'a> {
    /// A `:shortcode:`, drawn if the rumor has an emoji of that name.
    Emoji(&'a str),
    /// A moment its `tags` mark, or a `<t:…>` code its sender's client left in.
    Time(Time),
}

/// Where `content` has a link, as Armada finds one outside code: with a scheme,
/// or a bare `domain.tld/path`. Punctuation after it is still in the range.
pub fn links(content: &str) -> Vec<Range<usize>> {
    static LINK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)(?:(?:https?|wss?)://|(?:[a-z0-9_-]{1,63}\.){1,10}[a-z]{2,24}/)[^\s<>|"]+"#).expect("a valid pattern"));
    let mut out = Vec::new();
    let mut last = 0;
    for code in code_ranges(content).into_iter().chain(std::iter::once(content.len()..content.len())) {
        out.extend(LINK.find_iter(&content[last..code.start]).map(|m| last + m.start()..last + m.end()));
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
