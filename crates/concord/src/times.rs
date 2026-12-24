//! Shared times: a moment travels as its UTC text, and a `time` tag over that
//! text says which moment it is, so a reader who knows the tag sees it in their
//! own zone and any other still reads a time. The format is Vector's; a port of
//! the time half of Armada's `textSpans/spans.ts`.

use std::collections::HashSet;
use std::ops::Range;

use crate::markdown::{code_ranges, within};

/// Discord's styles: t/T time, d/D date, f/F date and time, s/S short, R relative.
const STYLES: &str = "tTdDfFsSR";
/// Times read from one message, at most.
const TIMES_MAX: usize = 64;
/// Years 0000 to 9999, so the UTC text has one fixed shape.
const EARLIEST: i64 = -62_167_219_200;
const LATEST: i64 = 253_402_300_799;

/// A moment in a text, and how it is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Time {
    /// Its bytes in the text.
    pub at: Range<usize>,
    pub unix: i64,
    pub style: char,
}

impl Time {
    /// Discord's code for it, which Armada's composer takes too.
    pub fn code(&self) -> String {
        format!("<t:{}:{}>", self.unix, self.style)
    }
}

/// The UTC text a moment travels as: `YYYY-MM-DD HH:MM UTC`, with `:SS` off the minute.
pub fn utc_text(unix: i64) -> Option<String> {
    if !(EARLIEST..=LATEST).contains(&unix) {
        return None;
    }
    let (year, month, day) = civil(unix.div_euclid(86_400));
    let secs = unix.rem_euclid(86_400);
    let (hour, minute, second) = (secs / 3600, secs / 60 % 60, secs % 60);
    let second = if second == 0 { String::new() } else { format!(":{second:02}") };
    Some(format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}{second} UTC"))
}

/// The proleptic Gregorian date `days` after 1970-01-01, by eras of 400 years
/// counted from March, so the leap day ends a year.
fn civil(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let date = day - (153 * month + 2) / 5 + 1;
    let (month, turned) = if month < 10 { (month + 3, 0) } else { (month - 9, 1) };
    (era * 400 + year + turned, month, date)
}

/// Every `<t:UNIX>` and `<t:UNIX:STYLE>` in `src` that names a moment, outside code.
pub fn time_codes(src: &str) -> Vec<Time> {
    const OPEN: &str = "<t:";
    if !src.contains(OPEN) {
        return vec![];
    }
    let code = code_ranges(src);
    src.match_indices(OPEN)
        .filter(|(start, _)| !within(&code, *start))
        .filter_map(|(start, _)| {
            let rest = &src[start + OPEN.len()..];
            let sign = usize::from(rest.starts_with('-'));
            let digits = rest[sign..].bytes().take_while(u8::is_ascii_digit).count();
            let number = &rest[..sign + digits];
            let mut after = rest[number.len()..].chars();
            let (style, len) = match after.next()? {
                '>' => ('f', 1),
                ':' => (after.next().filter(|s| STYLES.contains(*s) && after.next() == Some('>'))?, 3),
                _ => return None,
            };
            let unix = number.parse().ok().filter(|u| (1..=12).contains(&digits) && utc_text(*u).is_some())?;
            Some(Time { at: start..start + OPEN.len() + number.len() + len, unix, style })
        })
        .take(TIMES_MAX)
        .collect()
}

/// `src` with each time code as its UTC text, and the `time` tags that say so.
pub fn take_times(src: &str) -> (String, Vec<Vec<String>>) {
    let mut text = String::with_capacity(src.len());
    let mut tags = Vec::new();
    // `time` tags count code points of the finished text.
    let (mut points, mut last) = (0, 0);
    for time in time_codes(src) {
        let shown = utc_text(time.unix).unwrap_or_default();
        let before = &src[last..time.at.start];
        text.push_str(before);
        points += before.chars().count();
        tags.push(vec!["time".to_owned(), points.to_string(), (points + shown.len()).to_string(), time.unix.to_string(), time.style.to_string()]);
        points += shown.len();
        text.push_str(&shown);
        last = time.at.end;
    }
    text.push_str(&src[last..]);
    (text, tags)
}

/// The times a rumor's tags mark in its content, in order. A tag that is
/// malformed, or lies over any other text than its own moment's, is ignored.
pub fn read_times(tags: &[Vec<String>], content: &str) -> Vec<Time> {
    let mut times = tags.iter().filter_map(|t| <&[String; 5]>::try_from(t.as_slice()).ok()).filter(|t| t[0] == "time").peekable();
    if times.peek().is_none() {
        return vec![];
    }
    let starts: Vec<usize> = content.char_indices().map(|(i, _)| i).chain([content.len()]).collect();
    let mut seen = HashSet::new();
    let mut out: Vec<Time> = times
        .filter_map(|[_, from, to, unix, style]| {
            let digits = |s: &str, max: usize| (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
            let point = |s: &String| s.parse::<usize>().ok().filter(|_| digits(s, 10));
            let (from, to) = (point(from)?, point(to)?);
            let style = style.parse().ok().filter(|s| STYLES.contains(*s))?;
            let unix = unix.parse().ok().filter(|_| digits(unix.strip_prefix('-').unwrap_or(unix), 19))?;
            let at = *starts.get(from)?..*starts.get(to)?;
            (content.get(at.clone())? == utc_text(unix)?).then_some(Time { at, unix, style })
        })
        .filter(|t| seen.insert(t.at.start))
        .take(TIMES_MAX)
        .collect();
    out.sort_by_key(|t| t.at.start);
    out
}
