//! What a message's text and tags draw, against Armada's own reading of the
//! same ones (`tools/vectors/text.ts`).

use concord::emoji::{EMOJI_PER_MESSAGE_MAX, attachment_imetas, read_rumor_emoji, with_edited_emoji};
use concord::markdown::{code_ranges, within};
use concord::times::{read_times, take_times, utc_text};
use serde_json::{Value, json};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/text.json")).unwrap()
}

fn cases<'a>(v: &'a Value, name: &str) -> &'a Vec<Value> {
    v[name].as_array().unwrap()
}

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap()
}

/// Tags as a case names them: by their place in the pool, or by themselves.
fn tags(v: &Value, list: &Value) -> Vec<Vec<String>> {
    list.as_array().unwrap().iter().map(|t| serde_json::from_value(t.as_u64().map_or(t, |i| &v["pool"][i as usize]).clone()).unwrap()).collect()
}

#[test]
fn code_is_where_armada_sees_it() {
    for case in cases(&vectors(), "code") {
        let src = text(case, "text");
        let code = code_ranges(src);
        // Armada blanks code out, a space for each UTF-16 unit.
        let blanked: String = src.char_indices().map(|(at, c)| if c != '\n' && within(&code, at) { " ".repeat(c.len_utf16()) } else { c.to_string() }).collect();
        assert_eq!(blanked, text(case, "without"), "{src:?}");
    }
}

#[test]
fn times_are_sent_and_read_as_armada_does() {
    let v = vectors();
    for case in cases(&v, "utc") {
        assert_eq!(json!(utc_text(case[0].as_i64().unwrap())), case[1], "{}", case[0]);
    }
    for case in cases(&v, "sent") {
        let (plain, marks) = take_times(text(case, "text"));
        assert_eq!(plain, text(case, "plain"), "{:?}", case["text"]);
        assert_eq!(json!(marks), case["tags"], "{:?}", case["text"]);
        // Reading them back finds each moment over its own text.
        assert_eq!(read_times(&marks, &plain).iter().map(|t| plain[t.at.clone()].to_owned()).collect::<Vec<_>>(), marks.iter().map(|m| utc_text(m[3].parse().unwrap()).unwrap()).collect::<Vec<_>>());
    }
    for case in cases(&v, "received") {
        let content = text(case, "content");
        let points = |bytes: usize| content[..bytes].chars().count();
        let mut read: Vec<Value> = read_times(&serde_json::from_value::<Vec<Vec<String>>>(case["tags"].clone()).unwrap(), content)
            .iter()
            .map(|t| json!([points(t.at.start), points(t.at.end), t.unix, t.style.to_string()]))
            .collect();
        let mut want = case["read"].as_array().unwrap().clone();
        let by_place = |t: &Value| t[0].as_u64();
        read.sort_by_key(by_place);
        want.sort_by_key(by_place);
        assert_eq!(read, want, "{case}");
    }
}

#[test]
fn emoji_read_as_armada_does() {
    let v = vectors();
    for case in cases(&v, "rumors") {
        let rumor = tags(&v, &case["tags"]);
        let emoji = read_rumor_emoji(&rumor);
        assert_eq!(emoji.sealed.iter().flat_map(|e| e.to_tags()).collect::<Vec<_>>(), tags(&v, &case["sealed"]), "{rumor:?}");
        assert_eq!(emoji.plain.iter().map(|(code, url)| vec!["emoji".to_owned(), code.clone(), url.clone()]).collect::<Vec<_>>(), tags(&v, &case["plain"]), "{rumor:?}");
        assert_eq!(json!(emoji.rejected), case["rejected"], "{rumor:?}");
        // Only what reads as an encrypted emoji stops being an attachment.
        let drawn = |t: &[String]| emoji.sealed.iter().any(|e| t.contains(&format!("url {}", e.url)));
        assert_eq!(attachment_imetas(&rumor).len(), rumor.iter().filter(|t| t[0] == "imeta" && !drawn(t)).count(), "{rumor:?}");
    }
    for case in cases(&v, "edits") {
        let (original, edit) = (tags(&v, &case["original"]), tags(&v, &case["edit"]));
        assert_eq!(with_edited_emoji(&original, &edit, text(case, "text")), tags(&v, &case["tags"]), "{case}");
    }
    assert_eq!(read_rumor_emoji(&tags(&v, &cases(&v, "rumors")[0]["tags"])).sealed.len(), EMOJI_PER_MESSAGE_MAX);
}

#[test]
fn an_encrypted_emoji_opens_only_as_the_image_it_names() {
    let image = b"\x89PNG not really";
    let (blob, key) = concord::media::encrypt(image);
    let imeta = |ox: &str| {
        let fields = ["url https://blossom.example/x", "m image/png", "encryption-algorithm aes-gcm"].map(String::from);
        let keys = [format!("decryption-key {}", concord::to_hex(&key.key)), format!("decryption-nonce {}", concord::to_hex(&key.nonce)), format!("ox {ox}")];
        std::iter::once("imeta".to_owned()).chain(fields).chain(keys).collect::<Vec<_>>()
    };
    let emoji = |ox: &str| read_rumor_emoji(&[["emoji", "x", "https://blossom.example/x"].map(String::from).to_vec(), imeta(ox)]).sealed.remove(0);
    let right = emoji(&concord::media::sha256_hex(image));
    assert_eq!(right.open(&blob).as_deref(), Some(&image[..]));
    assert_eq!(right.open(image), None, "not encrypted");
    assert_eq!(emoji(&"0".repeat(64)).open(&blob), None, "another image");
}
