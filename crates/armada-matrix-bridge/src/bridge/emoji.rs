//! How an emoji is spelled. Both sides react with its characters and take two
//! spellings of one emoji for two, if all they differ in is U+FE0F, which asks for a
//! character's picture. Armada has it where a character is text without it, which is
//! the form Unicode recommends. Matrix clients have it after each that can be either.

const PICTURE: char = '\u{FE0F}';

/// The characters that can be either (Unicode's `emoji-variation-sequences.txt`):
/// text if not asked for otherwise, but for the digits, `#` and `*`...
const TEXT: &str = "\
    ©®‼⁉™ℹ↔↕↖↗↘↙↩↪⌨⏏⏭⏮⏯⏱⏲⏸⏹⏺Ⓜ▪▫▶◀◻◼☀☁☂☃☄☎☑☘☝☠☢☣☦☪☮☯☸☹☺♀♂♟♠♣♥♦♨♻♾⚒⚔⚕⚖⚗⚙⚛⚜⚠⚧⚰⚱⛈⛏⛑⛓⛩⛰⛱⛴\
    ⛷⛸⛹✂✈✉✌✍✏✒✔✖✝✡✳✴❄❇❣❤➡⤴⤵⬅⬆⬇〰〽㊗㊙🅰🅱🅾🅿🈂🈷🌡🌤🌥🌦🌧🌨🌩🌪🌫🌬🌶🍽🎖🎗🎙🎚🎛🎞🎟🏋🏌🏍🏎🏔🏕🏖🏗🏘🏙🏚🏛🏜🏝🏞🏟🏳🏵🏷🐿👁📽🕉🕊🕯\
    🕰🕳🕴🕵🕶🕷🕸🕹🖇🖊🖋🖌🖍🖐🖥🖨🖱🖲🖼🗂🗃🗄🗑🗒🗓🗜🗝🗞🗡🗣🗨🗯🗳🗺🛋🛍🛎🛏🛠🛡🛢🛣🛤🛥🛩🛰🛳";
/// ... or a picture.
const PICTURES: &str = "\
    ⌚⌛⏩⏪⏫⏬⏰⏳◽◾☔☕♈♉♊♋♌♍♎♏♐♑♒♓♿⚓⚡⚪⚫⚽⚾⛄⛅⛎⛔⛪⛲⛳⛵⛺⛽✅✊✋✨❌❎❓❔❕❗➕➖➗➰➿⬛⬜⭐⭕🀄🈚🈯🌍🌎🌏🌕🌜🍸🎓🎧🎬🎭🎮🏂🏄🏆🏊🏠🏭\
    🐈🐕🐟🐦👂👆👇👈👉👍👎👓👪👽💣💰💳💻💿📋📚📟📤📥📦📪📫📬📭📷📹📺📻🔈🔍🔒🔓🕐🕑🕒🕓🕔🕕🕖🕗🕘🕙🕚🕛🕜🕝🕞🕟🕠🕡🕢🕣🕤🕥🕦🕧😐🚇🚍🚑🚔🚘🚭🚲🚹🚺🚼";

pub fn for_armada(emoji: &str) -> String {
    spelled(emoji, false)
}

/// One of several emoji joined is spelled as on Armada.
pub fn for_matrix(emoji: &str) -> String {
    spelled(emoji, !emoji.contains('\u{200D}'))
}

fn spelled(emoji: &str, pictures: bool) -> String {
    let mut out = String::new();
    let mut rest = emoji.chars().filter(|c| *c != PICTURE).peekable();
    while let Some(c) = rest.next() {
        out.push(c);
        let either = match c {
            '#' | '*' | '0'..='9' => rest.peek() == Some(&'\u{20E3}'),
            _ => TEXT.contains(c) || pictures && PICTURES.contains(c),
        };
        // A skin tone makes it a picture, and U+FE0E asks for text.
        if either && !matches!(rest.peek(), Some('\u{1F3FB}'..='\u{1F3FF}' | '\u{FE0E}')) {
            out.push(PICTURE);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{for_armada, for_matrix};

    #[test]
    fn an_emoji_is_spelled_as_each_side_spells_it() {
        for (armada, matrix) in [
            ("\u{1F44D}", "\u{1F44D}\u{FE0F}"),
            ("\u{26BD}", "\u{26BD}\u{FE0F}"),
            ("\u{2705}", "\u{2705}\u{FE0F}"),
            ("\u{1F600}", "\u{1F600}"),
            ("\u{2764}\u{FE0F}", "\u{2764}\u{FE0F}"),
            ("\u{1F44D}\u{1F3FD}", "\u{1F44D}\u{1F3FD}"),
            ("\u{261D}\u{1F3FF}", "\u{261D}\u{1F3FF}"),
            ("#\u{FE0F}\u{20E3}", "#\u{FE0F}\u{20E3}"),
            ("\u{1F1F3}\u{1F1F1}", "\u{1F1F3}\u{1F1F1}"),
            ("\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}", "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}"),
            ("\u{1F468}\u{200D}\u{1F4BB}", "\u{1F468}\u{200D}\u{1F4BB}"),
            ("\u{1F937}\u{1F3FC}\u{200D}\u{2640}\u{FE0F}", "\u{1F937}\u{1F3FC}\u{200D}\u{2640}\u{FE0F}"),
            ("\u{2764}\u{FE0E}", "\u{2764}\u{FE0E}"),
            ("lol 100", "lol 100"),
        ] {
            assert_eq!((for_armada(armada).as_str(), for_armada(matrix).as_str()), (armada, armada), "{armada}");
            assert_eq!((for_matrix(armada).as_str(), for_matrix(matrix).as_str()), (matrix, matrix), "{matrix}");
        }
        assert_eq!(for_matrix("\u{2764}"), "\u{2764}\u{FE0F}", "left out by some");
    }
}
