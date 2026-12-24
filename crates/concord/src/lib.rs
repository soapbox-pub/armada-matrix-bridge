//! Concord (CORD-01..08), the protocol behind Armada's end-to-end encrypted
//! communities, as a sans-IO library: nothing here opens a socket or touches a
//! database. Functions take events and key material and return events and state.
//!
//! Byte-compatibility with Armada is the whole point, so every wire-format
//! module is a port of Armada's `src/concord/lib`, checked against vectors that
//! Armada's own code generates (`tools/vectors`).

pub mod channel_seal;
pub mod chat;
pub mod community;
pub mod control;
pub mod delivery;
pub mod derive;
pub mod direct_invite;
pub mod drawn;
pub mod edition;
pub mod emoji;
pub mod grant;
pub mod guestbook;
pub mod invite;
pub mod judge;
pub mod kinds;
pub mod markdown;
pub mod media;
pub mod mentions;
pub mod nip44;
pub mod rank;
pub mod reader;
pub mod rekey;
pub mod roles;
pub mod roster;
pub mod rumor;
pub mod strict;
pub mod stream;
pub mod times;
pub mod writer_keys;
pub mod writers;

pub use nostr;

/// A raw 32-byte id or key.
pub type Bytes32 = [u8; 32];

/// 32 bytes from the OS CSPRNG: ids, salts and keys.
pub fn random32() -> Bytes32 {
    use rand::RngCore;
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// Lowercase hex of a byte slice.
pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Parse exactly 64 hex characters (either case) into 32 bytes.
pub fn hex32(s: &str) -> Option<Bytes32> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// Whether `s` is 64 hex characters.
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A tag number per CORD-01 §Encoding: decimal, no leading zeros, no sign.
pub fn parse_tag_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
