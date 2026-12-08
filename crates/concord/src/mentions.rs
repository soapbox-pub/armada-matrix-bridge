//! Role mentions (CORD-03 §3, CORD-04 §8): a `["role", "<role_id>"]` tag beside
//! text naming the Role as `@` and its current name, so a client that doesn't
//! know the tag still reads it. A port of Armada's `roleMentions.ts`.

use crate::control::FoldedControl;
use crate::roles::{Role, perm};

/// The most Role tags a message carries; a reader takes the first this many distinct ones.
pub const MAX_ROLE_MENTIONS: usize = 16;

fn is_role_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The Roles a rumor mentions: 64 lowercase hex characters, once each, in tag
/// order, the first [`MAX_ROLE_MENTIONS`].
pub fn role_mention_ids(tags: &[Vec<String>]) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for t in tags {
        if t.len() < 2 || t[0] != "role" || !is_role_id(&t[1]) {
            continue;
        }
        if out.len() == MAX_ROLE_MENTIONS {
            break;
        }
        if !out.contains(&t[1].as_str()) {
            out.push(&t[1]);
        }
    }
    out
}

/// The Roles `author` may ping (Armada `pingableRoles`): mentionable ones, or
/// every Role when they hold Mention Everyone server-wide, as the owner does.
pub fn pingable_roles<'a>(folded: &'a FoldedControl, author: &str) -> Vec<&'a Role> {
    let any = folded.roster.is_authorized(author, &folded.owner, perm::MENTION_EVERYONE);
    folded.roster.roles.iter().filter(|r| any || r.mentionable).collect()
}

/// The standing Roles a message pings its holders for (CORD-04 §8, Armada
/// `rolePings`): each its tags name that its text names too, `@` and the
/// current name byte for byte, and that its author may ping. A banned author
/// pings nobody, and an edit, carrying no tags, pings nobody anew.
pub fn pinged_roles<'a>(folded: &'a FoldedControl, author: &str, content: &str, tags: &[Vec<String>]) -> Vec<&'a Role> {
    if folded.banned.contains(author) {
        return Vec::new();
    }
    let any = folded.roster.is_authorized(author, &folded.owner, perm::MENTION_EVERYONE);
    role_mention_ids(tags)
        .into_iter()
        .filter_map(|id| folded.roster.role(id))
        // An empty name would match any `@`.
        .filter(|r| !r.name.is_empty() && content.contains(&format!("@{}", r.name)) && (any || r.mentionable))
        .collect()
}

/// Who holds `role` by a standing Grant.
pub fn holders<'a>(folded: &'a FoldedControl, role_id: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    folded.roster.grants.iter().filter(move |g| g.role_ids.iter().any(|r| r == role_id)).map(|g| g.member.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::{MemberGrant, Role, RoleScope};

    fn world() -> FoldedControl {
        let mut f = FoldedControl { owner: "00".repeat(32), ranked: true, ..Default::default() };
        f.roster.everyone = Some(perm::EVERYONE_DEFAULT);
        let mut mods = Role::new(&"aa".repeat(32), "Mods", 2, 0, RoleScope::Server);
        mods.mentionable = true;
        let staff = Role::new(&"bb".repeat(32), "Staff", 3, 0, RoleScope::Server);
        let loud = Role::new(&"cc".repeat(32), "Loud", 1, perm::MENTION_EVERYONE, RoleScope::Server);
        f.roster.roles = vec![mods, staff, loud];
        f.roster.grants = vec![
            MemberGrant { member: "11".repeat(32), role_ids: vec!["aa".repeat(32), "bb".repeat(32)], control_wrap: None },
            MemberGrant { member: "22".repeat(32), role_ids: vec!["cc".repeat(32)], control_wrap: None },
        ];
        f
    }

    fn tag(id: &str) -> Vec<String> {
        vec!["role".into(), id.into()]
    }

    #[test]
    fn ids_are_lowercase_hex_once_each_and_capped() {
        let mut tags = vec![tag(&"AA".repeat(32)), tag("short"), tag(&"aa".repeat(32)), tag(&"aa".repeat(32))];
        tags.extend((0..20).map(|i| tag(&format!("{i:064x}"))));
        let ids = role_mention_ids(&tags);
        assert_eq!(ids[0], "aa".repeat(32));
        assert_eq!(ids.len(), MAX_ROLE_MENTIONS);
    }

    #[test]
    fn a_mention_pings_only_beside_its_name_and_by_who_may() {
        let f = world();
        let (plain, loud) = ("33".repeat(32), "22".repeat(32));
        let tags = vec![tag(&"aa".repeat(32)), tag(&"bb".repeat(32))];
        let names = |v: Vec<&Role>| v.into_iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(pinged_roles(&f, &plain, "hey @Mods and @Staff", &tags)), ["Mods"], "Staff isn't mentionable");
        assert_eq!(names(pinged_roles(&f, &loud, "hey @Mods and @Staff", &tags)), ["Mods", "Staff"], "Mention Everyone pings any Role");
        assert_eq!(names(pinged_roles(&f, &f.owner.clone(), "@Staff", &tags)), ["Staff"], "the owner always may");
        assert!(pinged_roles(&f, &plain, "hey mods", &tags).is_empty(), "a tag counts only beside its name");
        let mut banned = f.clone();
        banned.banned.insert(loud.clone());
        assert!(pinged_roles(&banned, &loud, "@Mods", &tags).is_empty());
        assert_eq!(holders(&f, &"aa".repeat(32)).collect::<Vec<_>>(), ["11".repeat(32)]);
        assert_eq!(names(pingable_roles(&f, &plain)), ["Mods"]);
    }
}
