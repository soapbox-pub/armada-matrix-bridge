//! Giving every Matrix user a Role on Armada, as a verification bot does on
//! Discord. A Community that requires approval to post (or that opens Channels
//! to a Role) lets bridged users in the same way it lets anyone in: a Grant of
//! that Role (CORD-04 §3). The bridge's npub signs it, so it may only do what
//! readers let any member do: hold Manage Roles through a Role ranked above
//! the one it grants, and above the user it grants it to.
//!
//! Which Role: one set with `/bridge role <name>`, else a Role named "Matrix",
//! else one named "Bridged". Only a plain Role (no power over anyone) is ever
//! handed out, so a misconfigured Role can't make every Matrix user staff.

use anyhow::{Context, Result};
use base64::Engine;
use concord::control::{build_grant_edition, grant_citation, seal_edition};
use concord::derive::{control_signer_group_key, conversation_key, edition_binding, grant_locator};
use concord::edition::EditionMeta;
use concord::rekey::decode_control_wrap;
use concord::roles::{BENEATH_EVERY_ROLE, MAX_ROLES_PER_MEMBER, MemberGrant, Role, perm};
use concord::control::FoldedControl;
use concord::rumor::Rumor;
use concord::{Bytes32, hex32, to_hex};
use nostr::prelude::{Keys, PublicKey};

use super::community::Community;
use super::posting::MANAGEMENT_BITS;

/// Role names taken when none is set, in order.
pub const FALLBACK_NAMES: [&str; 2] = ["Matrix", "Bridged"];

/// What the community chose: `None` falls back to [`FALLBACK_NAMES`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoleSetting {
    Auto,
    Off,
    Role(String),
}

impl RoleSetting {
    /// Stored as NULL (auto), '' (off) or a role id.
    pub fn from_column(v: Option<String>) -> RoleSetting {
        match v {
            None => RoleSetting::Auto,
            Some(s) if s.is_empty() => RoleSetting::Off,
            Some(id) => RoleSetting::Role(id),
        }
    }

    pub fn to_column(&self) -> Option<&str> {
        match self {
            RoleSetting::Auto => None,
            RoleSetting::Off => Some(""),
            RoleSetting::Role(id) => Some(id),
        }
    }
}

/// A Role that only lets its holders take part (Armada `isPlainRole`).
pub fn is_plain(role: &Role) -> bool {
    role.permissions & MANAGEMENT_BITS == 0
}

fn same_name(role: &Role, name: &str) -> bool {
    role.name.trim().eq_ignore_ascii_case(name.trim())
}

/// Why the bridge can't grant a Role, if it can't.
#[derive(Debug, PartialEq, Eq)]
pub enum Blocked {
    NotPlain,
    NoManageRoles,
    NotBeneath,
    NoStaffKey,
    OpensPrivate,
}

impl Blocked {
    pub fn explain(&self, bot: &str) -> String {
        match self {
            Blocked::NotPlain => "it carries moderation or management permissions, and the bridge only hands out plain Roles".into(),
            Blocked::NoManageRoles => format!("the bridge ({bot}) needs a Role with **Manage roles**"),
            Blocked::NotBeneath => format!("the bridge's ({bot}) own Role must be ranked above it"),
            Blocked::NoStaffKey => "the bridge doesn't hold this community's staff write key yet; it arrives with the Grant that gave it Manage roles".into(),
            Blocked::OpensPrivate => "it opens a private channel the bridge can't read, so Matrix users would be let in with no way to read it".into(),
        }
    }
}

/// The Role Matrix users are given under `setting`, if any: the one set while
/// it stands, else the first plain Role named after the bridge.
pub fn bridged_role_in(f: &FoldedControl, setting: &RoleSetting) -> Option<Role> {
    let live = |r: &&Role| !f.ranked || r.rank.is_some();
    match setting {
        RoleSetting::Off => None,
        RoleSetting::Role(id) => f.roster.roles.iter().filter(live).find(|r| r.role_id.eq_ignore_ascii_case(id)).cloned(),
        RoleSetting::Auto => FALLBACK_NAMES.iter().find_map(|n| f.roster.roles.iter().filter(live).find(|r| same_name(r, n) && is_plain(r))).cloned(),
    }
}

/// Whether `actor` could grant `role` to a member holding nothing above it,
/// as readers judge a Grant (CORD-04 §3).
pub fn may_grant(f: &FoldedControl, actor: &str, role: &Role) -> bool {
    if actor == f.owner {
        return true;
    }
    if f.banned.contains(actor) {
        return false;
    }
    if f.ranked { f.roster.permissions_above(actor, role.position) & perm::MANAGE_ROLES != 0 } else { f.roster.can_act_on_position(actor, &f.owner, role.position, perm::MANAGE_ROLES) }
}

/// Why `bot` can't grant `role`, judged as readers will judge it. `held_private`
/// names the Private Channels whose keys it holds.
pub fn grant_blocked_in(f: &FoldedControl, bot: &str, role: &Role, staff_key: bool, held_private: &[String]) -> Option<Blocked> {
    if !is_plain(role) {
        return Some(Blocked::NotPlain);
    }
    if !f.roster.is_authorized(bot, &f.owner, perm::MANAGE_ROLES) {
        return Some(Blocked::NoManageRoles);
    }
    if !may_grant(f, bot, role) {
        return Some(Blocked::NotBeneath);
    }
    if !staff_key {
        return Some(Blocked::NoStaffKey);
    }
    if opens_unkeyed(f, role, held_private) {
        return Some(Blocked::OpensPrivate);
    }
    None
}

/// Whether holding `role` lets a member into a Private Channel whose key the
/// bot doesn't hold: Armada refuses such a Grant, since the member would be
/// left at its door (CORD-03 §5).
fn opens_unkeyed(f: &FoldedControl, role: &Role, held_private: &[String]) -> bool {
    // Nobody: a member holding only `role`, so only it can let them in.
    let nobody = "0000000000000000000000000000000000000000000000000000000000000000";
    let mut with = f.roster.clone();
    with.grants.retain(|g| g.member != nobody);
    with.grants.push(MemberGrant { member: nobody.into(), role_ids: vec![role.role_id.clone()], control_wrap: None });
    f.channels.values().filter(|c| c.private && !c.deleted).any(|c| {
        let held = held_private.iter().any(|h| h.eq_ignore_ascii_case(&c.channel_id_hex));
        !held && !f.roster.entitled_to_channel(nobody, &f.owner, &c.channel_id_hex) && with.entitled_to_channel(nobody, &f.owner, &c.channel_id_hex)
    })
}

/// The staff write key `bot`'s own Grant carries (CORD-04 §3), as hex: opened
/// under the pairwise key with the Grant's author, and taken only for the
/// current epoch and only if it derives to the Control Plane's write address.
pub fn staff_key_from_grant(f: &FoldedControl, community_id: &Bytes32, bot: &Keys, root_epoch: u64, control_pk: &str) -> Option<String> {
    let me = bot.public_key();
    let grant = f.roster.grants.iter().find(|g| g.member == me.to_hex())?;
    let wrap = grant.control_wrap.as_deref()?;
    let head = f.head_editions.get(&to_hex(&grant_locator(community_id, &me.to_bytes())))?;
    let granter = PublicKey::from_hex(&head.author).ok()?;
    let conv = conversation_key(bot.secret_key(), &granter);
    let plain = base64::engine::general_purpose::STANDARD.decode(concord::nip44::decrypt_str(&conv, wrap).ok()?).ok()?;
    let (epoch, control_root) = decode_control_wrap(&plain)?;
    (epoch == root_epoch && control_signer_group_key(&control_root, community_id, epoch).pk_hex() == control_pk).then(|| to_hex(&control_root))
}

/// The Grant edition adding `role` to what `member` holds, signed by `bot`:
/// chained on the member's Grant head and citing the bot's own, refused
/// where readers would refuse it.
pub fn plan_grant(f: &FoldedControl, community_id: &Bytes32, bot: &str, member: &str, role: &Role) -> Result<Rumor> {
    let member_bytes = hex32(member).context("member is not a pubkey")?;
    let eid = to_hex(&grant_locator(community_id, &member_bytes));
    // Grants are whole: an entity the fold couldn't account for would be
    // overwritten blind.
    anyhow::ensure!(!f.incomplete.contains(&eid), "the member's Grant isn't fully read");
    // Only a member the bot outranks (CORD-04 §3), and never into staff,
    // which would owe them the staff key.
    let rank = f.roster.highest_position(member).unwrap_or(BENEATH_EVERY_ROLE);
    let outranks = if f.ranked { f.roster.permissions_above(bot, rank) & perm::MANAGE_ROLES != 0 } else { f.roster.can_act_on_member(bot, &f.owner, member, perm::MANAGE_ROLES) };
    anyhow::ensure!(member != bot && outranks, "the member holds a Role at or above the bridge's");
    anyhow::ensure!(!f.roster.is_staff(member, &f.owner), "the member is staff");
    anyhow::ensure!(may_grant(f, bot, role), "the Role isn't beneath the bridge's");
    let mut role_ids = f.roster.grants.iter().find(|g| g.member == member).map(|g| g.role_ids.clone()).unwrap_or_default();
    anyhow::ensure!(role_ids.len() < MAX_ROLES_PER_MEMBER, "the member holds as many Roles as one may");
    role_ids.push(role.role_id.to_lowercase());

    let head = f.heads.get(&eid).copied();
    let me = hex32(bot).context("bot is not a pubkey")?;
    let authority = f.heads.get(&to_hex(&grant_locator(community_id, &me))).map(|h| grant_citation(community_id, &me, h.version, h.hash));
    let binding = edition_binding(community_id);
    let mut meta = EditionMeta { actor: bot, version: head.map_or(1, |h| h.version + 1), prev: head.as_ref().map(|h| &h.hash), authority: authority.as_ref(), created_at: None, binding: None };
    if f.ranked {
        meta = meta.marked(&binding);
    }
    let grant = MemberGrant { member: member.to_owned(), role_ids, control_wrap: None };
    Ok(build_grant_edition(community_id, &grant, &meta)?)
}

impl Community {
    pub fn bridged_role(&self) -> Option<Role> {
        bridged_role_in(&self.folded, &self.role_setting)
    }

    /// A live Role by name, for `/bridge role <name>`.
    pub fn role_named(&self, name: &str) -> Option<Role> {
        self.folded.roster.roles.iter().filter(|r| !self.folded.ranked || r.rank.is_some()).find(|r| same_name(r, name)).cloned()
    }

    pub fn may_grant(&self, actor: &str, role: &Role) -> bool {
        may_grant(&self.folded, actor, role)
    }

    pub fn grant_blocked(&self, role: &Role) -> Option<Blocked> {
        let held: Vec<String> = self.m.private_channels.iter().map(|c| c.id.clone()).collect();
        grant_blocked_in(&self.folded, &self.b.bot_hex(), role, self.m.control_write_stream().is_some(), &held)
    }

    /// Take the staff write key the bot's own Grant carries, when the epoch is
    /// split and it isn't held. True when taken.
    pub fn adopt_staff_key(&mut self) -> bool {
        let Some(control_pk) = self.m.control_pk.clone() else { return false };
        if self.m.control_write_stream().is_some() {
            return false;
        }
        let Some(root) = staff_key_from_grant(&self.folded, &self.id_bytes, &self.b.bot, self.m.root_epoch, &control_pk) else { return false };
        self.m.control_root = Some(root);
        true
    }

    /// Give `member` (a puppet) the bridged Role if they lack it and the bridge
    /// may. A publish is tried once per (member, Role) per run, so a refused or
    /// failed one isn't repeated on every message; a Grant the bridge may not
    /// make yet is tried again once it may.
    pub async fn grant_bridged_role(&mut self, member: &str) {
        let Some(role) = self.bridged_role() else { return };
        let f = &self.folded;
        if f.banned.contains(member) || f.roster.roles_of(member).any(|r| r.role_id == role.role_id) {
            return;
        }
        if let Some(blocked) = self.grant_blocked(&role) {
            tracing::debug!(community = %self.id, role = %role.name, ?blocked, "can't give a Matrix user the bridged role");
            return;
        }
        if self.seen.put(format!("grant:{member}:{}", role.role_id), ()).is_some() {
            return;
        }
        match self.publish_grant(member, &role).await {
            Ok(()) => tracing::info!(community = %self.id, %member, role = %role.name, "gave a Matrix user the bridged role"),
            Err(e) => tracing::warn!(community = %self.id, %member, role = %role.name, error = %format!("{e:#}"), "couldn't give a Matrix user the bridged role"),
        }
    }

    async fn publish_grant(&mut self, member: &str, role: &Role) -> Result<()> {
        let rumor = plan_grant(&self.folded, &self.id_bytes, &self.b.bot_hex(), member, role)?;
        let stream = self.m.control_write_stream().context("no staff write key")?;
        let wrap = seal_edition(&rumor, &stream, &self.b.bot)?;
        let res = self.b.pool.publish(&self.relays(), &wrap, std::time::Duration::from_secs(10)).await;
        anyhow::ensure!(!res.accepted.is_empty(), "no relay accepted the Grant: {:?}", res.rejected);
        // Folding it reconciles portals, which can reach back here.
        Box::pin(self.on_control(wrap)).await
    }

    /// Give the bridged Role to every Matrix user already in the community,
    /// once it is set. Returns how many hold it after.
    pub async fn grant_bridged_role_to_all(&mut self) -> usize {
        let Some(role) = self.bridged_role() else { return 0 };
        let Ok(puppets) = self.b.db.joined_puppets(&self.id, self.m.root_epoch).await else { return 0 };
        let mut given = 0;
        for pk in puppets {
            self.grant_bridged_role(&pk).await;
            if self.folded.roster.roles_of(&pk).any(|r| r.role_id == role.role_id) {
                given += 1;
            }
        }
        given
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord::community::Membership;
    use concord::control::{FoldedControl, fold_control};
    use concord::derive::everyone_locator;
    use concord::edition::{Edition, build_edition_rumor, parse_edition};
    use concord::kinds::Plane;
    use concord::rekey::seal_control_wrap;
    use concord::roles::RoleScope;
    use concord::roster::{VSK_RANKED_ROLE, everyone_to_json, ranked_role_to_json};
    use concord::stream::open_plane_wrap;

    /// A ranked Community: `@everyone` can't post (approval to post), a Bridge
    /// Role with Manage Roles held by the bot, and a plain Matrix Role under it.
    struct World {
        m: Membership,
        owner: Keys,
        bot: Keys,
        editions: Vec<Edition>,
        bridge: Role,
        matrix: Role,
    }

    impl World {
        fn new(bot_perms: u64) -> World {
            let owner = Keys::generate();
            let m = Membership::mint("t", &owner.public_key().to_hex(), vec![], 0);
            let mut w = World {
                m,
                owner,
                bot: Keys::generate(),
                editions: vec![],
                bridge: ranked("Bridge", "a", bot_perms),
                matrix: ranked("Matrix", "b", perm::SEND_MESSAGES | perm::ADD_REACTIONS),
            };
            let cid = w.m.id();
            let owner_hex = w.owner.public_key().to_hex();
            let binding = edition_binding(&cid);
            let meta = EditionMeta { created_at: Some(1_700_000_000), ..EditionMeta::first(&owner_hex, None) }.marked(&binding);
            let everyone = everyone_to_json(perm::EVERYONE_DEFAULT & !(perm::SEND_MESSAGES | perm::ADD_REACTIONS), Some(&[]));
            w.put(&build_edition_rumor(VSK_RANKED_ROLE, &everyone_locator(&cid), everyone, &meta), &w.owner.clone());
            for role in [w.bridge.clone(), w.matrix.clone()] {
                w.put(&build_edition_rumor(VSK_RANKED_ROLE, &hex32(&role.role_id).unwrap(), ranked_role_to_json(&role).unwrap(), &meta), &w.owner.clone());
            }
            // The owner's Grant of a staff Role carries the staff write key (CORD-04 §3).
            let control_root = hex32(w.m.control_root.as_deref().unwrap()).unwrap();
            let wrap = seal_control_wrap(w.m.root_epoch, &control_root, w.owner.secret_key(), &w.bot.public_key()).unwrap();
            let grant = MemberGrant { member: w.bot.public_key().to_hex(), role_ids: vec![w.bridge.role_id.clone()], control_wrap: Some(wrap) };
            w.put(&build_grant_edition(&cid, &grant, &meta).unwrap(), &w.owner.clone());
            w
        }

        fn put(&mut self, rumor: &Rumor, by: &Keys) {
            let control = self.m.control_write_stream().unwrap();
            let wrap = seal_edition(rumor, &control, by).unwrap();
            self.editions.push(parse_edition(open_plane_wrap(&wrap, &self.m.current_control_stream(), Plane::Control).unwrap()).unwrap());
        }

        fn fold(&self) -> FoldedControl {
            fold_control(&self.editions, &self.m.id(), &self.m.owner, None, None)
        }

        fn bot_hex(&self) -> String {
            self.bot.public_key().to_hex()
        }
    }

    fn ranked(name: &str, rank: &str, permissions: u64) -> Role {
        let mut r = Role::new(&hex::encode(rand::random::<[u8; 32]>()), name, 0, permissions, RoleScope::Server);
        r.rank = Some(rank.into());
        r
    }

    #[test]
    fn the_fold_takes_the_bridges_grant_of_the_matrix_role() {
        let mut w = World::new(perm::MANAGE_ROLES);
        let f = w.fold();
        assert!(f.ranked);
        let role = bridged_role_in(&f, &RoleSetting::Auto).expect("a Role named Matrix is taken by default");
        assert_eq!(role.name, "Matrix");
        assert_eq!(grant_blocked_in(&f, &w.bot_hex(), &role, true, &[]), None);

        let puppet = Keys::generate().public_key().to_hex();
        let rumor = plan_grant(&f, &w.m.id(), &w.bot_hex(), &puppet, &role).unwrap();
        w.put(&rumor, &w.bot.clone());
        let f = w.fold();
        assert!(f.roster.roles_of(&puppet).any(|r| r.role_id == role.role_id), "readers take the bot's Grant");
        assert_ne!(f.roster.permissions(&puppet) & perm::SEND_MESSAGES, 0, "the Role lets them post");
    }

    #[test]
    fn a_later_grant_keeps_what_the_member_already_holds() {
        let mut w = World::new(perm::MANAGE_ROLES);
        let f = w.fold();
        let puppet = Keys::generate().public_key().to_hex();
        let other = ranked("Verified", "c", perm::SEND_MESSAGES);
        let matrix = f.roster.role(&w.matrix.role_id).cloned().unwrap();
        let rumor = plan_grant(&f, &w.m.id(), &w.bot_hex(), &puppet, &matrix).unwrap();
        w.put(&rumor, &w.bot.clone());
        let owner_hex = w.owner.public_key().to_hex();
        let binding = edition_binding(&w.m.id());
        let meta = EditionMeta { created_at: Some(1_700_000_001), ..EditionMeta::first(&owner_hex, None) }.marked(&binding);
        w.put(&build_edition_rumor(VSK_RANKED_ROLE, &hex32(&other.role_id).unwrap(), ranked_role_to_json(&other).unwrap(), &meta), &w.owner.clone());
        let f = w.fold();
        let other = f.roster.role(&other.role_id).cloned().unwrap();
        let rumor = plan_grant(&f, &w.m.id(), &w.bot_hex(), &puppet, &other).unwrap();
        w.put(&rumor, &w.bot.clone());
        let f = w.fold();
        let held: Vec<&str> = f.roster.roles_of(&puppet).map(|r| r.name.as_str()).collect();
        assert!(held.contains(&"Matrix") && held.contains(&"Verified"), "{held:?}");
    }

    #[test]
    fn without_manage_roles_the_bridge_grants_nothing() {
        let w = World::new(perm::SEND_MESSAGES);
        let f = w.fold();
        let role = bridged_role_in(&f, &RoleSetting::Auto).unwrap();
        assert_eq!(grant_blocked_in(&f, &w.bot_hex(), &role, true, &[]), Some(Blocked::NoManageRoles));
    }

    #[test]
    fn a_role_ranked_above_the_bridges_is_out_of_reach() {
        let w = World::new(perm::MANAGE_ROLES);
        let f = w.fold();
        let above = Role { position: 0, ..w.matrix.clone() };
        assert_eq!(grant_blocked_in(&f, &w.bot_hex(), &above, true, &[]), Some(Blocked::NotBeneath));
    }

    #[test]
    fn only_plain_roles_are_handed_out() {
        let w = World::new(perm::MANAGE_ROLES | perm::KICK);
        let f = w.fold();
        let moderator = Role { permissions: perm::KICK, ..w.matrix.clone() };
        assert_eq!(grant_blocked_in(&f, &w.bot_hex(), &moderator, true, &[]), Some(Blocked::NotPlain));
        let mut named = f.clone();
        named.roster.roles.iter_mut().filter(|r| r.name == "Matrix").for_each(|r| r.permissions |= perm::KICK);
        assert_eq!(bridged_role_in(&named, &RoleSetting::Auto), None, "a non-plain Role named Matrix isn't taken by default");
    }

    #[test]
    fn the_setting_picks_the_role() {
        let w = World::new(perm::MANAGE_ROLES);
        let f = w.fold();
        assert_eq!(bridged_role_in(&f, &RoleSetting::Off), None);
        assert_eq!(bridged_role_in(&f, &RoleSetting::Role(w.bridge.role_id.clone())).map(|r| r.name), Some("Bridge".into()));
        assert_eq!(bridged_role_in(&f, &RoleSetting::Role("ff".repeat(32))), None, "a deleted Role gives nothing");
        for s in [RoleSetting::Auto, RoleSetting::Off, RoleSetting::Role("ab".into())] {
            assert_eq!(RoleSetting::from_column(s.to_column().map(str::to_owned)), s);
        }
    }

    #[test]
    fn the_bridge_takes_the_staff_key_its_grant_carries() {
        let mut w = World::new(perm::MANAGE_ROLES);
        let f = w.fold();
        let root = w.m.control_root.clone().unwrap();
        let control_pk = w.m.control_pk.clone().unwrap();
        assert_eq!(staff_key_from_grant(&f, &w.m.id(), &w.bot, w.m.root_epoch, &control_pk), Some(root));
        assert_eq!(staff_key_from_grant(&f, &w.m.id(), &w.bot, w.m.root_epoch + 1, &control_pk), None, "only for the current epoch");
        let stranger = Keys::generate();
        assert_eq!(staff_key_from_grant(&f, &w.m.id(), &stranger, w.m.root_epoch, &control_pk), None);
        w.m.control_root = None;
        assert!(w.m.control_write_stream().is_none());
    }
}
