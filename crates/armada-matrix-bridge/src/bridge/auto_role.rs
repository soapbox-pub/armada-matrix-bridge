//! Giving every Matrix user a Role on Armada, as a verification bot does on
//! Discord. A Community that requires approval to post (or that opens Channels
//! to a Role) lets bridged users in the same way it lets anyone in: a Grant of
//! that Role (CORD-04 §3). The bridge's npub signs it, so it may only do what
//! readers let any member do; `concord::grant` judges it as they will.
//!
//! Which Role: one set with `/bridge role <name>`, else a Role named "Matrix",
//! else one named "Bridged". Only a plain Role (no power over anyone) is ever
//! handed out, so a misconfigured Role can't make every Matrix user staff.

use anyhow::{Context, Result};
use concord::control::{FoldedControl, seal_edition};
use concord::grant::{GrantBlocked, grant_blocked, may_grant, plain_role_named, plan_grant, staff_key_from_grant};
use concord::roles::Role;

use super::community::Community;

/// Role names taken when none is set, in order.
pub const FALLBACK_NAMES: [&str; 2] = ["Matrix", "Bridged"];

/// What the community chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoleSetting {
    /// A plain Role named after the bridge ([`FALLBACK_NAMES`]), if there is one.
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

/// The Role Matrix users are given under `setting`, if any: the one set while
/// it stands, else the first plain Role named after the bridge.
pub fn bridged_role_in(f: &FoldedControl, setting: &RoleSetting) -> Option<Role> {
    match setting {
        RoleSetting::Off => None,
        RoleSetting::Role(id) => concord::grant::live_roles(f).find(|r| r.role_id.eq_ignore_ascii_case(id)).cloned(),
        RoleSetting::Auto => plain_role_named(f, &FALLBACK_NAMES),
    }
}

/// Why the bridge can't grant a Role, for an Armada admin.
pub fn explain(blocked: GrantBlocked, bot_npub: &str) -> String {
    match blocked {
        GrantBlocked::NotPlain => "it carries moderation or management permissions, and the bridge only hands out plain Roles".into(),
        GrantBlocked::NoManageRoles => format!("the bridge (nostr:{bot_npub}) needs a Role with **Manage roles**"),
        GrantBlocked::NotBeneath => format!("the bridge's (nostr:{bot_npub}) own Role must be ranked above it"),
        GrantBlocked::NoStaffKey => "the bridge doesn't hold this community's staff write key yet; it arrives with the Grant that gave it Manage roles".into(),
        GrantBlocked::OpensPrivate => "it opens a private channel the bridge can't read, so Matrix users would be let in with no way to read it".into(),
    }
}

impl Community {
    pub fn bridged_role(&self) -> Option<Role> {
        bridged_role_in(&self.folded, &self.role_setting)
    }

    pub fn may_grant(&self, actor: &str, role: &Role) -> bool {
        may_grant(&self.folded, actor, role)
    }

    pub fn grant_blocked(&self, role: &Role) -> Option<GrantBlocked> {
        let held: Vec<String> = self.m.private_channels.iter().map(|c| c.id.clone()).collect();
        grant_blocked(&self.folded, &self.b.bot_hex(), role, self.m.control_write_stream().is_some(), &held)
    }

    /// Take the staff write key the bot's own Grant carries (CORD-04 §3), when
    /// the epoch is split and it isn't held. True when taken.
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
    use concord::roles::{RoleScope, perm};

    fn folded() -> FoldedControl {
        let mut f = FoldedControl { owner: "aa".repeat(32), ranked: true, ..Default::default() };
        for (id, name, rank, permissions) in [("11", "Bridge", "a", perm::MANAGE_ROLES), ("22", "Matrix", "b", perm::SEND_MESSAGES)] {
            let mut r = Role::new(&id.repeat(32), name, 1, permissions, RoleScope::Server);
            r.rank = Some(rank.into());
            f.roster.roles.push(r);
        }
        f
    }

    #[test]
    fn the_setting_picks_the_role() {
        let f = folded();
        assert_eq!(bridged_role_in(&f, &RoleSetting::Auto).map(|r| r.name), Some("Matrix".into()));
        assert_eq!(bridged_role_in(&f, &RoleSetting::Off), None);
        assert_eq!(bridged_role_in(&f, &RoleSetting::Role("11".repeat(32))).map(|r| r.name), Some("Bridge".into()));
        assert_eq!(bridged_role_in(&f, &RoleSetting::Role("ff".repeat(32))), None, "a deleted Role gives nothing");
        for s in [RoleSetting::Auto, RoleSetting::Off, RoleSetting::Role("ab".into())] {
            assert_eq!(RoleSetting::from_column(s.to_column().map(str::to_owned)), s);
        }
    }
}
