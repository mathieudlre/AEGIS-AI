//! AEGIS-006: tenant roles and permissions (owner decision Q1, `decisions/006`).
//!
//! A membership holds one or more roles. A route requires one permission.
//! Deny by default: a permission that no role grants is refused.
//! The table is fixed in code, never read from data or from a request.

use anyhow::{Result, bail};

/// Every permission, for listing what a user holds
pub const ALL_PERMISSIONS: [Permission; 8] = [
    Permission::Read,
    Permission::Triage,
    Permission::AiRequest,
    Permission::ActionDecide,
    Permission::AuditVerify,
    Permission::MemberManage,
    Permission::ConnectorManage,
    Permission::TenantManage,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Permission {
    Read,
    Triage,
    AiRequest,
    ActionDecide,
    AuditVerify,
    MemberManage,
    ConnectorManage,
    TenantManage,
}

impl Permission {
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::Read => "read",
            Permission::Triage => "triage",
            Permission::AiRequest => "ai.request",
            Permission::ActionDecide => "action.decide",
            Permission::AuditVerify => "audit.verify",
            Permission::MemberManage => "member.manage",
            Permission::ConnectorManage => "connector.manage",
            Permission::TenantManage => "tenant.manage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MemberRole {
    Viewer,
    Analyst,
    /// Approves or refuses response actions
    Reviewer,
    TenantAdmin,
    Auditor,
}

/// Role names accepted by the `membership.roles` CHECK constraint
pub const ROLE_NAMES: [&str; 5] = ["viewer", "analyst", "reviewer", "tenant_admin", "auditor"];

impl MemberRole {
    pub fn as_str(self) -> &'static str {
        match self {
            MemberRole::Viewer => "viewer",
            MemberRole::Analyst => "analyst",
            MemberRole::Reviewer => "reviewer",
            MemberRole::TenantAdmin => "tenant_admin",
            MemberRole::Auditor => "auditor",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "viewer" => MemberRole::Viewer,
            "analyst" => MemberRole::Analyst,
            "reviewer" => MemberRole::Reviewer,
            "tenant_admin" => MemberRole::TenantAdmin,
            "auditor" => MemberRole::Auditor,
            _ => bail!("unknown role"),
        })
    }

    /// Fixed role to permission table. Every role can read.
    pub fn grants(self, p: Permission) -> bool {
        use Permission::*;
        match self {
            MemberRole::Viewer => matches!(p, Read),
            MemberRole::Analyst => matches!(p, Read | Triage | AiRequest),
            MemberRole::Reviewer => matches!(p, Read | ActionDecide),
            MemberRole::Auditor => matches!(p, Read | AuditVerify),
            MemberRole::TenantAdmin => {
                matches!(p, Read | MemberManage | ConnectorManage | TenantManage)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Permission; 8] = ALL_PERMISSIONS;

    #[test]
    fn table_is_fixed_and_denies_by_default() {
        let granted = |r: MemberRole| ALL.iter().filter(|p| r.grants(**p)).count();
        assert_eq!(granted(MemberRole::Viewer), 1);
        assert_eq!(granted(MemberRole::Analyst), 3);
        assert_eq!(granted(MemberRole::Reviewer), 2);
        assert_eq!(granted(MemberRole::Auditor), 2);
        assert_eq!(granted(MemberRole::TenantAdmin), 4);
        assert!(!MemberRole::Viewer.grants(Permission::Triage));
        assert!(!MemberRole::Analyst.grants(Permission::ActionDecide));
        assert!(!MemberRole::TenantAdmin.grants(Permission::ActionDecide));
        assert!(!MemberRole::TenantAdmin.grants(Permission::AuditVerify));
    }

    #[test]
    fn names_round_trip_and_match_the_constraint_list() {
        for name in ROLE_NAMES {
            assert_eq!(MemberRole::parse(name).unwrap().as_str(), name);
        }
        for bad in ["admin", "responder", "platform_admin", "", "Viewer"] {
            assert!(MemberRole::parse(bad).is_err(), "{bad}");
        }
    }
}
