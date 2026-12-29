//! Comptes nominatifs, rôles, sessions et limitation des essais (lot 4, ADR-0006).
//!
//! - Mots de passe hachés en **Argon2id**, jetons d'API enregistrés par leur
//!   empreinte SHA-256 : un jeton est un secret aléatoire de 256 bits, un hachage
//!   rapide suffit (contrairement à un mot de passe).
//! - Comptes dans PostgreSQL depuis AEGIS-006, droits définis par `access`. Le
//!   fichier YAML historique (secret `siem_users`, quatre rôles) ne sert plus
//!   qu'à l'import unique.
//! - Sessions navigateur : jeton aléatoire, conservé côté serveur par son empreinte.
//! - Limitation des essais : verrouillage temporaire après des échecs répétés.
//!
//! ```yaml
//! users:
//!   - name: alice
//!     role: responder
//!     password_hash: "$argon2id$v=19$m=19456,t=2,p=1$..."
//!     api_token_sha256: "9f86d0..."   # facultatif
//! ```

use crate::access::{ALL_PERMISSIONS, MemberRole, Permission};
use anyhow::{Context, Result, bail};
use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Lire alertes, incidents, actions
    Viewer,
    /// + statut, assignation, commentaires (lots 6 et 7)
    Analyst,
    /// + approuver, refuser, défaire une action de réponse
    Responder,
    /// + configuration ; ne peut pas approuver seul une action sensible
    Admin,
}

impl Role {
    /// AEGIS-006 Q1 : viewer -> viewer ; analyst -> analyst ; responder -> analyst +
    /// reviewer ; admin -> analyst + tenant_admin + auditor (un ancien admin perd
    /// l'approbation sauf si reviewer lui est accordé).
    pub fn member_roles(self) -> Vec<MemberRole> {
        match self {
            Role::Viewer => vec![MemberRole::Viewer],
            Role::Analyst => vec![MemberRole::Analyst],
            Role::Responder => vec![MemberRole::Analyst, MemberRole::Reviewer],
            Role::Admin => vec![
                MemberRole::Analyst,
                MemberRole::TenantAdmin,
                MemberRole::Auditor,
            ],
        }
    }
}

/// Utilisateur authentifié : c'est cette identité, jamais un nom saisi, qui signe
/// les décisions et le journal d'audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub roles: Vec<MemberRole>,
}

impl User {
    /// Deny by default: true only if one role grants the permission
    pub fn can(&self, p: Permission) -> bool {
        self.roles.iter().any(|r| r.grants(p))
    }

    /// Permissions held, in a fixed order
    pub fn permission_names(&self) -> Vec<&'static str> {
        ALL_PERMISSIONS
            .iter()
            .filter(|p| self.can(**p))
            .map(|p| p.as_str())
            .collect()
    }

    /// Role names, sorted, for logs and `whoami`
    pub fn role_names(&self) -> Vec<&'static str> {
        let mut v: Vec<_> = self.roles.iter().map(|r| r.as_str()).collect();
        v.sort_unstable();
        v
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserEntry {
    pub name: String,
    pub role: Role,
    #[serde(default)]
    pub password_hash: Option<String>,
    #[serde(default)]
    pub api_token_sha256: Option<String>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsersFile {
    #[serde(default)]
    pub users: Vec<UserEntry>,
}

impl UsersFile {
    pub fn parse(yaml: &str) -> Result<Self> {
        if yaml.trim().is_empty() {
            return Ok(UsersFile::default());
        }
        serde_saphyr::from_str(yaml).context("fichier d'utilisateurs invalide")
    }
}

/// Nom de compte : lettres minuscules, chiffres, `.`, `_`, `-` ; 1 à 64 caractères.
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
}

/// Haché Argon2id (paramètres par défaut de la crate : m=19 Mio, t=2, p=1,
/// recommandation OWASP), sel aléatoire, au format PHC.
pub fn hash_password(password: &str) -> Result<String> {
    if password.chars().count() < 12 {
        bail!("mot de passe trop court (12 caractères minimum)");
    }
    Ok(Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow::anyhow!("hachage Argon2id : {e}"))?
        .to_string())
}

/// Empreinte SHA-256 (hexadécimal) d'un jeton d'API ou de session
pub fn token_sha256(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Secret aléatoire de 256 bits, en hexadécimal, préfixé (repérable dans un
/// fichier ou un journal s'il fuit).
pub fn random_token(prefix: &str) -> Result<String> {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("aléa système : {e}"))?;
    Ok(format!(
        "{prefix}{}",
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// Nouveau jeton d'API : (jeton à remettre une seule fois à l'utilisateur, empreinte à enregistrer)
pub fn new_api_token() -> Result<(String, String)> {
    let token = random_token("siem_")?;
    let sha = token_sha256(&token);
    Ok((token, sha))
}

/// Haché factice : vérifié quand le compte n'existe pas, pour que le temps de
/// réponse ne révèle pas quels comptes existent.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2llbS1sYWItZHVtbXk$6tqkI5U2kq6b3m3vRYIBNjcT0ApB6XbS7Bv6vjv3OMs";

/// Vérifie un mot de passe contre un haché Argon2id. Sans haché (compte inconnu,
/// désactivé ou sans mot de passe) un haché factice est vérifié : même coût, donc
/// le temps de réponse ne révèle pas quels comptes existent.
pub fn verify_password(hash: Option<&str>, password: &str) -> bool {
    let ok = PasswordHash::new(hash.unwrap_or(DUMMY_HASH)).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    });
    ok && hash.is_some()
}

impl UsersFile {
    /// Contrôles de l'import (AEGIS-006) : noms valides et uniques, hachés
    /// Argon2id seulement, empreintes de jeton de 64 caractères hexadécimaux
    /// et uniques. Les messages ne contiennent aucun haché ni empreinte.
    pub fn validate(&self) -> Result<()> {
        let mut names = std::collections::HashSet::new();
        let mut tokens = std::collections::HashSet::new();
        for (i, u) in self.users.iter().enumerate() {
            let n = i + 1;
            if !valid_name(&u.name) {
                bail!("entrée {n} : nom de compte invalide");
            }
            if !names.insert(u.name.as_str()) {
                bail!("entrée {n} : compte en double");
            }
            if let Some(h) = &u.password_hash {
                let parsed = PasswordHash::new(h)
                    .map_err(|_| anyhow::anyhow!("entrée {n} : haché illisible"))?;
                if parsed.algorithm.as_str() != "argon2id" {
                    bail!("entrée {n} : seul Argon2id est accepté");
                }
            }
            if let Some(t) = &u.api_token_sha256 {
                if t.len() != 64 || !t.chars().all(|c| c.is_ascii_hexdigit()) {
                    bail!("entrée {n} : empreinte de jeton invalide (64 caractères hexadécimaux)");
                }
                if !tokens.insert(t.to_ascii_lowercase()) {
                    bail!("entrée {n} : jeton d'API déjà attribué");
                }
            }
        }
        Ok(())
    }
}

/// Verrouillage temporaire après `max_failures` échecs en `window`.
/// Clés conseillées : `user:<nom>` et `ip:<adresse>`.
pub struct LoginLimiter {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    state: Mutex<HashMap<String, Attempts>>,
}

#[derive(Clone, Copy)]
struct Attempts {
    failures: u32,
    first: Instant,
    locked_until: Option<Instant>,
}

impl LoginLimiter {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        LoginLimiter {
            max_failures,
            window,
            lockout,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// `Err(durée restante)` si la clé est verrouillée
    pub fn check(&self, key: &str, now: Instant) -> std::result::Result<(), Duration> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match state.get(key).and_then(|a| a.locked_until) {
            Some(until) if until > now => Err(until - now),
            _ => Ok(()),
        }
    }

    /// Enregistre un échec ; renvoie vrai si la clé vient d'être verrouillée
    pub fn failure(&self, key: &str, now: Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // ménage : la table ne grossit pas indéfiniment (clés choisies par l'attaquant)
        if state.len() > 10_000 {
            let window = self.window;
            state.retain(|_, a| {
                now.duration_since(a.first) < window || a.locked_until.is_some_and(|u| u > now)
            });
        }
        let a = state.entry(key.to_owned()).or_insert(Attempts {
            failures: 0,
            first: now,
            locked_until: None,
        });
        if a.locked_until.is_some_and(|u| u <= now) || now.duration_since(a.first) >= self.window {
            *a = Attempts {
                failures: 0,
                first: now,
                locked_until: None,
            };
        }
        a.failures += 1;
        if a.failures >= self.max_failures && a.locked_until.is_none() {
            a.locked_until = Some(now + self.lockout);
            return true;
        }
        false
    }

    pub fn success(&self, key: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

/// Sessions navigateur en mémoire : jeton aléatoire remis dans un cookie,
/// conservé côté serveur par son empreinte. Durée absolue `ttl`. Perdues au
/// redémarrage du service (il suffit de se reconnecter).
pub struct Sessions {
    ttl: Duration,
    map: Mutex<HashMap<String, (User, Instant)>>,
}

impl Sessions {
    pub fn new(ttl: Duration) -> Self {
        Sessions {
            ttl,
            map: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn create(&self, user: User, now: Instant) -> Result<String> {
        let token = random_token("")?;
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, exp)| *exp > now);
        map.insert(token_sha256(&token), (user, now + self.ttl));
        Ok(token)
    }

    pub fn get(&self, token: &str, now: Instant) -> Option<User> {
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&token_sha256(token))
            .filter(|(_, exp)| *exp > now)
            .map(|(u, _)| u.clone())
    }

    pub fn remove(&self, token: &str) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&token_sha256(token));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "mot-de-passe-de-test";

    #[test]
    fn former_users_file_is_read_strictly() {
        let (_, sha) = new_api_token().unwrap();
        let hash = hash_password(PW).unwrap();
        let file = UsersFile::parse(&format!(
            "users:\n  - name: alice\n    role: responder\n    password_hash: \"{hash}\"\n    \
             api_token_sha256: \"{sha}\"\n  - name: bob\n    role: viewer\n    disabled: true\n"
        ))
        .unwrap();
        file.validate().unwrap();
        assert_eq!(file.users.len(), 2);
        assert_eq!(file.users[0].role, Role::Responder);
        assert!(file.users[1].disabled && file.users[1].password_hash.is_none());
        for empty in ["", "users: []\n"] {
            assert!(UsersFile::parse(empty).unwrap().users.is_empty());
        }
        for bad in [
            "users:\n  - name: eve\n    role: root\n",
            "users:\n  - name: eve\n    role: viewer\n    platform_admin: true\n",
        ] {
            assert!(UsersFile::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn legacy_roles_map_as_decided() {
        use MemberRole::*;
        assert_eq!(Role::Viewer.member_roles(), vec![Viewer]);
        assert_eq!(Role::Analyst.member_roles(), vec![Analyst]);
        assert_eq!(Role::Responder.member_roles(), vec![Analyst, Reviewer]);
        assert_eq!(
            Role::Admin.member_roles(),
            vec![Analyst, TenantAdmin, Auditor]
        );
        let responder = User {
            name: "r".into(),
            roles: Role::Responder.member_roles(),
        };
        let admin = User {
            name: "a".into(),
            roles: Role::Admin.member_roles(),
        };
        assert!(responder.can(Permission::ActionDecide));
        assert!(
            !admin.can(Permission::ActionDecide),
            "former admins lose approval"
        );
        assert!(admin.can(Permission::AuditVerify) && admin.can(Permission::Triage));
        assert!(
            !User {
                name: "n".into(),
                roles: vec![]
            }
            .can(Permission::Read)
        );
    }

    #[test]
    fn password_check_is_closed_without_a_hash() {
        let h = hash_password(PW).unwrap();
        assert!(verify_password(Some(&h), PW));
        assert!(!verify_password(Some(&h), "mauvais-mot-de-passe"));
        assert!(!verify_password(None, PW), "unknown account never verifies");
        // le haché factice est un haché Argon2id valide : même coût
        assert!(PasswordHash::new(DUMMY_HASH).is_ok());
        assert!(hash_password("court").is_err());
    }

    #[test]
    fn hashes_are_argon2id_and_salted() {
        let a = hash_password(PW).unwrap();
        let b = hash_password(PW).unwrap();
        assert!(a.starts_with("$argon2id$"));
        assert_ne!(a, b, "sel aléatoire");
    }

    #[test]
    fn invalid_files_are_refused() {
        for bad in [
            "users:\n  - name: Alice\n    role: viewer\n",
            "users:\n  - name: a\n    role: viewer\n    password_hash: md5\n",
            "users:\n  - name: a\n    role: viewer\n    api_token_sha256: abc\n",
            "users:\n  - name: a\n    role: viewer\n  - name: a\n    role: admin\n",
        ] {
            assert!(UsersFile::parse(bad).unwrap().validate().is_err(), "{bad}");
        }
        for unparsable in [
            "users:\n  - name: a\n    role: root\n",
            "users:\n  - name: a\n    role: viewer\n    inconnu: 1\n",
        ] {
            assert!(UsersFile::parse(unparsable).is_err(), "{unparsable}");
        }
        // un haché bcrypt (ou autre) est refusé : Argon2id seulement
        let bcrypt = "users:\n  - name: a\n    role: viewer\n    password_hash: \"$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW\"\n";
        assert!(UsersFile::parse(bcrypt).unwrap().validate().is_err());
        // two tokens, same digest
        let (_, sha) = new_api_token().unwrap();
        let dup = format!(
            "users:\n  - name: a\n    role: viewer\n    api_token_sha256: \"{sha}\"\n  - name: b\n    role: viewer\n    api_token_sha256: \"{sha}\"\n"
        );
        assert!(UsersFile::parse(&dup).unwrap().validate().is_err());
    }

    #[test]
    fn limiter_locks_then_releases() {
        let l = LoginLimiter::new(3, Duration::from_secs(60), Duration::from_secs(300));
        let t0 = Instant::now();
        assert!(!l.failure("user:alice", t0));
        assert!(!l.failure("user:alice", t0));
        assert!(l.check("user:alice", t0).is_ok());
        assert!(l.failure("user:alice", t0), "3e échec : verrouillage");
        assert!(l.check("user:alice", t0 + Duration::from_secs(10)).is_err());
        assert!(
            l.check("user:bob", t0).is_ok(),
            "les autres clés ne sont pas touchées"
        );
        assert!(l.check("user:alice", t0 + Duration::from_secs(301)).is_ok());
        // échecs espacés de plus que la fenêtre : pas de verrouillage
        let l = LoginLimiter::new(2, Duration::from_secs(60), Duration::from_secs(300));
        l.failure("ip:x", t0);
        assert!(!l.failure("ip:x", t0 + Duration::from_secs(61)));
        // un succès remet le compteur à zéro
        l.success("ip:x");
        assert!(!l.failure("ip:x", t0 + Duration::from_secs(62)));
    }

    #[test]
    fn sessions_expire_and_can_be_removed() {
        let s = Sessions::new(Duration::from_secs(60));
        let t0 = Instant::now();
        let u = User {
            name: "alice".into(),
            roles: Role::Responder.member_roles(),
        };
        let tok = s.create(u.clone(), t0).unwrap();
        assert_eq!(tok.len(), 64);
        assert_eq!(s.get(&tok, t0), Some(u.clone()));
        assert_eq!(s.get(&tok, t0 + Duration::from_secs(61)), None);
        let tok = s.create(u, t0).unwrap();
        s.remove(&tok);
        assert_eq!(s.get(&tok, t0), None);
        assert_eq!(s.get("inconnu", t0), None);
    }
}
