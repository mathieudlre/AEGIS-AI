//! Porte d'entrée des services web du SIEM (siem-api) :
//! sessions, limitation des essais, identification d'une
//! requête par jeton d'API ou cookie de session. Sans dépendance au framework
//! web : chaque service fait le lien avec ses en-têtes et son journal d'audit.

use crate::users::{LoginLimiter, Sessions, User};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Nom du cookie de session
pub const COOKIE: &str = "siem_session";
/// Cookie qui efface la session côté navigateur
pub const CLEAR_COOKIE: &str = "siem_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";

/// Sessions and login throttling. Accounts, roles and API tokens are not held
/// here: they are read from PostgreSQL on each request (AEGIS-006), so a
/// revocation applies at once.
pub struct Gate {
    pub sessions: Sessions,
    pub limiter: LoginLimiter,
}

/// Issue d'une tentative de connexion
#[derive(Debug)]
pub enum Login {
    /// Compte ou adresse verrouillés : aucune vérification faite
    Locked,
    /// Identifiants refusés ; `locked_now` : ce refus déclenche le verrouillage
    Refused { locked_now: bool },
    /// Session ouverte : cookie à poser
    Opened { user: User, cookie: String },
}

/// Nom de compte tel qu'il sera journalisé : borné, minuscules, caractères sûrs
pub fn clean_name(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Jeton de session lu dans un ou plusieurs en-têtes `Cookie`
pub fn session_token<'a>(cookie_headers: impl IntoIterator<Item = &'a str>) -> Option<String> {
    cookie_headers
        .into_iter()
        .flat_map(|v| v.split(';'))
        .find_map(|c| {
            c.trim()
                .strip_prefix(&format!("{COOKIE}="))
                .map(str::to_owned)
        })
        .filter(|t| !t.is_empty())
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

impl Gate {
    /// 8 h de session ; 5 échecs en 15 min verrouillent 15 min (compte et adresse)
    pub fn new() -> Self {
        Gate {
            sessions: Sessions::new(Duration::from_secs(8 * 3600)),
            limiter: LoginLimiter::new(5, Duration::from_secs(900), Duration::from_secs(900)),
        }
    }

    /// Jeton d'API présenté (`Authorization: Bearer`), s'il y en a un
    pub fn bearer(authorization: Option<&str>) -> Option<&str> {
        authorization
            .and_then(|a| a.strip_prefix("Bearer "))
            .map(str::trim)
    }

    /// Utilisateur enregistré dans la session désignée par les cookies. Le nom
    /// seul est digne de confiance : l'appelant relit le compte et ses rôles.
    pub fn session_user<'a>(
        &self,
        cookie_headers: impl IntoIterator<Item = &'a str>,
    ) -> Option<User> {
        session_token(cookie_headers).and_then(|t| self.sessions.get(&t, Instant::now()))
    }

    /// Ferme la session désignée par les cookies ; renvoie son utilisateur
    pub fn logout<'a>(&self, cookie_headers: impl IntoIterator<Item = &'a str>) -> Option<User> {
        let token = session_token(cookie_headers)?;
        let user = self.sessions.get(&token, Instant::now());
        self.sessions.remove(&token);
        user
    }

    /// Avant toute vérification : compte ou adresse verrouillés ?
    pub fn is_locked(&self, name: &str, source: &str) -> bool {
        let now = Instant::now();
        self.limiter.check(&format!("user:{name}"), now).is_err()
            || self.limiter.check(&format!("ip:{source}"), now).is_err()
    }

    /// Enregistre un échec ; vrai si ce refus déclenche le verrouillage
    pub fn record_failure(&self, name: &str, source: &str) -> bool {
        let now = Instant::now();
        let locked_now = self.limiter.failure(&format!("user:{name}"), now)
            | self.limiter.failure(&format!("ip:{source}"), now);
        if locked_now {
            warn!(user = %name, source, "connexion : verrouillage après des échecs répétés");
        }
        locked_now
    }

    /// Mot de passe vérifié par l'appelant : ouvre la session
    pub fn open_session(&self, user: User) -> Login {
        let now = Instant::now();
        self.limiter.success(&format!("user:{}", user.name));
        match self.sessions.create(user.clone(), now) {
            Ok(token) => {
                info!(user = %user.name, roles = ?user.role_names(), "connexion");
                Login::Opened {
                    cookie: format!(
                        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
                        self.sessions.ttl().as_secs()
                    ),
                    user,
                }
            }
            Err(e) => {
                error!("session : {e:#}");
                Login::Refused { locked_now: false }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::MemberRole;

    fn user() -> User {
        User {
            name: "rita".into(),
            roles: vec![MemberRole::Analyst],
        }
    }

    #[test]
    fn cookie_parsing_and_name_cleaning() {
        assert_eq!(
            session_token(["a=1; siem_session=abc ; b=2"]),
            Some("abc".into())
        );
        assert_eq!(
            session_token(["x=1", "siem_session=def"]),
            Some("def".into())
        );
        assert_eq!(session_token(["siem_session="]), None);
        assert_eq!(session_token(Vec::<&str>::new()), None);
        assert_eq!(clean_name("  Rita<script> "), "ritascript");
        assert_eq!(clean_name(&"a".repeat(100)).len(), 64);
        assert_eq!(Gate::bearer(Some("Bearer  abc ")), Some("abc"));
        assert_eq!(Gate::bearer(Some("Basic abc")), None);
        assert_eq!(Gate::bearer(None), None);
    }

    #[test]
    fn session_open_identify_logout() {
        let g = Gate::new();
        let Login::Opened { cookie, .. } = g.open_session(user()) else {
            panic!("session refusée")
        };
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        let pair = cookie.split(';').next().unwrap();
        assert_eq!(g.session_user([pair]).unwrap().name, "rita");
        assert_eq!(g.session_user(["siem_session=inconnu"]), None);
        assert_eq!(g.logout([pair]).unwrap().name, "rita");
        assert_eq!(g.session_user([pair]), None);
    }

    #[test]
    fn repeated_failures_lock_the_account_and_the_address() {
        let g = Gate::new();
        assert!(!g.is_locked("rita", "10.0.0.2"));
        for _ in 0..5 {
            g.record_failure("rita", "10.0.0.2");
        }
        assert!(
            g.is_locked("rita", "10.0.0.3"),
            "account locked from any address"
        );
        assert!(
            g.is_locked("autre", "10.0.0.2"),
            "address locked for any account"
        );
        assert!(!g.is_locked("autre", "10.0.0.9"));
    }
}
