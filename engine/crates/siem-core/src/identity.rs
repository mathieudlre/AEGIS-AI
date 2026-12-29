//! ADR-012. The broker subject comes from the authenticated subscription.
//! Tenant and connector must never be taken from fields in an event.
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const DEFAULT_TENANT_ID: Uuid = Uuid::from_u128(0x5e1e_a1e7_0000_4000_8000_0000_0000_0001);

#[derive(Debug, PartialEq, Eq)]
pub struct EventIdentity {
    pub key: String,
    pub fingerprint: String,
}

fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(out, "{byte:02x}").expect("writing to a String");
    }
    out
}

// Only adapters with a documented, per-record UUID qualify. In particular
// Windows event codes are shared by many records.
fn source_uuid(subject: &str, raw: &Value) -> Option<Uuid> {
    let dataset = raw.pointer("/event/dataset")?.as_str()?;
    match (subject, dataset) {
        ("events.aws", "aws.cloudtrail") | ("events.o365", "o365.audit") => {
            let id = Uuid::parse_str(raw.pointer("/event/id")?.as_str()?).ok()?;
            (!id.is_nil()).then_some(id)
        }
        _ => None,
    }
}

/// Check consistency across the Vector/Rust boundary. This is not authentication:
/// publishers are restricted by NATS ACLs and Vector replaces supplied digests.
pub fn valid_envelope(raw: &Value) -> bool {
    let Some(value) = raw.pointer("/siem/original_sha256") else {
        // Legacy messages can only be re-keyed from a complete original.
        return !raw["tags"]
            .as_array()
            .is_some_and(|tags| tags.iter().any(|t| t == "original_truncated"));
    };
    let Some(digest) = value.as_str() else {
        return false;
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return false;
    }
    let tuple = ("v1", "transport", &raw["event"]["module"], digest);
    raw["event"]["hash"] == sha256(&serde_json::to_vec(&tuple).expect("scalar tuple"))
}

fn fingerprint(raw: &Value) -> String {
    if let Some(full) = raw.pointer("/siem/original_sha256").and_then(Value::as_str) {
        return full.to_owned();
    }
    if let Some(original) = raw
        .pointer("/event/original")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        // Old Vector messages have lost the syslog header in event.original.
        // Use the source fields still present rather than merging equal MSGs.
        if raw["event"]["module"] == "system" {
            let fields = (
                "legacy-syslog",
                &raw["host"]["name"],
                &raw["@timestamp"],
                &raw["log"]["syslog"],
                original,
            );
            return sha256(&serde_json::to_vec(&fields).expect("JSON fields"));
        }
        // Vector encodes structured originals before enrichment. Opaque lines
        // are byte significant, even if they happen to look like JSON.
        return sha256(original.as_bytes());
    }
    // Native ECS producers (e.g. UEBA) send no event.original.
    let mut source = raw.clone();
    if let Some(Value::Object(event)) = source.get_mut("event") {
        event.remove("ingested");
        event.remove("hash");
    }
    source.sort_all_objects();
    sha256(source.to_string().as_bytes())
}

/// Invalid payloads may not be JSON. Scope the raw bytes to the input route.
pub fn dead_letter_id(subject: &str, payload: &[u8]) -> String {
    let tuple = ("v1", "dlq", DEFAULT_TENANT_ID, subject, sha256(payload));
    sha256(&serde_json::to_vec(&tuple).expect("scalar tuple"))
}

impl EventIdentity {
    pub fn derive(tenant: Uuid, subject: &str, raw: &Value) -> Self {
        let fingerprint = fingerprint(raw);
        let (kind, value) = match source_uuid(subject, raw) {
            Some(id) => ("uuid", id.to_string()),
            None => ("sha256", fingerprint.clone()),
        };
        let tuple = ("v1", "event", tenant, subject, kind, value);
        let key = sha256(&serde_json::to_vec(&tuple).expect("scalar tuple"));
        Self { key, fingerprint }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_syslog_same_text_different_source_records() {
        let derive = |host: &str, time: &str| {
            EventIdentity::derive(
                DEFAULT_TENANT_ID,
                "events.system",
                &json!({"event":{"module":"system","original":"sudo id"},"host":{"name":host},"@timestamp":time}),
            )
        };
        let first = derive("server1", "2026-01-01T10:00:00Z");
        assert_ne!(first.key, derive("server2", "2026-01-01T10:00:00Z").key);
        assert_ne!(first.key, derive("server1", "2026-01-02T10:00:00Z").key);
        assert_eq!(first, derive("server1", "2026-01-01T10:00:00Z"));
    }

    #[test]
    fn full_digest_precedes_truncation() {
        let prefix = "x".repeat(32768);
        let make = |suffix: &str| {
            let digest = sha256(format!("{prefix}{suffix}").as_bytes());
            let transport = sha256(format!(r#"["v1","transport","system","{digest}"]"#).as_bytes());
            let raw = json!({"event":{"module":"system","original":prefix,"hash":transport},
                "tags":["original_truncated"],"siem":{"original_sha256":digest}});
            assert!(valid_envelope(&raw));
            EventIdentity::derive(DEFAULT_TENANT_ID, "events.system", &raw)
        };
        assert_ne!(make("a").key, make("b").key);
        assert_eq!(make("a"), make("a"));
    }

    #[test]
    fn dead_letters_are_scoped_by_route_and_content() {
        let id = dead_letter_id("events.system", b"bad");
        assert_ne!(id, dead_letter_id("events.aws", b"bad"));
        assert_ne!(id, dead_letter_id("events.system", b"other"));
    }

    #[test]
    fn stable_scope_and_opaque_original() {
        let mut raw = json!({"event":{"module":"system","original":"ligne brute","id":"4624"}, "siem":{"original_sha256":sha256(b"ligne brute")}});
        let identify = |v: &Value| EventIdentity::derive(DEFAULT_TENANT_ID, "events.system", v);
        let first = identify(&raw);
        assert_eq!(
            first.key,
            "1ff1133baedea50cc19f444e2dfabb9a3c0cbe5fe938001ae13c88baf8eae4e0"
        );
        raw["host"] = json!({"name":"other"});
        raw["@timestamp"] = json!("2030-01-01T00:00:00Z");
        raw["event"]["hash"] = json!("untrusted");
        raw["tenant_id"] = json!("untrusted");
        assert_eq!(first, identify(&raw));
        assert_ne!(
            first.key,
            EventIdentity::derive(Uuid::nil(), "events.system", &raw).key
        );
        assert_ne!(
            first.key,
            EventIdentity::derive(DEFAULT_TENANT_ID, "events.windows", &raw).key
        );
        raw["event"]["original"] = json!("ligne brute ");
        raw["siem"]["original_sha256"] = json!(sha256(b"ligne brute "));
        assert_ne!(first.key, identify(&raw).key);
    }

    #[test]
    fn cloud_source_id_does_not_hide_changed_content() {
        let mut raw = json!({"event":{"dataset":"aws.cloudtrail","id":"d80a62de-6205-451a-b757-2109eb414cc2","original":"a"}});
        let derive =
            |subject: &str, v: &Value| EventIdentity::derive(DEFAULT_TENANT_ID, subject, v);
        let a = derive("events.aws", &raw);
        let windows = derive("events.windows", &raw);
        raw["event"]["original"] = json!("b");
        let b = derive("events.aws", &raw);
        assert_eq!(a.key, b.key);
        assert_ne!(a.fingerprint, b.fingerprint);
        assert_ne!(windows.key, derive("events.windows", &raw).key);
    }
}
