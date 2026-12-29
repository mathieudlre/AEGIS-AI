//! NATS transport only. PostgreSQL and OpenSearch keep the full alert.
use crate::opensearch::Disposition;
use anyhow::{Result, ensure};
use async_nats::HeaderMap;
use serde_json::json;
use siem_core::Alert;

pub struct Publication {
    pub subject: String,
    pub headers: HeaderMap,
    pub payload: Vec<u8>,
}

// async-nats keeps HeaderMap::wire_len private. HPUB counts the entire
// NATS/1.0 header block, including each CRLF and the final blank line.
fn header_size(headers: &HeaderMap) -> usize {
    let mut size = b"NATS/1.0\r\n\r\n".len();
    for (key, values) in headers.iter() {
        let name: &str = key.as_ref();
        for value in values {
            size += name.len() + b": ".len() + value.as_str().len() + 2;
        }
    }
    size
}

pub fn prepare(a: &Alert, result: &Disposition, limit: usize) -> Result<Publication> {
    let mut headers = HeaderMap::new();
    headers.insert("Nats-Msg-Id", a.event.id.as_str());
    let subject = match result {
        Disposition::Indexed => format!("alerts.{}", a.siem.level),
        Disposition::Rejected(status) => {
            headers.insert("Siem-OpenSearch-Status", status.to_string().as_str());
            "dlq.alerts".to_owned()
        }
    };
    let budget = limit.saturating_sub(header_size(&headers));
    let mut payload = serde_json::to_vec(a)?;
    if payload.len() > budget {
        let original_bytes = payload.len();
        // Endpoints contain only typed IPs and ports. Keep the host for triage,
        // but never manufacture a partial account name for disable_account.
        let host = a
            .host
            .as_ref()
            .and_then(|h| h.name.as_deref())
            .map(|name| json!({"name": name.chars().take(256).collect::<String>()}));
        // Keep only complete, bounded account names: automation may use this
        // value as a target, so never publish a truncated name.
        let user = a
            .user
            .as_ref()
            .and_then(|u| u.name.as_deref())
            .filter(|name| name.chars().count() <= 256)
            .map(|name| json!({"name": name}));
        payload = serde_json::to_vec(&json!({
            "@timestamp": a.timestamp,
            "event": a.event,
            "host": host,
            "user": user,
            "source": a.source,
            "destination": a.destination,
            "rule": {
                "id": a.rule.id, "ruleset": a.rule.ruleset,
                "name": a.rule.name.chars().take(256).collect::<String>()
            },
            "message": "Alerte réduite pour le transport NATS",
            "tags": ["nats_truncated"],
            "siem": {
                "source_event": null, "source_event_id": a.siem.source_event_id,
                "level": a.siem.level, "truncated": true, "original_bytes": original_bytes
            }
        }))?;
        ensure!(
            payload.len() <= budget,
            "limite NATS insuffisante pour l’alerte réduite"
        );
        tracing::warn!(alert_id = %a.event.id, original_bytes, limit, "alerte réduite pour NATS");
    }
    Ok(Publication {
        subject,
        headers,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use siem_core::{EcsEvent, Level, RuleMatch};

    #[test]
    fn oversized_then_normal_on_both_routes() {
        let rule = RuleMatch {
            rule_id: "r1".into(),
            title: "synthetic".into(),
            description: None,
            level: Level::Low,
            tags: vec![],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        let build = |name: &str, host: &str, key: &str| {
            let raw = json!({
                "user":{
                    "name":name, "id":"source-user-id",
                    "target":{"name":"target-user", "id":"target-user-id"}
                },
                "host":{"name":host},
                "source":{"ip":"192.0.2.7","port":1234},
                "destination":{"ip":"2001:db8::4","port":443}
            });
            Alert::from_match(
                &rule,
                &EcsEvent::from_value(&raw).unwrap(),
                &raw,
                key,
                chrono::Utc::now(),
            )
        };
        let big = build(&"x".repeat(550_000), "workstation-7", "one");
        let huge_host = build("operator", &"é".repeat(550_000), "host");
        let username_256 = build(&"é".repeat(256), &"z".repeat(550_000), "user-256");
        let username_257 = build(&"é".repeat(257), &"z".repeat(550_000), "user-257");
        let small = build("normal", "workstation-7", "two");
        let limit = 1 << 20;
        let size = serde_json::to_vec(&big).unwrap().len();
        assert!(size > limit);
        for (result, subject) in [
            (Disposition::Indexed, "alerts.low"),
            (Disposition::Rejected(400), "dlq.alerts"),
        ] {
            for a in [&big, &huge_host, &username_256, &username_257, &small] {
                let p = prepare(a, &result, limit).unwrap();
                assert_eq!(p.subject, subject);
                assert_eq!(p.headers.get("Nats-Msg-Id").unwrap().as_str(), a.event.id);
                assert_eq!(
                    p.headers.get("Siem-OpenSearch-Status").map(|v| v.as_str()),
                    (subject == "dlq.alerts").then_some("400")
                );
                assert!(p.payload.len() + header_size(&p.headers) <= limit);
                let decoded: Alert = serde_json::from_slice(&p.payload).unwrap();
                assert_eq!(decoded.event.id, a.event.id);
                assert_eq!(decoded.rule.id, a.rule.id);
                assert_eq!(decoded.siem.level, a.siem.level);
                if a.event.id == small.event.id {
                    assert_eq!(decoded, small);
                } else {
                    let doc: serde_json::Value = serde_json::from_slice(&p.payload).unwrap();
                    assert_eq!(
                        doc["siem"]["original_bytes"],
                        serde_json::to_vec(a).unwrap().len()
                    );
                    let expected = if a.event.id == huge_host.event.id {
                        "é".repeat(256)
                    } else if a.event.id == username_256.event.id
                        || a.event.id == username_257.event.id
                    {
                        "z".repeat(256)
                    } else {
                        "workstation-7".to_owned()
                    };
                    assert_eq!(doc["host"]["name"], expected);
                    assert_eq!(doc["source"]["ip"], "192.0.2.7");
                    assert_eq!(doc["destination"]["ip"], "2001:db8::4");
                    assert_eq!(decoded.source, a.source);
                    assert_eq!(decoded.destination, a.destination);
                    let expected_user = match a.event.id.as_str() {
                        id if id == huge_host.event.id => Some("operator".to_owned()),
                        id if id == username_256.event.id => Some("é".repeat(256)),
                        _ => None,
                    };
                    assert_eq!(doc["user"]["name"].as_str(), expected_user.as_deref());
                    assert!(doc["user"].get("id").is_none());
                    assert!(doc["user"].get("target").is_none());
                    assert_eq!(doc["siem"]["truncated"], true);
                    assert!(decoded.siem.source_event.is_null());
                    assert_eq!(
                        decoded.user.as_ref().and_then(|u| u.name.as_deref()),
                        expected_user.as_deref()
                    );
                }
            }
        }
        let padded = build(&"x".repeat(1000), "workstation-7", "three");
        let bytes = serde_json::to_vec(&padded).unwrap();
        let boundary =
            bytes.len() + format!("NATS/1.0\r\nNats-Msg-Id: {}\r\n\r\n", padded.event.id).len();
        assert_eq!(
            prepare(&padded, &Disposition::Indexed, boundary)
                .unwrap()
                .payload,
            bytes
        );
        assert!(
            prepare(&padded, &Disposition::Indexed, boundary - 1)
                .unwrap()
                .payload
                .len()
                < bytes.len()
        );
        assert!(
            prepare(&padded, &Disposition::Rejected(400), boundary)
                .unwrap()
                .payload
                .len()
                < bytes.len()
        );
        assert!(prepare(&padded, &Disposition::Indexed, 10).is_err());
    }
}
