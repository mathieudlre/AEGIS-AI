//! Écriture des alertes dans OpenSearch via l'API `_bulk`.
//!
//! On parle directement HTTP (reqwest) plutôt que d'utiliser un client
//! OpenSearch : l'API bulk tient en quelques lignes et reste visible.
//! Format NDJSON : une ligne d'action, puis une ligne de document.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use siem_core::Alert;

pub struct OpenSearch {
    http: reqwest::Client,
    url: String,
    user: String,
    password: String,
}

impl OpenSearch {
    /// `ca_file` : certificat de l'autorité du lab (certs-init) ; le certificat
    /// d'OpenSearch est alors VÉRIFIÉ. `tls_insecure` ne sert qu'au dépannage.
    pub fn new(
        url: &str,
        user: &str,
        password: &str,
        ca_file: Option<&std::path::Path>,
        tls_insecure: bool,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(tls_insecure)
            .timeout(std::time::Duration::from_secs(30));
        if let Some(path) = ca_file {
            let pem = std::fs::read(path)
                .with_context(|| format!("lecture de la CA {}", path.display()))?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        let http = builder.build()?;
        Ok(OpenSearch {
            http,
            url: url.trim_end_matches('/').to_owned(),
            user: user.to_owned(),
            password: password.to_owned(),
        })
    }

    /// Indexe les alertes. `_id` = identifiant déterministe de l'alerte :
    /// une réécriture après redistribution remplace le document, sans doublon.
    pub async fn index_alerts(&self, alerts: &[Alert]) -> Result<Vec<Disposition>> {
        if alerts.is_empty() {
            return Ok(vec![]);
        }
        let body = bulk_body(alerts)?;
        let resp = self
            .http
            .post(format!("{}/_bulk", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .header("Content-Type", "application/x-ndjson")
            .body(body)
            .send()
            .await
            .context("requête _bulk")?;
        let status = resp.status();
        if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE {
            // A proxy can reject a whole request before OpenSearch sees it.
            // Split in order and quarantine only an individually oversized item.
            if alerts.len() == 1 {
                return Ok(vec![Disposition::Rejected(413)]);
            }
            let (left, right) = alerts.split_at(alerts.len() / 2);
            let mut results = Box::pin(self.index_alerts(left)).await?;
            results.extend(Box::pin(self.index_alerts(right)).await?);
            return Ok(results);
        }
        if !status.is_success() {
            bail!("_bulk HTTP {status}");
        }
        let json: Value = resp.json().await.context("réponse _bulk illisible")?;
        check_bulk(&json, alerts)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Disposition {
    Indexed,
    Rejected(u16),
}

fn check_bulk(response: &Value, alerts: &[Alert]) -> Result<Vec<Disposition>> {
    let items = response["items"].as_array().context("_bulk incomplet")?;
    anyhow::ensure!(items.len() == alerts.len(), "_bulk incomplet");
    let mut results = Vec::with_capacity(items.len());
    for (item, alert) in items.iter().zip(alerts) {
        let index = &item["index"];
        anyhow::ensure!(
            index["_id"] == alert.event.id,
            "_bulk identifiant inattendu"
        );
        let status = index["status"].as_u64().context("_bulk sans statut")?;
        // Never expose error.reason, which can include the source document.
        let kind = index["error"]["type"].as_str();
        results.push(match (status, kind) {
            (200 | 201, _) if index["error"].is_null() => Disposition::Indexed,
            (
                400,
                Some(
                    "mapper_parsing_exception"
                    | "document_parsing_exception"
                    | "illegal_argument_exception",
                ),
            )
            | (413, Some("content_too_long_exception")) => Disposition::Rejected(status as u16),
            _ => bail!(
                "_bulk document {} HTTP {status}, livraison à reprendre",
                alert.event.id
            ),
        });
    }
    let errors = results
        .iter()
        .any(|r| matches!(r, Disposition::Rejected(_)));
    anyhow::ensure!(
        response["errors"] == errors,
        "_bulk indicateur errors incohérent"
    );
    Ok(results)
}

impl OpenSearch {
    /// Indexe un document isolé (identifiant attribué par OpenSearch).
    pub async fn index_document(&self, index: &str, doc: &Value) -> Result<()> {
        let resp = self
            .http
            .post(format!("{}/{index}/_doc", self.url))
            .basic_auth(&self.user, Some(&self.password))
            .json(doc)
            .send()
            .await
            .context("indexation d'un document")?;
        if !resp.status().is_success() {
            bail!(
                "HTTP {} : {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        Ok(())
    }
}

fn bulk_body(alerts: &[Alert]) -> Result<String> {
    let mut body = String::new();
    for a in alerts {
        body.push_str(&json!({"index": {"_index": a.index_name(), "_id": a.event.id}}).to_string());
        body.push('\n');
        body.push_str(&serde_json::to_string(a)?);
        body.push('\n');
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use siem_core::{EcsEvent, Level, RuleMatch};

    fn synthetic_alert() -> Alert {
        let m = RuleMatch {
            rule_id: "r1".into(),
            title: "t".into(),
            description: None,
            level: Level::Low,
            tags: vec![],
            author: None,
            references: vec![],
            matched_selections: vec![],
        };
        let raw = json!({});
        let ev = EcsEvent::from_value(&raw).unwrap();
        Alert::from_match(&m, &ev, &raw, "1", chrono::Utc::now())
    }

    #[tokio::test]
    async fn oversized_bulk_preserves_order_and_indexes_small_neighbor() {
        use wiremock::{
            Mock, MockServer, ResponseTemplate,
            matchers::{body_string_contains, path},
        };
        let server = MockServer::start().await;
        let mut large = synthetic_alert();
        large.message = "simulate-oversize".into();
        let mut small = synthetic_alert();
        small.event.id = "small".into();
        Mock::given(path("/_bulk"))
            .and(body_string_contains("simulate-oversize"))
            .respond_with(ResponseTemplate::new(413))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path("/_bulk"))
            .and(body_string_contains("small"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "errors":false, "items":[{"index":{"_id":"small","status":201}}]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = OpenSearch::new(&server.uri(), "test", "synthetic", None, false).unwrap();
        assert_eq!(
            client.index_alerts(&[large, small]).await.unwrap(),
            [Disposition::Rejected(413), Disposition::Indexed]
        );
    }

    #[test]
    fn bulk_body_is_ndjson_with_deterministic_ids() {
        let a = synthetic_alert();
        let alerts = std::slice::from_ref(&a);
        let ok = json!({"errors":false,"items":[{"index":{"_id":a.event.id,"status":201}}]});
        check_bulk(&ok, alerts).unwrap();
        for bad in [
            json!({"errors":false}),
            json!({"errors":false,"items":[]}),
            json!({"errors":false,"items":[{"index":{"_id":"wrong","status":200}}]}),
            json!({"errors":false,"items":[{"index":{"_id":a.event.id,"status":429}}]}),
        ] {
            assert!(check_bulk(&bad, alerts).is_err());
        }
        let mut other = a.clone();
        other.event.id = "second".into();
        let pair = [a.clone(), other];
        let mut mixed = json!({"errors":true,"items":[
            {"index":{"_id":a.event.id,"status":400,"error":{"type":"mapper_parsing_exception","reason":"PRIVATE"}}},
            {"index":{"_id":"second","status":201}}
        ]});
        assert_eq!(
            check_bulk(&mixed, &pair).unwrap(),
            [Disposition::Rejected(400), Disposition::Indexed]
        );
        mixed["errors"] = json!(false);
        assert!(check_bulk(&mixed, &pair).is_err());
        mixed["errors"] = json!(true);
        mixed["items"][0]["index"]["error"]["type"] = json!("unknown");
        for status in [400, 401, 403, 429, 503] {
            mixed["items"][0]["index"]["status"] = json!(status);
            assert!(
                !check_bulk(&mixed, &pair)
                    .unwrap_err()
                    .to_string()
                    .contains("PRIVATE")
            );
        }
        let body = bulk_body(alerts).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 2);
        let action: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(action["index"]["_id"], a.event.id);
        assert!(
            body.ends_with('\n'),
            "le bulk NDJSON doit finir par un saut de ligne"
        );
    }
}
