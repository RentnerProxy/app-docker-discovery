use std::{collections::BTreeSet, net::IpAddr, num::NonZeroU16};

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Issue, MAX_CANDIDATE_BYTES, MAX_CONTAINERS, labels, reconciliation::bindings::hex_digest,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Fact {
    container_id: String,
    #[serde(deserialize_with = "required_nullable")]
    source: Option<Source>,
    #[serde(deserialize_with = "required_nullable")]
    domains: Option<Vec<String>>,
    #[serde(deserialize_with = "required_nullable")]
    scheme: Option<Scheme>,
    port: Port,
    network: Network,
    #[serde(deserialize_with = "required_nullable")]
    target: Option<ObservedTarget>,
    running: bool,
    paused: bool,
    restarting: bool,
    unsupported_label: bool,
    unsupported_orchestrator: bool,
    certificate: Reference,
    access_policy: Reference,
    tls_server_name: Reference,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Source {
    Label { value: String },
    Name { value: String },
    Compose { project: String, service: String },
}

impl Source {
    fn identity(self) -> Option<String> {
        match self {
            Self::Label { value } if labels::network_name(&value) => Some(format!("label:{value}")),
            Self::Name { value } if labels::network_name(&value) => Some(format!("name:{value}")),
            Self::Compose { project, service }
                if labels::network_name(&project) && labels::network_name(&service) =>
            {
                Some(format!("compose:{project}/{service}"))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scheme {
    Http,
    Https,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Port {
    Valid,
    Missing,
    Ambiguous,
    Invalid,
}

impl Port {
    fn issue(&self) -> Option<Issue> {
        match self {
            Self::Valid => None,
            Self::Missing => Some(Issue::MissingPort),
            Self::Ambiguous => Some(Issue::AmbiguousPort),
            Self::Invalid => Some(Issue::InvalidPort),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Network {
    Valid,
    UnsupportedMode,
    Invalid,
    Missing,
    Ambiguous,
    MissingAddress,
}

impl Network {
    fn issue(&self) -> Option<Issue> {
        match self {
            Self::Valid => None,
            Self::UnsupportedMode => Some(Issue::UnsupportedNetworkMode),
            Self::Invalid => Some(Issue::InvalidNetwork),
            Self::Missing => Some(Issue::MissingNetwork),
            Self::Ambiguous => Some(Issue::AmbiguousNetwork),
            Self::MissingAddress => Some(Issue::MissingAddress),
        }
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Reference {
    Absent,
    Valid,
    Invalid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedTarget {
    scheme: Scheme,
    address: String,
    port: NonZeroU16,
    network: String,
}

struct Projection {
    container_id: String,
    source_id: Option<String>,
    domains: Vec<String>,
    target: Option<(Scheme, String, u16, String)>,
    issues: Vec<Issue>,
}

impl Fact {
    fn project(self) -> Option<Projection> {
        if !labels::container_id(&self.container_id) {
            return None;
        }
        let source_id = match self.source {
            Some(source) => Some(source.identity()?),
            None => None,
        };
        let invalid_domains = self.domains.is_none();
        let mut domains = self.domains.unwrap_or_default();
        if !invalid_domains {
            if !(1..=labels::MAX_DOMAINS).contains(&domains.len())
                || domains
                    .iter()
                    .any(|value| !labels::canonical_proxy_domain(value))
            {
                return None;
            }
            domains.sort_unstable();
            if domains.windows(2).any(|pair| pair[0] == pair[1]) {
                return None;
            }
        }

        let port_issue = self.port.issue();
        let network_issue = self.network.issue();
        let inferred_scheme = self
            .scheme
            .filter(|_| port_issue.is_none() && network_issue.is_none());
        let target = match (inferred_scheme, self.target) {
            (Some(scheme), Some(target))
                if scheme == target.scheme
                    && labels::network_name(&target.network)
                    && canonical_usable_address(&target.address) =>
            {
                Some((scheme, target.address, target.port.get(), target.network))
            }
            (None, None) => None,
            _ => return None,
        };
        let invalid_tls_name = if self.scheme == Some(Scheme::Https) {
            self.tls_server_name != Reference::Valid
        } else {
            self.tls_server_name != Reference::Absent
        };

        // This is the order of the Platform's label interpreter. Inventory conflicts follow it.
        let issues = [
            source_id.is_none().then_some(Issue::InvalidSource),
            self.unsupported_label.then_some(Issue::UnsupportedLabel),
            self.unsupported_orchestrator
                .then_some(Issue::UnsupportedOrchestrator),
            invalid_domains.then_some(Issue::InvalidDomains),
            self.scheme.is_none().then_some(Issue::InvalidProtocol),
            port_issue,
            network_issue,
            (!self.running || self.paused || self.restarting).then_some(Issue::ContainerNotRunning),
            (self.certificate == Reference::Invalid).then_some(Issue::InvalidCertificateReference),
            (self.access_policy == Reference::Invalid)
                .then_some(Issue::InvalidAccessPolicyReference),
            invalid_tls_name.then_some(Issue::InvalidUpstreamTlsName),
        ]
        .into_iter()
        .flatten()
        .collect();
        Some(Projection {
            container_id: self.container_id,
            source_id,
            domains,
            target,
            issues,
        })
    }
}

/// Validate the complete broker projection before exposing any selectable sources.
pub(crate) fn verified_sources(facts: Vec<Fact>, expected_hash: &str) -> Option<BTreeSet<String>> {
    selectable_sources(facts, Some(expected_hash))
}

/// Interpret a complete observation. Only v1 requires agreement with a legacy candidate digest.
pub(crate) fn selectable_sources(
    facts: Vec<Fact>,
    expected_hash: Option<&str>,
) -> Option<BTreeSet<String>> {
    if facts.len() > MAX_CONTAINERS || expected_hash.is_some_and(|hash| !labels::hex_digest(hash)) {
        return None;
    }
    let mut rows: Vec<_> = facts
        .into_iter()
        .map(Fact::project)
        .collect::<Option<_>>()?;
    rows.sort_unstable_by(|a, b| a.container_id.cmp(&b.container_id));
    if rows
        .windows(2)
        .any(|pair| pair[0].container_id == pair[1].container_id)
    {
        return None;
    }
    labels::mark_conflicts(rows.iter_mut().map(|row| {
        (
            row.source_id.as_deref(),
            row.domains.as_slice(),
            &mut row.issues,
        )
    }));
    let projection: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                &r.container_id,
                &r.source_id,
                &r.domains,
                &r.target,
                &r.issues,
            )
        })
        .collect();
    let encoded = serde_json::to_vec(&projection).ok()?;
    if encoded.len() > MAX_CANDIDATE_BYTES
        || expected_hash.is_some_and(|hash| hex_digest(&Sha256::digest(encoded)) != hash)
    {
        return None;
    }
    Some(
        rows.into_iter()
            .filter(|row| row.issues.is_empty() && row.target.is_some())
            .filter_map(|row| row.source_id)
            .collect(),
    )
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

fn canonical_usable_address(value: &str) -> bool {
    value.parse::<IpAddr>().is_ok_and(|address| {
        value == address.to_string()
            && !address.is_unspecified()
            && !address.is_loopback()
            && !address.is_multicast()
            && match address {
                IpAddr::V4(address) => !address.is_link_local(),
                IpAddr::V6(address) => {
                    !address.is_unicast_link_local() && address.to_ipv4_mapped().is_none()
                }
            }
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const PROJECTION_HASH: &str =
        "1893cc08d28e8a1fd0dce1eb466f56388b1a29d2c524161f7c8ce4598ac08cd7";
    const EMPTY_HASH: &str = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945";
    const FIRST_HASH: &str = "01ad4a8eef500535147d86c3a19bd39a5f0e9ab0af353e725fc1d3128e4c935a";

    fn fact(id: char, source: Value, domains: Value) -> Value {
        json!({
            "containerId": id.to_string().repeat(64),
            "source": source, "domains": domains, "scheme": "http",
            "port": "valid", "network": "valid",
            "target": {"scheme": "http", "address": "10.0.0.2", "port": 8080, "network": "front"},
            "running": true, "paused": false, "restarting": false,
            "unsupportedLabel": false, "unsupportedOrchestrator": false,
            "certificate": "absent", "accessPolicy": "absent", "tlsServerName": "absent"
        })
    }

    fn first() -> Value {
        let mut row = fact(
            'a',
            json!({"kind":"name","value":"alpha"}),
            json!(["z.test", "a.test"]),
        );
        row["target"]["address"] = json!("2001:db8::10");
        row
    }

    fn parse(facts: Vec<Value>) -> Vec<Fact> {
        serde_json::from_value(Value::Array(facts)).unwrap()
    }

    #[test]
    fn matches_the_platform_projection_and_filters_invalid_and_conflicting_sources() {
        let compose = json!({"kind":"compose","project":"demo","service":"site"});
        let second = fact('b', compose.clone(), json!(["shared.test"]));
        let mut third = fact('c', compose, json!(["shared.test"]));
        third["scheme"] = json!("https");
        third["target"]["scheme"] = json!("https");
        third["unsupportedLabel"] = json!(true);
        third["paused"] = json!(true);
        third["certificate"] = json!("invalid");

        let mut fourth = fact('d', Value::Null, Value::Null);
        fourth["scheme"] = Value::Null;
        fourth["target"] = Value::Null;
        fourth["port"] = json!("missing");
        fourth["network"] = json!("unsupported_mode");
        fourth["running"] = json!(false);
        fourth["unsupportedOrchestrator"] = json!(true);
        fourth["accessPolicy"] = json!("invalid");
        fourth["tlsServerName"] = json!("valid");

        let mut fifth = fact(
            'e',
            json!({"kind":"label","value":"secure"}),
            json!(["secure.test"]),
        );
        fifth["scheme"] = json!("https");
        fifth["target"]["scheme"] = json!("https");
        fifth["tlsServerName"] = json!("valid");
        fifth["certificate"] = json!("valid");
        fifth["accessPolicy"] = json!("valid");

        assert_eq!(
            verified_sources(
                parse(vec![fifth, second, first(), fourth, third]),
                PROJECTION_HASH
            ),
            Some(BTreeSet::from(["label:secure".into(), "name:alpha".into()]))
        );
        assert!(verified_sources(parse(vec![first()]), PROJECTION_HASH).is_none());
        assert_eq!(
            verified_sources(parse(vec![first()]), FIRST_HASH),
            Some(BTreeSet::from(["name:alpha".into()]))
        );
        assert_eq!(
            verified_sources(Vec::new(), EMPTY_HASH),
            Some(BTreeSet::new())
        );
    }

    #[test]
    fn requires_nullable_fields_and_rejects_unknown_fields_at_each_level() {
        for field in ["source", "domains", "scheme", "target", "running"] {
            let mut row = first();
            row.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<Fact>(row).is_err());
        }
        let mut extra = first();
        extra["private"] = json!("synthetic");
        assert!(serde_json::from_value::<Fact>(extra).is_err());
        for member in ["source", "target"] {
            let mut row = first();
            row[member]["private"] = json!("synthetic");
            assert!(serde_json::from_value::<Fact>(row).is_err());
        }
    }

    #[test]
    fn rejects_inconsistent_and_oversized_facts_before_selecting_anything() {
        let mut wrong_scheme = first();
        wrong_scheme["target"]["scheme"] = json!("https");
        let mut wrong_address = first();
        wrong_address["target"]["address"] = json!("::ffff:10.0.0.2");
        let mut absent_target = first();
        absent_target["target"] = Value::Null;
        let mut unexpected_target = first();
        unexpected_target["port"] = json!("ambiguous");
        let mut duplicate_domains = first();
        duplicate_domains["domains"] = json!(["a.test", "a.test"]);
        let mut invalid_source = first();
        invalid_source["source"]["value"] = json!("../x");
        let mut many_domains = first();
        many_domains["domains"] = json!(vec!["synthetic.test"; labels::MAX_DOMAINS + 1]);

        for row in [
            wrong_scheme,
            wrong_address,
            absent_target,
            unexpected_target,
            duplicate_domains,
            invalid_source,
            many_domains,
        ] {
            assert!(verified_sources(parse(vec![row]), FIRST_HASH).is_none());
        }
        assert!(verified_sources(parse(vec![first(), first()]), FIRST_HASH).is_none());
        assert!(verified_sources(parse(vec![first(); MAX_CONTAINERS + 1]), FIRST_HASH).is_none());
        assert!(verified_sources(parse(vec![first()]), &FIRST_HASH.to_ascii_uppercase()).is_none());
    }
}
