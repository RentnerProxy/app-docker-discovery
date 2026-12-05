use std::net::IpAddr;
use std::num::NonZeroU16;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{Issue, MAX_CONTAINERS, labels};

const MAX_ISSUES: usize = 20;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum ConnectionId {
    PlatformDocker,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Inventory {
    connection_id: ConnectionId,
    configuration_revision: u32,
    configured: bool,
    enabled: bool,
    status: Status,
    stale: bool,
    #[serde(deserialize_with = "required_nullable")]
    error: Option<InventoryError>,
    candidates: Vec<Candidate>,
}

impl Inventory {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let inventory: Self = serde_json::from_slice(bytes).ok()?;
        (inventory.candidates.len() <= MAX_CONTAINERS
            && inventory.candidates.iter().all(Candidate::valid))
        .then_some(inventory)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Disabled,
    Paused,
    Connecting,
    Ready,
    Unavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum InventoryError {
    InvalidInput,
    Conflict,
    StoreUnavailable,
    EndpointUnavailable,
    InvalidResponse,
    InventoryTooLarge,
    Stopping,
    ControllerUnavailable,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Candidate {
    container_id: String,
    #[serde(deserialize_with = "required_nullable")]
    source_id: Option<String>,
    domains: Vec<String>,
    #[serde(deserialize_with = "required_nullable")]
    target: Option<Target>,
    issues: Vec<Issue>,
}

impl Candidate {
    fn valid(&self) -> bool {
        labels::container_id(&self.container_id)
            && self.source_id.as_deref().is_none_or(valid_source)
            && self.domains.len() <= labels::MAX_DOMAINS
            && self
                .domains
                .iter()
                .all(|domain| labels::canonical_proxy_domain(domain))
            && self
                .target
                .as_ref()
                .is_none_or(|target| labels::network_name(&target.network))
            && self.issues.len() <= MAX_ISSUES
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Target {
    scheme: Scheme,
    address: IpAddr,
    port: NonZeroU16,
    network: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scheme {
    Http,
    Https,
}

fn valid_source(value: &str) -> bool {
    match value.split_once(':') {
        Some(("label" | "name", name)) => labels::network_name(name),
        Some(("compose", name)) => name.split_once('/').is_some_and(|(project, service)| {
            labels::network_name(project) && labels::network_name(service)
        }),
        _ => false,
    }
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}
