//! Docker label discovery for a complete inventory of container observations.

#[cfg(unix)]
mod app;
#[cfg(any(unix, test))]
mod facts;
mod labels;
mod observation;
pub mod reconciliation;

#[cfg(unix)]
pub use app::run;
pub use observation::ContainerObservation;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, error::Error, fmt};

const MAX_CONTAINERS: usize = 256;
const MAX_CANDIDATE_BYTES: usize = 900_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub container_id: String,
    pub source_id: Option<String>,
    pub domains: Vec<String>,
    pub target: Option<Target>,
    pub certificate_id: Option<String>,
    pub access_policy_id: Option<String>,
    pub upstream_tls_server_name: Option<String>,
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub scheme: String,
    pub address: String,
    pub port: u16,
    pub network: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Issue {
    InvalidDomains,
    UnsupportedLabel,
    MissingPort,
    AmbiguousPort,
    InvalidPort,
    InvalidProtocol,
    MissingNetwork,
    AmbiguousNetwork,
    InvalidNetwork,
    UnsupportedNetworkMode,
    MissingAddress,
    InvalidCertificateReference,
    InvalidAccessPolicyReference,
    ContainerNotRunning,
    DomainConflict,
    UnsupportedOrchestrator,
    InvalidSource,
    SourceConflict,
    InvalidUpstreamTlsName,
}

#[derive(Debug)]
pub enum InventoryError {
    InventoryTooLarge,
    InvalidContainerId,
    DuplicateContainerId,
    CandidateEncoding(serde_json::Error),
}

impl fmt::Display for InventoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InventoryTooLarge => "Docker discovery inventory exceeds its size limit",
            Self::InvalidContainerId => {
                "Docker discovery inventory contains an invalid container ID"
            }
            Self::DuplicateContainerId => {
                "Docker discovery inventory contains a duplicate container ID"
            }
            Self::CandidateEncoding(_) => "Docker discovery candidates could not be encoded",
        })
    }
}

impl Error for InventoryError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::CandidateEncoding(error) => Some(error),
            _ => None,
        }
    }
}

/// Interpret opted-in containers and identify conflicting sources and domains in the inventory.
/// Candidates are sorted by container ID. Callers must reject candidates that report issues.
/// Supply the complete discovery-scoped observations for one connection. The container limit
/// counts all supplied observations before label validation.
///
/// # Errors
///
/// Returns an error when the inventory or candidate output is too large, a container ID is
/// invalid or repeated, or encoding fails.
pub fn discover_candidates(
    containers: Vec<ContainerObservation>,
) -> Result<Vec<Candidate>, InventoryError> {
    if containers.len() > MAX_CONTAINERS {
        return Err(InventoryError::InventoryTooLarge);
    }

    let mut seen = BTreeSet::new();
    for container in &containers {
        if !labels::container_id(&container.id) {
            return Err(InventoryError::InvalidContainerId);
        }
        if !seen.insert(container.id.as_str()) {
            return Err(InventoryError::DuplicateContainerId);
        }
    }

    let mut candidates: Vec<_> = containers
        .into_iter()
        .filter_map(labels::candidate)
        .collect();
    candidates.sort_unstable_by(|a, b| a.container_id.cmp(&b.container_id));
    labels::mark_conflicts(candidates.iter_mut().map(|row| {
        (
            row.source_id.as_deref(),
            row.domains.as_slice(),
            &mut row.issues,
        )
    }));
    check_candidate_size(&candidates)?;
    Ok(candidates)
}

fn check_candidate_size(candidates: &[impl Serialize]) -> Result<(), InventoryError> {
    let encoded = serde_json::to_vec(candidates).map_err(InventoryError::CandidateEncoding)?;
    if encoded.len() > MAX_CANDIDATE_BYTES {
        return Err(InventoryError::InventoryTooLarge);
    }
    Ok(())
}
