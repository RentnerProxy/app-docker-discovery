//! Read-only planning against one connection and a complete platform host view.

mod bindings;
mod platform;

use crate::{Candidate, ContainerObservation, InventoryError, Issue, discover_candidates};
use std::{collections::BTreeSet, error::Error, fmt};

pub use bindings::{BindingState, EndpointKey, SourceBinding};
use platform::PlatformIndex;
pub use platform::{ApprovedReferences, HostOwner, HostSnapshot, PlatformSnapshot};

const MAX_BINDINGS: usize = 1_024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionRevision {
    pub endpoint: EndpointKey,
    pub revision: u32,
}

pub struct ObservationSnapshot {
    pub connection: ConnectionRevision,
    /// Both the installation and the configured Docker connection are enabled.
    pub enabled: bool,
    /// The controller reported a successful, error-free observation.
    pub ready: bool,
    pub stale: bool,
    pub complete: bool,
    pub containers: Vec<ContainerObservation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    SocketReviewRequired,
    InvalidCandidate,
    OwnerLimit,
    DomainLimit,
    DomainOccupied,
    ReferenceUnverified,
    MissingHost,
    OwnershipChanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Unavailable,
    Detached,
    Stopped,
    Orphaned,
    Conflict(Conflict),
    /// The candidate supplies the managed fields, with upstream TLS verification enabled.
    Create,
    /// Apply only the candidate's managed fields, with upstream TLS verification enabled.
    Update {
        expected_revision: [u8; 32],
    },
    Current,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewRow {
    pub source_id: String,
    pub candidate: Option<Candidate>,
    pub host_id: Option<String>,
    pub decision: Decision,
}

#[derive(Debug)]
pub enum PreviewError {
    Inventory(InventoryError),
    PlatformLimit,
    InvalidPlatformSnapshot,
    EndpointMismatch,
}

impl fmt::Display for PreviewError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inventory(error) => fmt::Display::fmt(error, formatter),
            Self::PlatformLimit => formatter.write_str("Platform host preview exceeds its limits"),
            Self::InvalidPlatformSnapshot => formatter.write_str("Invalid platform host snapshot"),
            Self::EndpointMismatch => formatter.write_str("Docker endpoint identity changed"),
        }
    }
}

impl Error for PreviewError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Inventory(error) => Some(error),
            Self::PlatformLimit | Self::InvalidPlatformSnapshot | Self::EndpointMismatch => None,
        }
    }
}

/// Inspect the label-managed fields without writing hosts or releasing ownership. Unavailable
/// snapshots produce no changes or orphan inference. Rows sort by source, then container ID.
///
/// # Errors
///
/// Returns an error for snapshots from different endpoints, invalid data or exceeded limits.
pub fn preview(
    observations: ObservationSnapshot,
    platform: &PlatformSnapshot,
) -> Result<Vec<PreviewRow>, PreviewError> {
    if observations.connection.endpoint != platform.connection.endpoint {
        return Err(PreviewError::EndpointMismatch);
    }
    let current = observations.enabled
        && observations.ready
        && !observations.stale
        && observations.complete
        && platform.complete
        && observations.connection == platform.connection;
    let candidates =
        discover_candidates(observations.containers).map_err(PreviewError::Inventory)?;
    let index = PlatformIndex::new(platform, &candidates)?;
    let mut seen = BTreeSet::new();
    let mut rows = Vec::new();
    for candidate in candidates {
        let binding = candidate
            .source_id
            .as_deref()
            .and_then(|source| index.bindings.get(source).copied());
        let source_id = candidate
            .source_id
            .clone()
            .unwrap_or_else(|| format!("container:{}", candidate.container_id));
        let decision = match binding {
            _ if !current => Decision::Unavailable,
            Some(entry) if entry.owner.state == BindingState::Detached => Decision::Detached,
            Some(entry) if entry.legacy_socket => {
                Decision::Conflict(Conflict::SocketReviewRequired)
            }
            _ => evaluate(&candidate, binding.map(|entry| entry.owner), &index),
        };
        if candidate.source_id.is_some() {
            seen.insert(source_id.clone());
        }
        rows.push(PreviewRow {
            source_id,
            candidate: Some(candidate),
            host_id: binding.map(|entry| entry.owner.host_id.clone()),
            decision,
        });
    }
    for (source, binding) in index.bindings {
        if seen.contains(source) {
            continue;
        }
        rows.push(PreviewRow {
            source_id: source.into(),
            candidate: None,
            host_id: Some(binding.owner.host_id.clone()),
            decision: if !current {
                Decision::Unavailable
            } else if binding.owner.state == BindingState::Detached {
                Decision::Detached
            } else if binding.legacy_socket {
                Decision::Unavailable
            } else {
                Decision::Orphaned
            },
        });
    }
    rows.sort_unstable_by(|a, b| {
        a.source_id.cmp(&b.source_id).then_with(|| {
            let a = a
                .candidate
                .as_ref()
                .map(|candidate| &candidate.container_id);
            let b = b
                .candidate
                .as_ref()
                .map(|candidate| &candidate.container_id);
            a.cmp(&b)
        })
    });
    // Detached and orphaned records also occupy registry slots. Allocate the remaining
    // slots in stable source order, independent of the order Docker returned the containers.
    for row in rows
        .iter_mut()
        .filter(|row| row.decision == Decision::Create)
        .skip(MAX_BINDINGS - platform.bindings.len())
    {
        row.decision = Decision::Conflict(Conflict::OwnerLimit);
    }
    Ok(rows)
}

fn evaluate(
    candidate: &Candidate,
    binding: Option<&SourceBinding>,
    index: &PlatformIndex<'_>,
) -> Decision {
    let host = match index.resolve_host(candidate, binding) {
        Ok(host) => host,
        Err(conflict) => return Decision::Conflict(conflict),
    };
    if candidate.issues.contains(&Issue::ContainerNotRunning)
        && candidate.issues.iter().all(|issue| {
            matches!(
                issue,
                Issue::ContainerNotRunning | Issue::MissingAddress | Issue::MissingNetwork
            )
        })
    {
        return Decision::Stopped;
    }
    let Some(target) = candidate
        .target
        .as_ref()
        .filter(|_| candidate.issues.is_empty())
    else {
        return Decision::Conflict(Conflict::InvalidCandidate);
    };
    let Some(host) = host else {
        return Decision::Create;
    };
    if host.domains.len() == candidate.domains.len()
        && host
            .domains
            .iter()
            .all(|domain| candidate.domains.binary_search(domain).is_ok())
        && host.scheme == target.scheme
        && host.address == target.address
        && host.port == target.port
        && host.certificate_id == candidate.certificate_id
        && host.access_policy_id == candidate.access_policy_id
        && host.upstream_tls_server_name == candidate.upstream_tls_server_name
        && host.verify_upstream_tls
    {
        Decision::Current
    } else {
        Decision::Update {
            expected_revision: host.revision,
        }
    }
}
