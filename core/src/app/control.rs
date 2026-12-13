mod scan;

use std::{collections::BTreeSet, time::Duration};

use rentnerproxy_app_runtime::PlatformClient;
use serde::{Deserialize, Serialize};
use tokio::time::sleep;

use crate::{
    MAX_CONTAINERS,
    facts::{Fact, verified_sources},
    labels,
    reconciliation::{
        BindingState, ConnectionRevision, EndpointKey, MAX_BINDINGS, SourceBinding,
        bindings::{match_bindings, registry_key},
    },
};

use super::{
    handoff::committed_digest,
    inventory::{ConnectionId, required_nullable},
    platform::{BrokerError, InventoryClient},
};

const MAX_BATCH: usize = 16;
const IDLE: Duration = Duration::from_secs(10);
const NEXT_BATCH: Duration = Duration::from_secs(1);
const MAX_FAST_BATCHES: usize = MAX_CONTAINERS.div_ceil(MAX_BATCH);
const INITIAL_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Deserialize)]
#[serde(
    tag = "state",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Plan {
    Paused {
        digest: String,
    },
    Active {
        digest: String,
        connection_id: ConnectionId,
        connector_revision: u32,
        endpoint_hash: String,
        endpoint_kind: EndpointKind,
        revision: u32,
        preview_token: String,
        bindings: Vec<SourceBinding>,
        candidates: Vec<Change>,
        pending: bool,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum EndpointKind {
    Unix,
    Origin,
}

#[derive(Deserialize)]
#[serde(
    tag = "state",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Observations {
    Active {
        version: u8,
        digest: String,
        connection_id: ConnectionId,
        connector_revision: u32,
        endpoint_hash: String,
        revision: u32,
        preview_token: String,
        candidate_digest: String,
        facts: Vec<Fact>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Change {
    key: String,
    source_id: String,
    #[serde(deserialize_with = "required_nullable")]
    host_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Apply<'a> {
    preview_token: &'a str,
    revision: u32,
    keys: Vec<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Applied {
    attempted: usize,
    pending: bool,
}

#[derive(Default)]
struct Progress {
    scan: scan::Progress,
    scan_supported: bool,
    observation_support: bool,
    connection: Option<ConnectionRevision>,
    after: Option<String>,
    batches: usize,
}

pub(super) async fn run(client: PlatformClient, broker: InventoryClient) {
    let mut digest = None;
    let mut backoff = INITIAL_BACKOFF;
    let mut progress = Progress::default();
    loop {
        if digest.is_none() {
            match committed_digest(&client).await {
                Ok(Some(committed)) => {
                    digest = Some(committed);
                    backoff = INITIAL_BACKOFF;
                }
                Ok(None) => {
                    sleep(IDLE).await;
                    continue;
                }
                Err(error) if error.stale_generation() => return,
                Err(_) => {
                    sleep(backoff).await;
                    backoff = (backoff * 2).min(IDLE);
                    continue;
                }
            }
        }
        let committed = digest.as_deref().expect("handoff receipt was confirmed");
        match reconcile(&broker, committed, &mut progress).await {
            Ok(pause) => {
                backoff = INITIAL_BACKOFF;
                sleep(pause).await;
            }
            Err(BrokerError::StaleGeneration) => return,
            Err(BrokerError::Denied) => sleep(IDLE).await,
            Err(BrokerError::InvalidResponse | BrokerError::Unavailable) => {
                // Refetch the complete plan after any uncertain or conflicting apply.
                sleep(backoff).await;
                backoff = (backoff * 2).min(IDLE);
            }
        }
    }
}

async fn reconcile(
    broker: &InventoryClient,
    committed: &str,
    progress: &mut Progress,
) -> Result<Duration, BrokerError> {
    match broker.scan().await? {
        Some(bytes) => {
            progress.scan_supported = true;
            let observation =
                serde_json::from_slice(&bytes).map_err(|_| BrokerError::InvalidResponse)?;
            return progress
                .scan
                .reconcile(broker, committed, observation)
                .await;
        }
        None if progress.scan_supported => return Err(BrokerError::InvalidResponse),
        None => {}
    }
    legacy_reconcile(broker, committed, progress).await
}

async fn legacy_reconcile(
    broker: &InventoryClient,
    committed: &str,
    progress: &mut Progress,
) -> Result<Duration, BrokerError> {
    let plan = broker.plan().await?;
    let Plan::Active {
        digest,
        connection_id: ConnectionId::PlatformDocker,
        connector_revision,
        endpoint_hash,
        endpoint_kind,
        revision,
        preview_token,
        bindings,
        candidates,
        pending,
    } = plan
    else {
        return match plan {
            Plan::Paused { digest } if digest == committed => {
                progress.batches = 0;
                Ok(IDLE)
            }
            _ => Err(BrokerError::InvalidResponse),
        };
    };
    if digest != committed || !labels::hex_digest(&preview_token) {
        return Err(BrokerError::InvalidResponse);
    }
    let connection = ConnectionRevision {
        endpoint: parse_endpoint(endpoint_kind, &endpoint_hash)?,
        revision: connector_revision,
    };
    if progress.connection != Some(connection) {
        progress.connection = Some(connection);
        progress.after = None;
        progress.batches = 0;
    }
    let mut keys = next_keys(
        connection.endpoint,
        &endpoint_hash,
        &bindings,
        &candidates,
        progress.after.as_deref(),
    )?;
    if keys.is_empty() && !pending {
        progress.batches = 0;
        return Ok(IDLE);
    }
    if !keys.is_empty() {
        let accepted = match broker.observations().await {
            Ok(Some(Observations::Active {
                version: 1,
                connection_id: ConnectionId::PlatformDocker,
                digest: receipt,
                connector_revision: connector,
                endpoint_hash: endpoint,
                revision: observed_revision,
                preview_token: preview,
                candidate_digest,
                facts,
            })) if receipt == digest
                && connector == connector_revision
                && endpoint == endpoint_hash
                && observed_revision == revision
                && preview == preview_token =>
            {
                progress.observation_support = true;
                verified_sources(facts, &candidate_digest).is_some_and(|eligible| {
                    candidates
                        .iter()
                        .all(|change| eligible.contains(&change.source_id))
                })
            }
            Ok(None) => !progress.observation_support,
            Err(error @ (BrokerError::Denied | BrokerError::StaleGeneration)) => return Err(error),
            _ => false,
        };
        if !accepted {
            if !pending {
                return Err(BrokerError::InvalidResponse);
            }
            // The plan may carry a saved runtime receipt or registry maintenance.
            // Platform revalidates it independently of any new host selection.
            keys.clear();
        }
    }
    let request = Apply {
        preview_token: &preview_token,
        revision,
        keys,
    };
    let applied: Applied = broker.apply(&request).await?;
    if applied.attempted > request.keys.len() {
        return Err(BrokerError::InvalidResponse);
    }
    if applied.attempted != 0 {
        progress.after = Some(request.keys[applied.attempted - 1].to_owned());
        progress.batches += 1;
    }
    if applied.attempted != 0
        && progress.batches < MAX_FAST_BATCHES
        && (applied.pending || request.keys.len() < candidates.len())
    {
        Ok(NEXT_BATCH)
    } else {
        progress.batches = 0;
        Ok(IDLE)
    }
}

fn parse_endpoint(kind: EndpointKind, value: &str) -> Result<EndpointKey, BrokerError> {
    if !labels::hex_digest(value) {
        return Err(BrokerError::InvalidResponse);
    }
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| BrokerError::InvalidResponse)?;
    }
    Ok(match kind {
        EndpointKind::Unix => EndpointKey::Unix(bytes),
        EndpointKind::Origin => EndpointKey::Origin(bytes),
    })
}

fn next_keys<'a>(
    endpoint: EndpointKey,
    endpoint_hash: &str,
    bindings: &[SourceBinding],
    candidates: &'a [Change],
    after: Option<&str>,
) -> Result<Vec<&'a str>, BrokerError> {
    if bindings.len() > MAX_BINDINGS || candidates.len() > MAX_CONTAINERS {
        return Err(BrokerError::InvalidResponse);
    }
    let owners = match_bindings(
        endpoint,
        bindings,
        candidates.iter().map(|row| row.source_id.as_str()),
    )
    .map_err(|_| BrokerError::InvalidResponse)?;
    let mut sources = BTreeSet::new();
    for row in candidates {
        if !labels::source_id(&row.source_id)
            || !sources.insert(&row.source_id)
            || registry_key(endpoint_hash, &row.source_id)
                .map_err(|_| BrokerError::InvalidResponse)?
                != row.key
            || !match (owners.get(row.source_id.as_str()), row.host_id.as_deref()) {
                (None, None) => true,
                (Some(binding), Some(host)) => {
                    !binding.legacy_socket
                        && binding.owner.state != BindingState::Detached
                        && binding.owner.host_id == host
                }
                _ => false,
            }
        {
            return Err(BrokerError::InvalidResponse);
        }
    }
    let mut sorted: Vec<_> = candidates.iter().collect();
    sorted.sort_unstable_by_key(|row| {
        (
            after.is_some_and(|cursor| row.key.as_str() <= cursor),
            row.key.as_str(),
        )
    });
    let mut remaining = MAX_BINDINGS - bindings.len();
    let mut keys = Vec::new();
    for row in sorted {
        if row.host_id.is_none() {
            if remaining == 0 {
                continue;
            }
            remaining -= 1;
        }
        keys.push(row.key.as_str());
        if keys.len() == MAX_BATCH {
            break;
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconciliation::bindings::hex_digest;
    use sha2::{Digest, Sha256};

    const HOST: &str = "0193c005-0000-7000-8000-000000000021";
    fn change(endpoint: &str, source: &str, host: Option<&str>) -> Change {
        Change {
            key: registry_key(endpoint, source).unwrap(),
            source_id: source.into(),
            host_id: host.map(str::to_owned),
        }
    }

    fn unix() -> (String, EndpointKey) {
        let digest: [u8; 32] = Sha256::digest(br#""unix:///var/run/docker.sock""#).into();
        (hex_digest(&digest), EndpointKey::Unix(digest))
    }

    #[test]
    fn exact_binding_requires_the_same_host_and_disallows_legacy_or_detached() {
        let (digest, endpoint) = unix();
        let candidate = change(&digest, "name:site", Some(HOST));
        let mut saved = SourceBinding {
            key: candidate.key.clone(),
            source_id: candidate.source_id.clone(),
            host_id: HOST.into(),
            state: BindingState::Orphaned,
        };
        let select = |owner: &SourceBinding| {
            next_keys(
                endpoint,
                &digest,
                std::slice::from_ref(owner),
                std::slice::from_ref(&candidate),
                None,
            )
        };
        assert_eq!(select(&saved).unwrap(), [candidate.key.as_str()]);
        saved.state = BindingState::Detached;
        assert!(select(&saved).is_err());
        saved.state = BindingState::Managed;
        saved.host_id = "0193c005-0000-7000-8000-000000000022".into();
        assert!(select(&saved).is_err());
        saved.host_id = HOST.into();
        let legacy = hex_digest(&Sha256::digest(br#""null""#));
        saved.key = registry_key(&legacy, "name:site").unwrap();
        assert!(select(&saved).is_err());
    }

    #[test]
    fn the_batch_wraps_in_key_order_and_rejects_duplicate_sources() {
        let (digest, endpoint) = unix();
        let mut rows: Vec<_> = (0..20)
            .map(|id| change(&digest, &format!("name:site-{id}"), None))
            .collect();
        let mut sorted: Vec<_> = rows.iter().map(|row| row.key.as_str()).collect();
        sorted.sort_unstable();
        let after = sorted[16];
        let keys = next_keys(endpoint, &digest, &[], &rows, Some(after)).unwrap();
        assert_eq!(keys.len(), 16);
        assert_eq!(
            keys,
            sorted[17..]
                .iter()
                .chain(&sorted[..13])
                .copied()
                .collect::<Vec<_>>()
        );
        rows.push(change(&digest, "name:site-0", None));
        assert!(next_keys(endpoint, &digest, &[], &rows, None).is_err());
    }
}
