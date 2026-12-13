use std::{collections::BTreeSet, time::Duration};

use serde::Deserialize;
use tokio::time::Instant;

use super::{
    Applied, Apply, EndpointKind, IDLE, MAX_BATCH, MAX_FAST_BATCHES, NEXT_BATCH, parse_endpoint,
};
use crate::{
    app::{
        inventory::ConnectionId,
        platform::{BrokerError, InventoryClient},
    },
    facts::{Fact, selectable_sources},
    labels,
    reconciliation::{
        BindingState, ConnectionRevision, EndpointKey, MAX_BINDINGS, SourceBinding,
        bindings::{match_bindings, registry_key},
    },
};

const RETRY_AFTER: Duration = Duration::from_secs(5 * 60);

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum ScanBindings {
    Inline(Vec<SourceBinding>),
    Separate(Separate),
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Separate {
    Separate,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BindingLedger {
    version: u8,
    preview_token: String,
    bindings: Vec<SourceBinding>,
}

#[derive(Deserialize)]
#[serde(
    tag = "state",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Scan {
    Paused {
        digest: String,
    },
    Active {
        version: u8,
        digest: String,
        connection_id: ConnectionId,
        connector_revision: u32,
        endpoint_hash: String,
        endpoint_kind: EndpointKind,
        revision: u32,
        preview_token: String,
        bindings: ScanBindings,
        facts: Vec<Fact>,
        pending: bool,
    },
}

#[derive(Default)]
pub(super) struct Progress {
    connection: Option<ConnectionRevision>,
    after: Option<String>,
    batches: usize,
    token: String,
    separate_bindings: Option<Vec<SourceBinding>>,
    examined: BTreeSet<String>,
    submitted: bool,
    completed: Option<Instant>,
}

impl Progress {
    pub(super) async fn reconcile(
        &mut self,
        broker: &InventoryClient,
        committed: &str,
        scan: Scan,
    ) -> Result<Duration, BrokerError> {
        let Scan::Active {
            version: 2,
            digest,
            connection_id: ConnectionId::PlatformDocker,
            connector_revision,
            endpoint_hash,
            endpoint_kind,
            revision,
            preview_token,
            bindings,
            facts,
            pending,
        } = scan
        else {
            return match scan {
                Scan::Paused { digest } if digest == committed => {
                    *self = Self::default();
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
        if self.connection != Some(connection) {
            *self = Self {
                connection: Some(connection),
                ..Self::default()
            };
        }
        let token_changed = self.token != preview_token;
        if token_changed {
            self.token.clone_from(&preview_token);
            self.separate_bindings = None;
        }
        if token_changed || self.completed.is_some_and(|at| at.elapsed() >= RETRY_AFTER) {
            self.examined.clear();
            self.submitted = false;
            self.completed = None;
        }
        if self.completed.is_some() && !pending {
            return Ok(IDLE);
        }

        let bindings = match bindings {
            ScanBindings::Inline(ref bindings) => {
                self.separate_bindings = None;
                bindings.as_slice()
            }
            ScanBindings::Separate(Separate::Separate) => {
                if self.separate_bindings.is_none() {
                    let ledger: BindingLedger = broker.scan_bindings().await?;
                    if ledger.version != 2
                        || ledger.preview_token != preview_token
                        || ledger.bindings.len() > MAX_BINDINGS
                    {
                        return Err(BrokerError::InvalidResponse);
                    }
                    self.separate_bindings = Some(ledger.bindings);
                }
                self.separate_bindings
                    .as_deref()
                    .ok_or(BrokerError::InvalidResponse)?
            }
        };
        // Invalid facts can still allow maintenance, but every request, including an
        // empty one, requires a valid binding ledger from this exact scan.
        let sources = selectable_sources(facts, None).unwrap_or_default();
        let Some(keys) = self.window(connection.endpoint, &endpoint_hash, bindings, sources) else {
            self.separate_bindings = None;
            return Err(BrokerError::InvalidResponse);
        };
        if keys.is_empty() && !pending && self.submitted {
            self.completed.get_or_insert_with(Instant::now);
            self.batches = 0;
            return Ok(IDLE);
        }

        let request = Apply {
            preview_token: &preview_token,
            revision,
            keys: keys.iter().map(String::as_str).collect(),
        };
        let applied: Applied = broker.reconcile(&request).await?;
        if applied.attempted > keys.len() {
            return Err(BrokerError::InvalidResponse);
        }
        self.submitted = true;
        if applied.attempted > 0 {
            self.after = Some(keys[applied.attempted - 1].clone());
            self.examined
                .extend(keys.into_iter().take(applied.attempted));
            self.batches += 1;
            if self.batches < MAX_FAST_BATCHES {
                return Ok(NEXT_BATCH);
            }
        } else if !applied.pending {
            self.completed.get_or_insert_with(Instant::now);
        }
        self.batches = 0;
        Ok(IDLE)
    }

    fn window(
        &self,
        endpoint: EndpointKey,
        endpoint_hash: &str,
        bindings: &[SourceBinding],
        sources: BTreeSet<String>,
    ) -> Option<Vec<String>> {
        let mut available = MAX_BINDINGS.checked_sub(bindings.len())?;
        let owners = match_bindings(endpoint, bindings, sources.iter().map(String::as_str)).ok()?;
        let mut candidates = Vec::new();
        for source in &sources {
            let create = match owners.get(source.as_str()) {
                Some(binding)
                    if binding.legacy_socket || binding.owner.state == BindingState::Detached =>
                {
                    continue;
                }
                Some(_) => false,
                None => true,
            };
            let key = registry_key(endpoint_hash, source).ok()?;
            if !self.examined.contains(&key) {
                candidates.push((key, create));
            }
        }
        candidates.sort_unstable_by(|(left, _), (right, _)| {
            let wraps = |key: &str| self.after.as_deref().is_some_and(|after| key <= after);
            (wraps(left), left).cmp(&(wraps(right), right))
        });

        let mut keys = Vec::new();
        for (key, create) in candidates {
            if create {
                if available == 0 {
                    continue;
                }
                available -= 1;
            }
            keys.push(key);
            if keys.len() == MAX_BATCH {
                break;
            }
        }
        Some(keys)
    }
}
