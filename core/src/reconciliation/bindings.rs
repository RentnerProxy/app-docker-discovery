//! Join a projected v1 owner registry to the observed connection without its endpoint URL.

use super::{Conflict, Decision, PreviewError, PreviewRow};
use crate::labels;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

/// Platform hashes the normalized HTTP(S) origin or the exact validated Unix socket URL.
/// The connection grant ID alone stays constant across different Docker daemons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointKey {
    Origin([u8; 32]),
    Unix([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingState {
    Managed,
    Orphaned,
    Detached,
}

/// Only the identity and state fields of a saved owner belong in the planner.
/// Host ownership and revisions must be confirmed independently by the platform.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceBinding {
    pub key: String,
    pub source_id: String,
    pub host_id: String,
    pub state: BindingState,
}

#[derive(Clone, Copy)]
pub(crate) struct MatchedBinding<'a> {
    pub owner: &'a SourceBinding,
    pub legacy_socket: bool,
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut result, "{byte:02x}").expect("writing to a String cannot fail");
    }
    result
}

pub(crate) fn registry_key(endpoint: &str, source: &str) -> Result<String, PreviewError> {
    let bytes = serde_json::to_vec(&(endpoint, source))
        .map_err(|_| PreviewError::InvalidPlatformSnapshot)?;
    Ok(hex_digest(&Sha256::digest(bytes)))
}

/// Match the platform batch order even when only a few registry slots remain.
/// The UI's source order and Docker's inventory order do not decide which source fits.
pub(super) fn apply_registry_limit(
    rows: &mut [PreviewRow],
    endpoint: EndpointKey,
    after_key: Option<&str>,
    available: usize,
) -> Result<(), PreviewError> {
    if after_key.is_some_and(|key| !labels::hex_digest(key)) {
        return Err(PreviewError::InvalidPlatformSnapshot);
    }
    if rows
        .iter()
        .filter(|row| row.decision == Decision::Create)
        .count()
        <= available
    {
        return Ok(());
    }
    let (EndpointKey::Origin(bytes) | EndpointKey::Unix(bytes)) = endpoint;
    let current = hex_digest(&bytes);
    let mut creates = Vec::new();
    for row in rows
        .iter_mut()
        .filter(|row| row.decision == Decision::Create)
    {
        let key = registry_key(&current, &row.source_id)?;
        let wrapped = after_key.is_some_and(|cursor| key.as_str() <= cursor);
        creates.push(((wrapped, key), row));
    }
    creates.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (_, row) in creates.into_iter().skip(available) {
        row.decision = Decision::Conflict(Conflict::OwnerLimit);
    }
    Ok(())
}

/// Unrecognized historical keys still consume registry slots but cannot confer ownership.
/// Old Unix origins all serialized as the literal string "null". Keep their reservations
/// visible on Unix connections and require the platform to confirm a new binding.
pub(crate) fn match_bindings<'a, 'source>(
    endpoint: EndpointKey,
    owners: &'a [SourceBinding],
    observed_sources: impl IntoIterator<Item = &'source str>,
) -> Result<BTreeMap<&'a str, MatchedBinding<'a>>, PreviewError>
where
    'a: 'source,
{
    let (EndpointKey::Origin(bytes) | EndpointKey::Unix(bytes)) = endpoint;
    let current = hex_digest(&bytes);
    let old_unix = hex_digest(&Sha256::digest(br#""null""#));
    let invalid = PreviewError::InvalidPlatformSnapshot;
    if current == old_unix {
        return Err(invalid);
    }
    let keys = index_owners(owners)?;
    // Include observed sources so a malformed saved binding never looks like a free slot.
    let sources: BTreeSet<_> = owners
        .iter()
        .map(|owner| owner.source_id.as_str())
        .chain(observed_sources)
        .collect();
    let mut bindings = BTreeMap::new();
    for source in sources {
        let exact = keys.get(registry_key(&current, source)?.as_str()).copied();
        let legacy = if matches!(endpoint, EndpointKey::Unix(_)) {
            keys.get(registry_key(&old_unix, source)?.as_str()).copied()
        } else {
            None
        };
        let Some(owner) = exact.or(legacy) else {
            continue;
        };
        if owner.source_id != source || (exact.is_some() && legacy.is_some()) {
            return Err(invalid);
        }
        bindings.insert(
            owner.source_id.as_str(),
            MatchedBinding {
                owner,
                legacy_socket: legacy.is_some(),
            },
        );
    }
    Ok(bindings)
}

pub(crate) fn index_owners(
    owners: &[SourceBinding],
) -> Result<BTreeMap<&str, &SourceBinding>, PreviewError> {
    let invalid = PreviewError::InvalidPlatformSnapshot;
    let mut keys = BTreeMap::new();
    let mut hosts = BTreeSet::new();
    for owner in owners {
        if !labels::source_id(&owner.source_id)
            || !labels::canonical_uuid_v7(&owner.host_id)
            || !labels::hex_digest(&owner.key)
            || keys.insert(owner.key.as_str(), owner).is_some()
            || (owner.state != BindingState::Detached && !hosts.insert(&owner.host_id))
        {
            return Err(invalid);
        }
    }

    Ok(keys)
}
