use rentnerproxy_app_runtime::{CallOptions, HttpOperation, PlatformClient, PlatformError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    labels,
    reconciliation::{
        MAX_BINDINGS, SourceBinding,
        bindings::{hex_digest, index_owners},
    },
};

use super::inventory::{ConnectionId, required_nullable};

const DOMAIN: &str = "docker-discovery";
const DIGEST_LABEL: &str = "rentnerproxy-legacy-feature-handoff-v1";
const OWNERS_PER_PART: usize = 128;

#[derive(Deserialize)]
struct Status {
    domain: String,
    #[serde(flatten)]
    state: StatusState,
}

#[derive(Deserialize)]
#[serde(
    tag = "state",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
enum StatusState {
    Platform {
        offered: Option<bool>,
        refused: Option<Value>,
    },
    Exported {
        digest: String,
        part_count: usize,
    },
    Committed {
        digest: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    sequence: usize,
    part: Value,
}

// The field order is part of the digest: the Platform hashes compact JSON.stringify.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Header {
    version: u8,
    connection_id: ConnectionId,
    #[serde(deserialize_with = "required_nullable")]
    connector_revision: Option<u32>,
    #[serde(deserialize_with = "required_nullable")]
    endpoint_hash: Option<String>,
    enabled: bool,
    revision: u32,
    owner_count: usize,
}

#[derive(Debug)]
pub(super) enum Error {
    Platform(PlatformError),
    InvalidReply,
}

impl From<PlatformError> for Error {
    fn from(error: PlatformError) -> Self {
        Self::Platform(error)
    }
}

impl Error {
    pub(super) fn stale_generation(&self) -> bool {
        matches!(self, Self::Platform(error) if error.api().is_some_and(|api|
            matches!(api.problem().status, 401 | 412)
        ))
    }
}

#[derive(Clone, Copy)]
enum Refusal {
    InvalidExport,
    UnsupportedFormat,
}

impl Refusal {
    fn code(self) -> &'static str {
        match self {
            Self::InvalidExport => "invalidExport",
            Self::UnsupportedFormat => "unsupportedFormat",
        }
    }
}

/// Read the authoritative journal. A committed receipt is enough on restart because the
/// platform keeps the migrated bindings in its transaction and supplies them on every plan.
pub(super) async fn committed_digest(client: &PlatformClient) -> Result<Option<String>, Error> {
    let options = CallOptions::new().path_parameter(DOMAIN);
    let status: Status = client
        .call_as(HttpOperation::GetLegacyHandoff, options)
        .await?;
    if status.domain != DOMAIN {
        return Err(Error::InvalidReply);
    }
    let state = match status.state {
        StatusState::Platform { offered, refused } => {
            if offered != Some(true) || refused.is_some() {
                return Ok(None);
            }
            let started: Status = client
                .call_as(
                    HttpOperation::BeginLegacyHandoff,
                    options.idempotency_key("docker-discovery-handoff-begin"),
                )
                .await?;
            if started.domain != DOMAIN {
                return Err(Error::InvalidReply);
            }
            started.state
        }
        state => state,
    };
    match state {
        StatusState::Committed { digest } if labels::hex_digest(&digest) => Ok(Some(digest)),
        StatusState::Exported { digest, part_count } if labels::hex_digest(&digest) => {
            if let Err(refusal) = inspect_export(client, &digest, part_count).await? {
                let body = json!({ "digest": digest, "reason": refusal.code() });
                let key = format!("discovery-abort-{}", &digest[..32]);
                let refused: Status = client
                    .call_as(
                        HttpOperation::AbortLegacyHandoff,
                        options.idempotency_key(&key).body(&body),
                    )
                    .await?;
                if refused.domain != DOMAIN
                    || !matches!(refused.state, StatusState::Platform { .. })
                {
                    return Err(Error::InvalidReply);
                }
                return Ok(None);
            }
            let body = json!({ "digest": digest });
            let key = format!("discovery-commit-{}", &digest[..32]);
            let receipt: Status = client
                .call_as(
                    HttpOperation::CommitLegacyHandoff,
                    options.idempotency_key(&key).body(&body),
                )
                .await?;
            if receipt.domain != DOMAIN
                || !matches!(receipt.state, StatusState::Committed { digest: committed } if committed == digest)
            {
                return Err(Error::InvalidReply);
            }
            Ok(Some(digest))
        }
        _ => Err(Error::InvalidReply),
    }
}

async fn read_part(
    client: &PlatformClient,
    digest: &str,
    sequence: usize,
) -> Result<Option<Part>, Error> {
    let body = json!({ "digest": digest, "sequence": sequence });
    match client
        .call_as(
            HttpOperation::ReadLegacyHandoffPart,
            CallOptions::new().path_parameter(DOMAIN).body(&body),
        )
        .await
    {
        Ok(part) => Ok(Some(part)),
        Err(
            PlatformError::Contract(_)
            | PlatformError::Response(_)
            | PlatformError::Decode(_)
            | PlatformError::TooLarge,
        ) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn inspect_export(
    client: &PlatformClient,
    digest: &str,
    part_count: usize,
) -> Result<Result<(), Refusal>, Error> {
    const MAX_PARTS: usize = MAX_BINDINGS.div_ceil(OWNERS_PER_PART) + 1;
    let invalid = Err(Refusal::InvalidExport);
    if !(1..=MAX_PARTS).contains(&part_count) {
        return Ok(invalid);
    }
    let Some(first) = read_part(client, digest, 0).await? else {
        return Ok(invalid);
    };
    if first.sequence != 0 {
        return Ok(invalid);
    }
    if first
        .part
        .get("version")
        .and_then(Value::as_u64)
        .is_some_and(|version| version != 1)
    {
        return Ok(Err(Refusal::UnsupportedFormat));
    }
    let Ok(header) = serde_json::from_value::<Header>(first.part) else {
        return Ok(invalid);
    };
    if header.version != 1
        || header.owner_count > MAX_BINDINGS
        || header.owner_count.div_ceil(OWNERS_PER_PART) + 1 != part_count
        || header
            .endpoint_hash
            .as_deref()
            .is_some_and(|hash| !labels::hex_digest(hash))
        || (header.enabled
            && (header.connector_revision.is_none() || header.endpoint_hash.is_none()))
    {
        return Ok(invalid);
    }

    let mut hash = Sha256::new();
    hash.update(format!("{DIGEST_LABEL}\n{DOMAIN}\n{part_count}"));
    hash_part(&mut hash, &header)?;
    let mut owners: Vec<SourceBinding> = Vec::with_capacity(header.owner_count);
    for sequence in 1..part_count {
        let Some(reply) = read_part(client, digest, sequence).await? else {
            return Ok(invalid);
        };
        let expected = (header.owner_count - owners.len()).min(OWNERS_PER_PART);
        if reply.sequence != sequence
            || reply
                .part
                .as_array()
                .is_none_or(|rows| rows.len() != expected)
        {
            return Ok(invalid);
        }
        let Ok(rows) = serde_json::from_value::<Vec<SourceBinding>>(reply.part) else {
            return Ok(invalid);
        };
        hash_part(&mut hash, &rows)?;
        owners.extend(rows);
    }
    if !owners.windows(2).all(|pair| pair[0].key < pair[1].key)
        || index_owners(&owners).is_err()
        || hex_digest(&hash.finalize()) != digest
    {
        return Ok(invalid);
    }
    Ok(Ok(()))
}

fn hash_part(hash: &mut Sha256, part: &impl Serialize) -> Result<(), Error> {
    let bytes = serde_json::to_vec(part).map_err(|_| Error::InvalidReply)?;
    hash.update(b"\n");
    hash.update(hex_digest(&Sha256::digest(bytes)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconciliation::BindingState;

    #[test]
    fn typed_parts_reproduce_the_platform_json_digest() {
        let header: Header = serde_json::from_value(json!({
            "version": 1,
            "connectionId": "platform-docker",
            "connectorRevision": 1,
            "endpointHash": "b".repeat(64),
            "enabled": true,
            "revision": 42,
            "ownerCount": 1,
        }))
        .unwrap();
        let owners = [SourceBinding {
            key: "c".repeat(64),
            source_id: "compose:demo/web".into(),
            host_id: "0193c005-0000-7000-8000-000000000021".into(),
            state: BindingState::Orphaned,
        }];
        let mut hash = Sha256::new();
        hash.update(format!("{DIGEST_LABEL}\n{DOMAIN}\n2"));
        hash_part(&mut hash, &header).unwrap();
        hash_part(&mut hash, &owners).unwrap();
        assert_eq!(
            hex_digest(&hash.finalize()),
            "441e3a3b91933c5d6e3b5d1d8ea171d1a67e455c34696ca99d034c1baf31acdb"
        );
    }

    #[test]
    fn export_header_requires_nullable_fields_and_rejects_unknown_fields() {
        let valid = json!({
            "version": 1,
            "connectionId": "platform-docker",
            "connectorRevision": null,
            "endpointHash": null,
            "enabled": false,
            "revision": 0,
            "ownerCount": 0,
        });
        assert!(serde_json::from_value::<Header>(valid.clone()).is_ok());
        let mut omitted_revision = valid.clone();
        omitted_revision
            .as_object_mut()
            .unwrap()
            .remove("connectorRevision");
        assert!(serde_json::from_value::<Header>(omitted_revision).is_err());
        let mut unknown_member = valid;
        unknown_member["endpoint"] = json!("synthetic");
        assert!(serde_json::from_value::<Header>(unknown_member).is_err());
    }
}
