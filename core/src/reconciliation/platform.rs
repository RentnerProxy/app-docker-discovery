use std::collections::{BTreeMap, BTreeSet};

use super::{Conflict, ConnectionRevision, EndpointKey, MAX_BINDINGS, PreviewError};
use crate::{Candidate, labels};

const MAX_HOSTS: usize = 1_024;
const MAX_DOMAIN_RECORDS: usize = 16_384;
// Docker can describe more names than the platform permits on a single proxy host.
const MAX_PROXY_HOST_DOMAINS: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceBinding {
    pub endpoint: EndpointKey,
    pub source_id: String,
    pub host_id: String,
    pub detached: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostOwner {
    Manual,
    OtherApp,
    /// Explicit ownership by this installation, confirmed by the platform.
    Discovery {
        endpoint: EndpointKey,
        source_id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostSnapshot {
    pub id: String,
    pub revision: [u8; 32],
    pub owner: HostOwner,
    pub domains: Vec<String>,
    pub scheme: String,
    pub address: String,
    pub port: u16,
    pub certificate_id: Option<String>,
    pub access_policy_id: Option<String>,
    pub upstream_tls_server_name: Option<String>,
    pub verify_upstream_tls: bool,
}

/// References the platform validated for this container and its proposed domains in this snapshot.
/// An absent entry (or field) leaves the corresponding reference unverified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedReferences {
    pub container_id: String,
    pub domains: BTreeSet<String>,
    pub certificate_id: Option<String>,
    pub access_policy_id: Option<String>,
}

pub struct PlatformSnapshot {
    pub connection: ConnectionRevision,
    /// True only when the bindings, hosts and reserved domains cover the entire platform view.
    pub complete: bool,
    pub bindings: Vec<SourceBinding>,
    pub hosts: Vec<HostSnapshot>,
    /// Domains occupied by resources that cannot be matched to a proxy host, such as redirects.
    pub reserved_domains: Vec<String>,
    pub approved_references: Vec<ApprovedReferences>,
}

pub(super) struct PlatformIndex<'a> {
    hosts: BTreeMap<&'a str, &'a HostSnapshot>,
    owners: BTreeMap<&'a str, &'a str>,
    domains: BTreeMap<&'a str, Option<&'a str>>,
    pub(super) bindings: BTreeMap<&'a str, &'a SourceBinding>,
    references: BTreeMap<&'a str, &'a ApprovedReferences>,
}

impl<'a> PlatformIndex<'a> {
    pub(super) fn new(snapshot: &'a PlatformSnapshot) -> Result<Self, PreviewError> {
        if snapshot.hosts.len() > MAX_HOSTS
            || snapshot.bindings.len() > MAX_BINDINGS
            || snapshot.approved_references.len() > crate::MAX_CONTAINERS
            || snapshot.reserved_domains.len() > MAX_DOMAIN_RECORDS
            || snapshot
                .hosts
                .iter()
                .any(|host| host.domains.len() > MAX_PROXY_HOST_DOMAINS)
            || snapshot
                .hosts
                .iter()
                .map(|host| host.domains.len())
                .sum::<usize>()
                + snapshot.reserved_domains.len()
                > MAX_DOMAIN_RECORDS
        {
            return Err(PreviewError::PlatformLimit);
        }
        let mut index = Self {
            hosts: BTreeMap::new(),
            owners: BTreeMap::new(),
            domains: BTreeMap::new(),
            bindings: BTreeMap::new(),
            references: BTreeMap::new(),
        };
        let invalid = PreviewError::InvalidPlatformSnapshot;
        for host in &snapshot.hosts {
            if !bounded(&host.id, 64)
                || !matches!(host.scheme.as_str(), "http" | "https")
                || host.port == 0
                || !bounded(&host.address, 253)
                || !bounded_option(host.certificate_id.as_deref(), 36)
                || !bounded_option(host.access_policy_id.as_deref(), 36)
                || !bounded_option(host.upstream_tls_server_name.as_deref(), 253)
                || index.hosts.insert(&host.id, host).is_some()
            {
                return Err(invalid);
            }
            for domain in &host.domains {
                index.insert_domain(domain, Some(&host.id))?;
            }
            if let HostOwner::Discovery {
                endpoint,
                source_id,
            } = &host.owner
            {
                if !labels::source_id(source_id) {
                    return Err(invalid);
                }
                if endpoint == &snapshot.connection.endpoint
                    && index.owners.insert(source_id, &host.id).is_some()
                {
                    return Err(invalid);
                }
            }
        }
        for domain in &snapshot.reserved_domains {
            index.insert_domain(domain, None)?;
        }
        let mut bound_hosts = BTreeSet::new();
        for binding in &snapshot.bindings {
            if !labels::source_id(&binding.source_id) || !bounded(&binding.host_id, 64) {
                return Err(invalid);
            }
            if binding.endpoint == snapshot.connection.endpoint
                && (index.bindings.insert(&binding.source_id, binding).is_some()
                    || (!binding.detached && !bound_hosts.insert(binding.host_id.as_str())))
            {
                return Err(invalid);
            }
        }
        for references in &snapshot.approved_references {
            if !labels::container_id(&references.container_id)
                || references.domains.len() > MAX_PROXY_HOST_DOMAINS
                || !references
                    .domains
                    .iter()
                    .all(|domain| labels::canonical_proxy_domain(domain))
                || !bounded_option(references.certificate_id.as_deref(), 36)
                || !bounded_option(references.access_policy_id.as_deref(), 36)
                || index
                    .references
                    .insert(&references.container_id, references)
                    .is_some()
            {
                return Err(invalid);
            }
        }
        Ok(index)
    }

    pub(super) fn resolve_host(
        &self,
        candidate: &Candidate,
        binding: Option<&SourceBinding>,
    ) -> Result<Option<&'a HostSnapshot>, Conflict> {
        let Some(source) = candidate.source_id.as_deref() else {
            return Err(Conflict::InvalidCandidate);
        };
        if candidate.domains.len() > MAX_PROXY_HOST_DOMAINS {
            return Err(Conflict::DomainLimit);
        }
        let host = match binding {
            Some(binding) => match self.hosts.get(binding.host_id.as_str()) {
                None => return Err(Conflict::MissingHost),
                Some(&host) if self.owners.get(source).copied() == Some(host.id.as_str()) => {
                    Some(host)
                }
                Some(_) => return Err(Conflict::OwnershipChanged),
            },
            None if self.owners.contains_key(source) => {
                return Err(Conflict::OwnershipChanged);
            }
            None => None,
        };
        if candidate.domains.iter().any(|domain| {
            self.domains.get(domain.as_str()).is_some_and(|occupant| {
                occupant.is_none() || *occupant != host.map(|host| host.id.as_str())
            })
        }) {
            return Err(Conflict::DomainOccupied);
        }
        let approved = self
            .references
            .get(candidate.container_id.as_str())
            .filter(|entry| entry.domains.iter().eq(&candidate.domains));
        if candidate.certificate_id.as_ref().is_some_and(|id| {
            approved.and_then(|approval| approval.certificate_id.as_ref()) != Some(id)
        }) || candidate.access_policy_id.as_ref().is_some_and(|id| {
            approved.and_then(|approval| approval.access_policy_id.as_ref()) != Some(id)
        }) {
            return Err(Conflict::ReferenceUnverified);
        }
        Ok(host)
    }

    fn insert_domain(
        &mut self,
        domain: &'a str,
        owner: Option<&'a str>,
    ) -> Result<(), PreviewError> {
        if !labels::canonical_proxy_domain(domain) || self.domains.insert(domain, owner).is_some() {
            return Err(PreviewError::InvalidPlatformSnapshot);
        }
        Ok(())
    }
}

fn bounded(text: &str, max_bytes: usize) -> bool {
    !text.is_empty() && text.len() <= max_bytes
}

fn bounded_option(text: Option<&str>, max_bytes: usize) -> bool {
    text.is_none_or(|value| bounded(value, max_bytes))
}
