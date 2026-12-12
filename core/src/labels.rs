use crate::{Candidate, ContainerObservation, Issue, Target};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};
use url::Url;

const ENABLE: &str = "rentnerproxy.enable";
const LABELS: [&str; 9] = [
    ENABLE,
    "rentnerproxy.domains",
    "rentnerproxy.port",
    "rentnerproxy.protocol",
    "rentnerproxy.network",
    "rentnerproxy.certificate",
    "rentnerproxy.access-policy",
    "rentnerproxy.id",
    "rentnerproxy.upstream-tls-server-name",
];
const MAX_LABEL_BYTES: usize = 25_400;
pub(super) const MAX_DOMAINS: usize = 100;

pub(super) fn container_id(value: &str) -> bool {
    hex_digest(value)
}

pub(super) fn hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(lower_hex)
}

fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
}

pub(super) fn canonical_uuid_v7(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes[14] == b'7'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
        && bytes.iter().copied().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                lower_hex(byte)
            }
        })
}

fn canonical_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.parse::<Ipv4Addr>().is_err()
        && value.split('.').all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        })
}

pub(super) fn canonical_proxy_domain(value: &str) -> bool {
    canonical_domain(value)
        && Url::parse(&format!("http://{value}")).is_ok_and(|url| url.host_str() == Some(value))
}

pub(super) fn network_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

pub(super) fn candidate(container: ContainerObservation) -> Option<Candidate> {
    let labels = &container.config.labels;
    if labels.get(ENABLE).map(String::as_str) != Some("true") {
        return None;
    }

    let mut issues = Vec::new();
    let source_id = source(&container);
    if source_id.is_none() {
        issues.push(Issue::InvalidSource);
    }
    if labels.iter().any(|(key, value)| {
        key.starts_with("rentnerproxy.")
            && (!LABELS.contains(&key.as_str()) || value.len() > MAX_LABEL_BYTES)
    }) {
        issues.push(Issue::UnsupportedLabel);
    }
    if labels
        .keys()
        .any(|key| key.starts_with("com.docker.swarm.") || key.starts_with("io.kubernetes."))
    {
        issues.push(Issue::UnsupportedOrchestrator);
    }
    let domains = domains(
        labels
            .get("rentnerproxy.domains")
            .map_or("", String::as_str),
        &mut issues,
    );
    let scheme = labels
        .get("rentnerproxy.protocol")
        .map_or("http", String::as_str);
    let valid_scheme = matches!(scheme, "http" | "https");
    if !valid_scheme {
        issues.push(Issue::InvalidProtocol);
    }
    let port = port(&container, &mut issues);
    let network = network(&container, &mut issues);
    if !container.state.running || container.state.paused || container.state.restarting {
        issues.push(Issue::ContainerNotRunning);
    }

    let certificate_id = reference(
        labels.get("rentnerproxy.certificate"),
        Issue::InvalidCertificateReference,
        &mut issues,
    );
    let access_policy_id = reference(
        labels.get("rentnerproxy.access-policy"),
        Issue::InvalidAccessPolicyReference,
        &mut issues,
    );
    let tls_label = labels.get("rentnerproxy.upstream-tls-server-name");
    let upstream_tls_server_name = tls_label
        .filter(|value| canonical_proxy_domain(value))
        .cloned();
    if (scheme == "https" && upstream_tls_server_name.is_none())
        || (scheme != "https" && tls_label.is_some())
    {
        issues.push(Issue::InvalidUpstreamTlsName);
    }

    let target = port
        .zip(network)
        .filter(|_| valid_scheme)
        .map(|(port, (network, address))| Target {
            scheme: scheme.into(),
            address,
            port,
            network,
        });
    Some(Candidate {
        container_id: container.id,
        source_id,
        domains,
        target,
        certificate_id,
        access_policy_id,
        upstream_tls_server_name,
        issues,
    })
}

fn domains(raw: &str, issues: &mut Vec<Issue>) -> Vec<String> {
    let mut domains = BTreeSet::new();
    if raw.len() > MAX_LABEL_BYTES
        || raw.split(',').count() > MAX_DOMAINS
        || raw.split(',').any(|value| {
            let domain = value.trim().to_ascii_lowercase();
            !canonical_proxy_domain(&domain) || !domains.insert(domain)
        })
    {
        issues.push(Issue::InvalidDomains);
        return Vec::new();
    }
    domains.into_iter().collect()
}

fn reference(value: Option<&String>, issue: Issue, issues: &mut Vec<Issue>) -> Option<String> {
    let value = value?;
    if canonical_uuid_v7(value) {
        Some(value.clone())
    } else {
        issues.push(issue);
        None
    }
}

pub(super) fn source_id(value: &str) -> bool {
    match value.split_once(':') {
        Some(("label" | "name", name)) => network_name(name),
        Some(("compose", name)) => name
            .split_once('/')
            .is_some_and(|(project, service)| network_name(project) && network_name(service)),
        _ => false,
    }
}

fn source(container: &ContainerObservation) -> Option<String> {
    let labels = &container.config.labels;
    if let Some(id) = labels.get("rentnerproxy.id") {
        return network_name(id).then(|| format!("label:{id}"));
    }
    match (
        labels.get("com.docker.compose.project"),
        labels.get("com.docker.compose.service"),
    ) {
        (Some(project), Some(service)) if network_name(project) && network_name(service) => {
            Some(format!("compose:{project}/{service}"))
        }
        (None, None) => {
            let name = container.name.strip_prefix('/').unwrap_or(&container.name);
            network_name(name).then(|| format!("name:{name}"))
        }
        _ => None,
    }
}

fn port(container: &ContainerObservation, issues: &mut Vec<Issue>) -> Option<u16> {
    let parse = |value: &str| {
        value
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0 && value == port.to_string())
    };
    let mut ports = container
        .config
        .exposed_ports
        .keys()
        .filter_map(|value| value.strip_suffix("/tcp"));
    let raw = match container.config.labels.get("rentnerproxy.port") {
        Some(value) => value,
        None => match (ports.next(), ports.next()) {
            (Some(port), None) => port,
            (None, _) => {
                issues.push(Issue::MissingPort);
                return None;
            }
            (Some(_), Some(_)) => {
                issues.push(Issue::AmbiguousPort);
                return None;
            }
        },
    };
    let port = parse(raw);
    if port.is_none() {
        issues.push(Issue::InvalidPort);
    }
    port
}

fn network(container: &ContainerObservation, issues: &mut Vec<Issue>) -> Option<(String, String)> {
    let mode = &container.host_config.network_mode;
    if matches!(mode.as_str(), "host" | "none")
        || mode.starts_with("container:")
        || mode.starts_with("service:")
    {
        issues.push(Issue::UnsupportedNetworkMode);
        return None;
    }
    let networks = &container.network_settings.networks;
    let selected = if let Some(name) = container.config.labels.get("rentnerproxy.network") {
        if !network_name(name) {
            issues.push(Issue::InvalidNetwork);
            return None;
        }
        networks.get_key_value(name)
    } else if networks.len() <= 1 {
        networks.first_key_value()
    } else {
        issues.push(Issue::AmbiguousNetwork);
        return None;
    };
    let Some((name, network)) = selected else {
        issues.push(Issue::MissingNetwork);
        return None;
    };
    if !network_name(name) {
        issues.push(Issue::InvalidNetwork);
        return None;
    }
    let address = [&network.ipv4, &network.ipv6]
        .into_iter()
        .filter_map(|value| value.parse::<IpAddr>().ok())
        .find(usable_address);
    if address.is_none() {
        issues.push(Issue::MissingAddress);
    }
    address.map(|address| (name.clone(), address.to_string()))
}

fn usable_address(address: &IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && match address {
            IpAddr::V4(address) => !address.is_link_local(),
            IpAddr::V6(address) => {
                !address.is_unicast_link_local() && address.to_ipv4_mapped().is_none()
            }
        }
}

// Both raw observations and the broker projection supply unique domains per container.
// The projection intentionally omits the private host configuration fields.
pub(super) fn mark_conflicts<'a>(
    candidates: impl Iterator<Item = (Option<&'a str>, &'a [String], &'a mut Vec<Issue>)>,
) {
    let rows: Vec<_> = candidates.collect();
    let mut owners = BTreeMap::<_, usize>::new();
    let mut sources = BTreeMap::<_, usize>::new();
    for &(source, domains, _) in &rows {
        if let Some(source) = source {
            *sources.entry(source).or_default() += 1;
        }
        for domain in domains {
            *owners.entry(domain).or_default() += 1;
        }
    }
    for (source, domains, issues) in rows {
        if source.is_some_and(|id| sources[id] > 1) && !issues.contains(&Issue::SourceConflict) {
            issues.push(Issue::SourceConflict);
        }
        if domains.iter().any(|domain| owners[domain] > 1)
            && !issues.contains(&Issue::DomainConflict)
        {
            issues.push(Issue::DomainConflict);
        }
    }
}
