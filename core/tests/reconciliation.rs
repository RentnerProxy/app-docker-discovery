use rentnerproxy_app_docker_discovery::{
    ContainerObservation, InventoryError, Issue,
    reconciliation::{
        ApprovedReferences, BindingState, Conflict, ConnectionRevision, Decision, EndpointKey,
        HostOwner, HostSnapshot, ObservationSnapshot, PlatformSnapshot, PreviewError,
        SourceBinding, preview,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const ENDPOINT: EndpointKey = EndpointKey::Origin([1; 32]);
const OTHER_ENDPOINT: EndpointKey = EndpointKey::Origin([2; 32]);
const HOST: &str = "0193c005-0000-7000-8000-000000000021";
const SOURCE: &str = "label:docs";
const CERTIFICATE: &str = "0193c005-0000-7000-8000-000000000022";
const POLICY: &str = "0193c005-0000-7000-8000-000000000023";

fn connection() -> ConnectionRevision {
    ConnectionRevision {
        endpoint: ENDPOINT,
        revision: 3,
    }
}

fn container_id(id: u32) -> String {
    format!("{id:064x}")
}

fn container(id: u32) -> Value {
    json!({
        "Id": container_id(id),
        "Name": format!("/docs-{id}"),
        "Config": { "Labels": {
            "rentnerproxy.enable": "true",
            "rentnerproxy.id": "docs",
            "rentnerproxy.domains": "docs.example, www.example",
            "rentnerproxy.port": "8080",
            "rentnerproxy.protocol": "https",
            "rentnerproxy.upstream-tls-server-name": "docs.internal",
        } },
        "State": { "Running": true },
        "HostConfig": { "NetworkMode": "bridge" },
        "NetworkSettings": { "Networks": { "proxy": { "IPAddress": "172.20.0.12" } } }
    })
}

fn observation(containers: impl IntoIterator<Item = Value>) -> ObservationSnapshot {
    ObservationSnapshot {
        connection: connection(),
        enabled: true,
        ready: true,
        stale: false,
        complete: true,
        containers: containers
            .into_iter()
            .map(|value| serde_json::from_value::<ContainerObservation>(value).unwrap())
            .collect(),
    }
}

fn platform() -> PlatformSnapshot {
    PlatformSnapshot {
        connection: connection(),
        complete: true,
        bindings: Vec::new(),
        after_key: None,
        hosts: Vec::new(),
        reserved_domains: Vec::new(),
        approved_references: Vec::new(),
    }
}

fn managed_platform() -> PlatformSnapshot {
    let mut platform = platform();
    platform.bindings.push(SourceBinding {
        key: "288eec41b6d5444a3845320d91d307d00e9baa466c80c577a0b5e2d28975fe09".into(),
        source_id: SOURCE.into(),
        host_id: HOST.into(),
        state: BindingState::Managed,
    });
    platform.hosts.push(HostSnapshot {
        id: HOST.into(),
        revision: [7; 32],
        owner: HostOwner::Discovery {
            endpoint: ENDPOINT,
            source_id: SOURCE.into(),
        },
        domains: vec!["www.example".into(), "docs.example".into()],
        scheme: "https".into(),
        address: "172.20.0.12".into(),
        port: 8080,
        certificate_id: None,
        access_policy_id: None,
        upstream_tls_server_name: Some("docs.internal".into()),
        verify_upstream_tls: true,
    });
    platform
}

fn decision(container: Value, platform: &PlatformSnapshot) -> Decision {
    let mut snapshot = observation([container]);
    snapshot.connection = platform.connection;
    preview(snapshot, platform).unwrap().remove(0).decision
}

// These values come from the platform's discoverySourceKey for label:docs.
const SOCKET: &str = "unix:///var/run/docker.sock";
const SOCKET_KEY: &str = "5a68985843a103c3629b8980b8766888bc2bf0884c968d5125d531ccac3475e1";
const LEGACY_KEY: &str = "f373841cce2256ff2c408deba5a9f4366c9af374720bee5bf78d3829f4f9ed6a";

fn endpoint(value: &str) -> EndpointKey {
    let digest = Sha256::digest(serde_json::to_vec(value).unwrap()).into();
    if value.starts_with("unix:") {
        EndpointKey::Unix(digest)
    } else {
        EndpointKey::Origin(digest)
    }
}

fn saved_owner(url: &str, key: &str, state: &str) -> PlatformSnapshot {
    let mut platform = managed_platform();
    platform.connection.endpoint = endpoint(url);
    platform.hosts[0].owner = HostOwner::Discovery {
        endpoint: platform.connection.endpoint,
        source_id: SOURCE.into(),
    };
    platform.bindings[0] = serde_json::from_value(json!({
        "key": key, "hostId": HOST, "sourceId": SOURCE, "state": state,
    }))
    .unwrap();
    platform
}

#[test]
fn v1_keys_match_platform_origins_and_exact_socket_paths() {
    for (url, key) in [
        (
            "http://docker-proxy:2375",
            "6545b90e0e2c2ed3833cbdf061d5a9f29e03bb7424f1d8197e16b0a661bdbf46",
        ),
        (SOCKET, SOCKET_KEY),
        (
            "unix:///run/demo λ.sock",
            "2eb96bf6ff78cb5e88eef04607e1581b0bf9c1068470811b95624241ed074107",
        ),
        (
            "unix:///run/user/1000/docker.sock",
            "7e1cfd3e17c6319220a58f5f4bb16ff49af04d24fe500a13453300de85ae41c5",
        ),
    ] {
        let mut platform = saved_owner(url, key, "managed");
        assert_eq!(decision(container(1), &platform), Decision::Current);
        platform.bindings[0].state = BindingState::Orphaned;
        platform.hosts[0].address = "172.20.0.13".into();
        let mut observed = observation([container(2)]);
        observed.connection = platform.connection;
        let rows = preview(observed, &platform).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host_id.as_deref(), Some(HOST));
        assert_eq!(
            rows[0].decision,
            Decision::Update {
                expected_revision: [7; 32]
            }
        );
    }
}

#[test]
fn socket_changes_never_adopt_a_matching_name_or_claim_its_domains() {
    let mut platform = saved_owner(SOCKET, SOCKET_KEY, "managed");
    platform.connection.endpoint = endpoint("unix:///run/user/1000/docker.sock");
    let mut observed = observation([container(1)]);
    observed.connection = platform.connection;
    let rows = preview(observed, &platform).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].host_id, None);
    assert_eq!(
        rows[0].decision,
        Decision::Conflict(Conflict::DomainOccupied)
    );
    platform.hosts.clear();
    assert_eq!(decision(container(1), &platform), Decision::Create);
    platform.bindings[0].key = LEGACY_KEY.into();
    platform.connection.endpoint = ENDPOINT;
    assert_eq!(decision(container(1), &platform), Decision::Create);
}

#[test]
fn legacy_socket_reservations_need_review_even_if_the_host_appears_to_match() {
    for state in ["managed", "orphaned", "detached"] {
        let platform = saved_owner(SOCKET, LEGACY_KEY, state);
        let detached = state == "detached";
        assert_eq!(
            decision(container(1), &platform),
            if detached {
                Decision::Detached
            } else {
                Decision::Conflict(Conflict::SocketReviewRequired)
            }
        );
        let mut missing = observation([]);
        missing.connection = platform.connection;
        let rows = preview(missing, &platform).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host_id.as_deref(), Some(HOST));
        assert_eq!(
            rows[0].decision,
            if detached {
                Decision::Detached
            } else {
                Decision::Unavailable
            }
        );
        let mut stale = observation([container(1)]);
        stale.connection = platform.connection;
        stale.stale = true;
        assert_eq!(
            preview(stale, &platform).unwrap()[0].decision,
            Decision::Unavailable
        );
    }
}

#[test]
fn ambiguous_or_corrupt_registry_cannot_free_a_reserved_source() {
    let invalid = |platform: &PlatformSnapshot| {
        let mut observed = observation([container(1)]);
        observed.connection = platform.connection;
        assert!(matches!(
            preview(observed, platform),
            Err(PreviewError::InvalidPlatformSnapshot)
        ));
    };
    let mut empty = platform();
    let legacy = Sha256::digest(br#""null""#).into();
    for key in [EndpointKey::Unix(legacy), EndpointKey::Origin(legacy)] {
        empty.connection.endpoint = key;
        invalid(&empty);
    }
    let mut both = saved_owner(SOCKET, SOCKET_KEY, "managed");
    both.bindings.push(
        saved_owner(SOCKET, LEGACY_KEY, "detached")
            .bindings
            .remove(0),
    );
    invalid(&both);
    both.bindings[1].key = container_id(9);
    both.bindings[1].state = BindingState::Managed;
    invalid(&both);
    for key in [SOCKET_KEY, LEGACY_KEY] {
        let mut swapped = saved_owner(SOCKET, key, "managed");
        swapped.hosts.clear();
        swapped.bindings[0].source_id = "label:different".into();
        invalid(&swapped);
    }
    let mut malformed = managed_platform();
    malformed.bindings[0].key = SOCKET_KEY.to_uppercase();
    invalid(&malformed);
    malformed.bindings[0].key = SOCKET_KEY.into();
    malformed.bindings[0].host_id = "invalid".into();
    invalid(&malformed);
}

#[test]
fn saved_owners_accept_only_the_projected_v1_fields() {
    let owner = json!({"key": SOCKET_KEY, "sourceId": SOURCE, "hostId": HOST, "state": "managed"});
    for field in ["actorUserId", "endpoint", "domains", "error"] {
        let mut raw = owner.clone();
        raw[field] = json!("unexpected");
        assert!(serde_json::from_value::<SourceBinding>(raw).is_err());
    }
    let mut unknown = owner;
    unknown["state"] = json!("available");
    assert!(serde_json::from_value::<SourceBinding>(unknown).is_err());
}

#[test]
fn create_carries_all_label_fields_and_requires_platform_verified_references() {
    let mut platform = platform();
    let mut docs = container(1);
    docs["Config"]["Labels"]["rentnerproxy.certificate"] = json!(CERTIFICATE);
    docs["Config"]["Labels"]["rentnerproxy.access-policy"] = json!(POLICY);
    assert_eq!(
        decision(docs.clone(), &platform),
        Decision::Conflict(Conflict::ReferenceUnverified)
    );

    platform.approved_references.push(ApprovedReferences {
        container_id: container_id(1),
        domains: ["www.example".into(), "docs.example".into()].into(),
        certificate_id: Some(CERTIFICATE.into()),
        access_policy_id: None,
    });
    assert_eq!(
        decision(docs.clone(), &platform),
        Decision::Conflict(Conflict::ReferenceUnverified)
    );
    platform.approved_references[0].access_policy_id = Some(POLICY.into());

    let row = preview(observation([docs.clone()]), &platform)
        .unwrap()
        .remove(0);
    assert_eq!(row.decision, Decision::Create);
    let candidate = row.candidate.unwrap();
    assert_eq!(candidate.domains, ["docs.example", "www.example"]);
    assert_eq!(candidate.certificate_id.as_deref(), Some(CERTIFICATE));
    assert_eq!(candidate.access_policy_id.as_deref(), Some(POLICY));
    assert_eq!(
        candidate.upstream_tls_server_name.as_deref(),
        Some("docs.internal")
    );

    let mut changed_domains = docs.clone();
    changed_domains["Config"]["Labels"]["rentnerproxy.domains"] = json!("other.example");
    assert_eq!(
        decision(changed_domains, &platform),
        Decision::Conflict(Conflict::ReferenceUnverified)
    );
    docs["Config"]["Labels"]["rentnerproxy.upstream-tls-server-name"] = json!("127.0.0.1");
    assert_eq!(
        decision(docs, &platform),
        Decision::Conflict(Conflict::InvalidCandidate)
    );
}

#[test]
fn recreation_uses_the_same_host_and_revision_while_domain_order_does_not_cause_drift() {
    let mut platform = managed_platform();
    assert_eq!(decision(container(2), &platform), Decision::Current);
    let mut recreated = container(3);
    recreated["NetworkSettings"]["Networks"]["proxy"]["IPAddress"] = json!("172.20.0.14");
    let row = preview(observation([recreated]), &platform)
        .unwrap()
        .remove(0);
    let update = Decision::Update {
        expected_revision: [7; 32],
    };
    assert_eq!(row.decision, update);
    assert_eq!(row.host_id.as_deref(), Some(HOST));
    assert_eq!(row.candidate.unwrap().container_id, container_id(3));

    platform.hosts[0].certificate_id = Some(CERTIFICATE.into());
    assert_eq!(decision(container(2), &platform), update);
    platform.hosts[0].certificate_id = None;
    platform.hosts[0].access_policy_id = Some(POLICY.into());
    assert_eq!(decision(container(2), &platform), update);
    platform.hosts[0].access_policy_id = None;
    platform.hosts[0].upstream_tls_server_name = Some("old.internal".into());
    assert_eq!(decision(container(2), &platform), update);
    platform.hosts[0].upstream_tls_server_name = Some("docs.internal".into());
    platform.hosts[0].verify_upstream_tls = false;
    assert_eq!(decision(container(2), &platform), update);
}

#[test]
fn ownership_is_neither_inferred_from_domains_nor_reclaimed_after_detach() {
    for owner in [
        HostOwner::Manual,
        HostOwner::OtherApp,
        HostOwner::Discovery {
            endpoint: OTHER_ENDPOINT,
            source_id: SOURCE.into(),
        },
    ] {
        let mut platform = managed_platform();
        platform.hosts[0].owner = owner;
        assert_eq!(
            decision(container(1), &platform),
            Decision::Conflict(Conflict::OwnershipChanged)
        );
        platform.bindings.clear();
        assert_eq!(
            decision(container(1), &platform),
            Decision::Conflict(Conflict::DomainOccupied)
        );
    }
    let mut platform = managed_platform();
    platform.hosts.clear();
    assert_eq!(
        decision(container(1), &platform),
        Decision::Conflict(Conflict::MissingHost)
    );
    platform.bindings[0].state = BindingState::Detached;
    assert_eq!(decision(container(1), &platform), Decision::Detached);

    let mut platform = managed_platform();
    platform.bindings.clear();
    assert_eq!(
        decision(container(1), &platform),
        Decision::Conflict(Conflict::OwnershipChanged)
    );
    let mut platform = platform_with_reserved_domain();
    assert_eq!(
        decision(container(1), &platform),
        Decision::Conflict(Conflict::DomainOccupied)
    );
    platform.reserved_domains.clear();
    assert_eq!(decision(container(1), &platform), Decision::Create);
}

fn platform_with_reserved_domain() -> PlatformSnapshot {
    let mut platform = platform();
    platform.reserved_domains.push("www.example".into());
    platform
}

#[test]
fn lost_sources_are_preserved_and_uncertain_snapshots_do_not_infer_orphans() {
    let mut platform = managed_platform();
    let mut stopped = container(1);
    stopped["State"]["Running"] = json!(false);
    stopped["NetworkSettings"]["Networks"] = json!({});
    assert_eq!(decision(stopped, &platform), Decision::Stopped);
    let rows = preview(observation([]), &platform).unwrap();
    assert_eq!(rows[0].decision, Decision::Orphaned);
    assert_eq!(rows[0].host_id.as_deref(), Some(HOST));

    let mut stale = observation([]);
    stale.stale = true;
    let mut partial = observation([container(2)]);
    partial.complete = false;
    let mut wrong_revision = observation([container(2)]);
    wrong_revision.connection.revision -= 1;
    let mut not_ready = observation([container(2)]);
    not_ready.ready = false;
    let mut disabled = observation([container(2)]);
    disabled.enabled = false;
    for snapshot in [stale, partial, wrong_revision, not_ready, disabled] {
        let rows = preview(snapshot, &platform).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].decision, Decision::Unavailable);
    }
    platform.complete = false;
    assert_eq!(decision(container(1), &platform), Decision::Unavailable);
}

#[test]
fn endpoint_changes_do_not_reuse_bindings_even_after_revisions_match() {
    for state in [BindingState::Managed, BindingState::Detached] {
        let mut platform = managed_platform();
        platform.bindings[0].state = state;
        let replacement = || {
            let mut snapshot = observation([container(2)]);
            snapshot.connection.endpoint = OTHER_ENDPOINT;
            snapshot
        };
        assert!(matches!(
            preview(replacement(), &platform),
            Err(PreviewError::EndpointMismatch)
        ));
        platform.connection.endpoint = OTHER_ENDPOINT;
        let rows = preview(replacement(), &platform).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host_id, None);
        assert_eq!(
            rows[0].decision,
            Decision::Conflict(Conflict::DomainOccupied)
        );
    }
}

#[test]
fn rejects_alternate_ip_spellings_as_tls_server_names() {
    for name in ["127.1", "0x7f000001"] {
        let mut docs = container(1);
        docs["Config"]["Labels"]["rentnerproxy.upstream-tls-server-name"] = json!(name);
        let row = preview(observation([docs]), &platform()).unwrap().remove(0);
        assert_eq!(row.decision, Decision::Conflict(Conflict::InvalidCandidate));
        assert_eq!(
            row.candidate.unwrap().issues,
            [Issue::InvalidUpstreamTlsName]
        );
    }
}

#[test]
fn registry_capacity_includes_retained_bindings_and_respects_the_batch_cursor() {
    let mut platform = platform();
    platform.bindings = (0..1_023)
        .map(|id| SourceBinding {
            key: format!("{id:064x}"),
            source_id: format!("name:previous-{id}"),
            host_id: format!("0193c005-0000-7000-8000-{id:012x}"),
            state: BindingState::Detached,
        })
        .collect();
    let mut api = container(2);
    api["Config"]["Labels"]["rentnerproxy.id"] = json!("api");
    api["Config"]["Labels"]["rentnerproxy.domains"] = json!("api.example");
    let rows = preview(observation([container(1), api.clone()]), &platform).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].source_id, "label:api");
    // The key for docs sorts before api, even though its source name sorts after api.
    assert_eq!(rows[0].decision, Decision::Conflict(Conflict::OwnerLimit));
    assert_eq!(rows[1].decision, Decision::Create);
    platform.after_key = Some(managed_platform().bindings.remove(0).key);
    let resumed = preview(observation([api.clone(), container(1)]), &platform).unwrap();
    assert_eq!(resumed[0].decision, Decision::Create);
    assert_eq!(
        resumed[1].decision,
        Decision::Conflict(Conflict::OwnerLimit)
    );
    platform.after_key = Some("f".repeat(64));
    assert_eq!(
        preview(observation([api.clone(), container(1)]), &platform).unwrap(),
        rows
    );
    platform.after_key = Some("invalid".into());
    assert!(matches!(
        preview(observation([api, container(1)]), &platform),
        Err(PreviewError::InvalidPlatformSnapshot)
    ));
}

#[test]
fn complete_platform_domain_inventory_includes_the_last_reserved_name() {
    let mut platform = managed_platform();
    platform.hosts[0].owner = HostOwner::Manual;
    platform.bindings.clear();
    let sample = platform.hosts.remove(0);
    for id in 0..999 {
        let mut host = sample.clone();
        host.id = format!("0193c005-0000-7000-8000-{id:012x}");
        host.domains = (0..50)
            .map(|name| format!("h{id}-{name}.example"))
            .collect();
        platform.hosts.push(host);
    }
    platform.reserved_domains = (0..49).map(|name| format!("r{name}.example")).collect();
    platform.reserved_domains.push("docs.example".into());
    assert_eq!(
        decision(container(1), &platform),
        Decision::Conflict(Conflict::DomainOccupied)
    );
    platform.reserved_domains.push("overflow.example".into());
    assert!(matches!(
        preview(observation([container(1)]), &platform),
        Err(PreviewError::PlatformLimit)
    ));
}

#[test]
fn independently_ordered_observations_produce_the_same_conflicts() {
    let platform = platform();
    let rows = preview(observation([container(2), container(1)]), &platform).unwrap();
    assert_eq!(
        rows,
        preview(observation([container(1), container(2)]), &platform).unwrap()
    );
    for row in rows {
        assert_eq!(row.decision, Decision::Conflict(Conflict::InvalidCandidate));
        assert!(
            row.candidate
                .unwrap()
                .issues
                .contains(&Issue::SourceConflict)
        );
    }
}

#[test]
fn preview_respects_the_platform_limit_on_domains_per_host() {
    let mut docs = container(1);
    let names = |count| {
        (0..count)
            .map(|index| format!("app-{index}.example"))
            .collect::<Vec<_>>()
            .join(",")
    };
    docs["Config"]["Labels"]["rentnerproxy.domains"] = json!(names(50));
    assert_eq!(decision(docs.clone(), &platform()), Decision::Create);
    docs["Config"]["Labels"]["rentnerproxy.domains"] = json!(names(51));
    assert_eq!(
        decision(docs, &platform()),
        Decision::Conflict(Conflict::DomainLimit)
    );
}

#[test]
fn bounds_and_ambiguous_platform_records_fail_closed() {
    let mut platform = managed_platform();
    assert!(matches!(
        preview(observation((0..257).map(container)), &platform),
        Err(PreviewError::Inventory(InventoryError::InventoryTooLarge))
    ));
    let binding = platform.bindings[0].clone();
    platform.bindings.push(binding);
    assert!(matches!(
        preview(observation([container(1)]), &platform),
        Err(PreviewError::InvalidPlatformSnapshot)
    ));
    platform
        .bindings
        .resize(1_025, platform.bindings[0].clone());
    assert!(matches!(
        preview(observation([container(1)]), &platform),
        Err(PreviewError::PlatformLimit)
    ));
}
