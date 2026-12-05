use rentnerproxy_app_docker_discovery::{
    Candidate, ContainerObservation, InventoryError, Issue, Target, discover_candidates,
};
use serde_json::{Value, json};

const REFERENCE: &str = "0193c005-0000-7000-8000-000000000022";

fn container(id: u32) -> Value {
    json!({
        "Id": format!("{id:064x}"),
        "Name": format!("/workload-{id}"),
        "Config": {
            "Labels": {
                "rentnerproxy.enable": "true",
                "rentnerproxy.domains": "app.example",
                "example.private": "synthetic-unrelated-label"
            },
            "ExposedPorts": { "8080/tcp": {} },
            "Env": ["FIXTURE=synthetic-unrelated-environment"]
        },
        "State": { "Running": true },
        "HostConfig": { "NetworkMode": "bridge" },
        "NetworkSettings": {
            "Networks": { "proxy": { "IPAddress": "192.0.2.12" } }
        }
    })
}

fn discover(values: impl IntoIterator<Item = Value>) -> Result<Vec<Candidate>, InventoryError> {
    let observations: Vec<ContainerObservation> = values
        .into_iter()
        .map(|value| serde_json::from_value(value).expect("valid observation fixture"))
        .collect();
    discover_candidates(observations)
}

fn candidate(value: Value) -> Candidate {
    discover([value])
        .expect("valid inventory fixture")
        .pop()
        .expect("opted-in candidate")
}

#[test]
fn opt_in_is_exact_and_output_contains_only_discovery_fields() {
    for label in [Value::Null, json!("false"), json!("TRUE"), json!("1")] {
        let mut data = container(1);
        let labels = data["Config"]["Labels"].as_object_mut().unwrap();
        if label.is_null() {
            labels.remove("rentnerproxy.enable");
        } else {
            labels.insert("rentnerproxy.enable".into(), label);
        }
        assert!(discover([data]).unwrap().is_empty());
    }

    let output = candidate(container(1));
    assert!(output.issues.is_empty());
    assert_eq!(output.source_id.as_deref(), Some("name:workload-1"));
    assert_eq!(
        output.target,
        Some(Target {
            scheme: "http".into(),
            address: "192.0.2.12".into(),
            port: 8080,
            network: "proxy".into(),
        })
    );
    let encoded = serde_json::to_value(output).unwrap();
    assert_eq!(
        encoded,
        json!({
            "containerId": format!("{:064x}", 1),
            "sourceId": "name:workload-1",
            "domains": ["app.example"],
            "target": {
                "scheme": "http",
                "address": "192.0.2.12",
                "port": 8080,
                "network": "proxy"
            },
            "certificateId": null,
            "accessPolicyId": null,
            "upstreamTlsServerName": null,
            "issues": []
        })
    );
}

#[test]
fn compose_identity_survives_recreation_and_conflicts_are_deterministic() {
    let mut original = container(1);
    original["Config"]["Labels"]["com.docker.compose.project"] = json!("team");
    original["Config"]["Labels"]["com.docker.compose.service"] = json!("docs");
    let mut recreated = original.clone();
    recreated["Id"] = json!(format!("{:064x}", 2));
    recreated["Name"] = json!("/a-different-generated-name");
    assert_eq!(
        candidate(original.clone()).source_id,
        candidate(recreated.clone()).source_id
    );

    let ordered = discover([recreated.clone(), original.clone()]).unwrap();
    assert_eq!(ordered, discover([original, recreated]).unwrap());
    assert_eq!(ordered.len(), 2);
    assert_eq!(ordered[0].container_id, format!("{:064x}", 1));
    assert_eq!(ordered[1].container_id, format!("{:064x}", 2));
    for entry in &ordered {
        assert_eq!(entry.source_id.as_deref(), Some("compose:team/docs"));
        assert_eq!(entry.issues, [Issue::SourceConflict, Issue::DomainConflict]);
    }
}

#[test]
fn explicit_source_takes_precedence_and_partial_compose_identity_is_invalid() {
    let mut data = container(1);
    data["Config"]["Labels"]["com.docker.compose.project"] = json!("team");
    let missing_service = candidate(data.clone());
    assert!(missing_service.source_id.is_none());
    assert_eq!(missing_service.issues, [Issue::InvalidSource]);

    data["Config"]["Labels"]["rentnerproxy.id"] = json!("stable-docs");
    assert_eq!(
        candidate(data.clone()).source_id.as_deref(),
        Some("label:stable-docs")
    );
    for invalid in ["", "invalid/name", "line\nbreak"] {
        data["Config"]["Labels"]["rentnerproxy.id"] = json!(invalid);
        let output = candidate(data.clone());
        assert!(output.source_id.is_none());
        assert_eq!(output.issues, [Issue::InvalidSource]);
    }
}

#[test]
fn domains_are_normalized_and_references_must_be_canonical_uuid_v7() {
    let mut data = container(1);
    data["Config"]["Labels"]["rentnerproxy.domains"] = json!(" Z.example, a.EXAMPLE ");
    data["Config"]["Labels"]["rentnerproxy.certificate"] = json!(REFERENCE);
    data["Config"]["Labels"]["rentnerproxy.access-policy"] =
        json!("0193c005-0000-4000-8000-000000000022");

    let output = candidate(data);
    assert_eq!(output.domains, ["a.example", "z.example"]);
    assert_eq!(output.certificate_id.as_deref(), Some(REFERENCE));
    assert!(output.access_policy_id.is_none());
    assert_eq!(output.issues, [Issue::InvalidAccessPolicyReference]);
}

#[test]
fn invalid_domains_clear_the_whole_domain_list() {
    for invalid in [
        "",
        "*.example",
        "https://app.example",
        "app..example",
        "app.example,APP.example",
        "app.example,",
        "127.0.0.1",
        "127.000.000.001",
        "2130706433",
    ] {
        let mut data = container(1);
        data["Config"]["Labels"]["rentnerproxy.domains"] = json!(invalid);
        let output = candidate(data);
        assert!(output.domains.is_empty(), "{invalid}");
        assert_eq!(output.issues, [Issue::InvalidDomains], "{invalid}");
    }
}

#[test]
fn port_selection_requires_an_explicit_or_unambiguous_tcp_port() {
    for (ports, issue) in [
        (Value::Null, Issue::MissingPort),
        (json!({ "53/udp": {} }), Issue::MissingPort),
        (
            json!({ "443/tcp": {}, "8080/tcp": {} }),
            Issue::AmbiguousPort,
        ),
    ] {
        let mut data = container(1);
        data["Config"]["ExposedPorts"] = ports;
        let output = candidate(data);
        assert!(output.target.is_none());
        assert_eq!(output.issues, [issue]);
    }
    let mut data = container(1);
    data["Config"]["ExposedPorts"] = json!({ "443/tcp": {}, "8080/tcp": {} });
    for invalid in ["0", "65536", "080", "80/tcp", " 80"] {
        data["Config"]["Labels"]["rentnerproxy.port"] = json!(invalid);
        let output = candidate(data.clone());
        assert!(output.target.is_none());
        assert_eq!(output.issues, [Issue::InvalidPort]);
    }
    data["Config"]["Labels"]["rentnerproxy.port"] = json!("443");
    assert_eq!(candidate(data).target.unwrap().port, 443);
}

#[test]
fn network_selection_requires_an_attached_usable_address() {
    let mut data = container(1);
    data["NetworkSettings"]["Networks"]["secondary"] =
        json!({ "GlobalIPv6Address": "2001:db8::12" });
    assert_eq!(candidate(data.clone()).issues, [Issue::AmbiguousNetwork]);

    data["Config"]["Labels"]["rentnerproxy.network"] = json!("secondary");
    let output = candidate(data.clone());
    assert_eq!(output.target.unwrap().address, "2001:db8::12");
    assert!(output.issues.is_empty());

    data["Config"]["Labels"]["rentnerproxy.network"] = json!("absent");
    assert_eq!(candidate(data).issues, [Issue::MissingNetwork]);

    for address in ["0.0.0.0", "127.0.0.1", "169.254.0.1", "::ffff:127.0.0.1"] {
        let mut data = container(1);
        data["NetworkSettings"]["Networks"]["proxy"]["IPAddress"] = json!(address);
        let output = candidate(data);
        assert!(output.target.is_none());
        assert_eq!(output.issues, [Issue::MissingAddress]);
    }
}

#[test]
fn https_requires_a_dns_identity_and_rejects_an_identity_on_http() {
    let mut data = container(1);
    data["Config"]["Labels"]["rentnerproxy.protocol"] = json!("https");
    assert_eq!(
        candidate(data.clone()).issues,
        [Issue::InvalidUpstreamTlsName]
    );
    data["Config"]["Labels"]["rentnerproxy.upstream-tls-server-name"] = json!("backend.example");
    let output = candidate(data.clone());
    assert_eq!(output.target.unwrap().scheme, "https");
    assert_eq!(
        output.upstream_tls_server_name.as_deref(),
        Some("backend.example")
    );
    assert!(output.issues.is_empty());

    data["Config"]["Labels"]["rentnerproxy.protocol"] = json!("http");
    assert_eq!(candidate(data).issues, [Issue::InvalidUpstreamTlsName]);
}

#[test]
fn unsupported_configuration_and_stopped_containers_retain_actionable_issues() {
    let mut data = container(1);
    data["Config"]["Labels"]["rentnerproxy.unknown"] = json!("unknown");
    data["Config"]["Labels"]["com.docker.swarm.service.id"] = json!("workload");
    data["Config"]["Labels"]["rentnerproxy.protocol"] = json!("unsupported");
    data["HostConfig"]["NetworkMode"] = json!("host");
    data["State"]["Running"] = json!(false);

    let ordered = discover([container(2), data]).unwrap();
    assert_eq!(
        ordered[0].issues,
        [
            Issue::UnsupportedLabel,
            Issue::UnsupportedOrchestrator,
            Issue::InvalidProtocol,
            Issue::UnsupportedNetworkMode,
            Issue::ContainerNotRunning,
            Issue::DomainConflict,
        ]
    );
    assert!(ordered[0].target.is_none());
    assert_eq!(ordered[1].issues, [Issue::DomainConflict]);
}

#[test]
fn nullable_maps_and_container_state_match_docker_observations() {
    let mut data = container(1);
    data["Config"]["Labels"] = Value::Null;
    assert!(discover([data]).unwrap().is_empty());

    let mut data = container(1);
    data["NetworkSettings"]["Networks"] = Value::Null;
    assert_eq!(candidate(data).issues, [Issue::MissingNetwork]);

    for state in ["Paused", "Restarting"] {
        let mut data = container(1);
        data["State"][state] = json!(true);
        assert_eq!(candidate(data).issues, [Issue::ContainerNotRunning]);
    }
}

#[test]
fn invalid_and_duplicate_ids_reject_the_whole_inventory() {
    let mut data = container(2);
    data["Id"] = json!("2");
    data["Config"]["Labels"] = Value::Null;
    assert!(matches!(
        discover([container(1), data]),
        Err(InventoryError::InvalidContainerId)
    ));
    assert!(matches!(
        discover([container(1), container(1)]),
        Err(InventoryError::DuplicateContainerId)
    ));
}

#[test]
fn inventory_and_candidate_output_have_separate_size_limits() {
    assert!(matches!(
        discover((0..257).map(container)),
        Err(InventoryError::InventoryTooLarge)
    ));

    let large = (0..128).map(|id| {
        let mut data = container(id);
        let domains = (0..100)
            .map(|host| {
                format!(
                    "{}.{}.host-{host}.site-{id}.example",
                    "a".repeat(36),
                    "b".repeat(36)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        data["Config"]["Labels"]["rentnerproxy.domains"] = json!(domains);
        data
    });
    assert!(matches!(
        discover(large),
        Err(InventoryError::InventoryTooLarge)
    ));
}
