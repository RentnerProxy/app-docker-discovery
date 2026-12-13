#![cfg(unix)]

use std::{convert::Infallible, env, path::PathBuf, process::Stdio, time::Duration};

use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{AUTHORIZATION, CONTENT_TYPE},
    server,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::AsyncWriteExt,
    net::{UnixListener, UnixStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

const APP_ID: &str = "rentnerproxy.docker-discovery";
const RUNTIME_PROFILE: &str = "rentnerproxy-linux-v1";
const INSTALLATION: &str = "test-docker-discovery";
const APP_AUTHORIZATION: &str = "Bearer synthetic-app-access-000000000000";
const CORE_AUTHORIZATION: &str = "Bearer synthetic-core-access-00000000000";
const GENERATION: &str = "7";
const APP_PATH: &str = "/app/v1/api/read-inventory";
const INVENTORY_PATH: &str = "/platform/v1/docker-inventory";
const HANDOFF_PATH: &str = "/platform/v1/legacy-handoffs/docker-discovery";
const OBSERVATIONS_PATH: &str = "/platform/v1/docker-discovery/observations";
const SCAN_PATH: &str = "/platform/v1/docker-discovery/scan";
const SCAN_BINDINGS_PATH: &str = "/platform/v1/docker-discovery/scan-bindings";
const RECONCILE_PATH: &str = "/platform/v1/docker-discovery/reconcile";
const CONTEXT_PATH: &str = "/platform/v1/context";
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

enum BootstrapSource {
    Install,
    Provider,
    IsolatedPackage,
}

struct Fixture {
    _directory: TempDir,
    app_socket: PathBuf,
    child: Child,
    core: UnixListener,
}

impl Fixture {
    async fn new(source: BootstrapSource) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("discovery-")
            .tempdir_in("/tmp")
            .unwrap();
        let app_socket = directory.path().join("app.sock");
        let core_socket = directory.path().join("core.sock");
        let core = UnixListener::bind(&core_socket).unwrap();
        let context = json!({
            "appId": APP_ID,
            "installationId": INSTALLATION,
            "generation": 7,
            "runtimeProfile": RUNTIME_PROFILE,
            "versions": { "appProtocol": "1.1.0", "platformApi": "1.1.0", "uiBridge": "1.3.0" },
            "capabilities": match source {
                BootstrapSource::Install | BootstrapSource::Provider => json!([{
                    "id": "docker.inventory.observe.v1",
                    "scope": "dockerConnections",
                }]),
                BootstrapSource::IsolatedPackage => json!([]),
            },
        });
        let mut descriptor = context.clone();
        let fields = descriptor.as_object_mut().unwrap();
        fields.remove("capabilities");
        fields.insert("formatVersion".into(), json!(1));
        fields.insert("appSocket".into(), json!(app_socket));
        fields.insert("coreSocket".into(), json!(core_socket));
        fields.insert(
            "appCredential".into(),
            json!(APP_AUTHORIZATION.trim_start_matches("Bearer ")),
        );
        fields.insert(
            "coreCredential".into(),
            json!(CORE_AUTHORIZATION.trim_start_matches("Bearer ")),
        );

        let executable = env::var_os("APP_DISCOVERY_EXECUTABLE")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_app").into());
        let fd_variable = rentnerproxy_app_runtime::BOOTSTRAP_FD_VARIABLE;
        let mut command = match source {
            BootstrapSource::Install | BootstrapSource::Provider => {
                let mut command = Command::new(executable);
                command.env(fd_variable, "0");
                command
            }
            BootstrapSource::IsolatedPackage => {
                let mut command = Command::new("sh");
                command
                    .args(["-c", r#"exec 3<&0; exec "$1" serve"#, "app-fixture"])
                    .arg(executable)
                    .env_remove(fd_variable);
                command
            }
        };
        let mut child = command
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(&serde_json::to_vec(&descriptor).unwrap())
            .await
            .unwrap();
        drop(stdin);
        let mut fixture = Self {
            _directory: directory,
            app_socket,
            child,
            core,
        };
        timeout(
            TEST_TIMEOUT,
            fixture.core_reply(CONTEXT_PATH, StatusCode::OK, context.to_string().into()),
        )
        .await
        .expect("the process must verify the startup context");
        timeout(TEST_TIMEOUT, fixture.wait_for_app())
            .await
            .expect("the verified process must bind app.sock");
        if matches!(source, BootstrapSource::Install) {
            let waiting = json!({
                "domain": "docker-discovery",
                "state": "platform",
                "offered": false,
                "refused": null,
            });
            timeout(
                TEST_TIMEOUT,
                fixture.core_reply(HANDOFF_PATH, StatusCode::OK, waiting.to_string().into()),
            )
            .await
            .expect("the installed process must wait for an offered handoff after binding");
        }
        fixture
    }

    async fn wait_for_app(&mut self) {
        while !self.app_socket.exists() {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "app exited during startup"
            );
            sleep(Duration::from_millis(5)).await;
        }
    }

    async fn read(&self, status: StatusCode, upstream: impl Into<Bytes>) -> (StatusCode, Value) {
        let upstream = upstream.into();
        let reply = self.core_reply(INVENTORY_PATH, status, upstream);
        let call = self.call(
            APP_PATH,
            APP_AUTHORIZATION,
            json!({ "connectionId": "platform-docker" }),
        );
        timeout(TEST_TIMEOUT, async {
            let (response, ()) = tokio::join!(call, reply);
            response
        })
        .await
        .unwrap()
    }

    async fn core_reply(&self, path: &str, status: StatusCode, body: Bytes) {
        self.exchange(Method::GET, path, None, status, body).await;
    }

    async fn exchange(
        &self,
        method: Method,
        path: &str,
        expected: Option<Value>,
        status: StatusCode,
        body: Bytes,
    ) {
        let (stream, _) = self.core.accept().await.unwrap();
        let service = service_fn(|request: Request<hyper::body::Incoming>| {
            let body = body.clone();
            let expected = expected.as_ref();
            let method = &method;
            async move {
                assert_eq!(request.method(), method);
                assert_eq!(request.uri(), path);
                assert_eq!(request.headers()["x-app-installation"], INSTALLATION);
                assert_eq!(request.headers()["x-app-generation"], GENERATION);
                assert_eq!(request.headers().get_all(AUTHORIZATION).iter().count(), 1);
                assert!(request.headers()[AUTHORIZATION] == CORE_AUTHORIZATION);
                let keyed = path.ends_with("/begin")
                    || path.ends_with("/commit")
                    || path.ends_with("/abort");
                assert_eq!(request.headers().contains_key("idempotency-key"), keyed);
                let payload = request.into_body().collect().await.unwrap().to_bytes();
                if let Some(expected) = expected {
                    assert_eq!(
                        &serde_json::from_slice::<Value>(&payload).unwrap(),
                        expected
                    );
                } else {
                    assert!(payload.is_empty());
                }
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .header("connection", "close")
                        .header(
                            CONTENT_TYPE,
                            if status == StatusCode::NOT_FOUND {
                                "application/problem+json"
                            } else {
                                "application/json"
                            },
                        )
                        .body(Full::new(body))
                        .unwrap(),
                )
            }
        });
        // The app closes its connection as soon as the response has been evaluated.
        let _ = server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    async fn control(&self, path: &str, request: Option<Value>, reply: Value) {
        let method = if request.is_some() || path.ends_with("/begin") {
            Method::POST
        } else {
            Method::GET
        };
        timeout(
            TEST_TIMEOUT,
            self.exchange(
                method,
                path,
                request,
                StatusCode::OK,
                reply.to_string().into(),
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("No worker call to {path}"));
    }

    async fn call(&self, path: &str, authorization: &str, body: Value) -> (StatusCode, Value) {
        let (status, bytes) = self
            .request(Method::POST, path, authorization, body.to_string().into())
            .await;
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        authorization: &str,
        body: Bytes,
    ) -> (StatusCode, Bytes) {
        let stream = UnixStream::connect(&self.app_socket).await.unwrap();
        let (mut client, connection) = http1::handshake(TokioIo::new(stream)).await.unwrap();
        let task = tokio::spawn(connection);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, authorization)
            .header(CONTENT_TYPE, "application/json")
            .header("x-app-installation", INSTALLATION)
            .header("x-app-generation", GENERATION)
            .header("idempotency-key", "docker-inventory-test")
            .body(Full::new(body))
            .unwrap();
        let response = client.send_request(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        task.abort();
        (status, bytes)
    }
}

const DIGEST: &str = "04d144de258e1b3d1017bc37e26817fdfa5989788b000ec32b4b2dccf20f7515";
const KEY: &str = "f80a467ecfc70e3a8c9534ea1512ad8d6f35b927936e9607efc8d26933ed3cf8";
const HOST_ID: &str = "0193c005-0000-7000-8000-000000000021";

fn receipt() -> Value {
    json!({"domain":"docker-discovery","state":"committed","digest":DIGEST,"offered":true,"refused":null})
}

fn owner() -> Value {
    json!({"key":KEY,"sourceId":"compose:demo/web","hostId":HOST_ID,"state":"orphaned"})
}

fn observations() -> Value {
    json!({
        "state":"active","version":1,"digest":DIGEST,"connectionId":"platform-docker",
        "connectorRevision":1,"endpointHash":"b".repeat(64),"revision":44,
        "previewToken":"d".repeat(64),
        "candidateDigest":"35d8765cf7897f3c2c27d1668911cec2cfae5750c00d6f3657a031485901be5f",
        "facts":[{
            "containerId":"a".repeat(64),
            "source":{"kind":"compose","project":"demo","service":"web"},
            "domains":["demo.test"],"scheme":"http","port":"valid","network":"valid",
            "target":{"scheme":"http","address":"10.0.0.2","port":8080,"network":"front"},
            "running":true,"paused":false,"restarting":false,"unsupportedLabel":false,
            "unsupportedOrchestrator":false,"certificate":"absent","accessPolicy":"absent",
            "tlsServerName":"absent"
        }]
    })
}

async fn offer_plan(fixture: &Fixture) {
    offer_plan_with_maintenance(fixture, false).await;
}

async fn offer_plan_with_maintenance(fixture: &Fixture, pending: bool) {
    missing_route(fixture, SCAN_PATH, "operationNotFound").await;
    let token = "d".repeat(64);
    fixture
        .control(
            "/platform/v1/docker-discovery/plan",
            None,
            json!({
                "state":"active","digest":DIGEST,"connectionId":"platform-docker",
                "connectorRevision":1,"endpointHash":"b".repeat(64),"endpointKind":"origin",
                "revision":44,"previewToken":token,"bindings":[owner()],"pending":pending,
                "candidates":[{"key":KEY,"sourceId":"compose:demo/web","hostId":HOST_ID}]
            }),
        )
        .await;
}

async fn expect_apply(fixture: &Fixture) {
    fixture
        .control(
            "/platform/v1/docker-discovery/apply",
            Some(json!({"keys":[KEY],"revision":44,"previewToken":"d".repeat(64)})),
            json!({"attempted":1,"pending":false}),
        )
        .await;
}

async fn expect_selected_update(fixture: &Fixture) {
    offer_plan(fixture).await;
    fixture
        .control(OBSERVATIONS_PATH, None, observations())
        .await;
    expect_apply(fixture).await;
}

async fn missing_operation(fixture: &Fixture, code: &str) {
    missing_route(fixture, OBSERVATIONS_PATH, code).await;
}

async fn missing_route(fixture: &Fixture, path: &str, code: &str) {
    timeout(
        TEST_TIMEOUT,
        fixture.exchange(
            Method::GET,
            path,
            None,
            StatusCode::NOT_FOUND,
            json!({"status":404, "type":format!("urn:rentnerproxy:problem:{code}"),"code":code})
                .to_string()
                .into(),
        ),
    )
    .await
    .unwrap_or_else(|_| panic!("worker requests {path}"));
}

fn scan() -> Value {
    json!({
        "state":"active","version":2,"digest":DIGEST,"connectionId":"platform-docker",
        "connectorRevision":1,"endpointHash":"b".repeat(64),"endpointKind":"origin",
        "revision":44,"previewToken":"d".repeat(64),
        "bindings":[owner()],"facts":observations()["facts"],"pending":false
    })
}

async fn expect_reconcile(fixture: &Fixture, preview: &Value, keys: &[String], pending: bool) {
    fixture
        .control(
            RECONCILE_PATH,
            Some(json!({
                "keys":keys,"revision":preview["revision"],"previewToken":preview["previewToken"]
            })),
            json!({"attempted":keys.len(),"pending":pending}),
        )
        .await;
}

fn source_key(source: &str) -> String {
    let claim = serde_json::to_vec(&("b".repeat(64), source)).unwrap();
    use std::fmt::Write;

    Sha256::digest(claim)
        .into_iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            write!(output, "{byte:02x}").unwrap();
            output
        })
}

fn ledger(preview: &Value, bindings: Vec<Value>) -> Value {
    json!({"version":2, "previewToken":preview["previewToken"], "bindings":bindings})
}

#[tokio::test]
async fn v2_reads_a_full_binding_ledger_once_and_idles_when_the_token_is_complete() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    let mut preview = scan();
    preview["bindings"] = json!("separate");
    let mut bindings = vec![owner()];
    bindings.extend((1_u32..1024).map(|id| {
        json!({
            "key":format!("{id:064x}"),
            "sourceId":format!("name:saved-{id}"),
            "hostId":format!("0193c005-0000-7000-8000-{id:012x}"),
            "state":"detached"
        })
    }));
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    fixture
        .control(SCAN_BINDINGS_PATH, None, ledger(&preview, bindings))
        .await;
    expect_reconcile(&fixture, &preview, &[KEY.into()], false).await;
    fixture.control(SCAN_PATH, None, preview).await;
    assert!(
        timeout(Duration::from_millis(250), fixture.core.accept())
            .await
            .is_err(),
        "a completed scan must neither reload the ledger nor send another reconciliation"
    );
}

#[tokio::test]
async fn v2_empty_reconcile_requires_matching_bindings_and_cannot_downgrade() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    let mut preview = scan();
    preview["bindings"] = json!("separate");
    preview["facts"] = json!([]);
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    let mut stale = ledger(&preview, vec![owner()]);
    stale["previewToken"] = json!("e".repeat(64));
    fixture.control(SCAN_BINDINGS_PATH, None, stale).await;
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    missing_route(&fixture, SCAN_BINDINGS_PATH, "operationNotFound").await;
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    fixture
        .control(SCAN_BINDINGS_PATH, None, ledger(&preview, vec![owner()]))
        .await;
    expect_reconcile(&fixture, &preview, &[], false).await;
}

#[tokio::test]
async fn v2_rejects_missing_and_over_limit_bindings_before_selecting_keys() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    let mut preview = scan();
    preview.as_object_mut().unwrap().remove("bindings");
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    preview["bindings"] = json!("separate");
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    fixture
        .control(
            SCAN_BINDINGS_PATH,
            None,
            ledger(&preview, vec![owner(); 1025]),
        )
        .await;
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    fixture
        .control(SCAN_BINDINGS_PATH, None, ledger(&preview, vec![owner()]))
        .await;
    expect_reconcile(&fixture, &preview, &[KEY.into()], false).await;
}

#[tokio::test]
async fn v2_uses_app_observations_and_never_downgrades_after_accepting_a_scan() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    // A generic 404 cannot authorize the legacy route, even on the first attempt.
    missing_route(&fixture, SCAN_PATH, "notFound").await;
    let mut preview = scan();
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    expect_reconcile(&fixture, &preview, &[KEY.into()], false).await;
    // Once v2 replies, even an exact operationNotFound must not downgrade.
    missing_route(&fixture, SCAN_PATH, "operationNotFound").await;
    preview["previewToken"] = json!("e".repeat(64));
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    expect_reconcile(&fixture, &preview, &[KEY.into()], false).await;
}

#[tokio::test]
async fn v2_noops_advance_the_window_and_preserve_the_position_on_a_new_token() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    let mut preview = scan();
    let mut keys = Vec::new();
    let mut facts = Vec::new();
    for index in 0..20 {
        let mut row = preview["facts"][0].clone();
        let name = format!("site-{index}");
        row["containerId"] = json!(format!("{index:064x}"));
        row["source"] = json!({"kind":"name","value":name});
        row["domains"] = json!([format!("{name}.example.test")]);
        keys.push(source_key(&format!("name:{name}")));
        facts.push(row);
    }
    keys.sort_unstable();
    preview["bindings"] = json!("separate");
    preview["facts"] = json!(facts);
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    fixture
        .control(SCAN_BINDINGS_PATH, None, ledger(&preview, vec![]))
        .await;
    expect_reconcile(&fixture, &preview, &keys[..16], false).await;
    preview["previewToken"] = json!("e".repeat(64));
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    fixture
        .control(SCAN_BINDINGS_PATH, None, ledger(&preview, vec![]))
        .await;
    let next: Vec<_> = keys[16..].iter().chain(&keys[..12]).cloned().collect();
    expect_reconcile(&fixture, &preview, &next, false).await;
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    expect_reconcile(&fixture, &preview, &keys[12..16], false).await;
}

#[tokio::test]
async fn v2_conflicting_or_unusable_sources_allow_only_empty_maintenance() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    let mut preview = scan();
    let mut stopped = preview["facts"][0].clone();
    stopped["containerId"] = json!("f".repeat(64));
    stopped["running"] = json!(false);
    preview["facts"].as_array_mut().unwrap().push(stopped);
    fixture.control(SCAN_PATH, None, preview.clone()).await;
    // An initial empty selection also gives Platform a chance to settle orphans.
    expect_reconcile(&fixture, &preview, &[], false).await;
}

#[tokio::test]
async fn older_gateways_must_explicitly_report_an_unknown_operation() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    offer_plan(&fixture).await;
    missing_operation(&fixture, "notFound").await;
    offer_plan(&fixture).await;
    missing_operation(&fixture, "operationNotFound").await;
    expect_apply(&fixture).await;
}

#[tokio::test]
async fn observation_outage_can_only_settle_existing_maintenance() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    offer_plan_with_maintenance(&fixture, true).await;
    timeout(
        TEST_TIMEOUT,
        fixture.exchange(
            Method::GET,
            OBSERVATIONS_PATH,
            None,
            StatusCode::SERVICE_UNAVAILABLE,
            Bytes::new(),
        ),
    )
    .await
    .expect("worker requests observations");
    fixture
        .control(
            "/platform/v1/docker-discovery/apply",
            Some(json!({"keys":[],"revision":44,"previewToken":"d".repeat(64)})),
            json!({"attempted":0,"pending":false}),
        )
        .await;
}

#[tokio::test]
async fn a_supported_broker_cannot_downgrade_after_a_digest_mismatch() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    offer_plan(&fixture).await;
    let mut changed = observations();
    changed["candidateDigest"] = json!("c".repeat(64));
    fixture.control(OBSERVATIONS_PATH, None, changed).await;
    offer_plan(&fixture).await;
    missing_operation(&fixture, "operationNotFound").await;
    expect_selected_update(&fixture).await;
}

#[tokio::test]
async fn mismatched_facts_and_stale_plans_never_select_a_host() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH, None, receipt()).await;
    offer_plan(&fixture).await;
    let mut stale = observations();
    stale["connectorRevision"] = json!(2);
    fixture.control(OBSERVATIONS_PATH, None, stale).await;
    offer_plan(&fixture).await;
    let mut corrupt = observations();
    corrupt["facts"][0]["paused"] = json!(true);
    fixture.control(OBSERVATIONS_PATH, None, corrupt).await;
    expect_selected_update(&fixture).await;
}

#[tokio::test]
async fn verifies_both_parts_and_resumes_a_committed_connection_on_restart() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture
        .control(
            HANDOFF_PATH,
            None,
            json!({"domain":"docker-discovery","state":"platform","offered":true,"refused":null}),
        )
        .await;
    fixture.control(&format!("{HANDOFF_PATH}/begin"),None,json!({
        "domain":"docker-discovery","state":"exported","digest":DIGEST,"partCount":2,"offered":true,"refused":null
    })).await;
    let header = json!({"version":1,"connectionId":"platform-docker","connectorRevision":1,
        "endpointHash":"b".repeat(64),"enabled":true,"revision":42,"ownerCount":1});
    for (sequence, part) in [header, json!([owner()])].into_iter().enumerate() {
        fixture
            .control(
                &format!("{HANDOFF_PATH}/parts"),
                Some(json!({"digest":DIGEST,"sequence":sequence})),
                json!({"sequence":sequence,"part":part}),
            )
            .await;
    }
    fixture
        .control(
            &format!("{HANDOFF_PATH}/commit"),
            Some(json!({"digest":DIGEST})),
            receipt(),
        )
        .await;
    expect_selected_update(&fixture).await;
    drop(fixture);
    let restarted = Fixture::new(BootstrapSource::Provider).await;
    restarted.control(HANDOFF_PATH, None, receipt()).await;
    expect_selected_update(&restarted).await;
}

#[tokio::test]
async fn resumes_an_open_export_and_refuses_a_corrupt_digest_before_applying() {
    let fixture = Fixture::new(BootstrapSource::Provider).await;
    fixture.control(HANDOFF_PATH,None,json!({
        "domain":"docker-discovery","state":"exported","digest":DIGEST,"partCount":1,"offered":true,"refused":null
    })).await;
    fixture.control(&format!("{HANDOFF_PATH}/parts"),Some(json!({"digest":DIGEST,"sequence":0})),
        json!({"sequence":0,"part":{"version":1,"connectionId":"platform-docker","connectorRevision":null,
            "endpointHash":null,"enabled":false,"revision":0,"ownerCount":0}})).await;
    fixture
        .control(
            &format!("{HANDOFF_PATH}/abort"),
            Some(json!({"digest":DIGEST,"reason":"invalidExport"})),
            json!({"domain":"docker-discovery","state":"platform","offered":true,"refused":null}),
        )
        .await;
}

fn inventory() -> Value {
    json!({
        "connectionId": "platform-docker",
        "configurationRevision": 42,
        "configured": true,
        "enabled": true,
        "status": "ready",
        "stale": false,
        "error": null,
        "candidates": [{
            "containerId": "a".repeat(64),
            "sourceId": "compose:sample/web",
            "domains": ["sample.example"],
            "target": {
                "scheme": "http",
                "address": "172.20.0.10",
                "port": 8080,
                "network": "example-network",
            },
            "issues": ["domain_conflict"]
        }]
    })
}

#[tokio::test]
async fn provider_observations_require_the_assigned_connection_and_a_current_inventory() {
    let fixture = Fixture::new(BootstrapSource::IsolatedPackage).await;
    let ask =
        |connection: &str| {
            fixture.call("/app/v1/providers/docker-discovery",APP_AUTHORIZATION,
        json!({"profile":"docker-discovery","payload":{"connectionId":connection,"limit":1}}))
        };
    assert_eq!(
        timeout(TEST_TIMEOUT, ask("another")).await.unwrap().0,
        StatusCode::FORBIDDEN
    );
    let sample = async |value: Value| {
        let reply = fixture.core_reply(INVENTORY_PATH, StatusCode::OK, value.to_string().into());
        tokio::join!(ask("platform-docker"), reply).0
    };
    let mut snapshot = inventory();
    let (status, conflict) = timeout(TEST_TIMEOUT, sample(snapshot.clone()))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(conflict["payload"]["observations"], json!([]));
    snapshot["candidates"][0]["issues"] = json!([]);
    let (status, result) = timeout(TEST_TIMEOUT, sample(snapshot.clone()))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    let items = result["payload"]["observations"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["workloadId"], "a".repeat(64));
    assert_eq!(items[0]["address"], "172.20.0.10");
    assert_eq!(items[0]["port"], 8080);
    assert!(items[0]["observedAt"].is_string());
    snapshot["stale"] = json!(true);
    assert_eq!(
        timeout(TEST_TIMEOUT, sample(snapshot)).await.unwrap().0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn returns_the_projected_inventory_using_the_core_generation() {
    let fixture = Fixture::new(BootstrapSource::IsolatedPackage).await;
    for (path, field) in [("/app/v1/health", "healthy"), ("/app/v1/ready", "ready")] {
        let (status, bytes) = timeout(
            TEST_TIMEOUT,
            fixture.request(Method::GET, path, APP_AUTHORIZATION, Bytes::new()),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::OK);
        let document: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(document[field], true);
        if field == "ready" {
            assert_eq!(
                document["providers"],
                json!([{"id":"docker-discovery","profile":"docker-discovery","version":"1.0.0"}])
            );
        }
    }
    let activate = fixture.request(
        Method::POST,
        "/app/v1/lifecycle/activate",
        APP_AUTHORIZATION,
        Bytes::new(),
    );
    assert_eq!(
        timeout(TEST_TIMEOUT, activate).await.unwrap().0,
        StatusCode::NO_CONTENT
    );
    let expected = inventory();
    let (status, result) = fixture.read(StatusCode::OK, expected.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result, expected);

    let mut stale = expected;
    stale["status"] = json!("unavailable");
    stale["stale"] = json!(true);
    stale["error"] = json!("endpoint_unavailable");
    stale["candidates"][0]["sourceId"] = Value::Null;
    stale["candidates"][0]["target"] = Value::Null;
    let (status, result) = fixture.read(StatusCode::OK, stale.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result, stale);
    let drain = fixture.request(
        Method::POST,
        "/app/v1/lifecycle/drain",
        APP_AUTHORIZATION,
        Bytes::new(),
    );
    assert_eq!(
        timeout(TEST_TIMEOUT, drain).await.unwrap().0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn computes_conflicts_from_each_complete_projection_without_losing_broker_warnings() {
    let fixture = Fixture::new(BootstrapSource::Install).await;
    let mut snapshot = inventory();
    let mut web = snapshot["candidates"][0].clone();
    web["issues"] = json!([]);
    web["domains"] = json!(["first.example", "sample.example"]);
    let mut replacement = web.clone();
    replacement["containerId"] = json!("b".repeat(64));
    replacement["domains"] = json!(["other.example"]);
    replacement["issues"] = json!(["container_not_running", "source_conflict"]);
    let mut competing = web.clone();
    competing["containerId"] = json!("c".repeat(64));
    competing["sourceId"] = Value::Null;
    competing["domains"] = json!(["sample.example"]);
    competing["issues"] = json!(["invalid_source"]);
    let mut unrelated = competing.clone();
    unrelated["containerId"] = json!("d".repeat(64));
    unrelated["domains"] = json!(["isolated.example"]);
    snapshot["candidates"] = json!([competing, web, unrelated, replacement]);

    let (status, result) = fixture.read(StatusCode::OK, snapshot.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    snapshot["candidates"][0]["issues"] = json!(["invalid_source", "domain_conflict"]);
    snapshot["candidates"][1]["issues"] = json!(["source_conflict", "domain_conflict"]);
    assert_eq!(result, snapshot);

    snapshot["candidates"] = json!([web]);
    let (status, refreshed) = fixture.read(StatusCode::OK, snapshot.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refreshed, snapshot);
}

#[tokio::test]
async fn handles_a_full_inventory_within_the_packaged_memory_budget() {
    let fixture = Fixture::new(BootstrapSource::Install).await;
    let mut snapshot = inventory();
    let mut row = snapshot["candidates"][0].clone();
    row["issues"] = json!([]);
    snapshot["candidates"] = (0..256)
        .map(|id| {
            row["containerId"] = json!(format!("{id:064x}"));
            row["domains"] = (0..100)
                .map(|index| json!(format!("host-{id:03}-{index:02}.service.example")))
                .collect();
            row.clone()
        })
        .collect();
    let payload = snapshot.to_string();
    assert!((800_000..900_000).contains(&payload.len()));
    let (status, result) = fixture.read(StatusCode::OK, payload).await;
    assert_eq!(status, StatusCode::OK);
    let rows = result["candidates"].as_array().unwrap();
    assert_eq!(rows.len(), 256);
    assert!(
        rows.iter()
            .all(|row| row["issues"] == json!(["source_conflict"]))
    );

    // Platform's fallback watchdog counts resident memory, including file mappings.
    // Measure the actual packaged process, independent of the test runner and debug builds.
    #[cfg(target_os = "linux")]
    if env::var_os("APP_DISCOVERY_EXECUTABLE").is_some() {
        let config: Value = serde_json::from_str(include_str!("../../app.config.json")).unwrap();
        let limit_kib = config["resources"]["memoryMiB"].as_u64().unwrap() * 1024;
        let pid = fixture.child.id().unwrap();
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let peak_kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .expect("Linux reports the peak resident set")
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            peak_kib <= limit_kib,
            "Packaged app used {peak_kib} KiB with a {limit_kib} KiB limit"
        );
    }
}

#[tokio::test]
async fn enforces_response_limits_after_adding_conflict_warnings() {
    let fixture = Fixture::new(BootstrapSource::Install).await;
    let mut snapshot = inventory();
    let mut row = snapshot["candidates"][0].clone();
    row["issues"] = json!(vec!["container_not_running"; 19]);
    snapshot["candidates"] = json!([row, row]);
    snapshot["candidates"][1]["containerId"] = json!("b".repeat(64));
    let (status, problem) = fixture.read(StatusCode::OK, snapshot.to_string()).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(problem["code"], "invalidInventoryResponse");

    row["issues"] = json!([]);
    row["domains"] = json!(
        (0..100)
            .map(|index| format!("host-{index}.{}.example", "a".repeat(50)))
            .collect::<Vec<_>>()
    );
    snapshot["candidates"] = (0..128)
        .map(|id| {
            row["containerId"] = json!(format!("{id:064x}"));
            row.clone()
        })
        .collect();
    let payload = snapshot.to_string();
    assert!((900_000..1_048_576).contains(&payload.len()));
    let (status, problem) = fixture.read(StatusCode::OK, payload).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(problem["code"], "invalidInventoryResponse");
}

#[tokio::test]
async fn denies_unauthenticated_calls_and_hides_platform_error_details() {
    let fixture = Fixture::new(BootstrapSource::Install).await;
    let wrong = fixture.call(
        APP_PATH,
        CORE_AUTHORIZATION,
        json!({ "connectionId": "platform-docker" }),
    );
    let (status, problem) = timeout(TEST_TIMEOUT, wrong).await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "scopeDenied");

    let (status, problem) = fixture
        .read(
            StatusCode::FORBIDDEN,
            r#"{"detail":"synthetic private detail"}"#,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(problem["code"], "scopeDenied");
    assert!(!problem.to_string().contains("synthetic private detail"));
}

#[tokio::test]
async fn rejects_another_connection_and_unknown_fields() {
    let fixture = Fixture::new(BootstrapSource::IsolatedPackage).await;
    for body in [
        json!({}),
        json!({ "connectionId": "other" }),
        json!({ "connectionId": "platform-docker", "endpoint": "synthetic" }),
    ] {
        let call = fixture.call(APP_PATH, APP_AUTHORIZATION, body);
        let (status, problem) = timeout(TEST_TIMEOUT, call).await.unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(problem["code"], "invalidRequest");
    }

    let call = fixture.call("/app/v1/api/other", APP_AUTHORIZATION, json!({}));
    let (status, _problem) = timeout(TEST_TIMEOUT, call).await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rejects_out_of_contract_platform_responses() {
    let fixture = Fixture::new(BootstrapSource::IsolatedPackage).await;
    let valid = inventory();
    let missing_error = {
        let mut response = valid.clone();
        response.as_object_mut().unwrap().remove("error");
        response.to_string()
    };
    let oversized_list = {
        let mut response = valid.clone();
        response["candidates"] = (0..257)
            .map(|index| {
                let mut row = valid["candidates"][0].clone();
                row["containerId"] = json!(format!("{index:064x}"));
                row
            })
            .collect();
        response.to_string()
    };
    let repeated_container = {
        let mut response = valid.clone();
        response["candidates"] = json!(vec![valid["candidates"][0].clone(); 2]);
        response.to_string()
    };
    let field_errors = [
        ("/connectionId", json!("other")),
        ("/error", json!("synthetic private detail")),
        ("/candidates/0/sourceId", json!("synthetic private detail")),
        (
            "/candidates/0/target/network",
            json!("synthetic private detail"),
        ),
        ("/candidates/0/target/port", json!(0)),
        ("/candidates/0/issues", json!(["unknown_issue"])),
        ("/candidates/0/issues", json!(vec!["domain_conflict"; 21])),
        ("/candidates/0/domains", json!(vec!["sample.example"; 101])),
        ("/candidates/0/domains", json!(["a.example", "a.example"])),
    ]
    .map(|(field, value)| {
        let mut response = valid.clone();
        *response.pointer_mut(field).unwrap() = value;
        response.to_string()
    });
    let legacy_reference = {
        let mut response = valid.clone();
        response["candidates"][0]["certificateId"] = json!("synthetic private detail");
        response.to_string()
    };
    let duplicate = format!(r#"{{"enabled":false,{}"#, &valid.to_string()[1..]);
    for invalid in [
        missing_error,
        oversized_list,
        repeated_container,
        legacy_reference,
        duplicate,
        " ".repeat(1_048_577),
    ]
    .into_iter()
    .chain(field_errors)
    {
        let (status, problem) = fixture.read(StatusCode::OK, invalid).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(problem["code"], "invalidInventoryResponse");
        assert!(!problem.to_string().contains("synthetic private detail"));
    }
}
