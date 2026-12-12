mod control;
mod handoff;
mod inventory;
mod platform;

use std::{
    env,
    ffi::OsStr,
    fs::File,
    io::{self, Read},
};

use rentnerproxy_app_runtime::{
    ApiRequest, App, AppIdentity, AppProblem, AppServer, BOOTSTRAP_FD_VARIABLE, Bootstrap,
    BoxError, Capability, PlatformClient, ProviderInvocation, ProviderRegistration, Readiness,
    UiBridge,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::signal::unix::{SignalKind, signal};

use self::{inventory::ConnectionId, platform::InventoryClient};

const APP_ID: &str = "rentnerproxy.docker-discovery";
const RUNTIME_PROFILE: &str = "rentnerproxy-linux-v1";
const CAPABILITY: &str = "docker.inventory.observe.v1";
const PROVIDER: &str = "docker-discovery";
const SCOPE: &str = "dockerConnections";
const MAX_BOOTSTRAP_BYTES: u64 = 4096;
const MAX_REQUEST_BYTES: usize = 4096;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InventoryRequest {
    connection_id: ConnectionId,
}

struct DiscoveryApp {
    platform: InventoryClient,
}

impl App for DiscoveryApp {
    async fn invoke_provider(&self, invocation: ProviderInvocation) -> Result<Value, AppProblem> {
        let payload = invocation.payload();
        if payload["connectionId"] != "platform-docker" {
            return Err(AppProblem::new(
                403,
                "scopeDenied",
                "Unknown Docker connection",
            ));
        }
        // The SDK schema has already checked that the limit is an integer in 1..=100,
        // including integral JSON numbers spelled with a decimal point.
        let limit = payload["limit"]
            .as_f64()
            .ok_or_else(|| AppProblem::invalid_request("Invalid observation limit"))?
            as usize;
        self.platform.inventory().await?.observations(limit)
    }

    async fn call(&self, request: ApiRequest) -> Result<Value, AppProblem> {
        if request.operation_id() != "read-inventory" {
            return Err(AppProblem::not_found());
        }
        let query = InventoryRequest::deserialize(request.payload())
            .map_err(|_| AppProblem::invalid_request("Expected the platform-docker connection"))?;
        match query.connection_id {
            ConnectionId::PlatformDocker => serde_json::to_value(self.platform.inventory().await?)
                .map_err(|_| AppProblem::internal()),
        }
    }
}

/// Serve the authenticated app API after the platform confirms this generation.
///
/// # Errors
///
/// Returns an error when bootstrap, context verification, or the app server fails.
pub async fn run() -> Result<(), BoxError> {
    let (bootstrap, platform) = read_bootstrap()?;
    let client = PlatformClient::from_bootstrap(&bootstrap)?;
    let context = client
        .verify_context(&bootstrap, &[Capability::new(CAPABILITY, SCOPE)])
        .await?;
    let inventory_granted = context["capabilities"]
        .as_array()
        .is_some_and(|grants| !grants.is_empty());

    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let server = AppServer::bind(
        &bootstrap,
        Readiness::new().provider(ProviderRegistration::new(PROVIDER, PROVIDER)),
        DiscoveryApp {
            platform: platform.clone(),
        },
    )?
    .body_limit(MAX_REQUEST_BYTES);
    // The manager activates the generation only after readiness. The handoff read
    // retries a preparing lease, and admits no control work before a committed receipt.
    let worker = inventory_granted.then(|| tokio::spawn(control::run(client, platform)));
    let stop = worker.as_ref().map(tokio::task::JoinHandle::abort_handle);
    let result = server
        .serve(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            if let Some(worker) = stop {
                worker.abort();
            }
        })
        .await;
    if let Some(worker) = worker {
        worker.abort();
        let _ = worker.await;
    }
    Ok(result?)
}

fn read_bootstrap() -> Result<(Bootstrap, InventoryClient), BoxError> {
    let mut args = env::args_os().skip(1);
    // Match the SDK's normal platform start and the isolated package check's inherited FD 3.
    let source: Box<dyn Read> = match env::var_os(BOOTSTRAP_FD_VARIABLE) {
        Some(descriptor) if descriptor == "0" => Box::new(io::stdin().lock()),
        None if args.next().as_deref() == Some(OsStr::new("serve")) && args.next().is_none() => {
            Box::new(File::open("/dev/fd/3")?)
        }
        _ => return Err(io::Error::other("Missing bootstrap").into()),
    };
    let mut bytes = Vec::new();
    let result = source
        .take(MAX_BOOTSTRAP_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(BoxError::from)
        .and_then(|_| parse_bootstrap(&bytes));
    bytes.fill(0);
    result
}

fn parse_bootstrap(bytes: &[u8]) -> Result<(Bootstrap, InventoryClient), BoxError> {
    let identity = AppIdentity::new(APP_ID, RUNTIME_PROFILE, UiBridge::Declared);
    let bootstrap = Bootstrap::parse(bytes, &identity)?;
    // The SDK keeps the credential private and its HTTP registry lacks the inventory operation.
    // Extract only the outbound credential from the same bytes after SDK validation.
    let platform = InventoryClient::from_verified_bootstrap(&bootstrap, bytes)?;
    Ok((bootstrap, platform))
}
