use std::{borrow::Cow, io, path::PathBuf, time::Duration};

use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, HeaderValue},
};
use hyper_util::rt::TokioIo;
use rentnerproxy_app_runtime::{AppProblem, Bootstrap, BoxError};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{net::UnixStream, task::JoinHandle, time::timeout};

use super::inventory::Inventory;

const INVENTORY_PATH: &str = "/platform/v1/docker-inventory";
const PLAN_PATH: &str = "/platform/v1/docker-discovery/plan";
const OBSERVATIONS_PATH: &str = "/platform/v1/docker-discovery/observations";
const SCAN_PATH: &str = "/platform/v1/docker-discovery/scan";
const SCAN_BINDINGS_PATH: &str = "/platform/v1/docker-discovery/scan-bindings";
const RECONCILE_PATH: &str = "/platform/v1/docker-discovery/reconcile";
const APPLY_PATH: &str = "/platform/v1/docker-discovery/apply";
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const READ_DEADLINE: Duration = Duration::from_secs(3);
const APPLY_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Clone)]
pub(super) struct InventoryClient {
    socket: PathBuf,
    authorization: HeaderValue,
    installation: HeaderValue,
    generation: HeaderValue,
}

#[derive(Debug)]
pub(super) enum BrokerError {
    StaleGeneration,
    Denied,
    Unavailable,
    InvalidResponse,
}

impl InventoryClient {
    pub(super) fn from_verified_bootstrap(
        bootstrap: &Bootstrap,
        bytes: &[u8],
    ) -> Result<Self, BoxError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Credential<'a> {
            #[serde(borrow)]
            core_credential: Cow<'a, str>,
        }

        let invalid = |_| io::Error::other("Could not read the verified core credential");
        let credential: Credential<'_> = serde_json::from_slice(bytes).map_err(invalid)?;
        let mut bearer = format!("Bearer {}", credential.core_credential).into_bytes();
        let authorization = HeaderValue::from_bytes(&bearer);
        bearer.fill(0);
        let mut authorization = authorization?;
        authorization.set_sensitive(true);
        Ok(Self {
            socket: bootstrap.core_socket().to_owned(),
            authorization,
            installation: HeaderValue::from_str(bootstrap.installation_id())?,
            generation: HeaderValue::from_str(&bootstrap.generation().to_string())?,
        })
    }

    pub(super) async fn inventory(&self) -> Result<Inventory, AppProblem> {
        let bytes = self
            .read(INVENTORY_PATH)
            .await
            .map_err(|error| match error {
                BrokerError::Denied | BrokerError::StaleGeneration => {
                    AppProblem::new(403, "scopeDenied", "Docker inventory access denied")
                }
                BrokerError::Unavailable => {
                    AppProblem::unavailable("Docker inventory is unavailable")
                }
                BrokerError::InvalidResponse => invalid_response(),
            })?;
        Inventory::parse(&bytes).ok_or_else(invalid_response)
    }

    pub(super) async fn plan<T: DeserializeOwned>(&self) -> Result<T, BrokerError> {
        let bytes = self.read(PLAN_PATH).await?;
        serde_json::from_slice(&bytes).map_err(|_| BrokerError::InvalidResponse)
    }

    pub(super) async fn observations<T: DeserializeOwned>(&self) -> Result<Option<T>, BrokerError> {
        self.optional_read(OBSERVATIONS_PATH)
            .await?
            .map(|value| serde_json::from_slice(&value).map_err(|_| BrokerError::InvalidResponse))
            .transpose()
    }

    pub(super) async fn scan(&self) -> Result<Option<Bytes>, BrokerError> {
        self.optional_read(SCAN_PATH).await
    }

    pub(super) async fn scan_bindings<T: DeserializeOwned>(&self) -> Result<T, BrokerError> {
        let bytes = self.read(SCAN_BINDINGS_PATH).await?;
        serde_json::from_slice(&bytes).map_err(|_| BrokerError::InvalidResponse)
    }

    async fn optional_read(&self, path: &str) -> Result<Option<Bytes>, BrokerError> {
        timeout(READ_DEADLINE, self.exchange(Method::GET, path, None))
            .await
            .map_err(|_| BrokerError::Unavailable)?
    }

    pub(super) async fn apply<T: DeserializeOwned>(
        &self,
        request: &impl Serialize,
    ) -> Result<T, BrokerError> {
        self.write(APPLY_PATH, request).await
    }

    pub(super) async fn reconcile<T: DeserializeOwned>(
        &self,
        request: &impl Serialize,
    ) -> Result<T, BrokerError> {
        self.write(RECONCILE_PATH, request).await
    }

    async fn write<T: DeserializeOwned>(
        &self,
        path: &str,
        request: &impl Serialize,
    ) -> Result<T, BrokerError> {
        let body = serde_json::to_vec(request).map_err(|_| BrokerError::InvalidResponse)?;
        // A write may already have succeeded on a timeout or transport failure. Send once.
        let bytes = timeout(
            APPLY_DEADLINE,
            self.exchange(Method::POST, path, Some(body)),
        )
        .await
        .map_err(|_| BrokerError::Unavailable)??;
        serde_json::from_slice(&bytes.ok_or(BrokerError::InvalidResponse)?)
            .map_err(|_| BrokerError::InvalidResponse)
    }

    async fn read(&self, path: &str) -> Result<Bytes, BrokerError> {
        self.optional_read(path)
            .await?
            .ok_or(BrokerError::InvalidResponse)
    }

    async fn exchange(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Bytes>, BrokerError> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "localhost")
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, self.authorization.clone())
            .header("x-app-installation", self.installation.clone())
            .header("x-app-generation", self.generation.clone());
        if body.is_some() {
            request = request.header(CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|_| BrokerError::InvalidResponse)?;
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|_| BrokerError::Unavailable)?;
        let (mut client, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| BrokerError::Unavailable)?;
        let _connection = Connection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let response = client
            .send_request(request)
            .await
            .map_err(|_| BrokerError::Unavailable)?;
        let missing_route = match response.status() {
            StatusCode::OK => false,
            StatusCode::NOT_FOUND if matches!(path, OBSERVATIONS_PATH | SCAN_PATH) => true,
            StatusCode::UNAUTHORIZED | StatusCode::PRECONDITION_FAILED => {
                return Err(BrokerError::StaleGeneration);
            }
            StatusCode::FORBIDDEN => return Err(BrokerError::Denied),
            _ => return Err(BrokerError::Unavailable),
        };

        let mut types = response.headers().get_all(CONTENT_TYPE).iter();
        let expected = if missing_route {
            "application/problem+json"
        } else {
            "application/json"
        };
        let json = types.next().is_some_and(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(expected))
            })
        });
        if !json || types.next().is_some() {
            return Err(BrokerError::InvalidResponse);
        }
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map(|body| body.to_bytes())
            .map_err(|_| BrokerError::InvalidResponse)?;
        if missing_route {
            // Only the private IPC dispatcher's explicit unknown-operation reply indicates
            // an older Platform. Transport errors and permission failures must fail closed.
            let problem: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|_| BrokerError::InvalidResponse)?;
            if problem["status"] == 404
                && problem["code"] == "operationNotFound"
                && problem["type"] == "urn:rentnerproxy:problem:operationNotFound"
            {
                return Ok(None);
            }
            return Err(BrokerError::InvalidResponse);
        }
        Ok(Some(bytes))
    }
}

// Keep the connection alive through body collection, and close it on every exit or cancellation.
struct Connection(JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn invalid_response() -> AppProblem {
    AppProblem::new(
        502,
        "invalidInventoryResponse",
        "Docker inventory response is invalid",
    )
}
