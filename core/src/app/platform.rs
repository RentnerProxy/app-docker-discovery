use std::{borrow::Cow, io, path::PathBuf, time::Duration};

use http_body_util::{BodyExt, Empty, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, HeaderValue},
};
use hyper_util::rt::TokioIo;
use rentnerproxy_app_runtime::{AppProblem, Bootstrap, BoxError};
use serde::Deserialize;
use serde_json::Value;
use tokio::{net::UnixStream, task::JoinHandle, time::timeout};

use super::inventory::Inventory;

const INVENTORY_PATH: &str = "/platform/v1/docker-inventory";
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const DEADLINE: Duration = Duration::from_secs(3);

pub(super) struct InventoryClient {
    socket: PathBuf,
    authorization: HeaderValue,
    installation: HeaderValue,
    generation: HeaderValue,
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

    pub(super) async fn read_inventory(&self) -> Result<Value, AppProblem> {
        timeout(DEADLINE, self.exchange())
            .await
            .map_err(|_| unavailable())?
    }

    async fn exchange(&self) -> Result<Value, AppProblem> {
        let request = Request::builder()
            .method(Method::GET)
            .uri(INVENTORY_PATH)
            .header(HOST, "localhost")
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, self.authorization.clone())
            .header("x-app-installation", self.installation.clone())
            .header("x-app-generation", self.generation.clone())
            .body(Empty::<Bytes>::new())
            .map_err(|_| AppProblem::internal())?;
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|_| unavailable())?;
        let (mut client, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| unavailable())?;
        let _connection = Connection(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let response = client
            .send_request(request)
            .await
            .map_err(|_| unavailable())?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(AppProblem::new(
                    403,
                    "scopeDenied",
                    "Docker inventory access denied",
                ));
            }
            _ => return Err(unavailable()),
        }

        let mut types = response.headers().get_all(CONTENT_TYPE).iter();
        let json = types.next().is_some_and(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
            })
        });
        if !json || types.next().is_some() {
            return Err(invalid_response());
        }
        let bytes = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| invalid_response())?
            .to_bytes();
        let inventory = Inventory::parse(&bytes).ok_or_else(invalid_response)?;
        serde_json::to_value(inventory).map_err(|_| AppProblem::internal())
    }
}

// Keep the connection alive through body collection, and close it on every exit or cancellation.
struct Connection(JoinHandle<()>);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn unavailable() -> AppProblem {
    AppProblem::unavailable("Docker inventory is unavailable")
}

fn invalid_response() -> AppProblem {
    AppProblem::new(
        502,
        "invalidInventoryResponse",
        "Docker inventory response is invalid",
    )
}
