use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;

/// The label, network and state fields used from a Docker container observation.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ContainerObservation {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) name: String,
    pub(crate) config: ContainerConfig,
    pub(crate) state: ContainerState,
    pub(crate) host_config: HostConfig,
    pub(crate) network_settings: NetworkSettings,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct ContainerConfig {
    #[serde(default, deserialize_with = "nullable_map")]
    pub(crate) labels: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "nullable_map")]
    pub(crate) exposed_ports: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct ContainerState {
    pub(crate) running: bool,
    #[serde(default)]
    pub(crate) paused: bool,
    #[serde(default)]
    pub(crate) restarting: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct HostConfig {
    pub(crate) network_mode: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct NetworkSettings {
    #[serde(default, deserialize_with = "nullable_map")]
    pub(crate) networks: BTreeMap<String, Network>,
}

#[derive(Deserialize)]
pub(crate) struct Network {
    #[serde(rename = "IPAddress", default)]
    pub(crate) ipv4: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    pub(crate) ipv6: String,
}

fn nullable_map<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, V>, D::Error> {
    Option::<BTreeMap<String, V>>::deserialize(deserializer).map(Option::unwrap_or_default)
}
