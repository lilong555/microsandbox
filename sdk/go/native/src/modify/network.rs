//! Go modification request conversion.

use microsandbox_types::modify::{
    DnsModification, HttpModification, NetworkInterfaceModification, NetworkRateLimitModification,
    TlsModification,
};

use crate::{
    CustomNetworkPolicy, FfiError, NetworkPolicyRule, default_host_bind,
    parse_custom_network_policy,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NetworkModifyOpts {
    replace: Option<CustomNetworkPolicy>,
    rules_replace: Option<Vec<NetworkPolicyRule>>,
    #[serde(default)]
    rules_add: Vec<NetworkPolicyRule>,
    #[serde(default)]
    rules_prepend: Vec<NetworkPolicyRule>,
    #[serde(default)]
    rules_remove: Vec<NetworkPolicyRule>,
    default_egress: Option<String>,
    default_ingress: Option<String>,

    enabled: Option<bool>,
    interface: Option<NetworkInterfaceModification>,
    #[serde(default, deserialize_with = "deserialize_ports")]
    ports_replace: Option<Vec<microsandbox_types::PublishedPortSpec>>,
    #[serde(default, deserialize_with = "deserialize_ports")]
    ports_add: Option<Vec<microsandbox_types::PublishedPortSpec>>,
    #[serde(default, deserialize_with = "deserialize_ports")]
    ports_remove: Option<Vec<microsandbox_types::PublishedPortSpec>>,
    dns: Option<DnsModification>,
    tls: Option<TlsModification>,
    strict: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    #[serde(alias = "max_connections")]
    max_tcp_connections: Option<Option<usize>>,
    #[serde(default, deserialize_with = "present")]
    max_inbound_tcp_connections: Option<Option<usize>>,
    #[serde(default, deserialize_with = "present")]
    max_udp_connections: Option<Option<usize>>,
    #[serde(default, deserialize_with = "present")]
    tcp_accept_queue_size: Option<Option<u32>>,
    #[serde(default, deserialize_with = "present")]
    rate_limiter: Option<Option<NetworkRateLimitModification>>,
    nat64_prefixes: Option<Vec<ipnetwork::Ipv6Network>>,
    trust_host_cas: Option<bool>,
    http: Option<HttpModification>,
    #[serde(default, deserialize_with = "present")]
    outbound_proxy: Option<Option<microsandbox_types::OutboundProxy>>,
    secret_violation_action: Option<microsandbox_types::SecretViolationAction>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NetworkModifyOpts {
    /// Convert the request into the canonical network patch.
    pub(super) fn into_patch(self) -> Result<microsandbox::sandbox::NetworkModification, FfiError> {
        let convert = |policy: &CustomNetworkPolicy| -> Result<microsandbox::sandbox::NetworkAccessPolicy, FfiError> {
            let policy = parse_custom_network_policy(policy, Vec::new())?;
            let value = serde_json::to_value(policy).map_err(|error| FfiError::invalid_argument(error.to_string()))?;
            serde_json::from_value(value).map_err(|error| FfiError::invalid_argument(error.to_string()))
        };
        let action = |value: Option<String>| -> Result<Option<microsandbox::sandbox::NetworkAccessAction>, FfiError> {
            value.map(|value| match value.as_str() {
                "allow" => Ok(microsandbox::sandbox::NetworkAccessAction::Allow),
                "deny" => Ok(microsandbox::sandbox::NetworkAccessAction::Deny),
                _ => Err(FfiError::invalid_argument("invalid network default action")),
            }).transpose()
        };
        Ok(microsandbox::sandbox::NetworkModification {
            replace: self.replace.as_ref().map(convert).transpose()?,
            rules_replace: self
                .rules_replace
                .map(|rules| {
                    convert(&CustomNetworkPolicy {
                        rules,
                        ..Default::default()
                    })
                    .map(|policy| policy.rules)
                })
                .transpose()?,
            rules_add: convert(&CustomNetworkPolicy {
                rules: self.rules_add,
                ..Default::default()
            })?
            .rules,
            rules_prepend: convert(&CustomNetworkPolicy {
                rules: self.rules_prepend,
                ..Default::default()
            })?
            .rules,
            rules_remove: convert(&CustomNetworkPolicy {
                rules: self.rules_remove,
                ..Default::default()
            })?
            .rules,
            default_egress: action(self.default_egress)?,
            default_ingress: action(self.default_ingress)?,
            enabled: self.enabled,
            interface: self.interface,
            ports_replace: self.ports_replace,
            ports_add: self.ports_add,
            ports_remove: self.ports_remove,
            dns: self.dns,
            tls: self.tls,
            strict: self.strict,
            max_tcp_connections: self.max_tcp_connections,
            max_inbound_tcp_connections: self.max_inbound_tcp_connections,
            max_udp_connections: self.max_udp_connections,
            tcp_accept_queue_size: self.tcp_accept_queue_size,
            rate_limiter: self.rate_limiter,
            nat64_prefixes: self.nat64_prefixes,
            trust_host_cas: self.trust_host_cas,
            http: self.http,
            outbound_proxy: self.outbound_proxy,
            secret_violation_action: self.secret_violation_action,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn deserialize_ports<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<microsandbox_types::PublishedPortSpec>>, D::Error> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PortInput {
        host_port: u16,
        guest_port: u16,
        #[serde(default)]
        protocol: microsandbox_types::PortProtocol,
        #[serde(default = "default_host_bind")]
        host_bind: String,
    }
    <Option<Vec<PortInput>> as serde::Deserialize>::deserialize(deserializer).map(|ports| {
        ports.map(|ports| {
            ports
                .into_iter()
                .map(|port| microsandbox_types::PublishedPortSpec {
                    host_port: port.host_port,
                    guest_port: port.guest_port,
                    protocol: port.protocol,
                    host_bind: port.host_bind,
                })
                .collect()
        })
    })
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    <Option<T> as serde::Deserialize>::deserialize(deserializer).map(Some)
}
