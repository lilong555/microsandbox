//! Runtime-owned serialization and fencing for host control mutations.

use std::collections::{BTreeMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

#[cfg(feature = "net")]
use microsandbox_network::network::NetworkSettingsHandle;
#[cfg(feature = "net")]
use microsandbox_network::policy::NetworkPolicyHandle;
#[cfg(feature = "net")]
use microsandbox_network::ports::PortPublisherHandle;
#[cfg(feature = "net")]
use microsandbox_network::secrets::handle::SecretsHandle;
use microsandbox_protocol::bootstrap::GuestBootstrap;
use microsandbox_protocol::control::{
    ControlError as FramedControlError, ControlError, NetworkModify, NetworkModifyResult,
};
use microsandbox_protocol::resize::{ResizeRequest, ResizeResponse, ResizeTarget};
use microsandbox_types::modify::{ResourceConvergenceState, ResourceKind, ResourceResizeStatus};
use rand::Rng as _;
use sha2::{Digest as _, Sha256};

use super::resize::ResizeTracker;
use super::resize_observer::ResizeObserver;
use crate::checkpoint::{CheckpointCoordinator, CheckpointResult, UserPause};
use crate::control::{PauseControlState, *};
use crate::metrics::ConfirmedMemoryLimit;
use crate::relay::RelayIdleState;
use crate::runner::jobs::JobManager;
use crate::runner::workload_control::WorkloadControl;
use crate::vm::VmConfig;

#[path = "executor/labels.rs"]
mod labels;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_DEDUP_RESPONSES: usize = 256;
const MAX_CONTROL_ID_BYTES: usize = 128;
const RUNTIME_BOOT_ID_FILE: &str = "runtime-boot-id";
/// Runtime-directory folder mounted into the guest at `/.msb/tls`.
#[cfg(feature = "net")]
const GUEST_TLS_DIR: &str = "tls";
/// Raw interception CA bundle published at `/.msb/tls/ca.pem`.
#[cfg(feature = "net")]
const GUEST_TLS_CA_FILE: &str = "ca.pem";
/// Raw host CA bundle published at `/.msb/tls/host-cas.pem`.
#[cfg(feature = "net")]
const GUEST_TLS_HOST_CAS_FILE: &str = "host-cas.pem";
/// Upper bound for one guest trust-store update, including the guest's store rebuild.
#[cfg(feature = "net")]
const GUEST_TRUST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Maximum size of one raw trust bundle read back from the guest-shared directory.
#[cfg(feature = "net")]
const MAX_GUEST_TRUST_FILE_BYTES: usize = 8 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One in-process authority for all host-owned runtime mutations.
pub struct RuntimeControlExecutor {
    pub(super) signal_runtime: tokio::runtime::Handle,
    signal_workload: Arc<WorkloadControl>,
    jobs: Arc<JobManager>,
    pause_observation: std::sync::RwLock<ControlResponse>,
    resident_paused: Arc<AtomicBool>,
    pub(super) vm: msb_krun::VmControl,
    pub(super) agent_sock: PathBuf,
    #[cfg(feature = "net")]
    secrets: Option<SecretsHandle>,
    #[cfg(feature = "net")]
    network_policy: Option<NetworkPolicyHandle>,
    #[cfg(feature = "net")]
    network_ports: Option<PortPublisherHandle>,
    #[cfg(feature = "net")]
    network_settings: Option<NetworkSettingsHandle>,
    /// Host side of the guest's `/.msb/tls` mount, holding the raw trust bundles.
    #[cfg(feature = "net")]
    guest_tls_dir: PathBuf,
    pub(super) state: Mutex<ExecutorState>,
    pub(super) resize_observer: ResizeObserver,
    retention_db: microsandbox_db::DbWriteConnection,
    runtime_script_root: Option<std::fs::File>,
    mounted_filesystems: crate::retention::MountedStorageEvidence,
    managed_block_mounts: BTreeMap<String, String>,
}

pub(super) struct ExecutorState {
    #[cfg(feature = "net")]
    guest_trust_uncertain: bool,
    runtime_boot_id: String,
    pub(super) resize: ResizeTracker,
    revision: u64,
    pub(super) lifecycle: RuntimeLifecycle,
    dedup: BTreeMap<String, DedupEntry>,
    dedup_order: VecDeque<String>,
    checkpoint: CheckpointCoordinator,
    pub(super) user_pause: Option<UserPause>,
    retention: crate::retention::RetentionJournal,
}

#[derive(Clone)]
struct DedupEntry {
    fingerprint: [u8; 32],
    response: ControlEnvelopeResponse,
}

/// Raw trust bundles shared with the guest; `None` means the file is absent.
#[cfg(feature = "net")]
struct GuestTrustFiles {
    ca: Option<Vec<u8>>,
    host_cas: Option<Vec<u8>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "net")]
impl GuestTrustFiles {
    /// Read both bundles as the guest currently sees them without following guest-controlled links.
    fn read(dir: &Path) -> std::io::Result<Self> {
        let Some(pinned) = open_guest_tls_dir(dir, false)? else {
            return Ok(Self {
                ca: None,
                host_cas: None,
            });
        };
        Ok(Self {
            ca: read_guest_trust_file(&pinned, GUEST_TLS_CA_FILE)?,
            host_cas: read_guest_trust_file(&pinned, GUEST_TLS_HOST_CAS_FILE)?,
        })
    }

    /// Replace each bundle via an exclusive temp file and rename inside the pinned directory
    /// so guest-planted symlinks can never redirect host writes.
    fn write(&self, dir: &Path) -> std::io::Result<()> {
        let pinned = open_guest_tls_dir(dir, true)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "guest trust directory could not be opened",
            )
        })?;
        for (name, contents) in [
            (GUEST_TLS_CA_FILE, &self.ca),
            (GUEST_TLS_HOST_CAS_FILE, &self.host_cas),
        ] {
            match contents {
                Some(contents) => write_guest_trust_file(&pinned, name, contents)?,
                None => remove_guest_trust_file(&pinned, name)?,
            }
        }
        Ok(())
    }
}

impl RuntimeControlExecutor {
    pub(crate) fn jobs(&self) -> Arc<JobManager> {
        Arc::clone(&self.jobs)
    }

    /// Construct an executor and atomically publish a fresh runtime boot identity.
    // Construction binds the VM, guest channel, and host lifecycle resources once.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        vm: msb_krun::VmControl,
        #[cfg(feature = "net")] secrets: Option<SecretsHandle>,
        runtime_dir: &Path,
        vm_config: &VmConfig,
        guest_bootstrap: &GuestBootstrap,
        runtime: tokio::runtime::Handle,
        agent_sock: &Path,
        relay_idle: Arc<RelayIdleState>,
        workload_control: Arc<WorkloadControl>,
        resident_paused: Arc<AtomicBool>,
        inherited_memory: Option<crate::checkpoint::LocalMemoryPin>,
        device_bindings: crate::checkpoint::CheckpointDeviceBindings,
        memory_limit: ConfirmedMemoryLimit,
        runtime_script_root: Option<std::fs::File>,
        mounted_filesystems: crate::runner::storage_observation::MountedFilesystemInventory,
        retention: crate::retention::RetentionJournal,
        retention_db: microsandbox_db::DbWriteConnection,
    ) -> Result<Self, String> {
        let runtime_boot_id = retention.record().owner.runtime_boot_id.clone();
        let jobs = JobManager::open(
            runtime_boot_id.clone(),
            runtime_dir
                .parent()
                .ok_or("runtime directory has no sandbox parent")?,
            agent_sock,
            runtime.clone(),
            relay_idle,
        )?;
        persist_runtime_boot_id(runtime_dir, &runtime_boot_id)
            .map_err(|error| error.to_string())?;
        let mut checkpoint = CheckpointCoordinator::open(
            runtime_dir,
            vm_config,
            guest_bootstrap,
            runtime.clone(),
            agent_sock,
            workload_control.clone(),
            device_bindings,
        )?;
        checkpoint.inherit_local_memory(inherited_memory);
        #[cfg(feature = "net")]
        let guest_tls_dir = crate::checkpoint::layout::guest_root(runtime_dir)?.join(GUEST_TLS_DIR);
        Ok(Self {
            mounted_filesystems: mounted_filesystems.guest_evidence(guest_bootstrap),
            managed_block_mounts: crate::runner::storage_observation::managed_block_mounts(
                &vm_config.disks,
                guest_bootstrap,
            ),
            runtime_script_root,
            retention_db,
            signal_runtime: runtime.clone(),
            signal_workload: Arc::clone(&workload_control),
            jobs,
            pause_observation: std::sync::RwLock::new(ControlResponse {
                ok: true,
                pause: Some(PauseControlState {
                    paused: false,
                    recovery_required: false,
                    capture_unavailable: None,
                }),
                ..Default::default()
            }),
            resident_paused,
            vm,
            agent_sock: agent_sock.to_path_buf(),
            #[cfg(feature = "net")]
            secrets,
            resize_observer: ResizeObserver::new(
                vm_config.memory_mib,
                vm_config.max_memory_mib,
                memory_limit,
            ),
            #[cfg(feature = "net")]
            network_policy: None,
            #[cfg(feature = "net")]
            network_ports: None,
            #[cfg(feature = "net")]
            network_settings: None,
            #[cfg(feature = "net")]
            guest_tls_dir,
            state: Mutex::new(ExecutorState {
                resize: ResizeTracker::new(runtime_boot_id.clone()),
                runtime_boot_id,
                revision: 0,
                lifecycle: RuntimeLifecycle::Running,
                dedup: BTreeMap::new(),
                dedup_order: VecDeque::new(),
                checkpoint,
                #[cfg(feature = "net")]
                guest_trust_uncertain: false,
                user_pause: None,
                retention,
            }),
        })
    }

    /// Confirm activation under the same authority used by both legacy and framed mutations.
    pub(crate) fn confirm_activation(
        &self,
        source: Option<crate::retention::RetentionSource>,
    ) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        state
            .retention
            .confirm_start(
                source.map(|source| source.configuration),
                self.signal_workload.boot_init(),
            )
            .map_err(|error| {
                format!(
                    "active configuration confirmation failed after guest activation; \
                     outcome uncertain and runtime termination requested: {error}"
                )
            })
    }

    /// Generate the shared startup/control identity before any guest activation.
    pub(crate) fn new_boot_identity() -> String {
        new_runtime_boot_id()
    }

    /// Attach the policy handle shared with the network engine.
    #[cfg(feature = "net")]
    pub(crate) fn with_network_policy(
        mut self,
        network_policy: Option<NetworkPolicyHandle>,
    ) -> Self {
        self.network_policy = network_policy;
        self
    }

    /// Attach the listener control shared with the network engine.
    #[cfg(feature = "net")]
    pub(crate) fn with_network_ports(mut self, ports: Option<PortPublisherHandle>) -> Self {
        self.network_ports = ports;
        self
    }

    /// Attach the engine-settings control shared with the network engine.
    #[cfg(feature = "net")]
    pub(crate) fn with_network_settings(mut self, settings: Option<NetworkSettingsHandle>) -> Self {
        self.network_settings = settings;
        self
    }

    /// Whether this runtime serves `control.network.modify`.
    ///
    /// Port readiness is checked per request, since the guest address can arrive later.
    pub(crate) fn network_modify_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.network_policy.is_some()
                && self.network_ports.is_some()
                && self.network_settings.is_some()
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    /// Whether `control.network.modify` can also change what the guest trusts.
    pub(crate) fn network_guest_trust_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.network_settings.is_some()
                && self
                    .signal_workload
                    .guest_supports(microsandbox_protocol::message::MessageType::TlsTrustUpdate)
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    /// Apply one network modification while excluding lifecycle transitions and resident pause.
    ///
    /// Every check, reply bound, and resolver build completes before any state changes. When
    /// the guest's trust changes, it receives its exact new trust next and gets its old trust
    /// back if listener replacement then fails. Listener replacement is all-or-nothing and is
    /// the last fallible step; settings and policy publication that follow it cannot fail.
    /// A rejected request changes nothing unless its error says the effect is unknown, in
    /// which case a restart restores the saved configuration.
    pub(crate) fn modify_network(
        &self,
        request: NetworkModify,
        reply_limit: u32,
    ) -> Result<NetworkModifyResult, ControlError> {
        let mut state = self.state.lock().unwrap();
        if state.lifecycle != RuntimeLifecycle::Running || state.user_pause.is_some() {
            return Err(ControlError::rejected(
                "runtime_busy",
                "network settings cannot change during a lifecycle transition or resident pause",
            ));
        }
        if state.retention.record().pending == Some(crate::retention::RetentionTransition::Start) {
            return Err(ControlError::rejected(
                "runtime_busy",
                "runtime activation has not confirmed its configuration",
            ));
        }

        #[cfg(feature = "net")]
        {
            if state.guest_trust_uncertain {
                return Err(ControlError::rejected(
                    "guest_trust_unknown",
                    "restart the sandbox to reconcile guest trust before further live network changes",
                ));
            }
            let NetworkModify {
                mut modification,
                outbound_proxy_password,
            } = request;
            check_live_network_modification(&modification)?;

            let policy = modification.replace.take();
            let ports = modification.ports_replace.take();
            let settings = modification.has_settings_changes();
            if policy.is_none() && ports.is_none() && !settings {
                if outbound_proxy_password.is_some() {
                    return Err(ControlError::rejected(
                        "invalid_modification",
                        "a proxy password requires an outbound proxy change",
                    ));
                }
                return Ok(NetworkModifyResult::default());
            }

            // Every requested section must be served before any section is prepared.
            let policy_handle = match &policy {
                Some(_) => Some(self.network_policy.as_ref().ok_or_else(|| {
                    ControlError::rejected(
                        "unsupported_feature",
                        "runtime has no live network policy",
                    )
                })?),
                None => None,
            };
            let ports_handle = match &ports {
                Some(_)
                    if self
                        .network_ports
                        .as_ref()
                        .is_some_and(|ports| ports.is_ready()) =>
                {
                    self.network_ports.as_ref()
                }
                Some(_) => {
                    return Err(ControlError::rejected(
                        "unsupported_feature",
                        "runtime has no live port publisher",
                    ));
                }
                None => None,
            };
            let settings_handle = match settings {
                true => Some(self.network_settings.as_ref().ok_or_else(|| {
                    ControlError::rejected(
                        "unsupported_feature",
                        "runtime has no live network settings",
                    )
                })?),
                false => None,
            };

            let policy = policy.map(live_network_policy).transpose()?;
            let mappings = ports.as_deref().map(live_port_mappings).transpose()?;
            let credentials = proxy_credentials(&modification, outbound_proxy_password)?;

            // The normalized reply must fit before anything changes traffic.
            let result = NetworkModifyResult {
                policy: policy.as_ref().map(|policy| {
                    serde_json::from_value(
                        serde_json::to_value(policy).expect("serializable policy"),
                    )
                    .expect("network policy matches shared types")
                }),
                ports,
                settings,
            };
            validate_network_modify_reply(&result, reply_limit)?;

            let Some(next_revision) = state.revision.checked_add(1) else {
                state.lifecycle = RuntimeLifecycle::Retiring;
                return Err(ControlError::rejected(
                    "revision_exhausted",
                    "runtime mutation revision is exhausted",
                ));
            };

            // Fallible preparation: nothing below is visible to traffic until publication.
            // The executor lock serializes this whole operation, as the engine requires.
            let prepared = settings_handle
                .map(|handle| {
                    self.signal_runtime
                        .block_on(handle.prepare(&modification, credentials))
                        .map_err(|error| {
                            ControlError::rejected(
                                "settings_update_rejected",
                                format!("network settings were not changed: {error}"),
                            )
                        })
                })
                .transpose()?;

            // Changing interception or shared host CAs changes what the guest must trust.
            let trust = match (settings_handle, &prepared) {
                (Some(handle), Some(prepared)) => {
                    let before = handle.guest_trust();
                    let after = prepared.guest_trust().clone();
                    (before != after).then_some((before, after))
                }
                _ => None,
            };
            if trust.is_some() && !self.network_guest_trust_supported() {
                return Err(ControlError::rejected(
                    "unsupported_feature",
                    "the guest agent cannot update its trusted certificates while running; restart to apply this TLS change",
                ));
            }

            let previous_source = state
                .retention
                .record()
                .confirmed
                .as_ref()
                .filter(|confirmed| confirmed.owner == state.retention.record().owner)
                .and_then(|confirmed| confirmed.source.clone());
            let next_source = previous_source.clone().and_then(|source| {
                retained_source_after_network_modify(source, &modification, &result)
            });
            if let Err(error) = state.retention.begin_modify() {
                return Err(ControlError::rejected(
                    "configuration_not_applied",
                    format!(
                        "change refused before application: cannot record configuration transition: {error}"
                    ),
                ));
            }
            // The guest takes its exact new trust first. If it refuses, nothing else changed;
            // a retry repeats the whole request because the engine has not advanced.
            if let Some((_, after)) = &trust
                && let Err(error) = self.update_guest_trust(after)
            {
                state.guest_trust_uncertain =
                    error.effect == microsandbox_protocol::control::ErrorEffect::Unknown;
                if error.effect == microsandbox_protocol::control::ErrorEffect::None {
                    let _ = state.retention.confirm(previous_source);
                }
                return Err(error);
            }

            // All-or-nothing: validate and bind replacement endpoints without starting
            // new listeners yet so traffic never sees new ports under the old policy.
            let prepared_ports = match (ports_handle, &mappings) {
                (Some(handle), Some(mappings)) => match handle.prepare(mappings) {
                    Ok(prepared_ports) => Some(prepared_ports),
                    Err(error) => {
                        let mut error = ControlError::rejected(
                            "ports_update_rejected",
                            format!("network settings were not changed: {error}"),
                        );
                        if let Some((before, _)) = &trust
                            && let Err(rollback) = self.update_guest_trust(before)
                        {
                            state.guest_trust_uncertain = true;
                            error.message = format!(
                                "{}; the guest trust could not be restored, so restart the sandbox to recover it: {}",
                                error.message, rollback.message
                            );
                            error.effect = microsandbox_protocol::control::ErrorEffect::Unknown;
                        }
                        if error.effect == microsandbox_protocol::control::ErrorEffect::None {
                            let _ = state.retention.confirm(previous_source);
                        }
                        return Err(error);
                    }
                },
                _ => None,
            };

            // No fallible work follows. Retiring listeners stop under the previous policy,
            // settings and policy publish next (so the policy recheck observes the new strict
            // mode and NAT64 prefixes), and new listeners only start once the new policy is active.
            let publish_settings_and_policy = || {
                if let Some(prepared) = prepared {
                    prepared.publish();
                }
                if let (Some(handle), Some(policy)) = (policy_handle, policy) {
                    handle.replace(policy);
                }
            };
            if let Some(prepared_ports) = prepared_ports {
                prepared_ports.apply_with(publish_settings_and_policy);
            } else {
                publish_settings_and_policy();
            }
            state.revision = next_revision;
            if let Err(error) = state.retention.confirm(next_source) {
                // The revision already advanced because the network changes are live.
                // Preserve the pending fence and report unknown effect.
                let mut err = ControlError::rejected(
                    "configuration_outcome_unknown",
                    format!(
                        "network changes are live but configuration confirmation failed; \
                         outcome uncertain; the runtime remains running: {error}"
                    ),
                );
                err.effect = microsandbox_protocol::control::ErrorEffect::Unknown;
                return Err(err);
            }
            Ok(result)
        }
        #[cfg(not(feature = "net"))]
        {
            let _ = (&mut state, request, reply_limit);
            Err(ControlError::rejected(
                "unsupported_feature",
                "runtime was built without networking",
            ))
        }
    }

    /// Replace the guest's microsandbox-managed trust roots and wait for its acknowledgement.
    ///
    /// The raw bundles under `/.msb/tls` change first and are restored if the guest rejects
    /// the update. A lost or late reply, or a failed restore, leaves the effect unknown.
    #[cfg(feature = "net")]
    fn update_guest_trust(
        &self,
        trust: &microsandbox_network::network::GuestTrust,
    ) -> Result<(), ControlError> {
        let previous = GuestTrustFiles::read(&self.guest_tls_dir).map_err(|error| {
            ControlError::rejected(
                "guest_trust_failed",
                format!("could not read the guest trust files: {error}"),
            )
        })?;
        let next = GuestTrustFiles {
            ca: trust.interception_ca.clone().map(String::into_bytes),
            host_cas: trust.host_cas.clone().map(String::into_bytes),
        };
        if let Err(error) = next.write(&self.guest_tls_dir) {
            let mut error = ControlError::rejected(
                "guest_trust_failed",
                format!("could not write the guest trust files: {error}"),
            );
            if previous.write(&self.guest_tls_dir).is_err() {
                error.effect = microsandbox_protocol::control::ErrorEffect::Unknown;
            }
            return Err(error);
        }
        let result = self.send_guest_trust(trust);
        if let Err(error) = &result
            && error.effect == microsandbox_protocol::control::ErrorEffect::None
            && let Err(restore) = previous.write(&self.guest_tls_dir)
        {
            return Err(ControlError {
                code: error.code.clone(),
                message: format!(
                    "{}; the guest trust files could not be restored: {restore}",
                    error.message
                ),
                effect: microsandbox_protocol::control::ErrorEffect::Unknown,
            });
        }
        result
    }

    /// Ask the guest agent to replace its OS trust roots.
    #[cfg(feature = "net")]
    fn send_guest_trust(
        &self,
        trust: &microsandbox_network::network::GuestTrust,
    ) -> Result<(), ControlError> {
        use microsandbox_protocol::control::ErrorEffect;
        use microsandbox_protocol::core::{TlsTrustError, TlsTrustUpdate};
        use microsandbox_protocol::message::{Message, MessageType};

        use crate::runner::workload_control::{TLS_TRUST_ATTEMPT, WORKLOAD_CONTROL_ID};

        let unknown = |message: String| ControlError {
            code: "guest_trust_failed".into(),
            message,
            effect: ErrorEffect::Unknown,
        };
        let request = Message::with_payload(
            MessageType::TlsTrustUpdate,
            WORKLOAD_CONTROL_ID,
            &TlsTrustUpdate {
                interception_ca: trust.interception_ca.clone(),
                host_cas: trust.host_cas.clone(),
            },
        )
        .map_err(|error| {
            ControlError::rejected("guest_trust_failed", format!("guest trust update: {error}"))
        })?;
        let workload = Arc::clone(&self.signal_workload);
        let reply = self
            .signal_runtime
            .block_on(async move {
                tokio::time::timeout(
                    GUEST_TRUST_TIMEOUT,
                    workload.request(request, TLS_TRUST_ATTEMPT),
                )
                .await
            })
            .map_err(|_| unknown("the guest did not confirm its trust update in time".into()))?
            .map_err(|error| unknown(format!("guest trust update: {error}")))?;
        match reply.t {
            MessageType::TlsTrustUpdated => Ok(()),
            MessageType::CoreError => {
                let reply: TlsTrustError = reply
                    .payload()
                    .map_err(|_| unknown("the guest returned an unreadable trust error".into()))?;
                let message = format!(
                    "the guest could not update its trusted certificates: {}",
                    reply.error.message
                );
                if reply.rollback_failed {
                    return Err(unknown(message));
                }
                Err(ControlError::rejected("guest_trust_failed", message))
            }
            _ => Err(unknown(
                "the guest returned an unexpected trust reply".into(),
            )),
        }
    }

    /// Execute a legacy command through the same exclusive mutation path.
    pub fn execute_legacy(&self, command: ControlRequest) -> ControlResponse {
        // Observation remains available during a long capture. It describes the last completed
        // lifecycle transition; it neither borrows nor releases mutation/pause authority.
        if matches!(command, ControlRequest::PauseState) {
            return self.pause_observation.read().unwrap().clone();
        }
        let mut state = self.state.lock().unwrap();
        let response = self.execute_locked(&mut state, command, None);
        *self.pause_observation.write().unwrap() = pause_response(&state);
        response
    }

    /// Execute a fenced, idempotent control request.
    pub fn execute(&self, envelope: ControlEnvelope) -> ControlEnvelopeResponse {
        let fingerprint = fingerprint(&envelope);
        let mut state = self.state.lock().unwrap();
        if let Some(cached) = state.dedup.get(&envelope.request_id) {
            if cached.fingerprint == fingerprint {
                return cached.response.clone();
            }
            return envelope_error(
                &state,
                envelope.request_id,
                "request_id_conflict",
                "request id was already used for different command bytes",
            );
        }
        if envelope.protocol_version != CONTROL_PROTOCOL_VERSION {
            return envelope_error(
                &state,
                envelope.request_id,
                "unsupported_protocol",
                format!(
                    "unsupported control protocol {} (expected {CONTROL_PROTOCOL_VERSION})",
                    envelope.protocol_version
                ),
            );
        }
        if !valid_control_id(&envelope.request_id)
            || envelope
                .operation_id
                .as_deref()
                .is_some_and(|id| !valid_control_id(id))
        {
            return envelope_error(
                &state,
                envelope.request_id,
                "invalid_identifier",
                "control identifiers must be non-empty printable ASCII and at most 128 bytes",
            );
        }
        if envelope.runtime_boot_id != state.runtime_boot_id {
            return envelope_error(
                &state,
                envelope.request_id,
                "stale_runtime_boot",
                "request targets a different runtime boot",
            );
        }
        if envelope
            .expected_revision
            .is_some_and(|expected| expected != state.revision)
        {
            return envelope_error(
                &state,
                envelope.request_id,
                "revision_conflict",
                "runtime revision changed before the request was applied",
            );
        }

        let request_id = envelope.request_id;
        let response = self.execute_locked(&mut state, envelope.command, None);
        *self.pause_observation.write().unwrap() = pause_response(&state);
        let response = ControlEnvelopeResponse {
            request_id: request_id.clone(),
            runtime: snapshot_state(&state),
            response,
        };
        remember_response(&mut state, request_id, fingerprint, response.clone());
        response
    }

    /// Read or apply an operation under the same authority as legacy setters.
    pub(crate) fn resize_request(
        &self,
        request: ResizeRequest,
    ) -> Result<ResizeResponse, FramedControlError> {
        let mut state = self.state.lock().unwrap();
        let (boot, id) = match &request {
            ResizeRequest::Hello => (None, None),
            ResizeRequest::Read {
                runtime_boot_id,
                id,
            } => (Some(runtime_boot_id), Some(id)),
            ResizeRequest::Apply {
                runtime_boot_id, ..
            }
            | ResizeRequest::ApplyPair {
                runtime_boot_id, ..
            } => (Some(runtime_boot_id), None),
            ResizeRequest::Current { runtime_boot_id } => (Some(runtime_boot_id), None),
        };
        if boot.is_some_and(|boot| boot != &state.runtime_boot_id) {
            return Err(FramedControlError::rejected(
                "runtime_changed",
                "resize history belongs to a different runtime incarnation",
            ));
        }
        if id.is_some_and(|id| !valid_control_id(id)) {
            return Err(FramedControlError::rejected(
                "invalid_identifier",
                "resize identity must be nonempty printable ASCII of at most 128 bytes",
            ));
        }
        // The dispatcher serializes ordinary requests across connections. Releasing
        // `state` before a synchronous guest query would still block that queue. Reads
        // return retained evidence and coalesce a wake for the existing observer instead.
        if matches!(
            &request,
            ResizeRequest::Read { .. } | ResizeRequest::Current { .. }
        ) {
            if state.lifecycle != RuntimeLifecycle::Running || state.user_pause.is_some() {
                state.resize.mark_pending_paused();
            }
            self.resize_observer.wake.notify_one();
        }
        let operations = match request {
            ResizeRequest::Hello => Vec::new(),
            ResizeRequest::Apply { target, .. } => {
                vec![self.apply_tracked_target(&mut state, target)?]
            }
            ResizeRequest::ApplyPair {
                online, total_mib, ..
            } => {
                let cpu = ResizeTarget::Cpus { online };
                let memory = ResizeTarget::Memory { total_mib };
                if self.vm.cpu_state().is_none() || self.vm.memory_state().is_none() {
                    return Err(FramedControlError::rejected(
                        "resize_unavailable",
                        "both devices must support live resize",
                    ));
                }
                if !state.resize.admits(&cpu)
                    || !state.resize.admits(&memory)
                    || state.revision.checked_add(2).is_none()
                {
                    return Err(FramedControlError::rejected(
                        "resize_generation_exhausted",
                        "unable to record both resize operations",
                    ));
                }
                // The memory setter checks fresh pressure before touching either device.
                // Keep the lock through both admissions so no control request interleaves.
                let memory = self.apply_tracked_target(&mut state, memory)?;
                let cpu = self
                    .apply_tracked_target(&mut state, cpu)
                    .map_err(|mut error| {
                        error.effect = microsandbox_protocol::control::ErrorEffect::Unknown;
                        error.message = format!(
                            "memory target was accepted before CPU update failed: {}",
                            error.message
                        );
                        error
                    })?;
                vec![cpu, memory]
            }
            ResizeRequest::Read { id, .. } => {
                if state.resize.get(&id).is_none() {
                    return Err(FramedControlError::rejected(
                        "resize_history_unavailable",
                        "resize identity is unknown or no longer retained in this runtime",
                    ));
                }
                vec![state.resize.get(&id).unwrap().clone()]
            }
            ResizeRequest::Current { .. } => state.resize.current(),
        };
        Ok(ResizeResponse {
            tracking: state.resize.tracking(),
            operations,
        })
    }

    fn apply_tracked_target(
        &self,
        state: &mut ExecutorState,
        target: ResizeTarget,
    ) -> Result<microsandbox_protocol::resize::ResizeOperation, FramedControlError> {
        let id = format!("resize-{}", new_runtime_boot_id());
        let command = match target {
            ResizeTarget::Cpus { online } => ControlRequest::CpuTarget { online },
            ResizeTarget::Memory { total_mib } => ControlRequest::MemoryTarget { total_mib },
        };
        let result = self.execute_locked(state, command, Some(id.clone()));
        if !result.ok {
            if result.error_code.as_deref() == Some("memory_pressure") {
                return Err(FramedControlError::rejected(
                    "memory_pressure",
                    result
                        .error
                        .unwrap_or_else(|| "insufficient available guest memory".into()),
                ));
            }
            return Err(FramedControlError {
                code: result.error_code.unwrap_or_else(|| "resize_failed".into()),
                message: result
                    .error
                    .unwrap_or_else(|| "resize was not accepted".into()),
                effect: microsandbox_protocol::control::ErrorEffect::Unknown,
            });
        }
        Ok(state
            .resize
            .get(&id)
            .expect("successful resize is recorded before reply")
            .clone())
    }

    /// Return the current immutable boot identity and mutation revision.
    pub fn state(&self) -> RuntimeControlState {
        snapshot_state(&self.state.lock().unwrap())
    }

    /// Admit a bounded job operation under the same lifecycle lock as full capture and pause.
    pub(crate) fn job_request(
        &self,
        request: microsandbox_protocol::jobs::JobRequest,
    ) -> microsandbox_protocol::jobs::JobResponse {
        let state = self.state.lock().unwrap();
        if matches!(
            request.operation,
            microsandbox_protocol::jobs::JobOperation::Hello
                | microsandbox_protocol::jobs::JobOperation::Start { .. }
                | microsandbox_protocol::jobs::JobOperation::StartWithBindings { .. }
        ) && !self
            .signal_workload
            .ordinary_writer()
            .ok()
            .flatten()
            .is_some_and(|writer| {
                writer
                    .exec_controls
                    .enabled
                    .load(std::sync::atomic::Ordering::Acquire)
            })
        {
            return microsandbox_protocol::jobs::JobResponse::error(
                "unsupported_feature",
                "managed jobs require a guest with bounded stdin and execution control support",
            );
        }
        if self
            .signal_workload
            .ordinary_writer()
            .ok()
            .flatten()
            .is_some_and(|writer| {
                writer
                    .exec_controls
                    .stopping
                    .load(std::sync::atomic::Ordering::Acquire)
            })
            && matches!(
                request.operation,
                microsandbox_protocol::jobs::JobOperation::Start { .. }
                    | microsandbox_protocol::jobs::JobOperation::StartWithBindings { .. }
                    | microsandbox_protocol::jobs::JobOperation::Write { .. }
                    | microsandbox_protocol::jobs::JobOperation::Eof { .. }
            )
        {
            return microsandbox_protocol::jobs::JobResponse::error(
                "runtime_stopping",
                "sandbox is stopping; new job input is closed",
            );
        }
        self.jobs.request(
            request,
            state.lifecycle == RuntimeLifecycle::Running && state.user_pause.is_none(),
        )
    }

    pub(crate) fn exec_signal(
        &self,
        request: microsandbox_protocol::exec_control::ExecControlRequest,
    ) -> microsandbox_protocol::exec_control::ExecControlResponse {
        let writer = match self.signal_workload.ordinary_writer() {
            Ok(Some(writer)) => writer,
            _ => {
                return microsandbox_protocol::exec_control::ExecControlResponse::error(
                    "runtime_closed",
                    "execution transport is unavailable",
                );
            }
        };
        // The dispatch worker is blocking, while guest I/O runs on the independent runtime.
        // No lifecycle lock crosses this wait: snapshot gates still apply inside relay admission.
        self.signal_runtime
            .block_on(writer.exec_controls.signal(&writer, request))
    }

    fn execute_locked(
        &self,
        state: &mut ExecutorState,
        request: ControlRequest,
        resize_id: Option<String>,
    ) -> ControlResponse {
        let resize_target = match &request {
            ControlRequest::CpuTarget { online } => Some(ResizeTarget::Cpus { online: *online }),
            ControlRequest::MemoryTarget { total_mib } => Some(ResizeTarget::Memory {
                total_mib: *total_mib,
            }),
            _ => None,
        };
        if resize_target
            .as_ref()
            .is_some_and(|target| !state.resize.admits(target))
        {
            return control_error(
                "resize_generation_exhausted",
                "resize generation cannot advance",
            );
        }
        if self.signal_workload.exec_defaults_pending()
            && matches!(
                request,
                ControlRequest::CheckpointCreate { .. }
                    | ControlRequest::DiskCheckpointCreate { .. }
                    | ControlRequest::BranchCreate { .. }
                    | ControlRequest::BranchCreateMemfd { .. }
                    | ControlRequest::Pause
                    | ControlRequest::PauseWithGuestFlush { .. }
            )
        {
            return control_error(
                "runtime_busy",
                "sandbox exec defaults are still being applied",
            );
        }
        // Capturing an active job without its host ownership would restore an unattachable
        // process. Gate every full-capture entry point, including legacy and descriptor forms.
        if matches!(
            request,
            ControlRequest::CheckpointCreate { .. }
                | ControlRequest::BranchCreate { .. }
                | ControlRequest::BranchCreateMemfd { .. }
        ) && self.jobs.active()
        {
            return control_error(
                "active_jobs",
                "full capture and fork are unavailable while managed jobs are active; wait for or terminate those jobs first",
            );
        }
        let memory_backing = match &request {
            ControlRequest::BranchCreateMemfd {
                backing: Some(file),
                ..
            } if cfg!(target_os = "linux") => Some(file.clone()),
            ControlRequest::BranchCreateMemfd { .. } => {
                return control_error(
                    "missing_memory_handoff",
                    "branch requires a Linux memory descriptor",
                );
            }
            _ => None,
        };
        // Gate the authoritative operation, including idempotent Resume on a running VM.
        // Clients need no separate capability exchange, and refusal never changes ownership.
        if matches!(
            request,
            ControlRequest::Pause
                | ControlRequest::PauseWithGuestFlush { .. }
                | ControlRequest::Resume
        ) && let Some(response) =
            unsupported_lifecycle_request(&request, self.vm.clock_sync_supported())
        {
            return response;
        }
        let mutation = matches!(
            request,
            ControlRequest::MemoryTarget { .. }
                | ControlRequest::RootDiskGrow { .. }
                | ControlRequest::CpuTarget { .. }
                | ControlRequest::SecretsUpdate { .. }
                | ControlRequest::CheckpointCreate { .. }
                | ControlRequest::DiskCheckpointCreate { .. }
                | ControlRequest::BranchCreate { .. }
                | ControlRequest::BranchCreateMemfd { .. }
                | ControlRequest::DiskCompact { dry_run: false, .. }
                | ControlRequest::Pause
                | ControlRequest::PauseWithGuestFlush { .. }
                | ControlRequest::Resume
        );
        let resident_operation = state.user_pause.is_some()
            && matches!(
                request,
                ControlRequest::Pause
                    | ControlRequest::PauseWithGuestFlush { .. }
                    | ControlRequest::Resume
                    | ControlRequest::CheckpointCreate { .. }
                    | ControlRequest::DiskCheckpointCreate { .. }
                    | ControlRequest::BranchCreate { .. }
                    | ControlRequest::BranchCreateMemfd { .. }
            );
        if mutation
            && state.retention.record().pending
                == Some(crate::retention::RetentionTransition::Start)
        {
            return control_error(
                "runtime_busy",
                "runtime activation has not confirmed its configuration",
            );
        }
        if mutation && state.lifecycle != RuntimeLifecycle::Running && !resident_operation {
            return control_error(
                "runtime_busy",
                "runtime lifecycle does not currently admit mutations",
            );
        }

        if let ControlRequest::MemoryTarget { total_mib } = &request
            && let Some(reason) = self.unsafe_memory_shrink(*total_mib)
        {
            return control_error("memory_pressure", reason);
        }

        if mutation {
            // Even a failed capture can pause and resume the VM without advancing the public
            // revision. Invalidate in-flight guest evidence before attempting any mutation.
            state.resize.invalidate_observation();
            self.resize_observer.wake.notify_one();
        }
        let pause_policy = match &request {
            ControlRequest::PauseWithGuestFlush { guest_flush } => Some(*guest_flush),
            _ => None,
        };
        let configuration_change = matches!(
            request,
            ControlRequest::CpuTarget { .. }
                | ControlRequest::MemoryTarget { .. }
                | ControlRequest::RootDiskGrow { .. }
                | ControlRequest::SecretsUpdate { .. }
        );
        let mut next_source = if configuration_change {
            let source = state
                .retention
                .record()
                .confirmed
                .as_ref()
                .filter(|confirmed| confirmed.owner == state.retention.record().owner)
                .and_then(|confirmed| confirmed.source.clone());
            let next_source = source.and_then(|source| retained_source_after(source, &request));
            if let Err(error) = state.retention.begin_modify() {
                return control_error(
                    "configuration_not_applied",
                    format!(
                        "change refused before application: cannot record configuration transition: {error}"
                    ),
                );
            }
            next_source
        } else {
            None
        };
        let response = match request {
            ControlRequest::DiskCheckpointCreate {
                retain_configuration,
                retain_configuration_block_capacity,
                retain_configuration_exec_limits,
                retain_configuration_freeze_resources,
                retain_configuration_storage,
                checkpoint_id,
                guest_flush,
            } => {
                if retain_configuration_block_capacity == Some(true)
                    && retain_configuration_storage != Some(true)
                {
                    return control_error(
                        "invalid_request",
                        "block capacity requires mounted storage evidence",
                    );
                }
                if (retain_configuration_storage == Some(true)
                    || retain_configuration_exec_limits == Some(true)
                    || retain_configuration_freeze_resources == Some(true))
                    && retain_configuration != Some(true)
                {
                    return control_error(
                        "invalid_request",
                        "optional evidence requires configuration capture",
                    );
                }
                state.lifecycle = RuntimeLifecycle::Quiescing;
                let configuration = retain_configuration.unwrap_or(false).then(|| {
                    crate::retention::ConfigurationCaptureContext::new(
                        &state.retention,
                        &self.retention_db,
                        self.runtime_script_root.as_ref(),
                        (retain_configuration_storage == Some(true))
                            .then_some(&self.mounted_filesystems),
                        (retain_configuration_block_capacity == Some(true))
                            .then_some(&self.managed_block_mounts),
                        // Ready belongs to this executor's guest and the policy is immutable.
                        // Older guests omit it; never manufacture current defaults as evidence.
                        (retain_configuration_exec_limits == Some(true))
                            .then(|| {
                                self.signal_workload
                                    .ready()
                                    .ok()
                                    .and_then(|(_, ready)| ready.public.exec_limits)
                            })
                            .flatten(),
                        retain_configuration_freeze_resources == Some(true),
                    )
                });
                match state.checkpoint.capture_disk(
                    &self.vm,
                    &checkpoint_id,
                    state.user_pause.as_ref(),
                    guest_flush,
                    configuration.as_ref(),
                ) {
                    Ok(result) => {
                        state.lifecycle = if state.user_pause.is_some() {
                            RuntimeLifecycle::Quiesced
                        } else {
                            RuntimeLifecycle::Running
                        };
                        ControlResponse {
                            ok: true,
                            disk_checkpoint: Some(result),
                            ..Default::default()
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            checkpoint_id = %checkpoint_id,
                            keep_paused = error.keep_paused,
                            error = %error,
                            "disk checkpoint control request failed"
                        );
                        if error.keep_paused {
                            state.user_pause = None;
                        }
                        state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                            RuntimeLifecycle::Quiesced
                        } else {
                            RuntimeLifecycle::Running
                        };
                        control_error("disk_checkpoint_failed", error.to_string())
                    }
                }
            }
            ControlRequest::Pause | ControlRequest::PauseWithGuestFlush { .. } => {
                if let (Some(paused), Some(policy)) = (state.user_pause.as_ref(), pause_policy)
                    && let Err(error) = state
                        .checkpoint
                        .validate_paused_flush(&self.vm, paused, policy)
                {
                    return control_error("guest_flush_required", error);
                }
                if state.user_pause.is_none() {
                    self.resident_paused
                        .store(true, std::sync::atomic::Ordering::Release);
                    let attempt = format!("pause-{}-{}", state.runtime_boot_id, state.revision);
                    state.lifecycle = RuntimeLifecycle::Quiescing;
                    match state
                        .checkpoint
                        .pause_user(&self.vm, &attempt, pause_policy)
                    {
                        Ok(paused) => {
                            state.user_pause = Some(paused);
                            state.lifecycle = RuntimeLifecycle::Quiesced;
                        }
                        Err(error) => {
                            state.lifecycle = if error.keep_paused {
                                RuntimeLifecycle::Quiesced
                            } else {
                                RuntimeLifecycle::Running
                            };
                            self.resident_paused
                                .store(error.keep_paused, std::sync::atomic::Ordering::Release);
                            return control_error("pause_failed", error.to_string());
                        }
                    }
                }
                pause_response(state)
            }
            ControlRequest::Resume => {
                if let Some(paused) = state.user_pause.take() {
                    if let Err(error) = state.checkpoint.resume_user(&self.vm, &paused) {
                        // A failed resume becomes recovery-owned, never a public resume token.
                        state.lifecycle = RuntimeLifecycle::Quiesced;
                        return control_error("resume_recovery_required", error.to_string());
                    }
                    state.lifecycle = RuntimeLifecycle::Running;
                    self.resident_paused
                        .store(false, std::sync::atomic::Ordering::Release);
                }
                pause_response(state)
            }
            ControlRequest::PauseState => pause_response(state),
            ControlRequest::RootDiskGrow { size_bytes } => {
                match state.checkpoint.grow_root(&self.vm, size_bytes) {
                    Ok(root_disk) => ControlResponse {
                        ok: true,
                        root_disk: Some(root_disk),
                        ..Default::default()
                    },
                    Err(error) => {
                        if error.keep_paused {
                            state.lifecycle = RuntimeLifecycle::Quiesced;
                        }
                        control_error("root_disk_growth_incomplete", error.to_string())
                    }
                }
            }
            ControlRequest::DiskCompact {
                target,
                layers,
                dry_run,
            } => match state.checkpoint.compact(&self.vm, target, layers, dry_run) {
                Ok(result) => ControlResponse {
                    ok: true,
                    compaction: Some(result),
                    ..Default::default()
                },
                Err(error) => {
                    if error.keep_paused {
                        state.lifecycle = RuntimeLifecycle::Quiesced;
                    }
                    control_error(
                        if error.keep_paused {
                            "compaction_recovery_required"
                        } else {
                            "compaction_failed"
                        },
                        error.to_string(),
                    )
                }
            },
            ControlRequest::BranchCreate {
                guest_flush,
                record_integrity,
                branch_id,
                child_name,
                memory_cache_dir,
            }
            | ControlRequest::BranchCreateMemfd {
                guest_flush,
                record_integrity,
                branch_id,
                child_name,
                memory_cache_dir,
                ..
            } => {
                state.lifecycle = RuntimeLifecycle::Quiescing;
                match state.checkpoint.branch(
                    &self.vm,
                    &branch_id,
                    &child_name,
                    &memory_cache_dir,
                    state.user_pause.as_ref(),
                    memory_backing.as_deref(),
                    record_integrity,
                    guest_flush,
                ) {
                    Ok(result) => {
                        state.lifecycle = if state.user_pause.is_some() {
                            RuntimeLifecycle::Quiesced
                        } else {
                            RuntimeLifecycle::Running
                        };
                        ControlResponse {
                            ok: true,
                            branch: Some(result.path),
                            ..Default::default()
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            branch_id = %branch_id,
                            child = %child_name,
                            keep_paused = error.keep_paused,
                            error = %error,
                            "branch control request failed"
                        );
                        if error.keep_paused {
                            state.user_pause = None;
                        }
                        state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                            RuntimeLifecycle::Quiesced
                        } else {
                            RuntimeLifecycle::Running
                        };
                        control_error("branch_failed", error.to_string())
                    }
                }
            }
            ControlRequest::CheckpointCreate {
                retain_configuration,
                retain_configuration_block_capacity,
                retain_configuration_exec_limits,
                retain_configuration_freeze_resources,
                retain_configuration_storage,
                guest_flush,
                checkpoint_id,
                intent,
                record_integrity,
            } => {
                if retain_configuration_block_capacity == Some(true)
                    && retain_configuration_storage != Some(true)
                {
                    return control_error(
                        "invalid_request",
                        "block capacity requires mounted storage evidence",
                    );
                }
                if (retain_configuration_storage == Some(true)
                    || retain_configuration_exec_limits == Some(true)
                    || retain_configuration_freeze_resources == Some(true))
                    && retain_configuration != Some(true)
                {
                    return control_error(
                        "invalid_request",
                        "optional evidence requires configuration capture",
                    );
                }
                state.lifecycle = RuntimeLifecycle::Quiescing;
                let configuration = retain_configuration.unwrap_or(false).then(|| {
                    crate::retention::ConfigurationCaptureContext::new(
                        &state.retention,
                        &self.retention_db,
                        self.runtime_script_root.as_ref(),
                        (retain_configuration_storage == Some(true))
                            .then_some(&self.mounted_filesystems),
                        (retain_configuration_block_capacity == Some(true))
                            .then_some(&self.managed_block_mounts),
                        // Ready belongs to this executor's guest and the policy is immutable.
                        // Older guests omit it; never manufacture current defaults as evidence.
                        (retain_configuration_exec_limits == Some(true))
                            .then(|| {
                                self.signal_workload
                                    .ready()
                                    .ok()
                                    .and_then(|(_, ready)| ready.public.exec_limits)
                            })
                            .flatten(),
                        retain_configuration_freeze_resources == Some(true),
                    )
                });
                match state.checkpoint.capture(
                    &self.vm,
                    &checkpoint_id,
                    match intent {
                        CheckpointCaptureIntent::FullSnapshot => {
                            microsandbox_image::checkpoint::CaptureIntent::FullSnapshot
                        }
                        CheckpointCaptureIntent::Park => {
                            microsandbox_image::checkpoint::CaptureIntent::Park
                        }
                        CheckpointCaptureIntent::TransparentTransfer => {
                            microsandbox_image::checkpoint::CaptureIntent::TransparentTransfer
                        }
                    },
                    state.user_pause.as_ref(),
                    record_integrity,
                    guest_flush,
                    configuration.as_ref(),
                ) {
                    Ok(result) => {
                        state.lifecycle = if state.user_pause.is_some() {
                            RuntimeLifecycle::Quiesced
                        } else {
                            RuntimeLifecycle::Running
                        };
                        checkpoint_response(Some(result), true, None, None)
                    }
                    Err(error) => {
                        tracing::warn!(
                            checkpoint_id = %checkpoint_id,
                            keep_paused = error.keep_paused,
                            error = %error,
                            "checkpoint control request failed"
                        );
                        // A failed rebind can invalidate the user's original pause authority.
                        // Recovery-owned suspension must never be released by ordinary resume.
                        if error.keep_paused {
                            state.user_pause = None;
                        }
                        state.lifecycle = if error.keep_paused || state.user_pause.is_some() {
                            RuntimeLifecycle::Quiesced
                        } else {
                            RuntimeLifecycle::Running
                        };
                        checkpoint_response(
                            error.published.as_deref().cloned(),
                            false,
                            Some("checkpoint_failed".into()),
                            Some(error.to_string()),
                        )
                    }
                }
            }
            request => self.handle_request(request),
        };
        self.resident_paused.store(
            state.lifecycle != RuntimeLifecycle::Running,
            std::sync::atomic::Ordering::Release,
        );
        // A partially applied secret batch changes authoritative state too.
        let partial = matches!(
            response.secret_result,
            Some(microsandbox_protocol::control::SecretsResult::Failed {
                applied_count: 1..,
                ..
            })
        );
        if response.ok
            && let Some(target) = resize_target
        {
            let (accepted, status) = match &target {
                ResizeTarget::Cpus { online } => {
                    let observed = response
                        .cpu
                        .as_ref()
                        .expect("CPU setter returns its accepted state");
                    (
                        ResizeTarget::Cpus {
                            online: observed.requested_online,
                        },
                        ResourceResizeStatus {
                            resource: ResourceKind::Cpus,
                            requested: online.to_string(),
                            actual: observed.actual_online.to_string(),
                            enforced: observed.enforced.to_string(),
                            state: ResourceConvergenceState::Accepted,
                        },
                    )
                }
                ResizeTarget::Memory { total_mib } => {
                    let observed = response
                        .memory
                        .as_ref()
                        .expect("memory setter returns its accepted state");
                    (
                        ResizeTarget::Memory {
                            total_mib: observed.target_mib,
                        },
                        ResourceResizeStatus {
                            resource: ResourceKind::Memory,
                            requested: format!("{total_mib} MiB"),
                            actual: format!("{} MiB", observed.current_mib),
                            enforced: format!("{} MiB", observed.target_mib),
                            state: ResourceConvergenceState::Accepted,
                        },
                    )
                }
            };
            let id = resize_id.unwrap_or_else(|| format!("legacy-{}", new_runtime_boot_id()));
            state.resize.accepted(id, target, accepted, status);
        }
        if mutation && (response.ok || partial) {
            match state.revision.checked_add(1) {
                Some(revision) => state.revision = revision,
                None => {
                    state.lifecycle = RuntimeLifecycle::Retiring;
                    return control_error(
                        "revision_exhausted",
                        "runtime mutation revision is exhausted",
                    );
                }
            }
        }
        if configuration_change && response.ok {
            // Native setters clamp/round requests. Persist their accepted target, not the
            // caller's unbounded number and not guest convergence/plugged capacity.
            if let Some(source) = next_source.as_mut() {
                if let Some(memory) = response.memory {
                    source["resources"]["memory_mib"] = memory.target_mib.into();
                }
                if let Some(cpu) = response.cpu {
                    source["resources"]["cpus"] = cpu.enforced.into();
                }
            }
            if let Err(error) = state.retention.confirm(next_source) {
                // The revision already advanced because the effect happened. Preserve the pending
                // fence and report through the existing envelope, including to legacy JSON callers.
                return ControlResponse {
                    ok: false,
                    error_code: Some("configuration_outcome_unknown".into()),
                    error: Some(format!(
                        "change may have applied but configuration confirmation failed; \
                         outcome uncertain; the runtime remains running: {error}"
                    )),
                    // A Complete secret result otherwise takes precedence over ok=false in
                    // framed projection and would hide the failed durable confirmation.
                    secret_result: None,
                    ..response
                };
            }
        }
        // Failed operations retain the pending fence. In particular, a partial secret batch
        // cannot turn the previous confirmed configuration back into current evidence.
        response
    }

    fn handle_request(&self, request: ControlRequest) -> ControlResponse {
        let memory = |state: Option<msb_krun::VmMemoryState>| match state {
            Some(state) => ControlResponse {
                ok: true,
                memory: Some(MemoryControlState {
                    boot_mib: state.boot_mib,
                    target_mib: state.target_mib,
                    current_mib: state.current_mib,
                    max_mib: state.max_mib,
                }),
                ..Default::default()
            },
            None => control_error(
                "memory_resize_unavailable",
                "this VM booted without memory hotplug capacity",
            ),
        };
        let cpu = |state: Option<msb_krun::VmCpuState>| match state {
            Some(state) => ControlResponse {
                ok: true,
                cpu: Some(CpuControlState {
                    possible: state.possible,
                    requested_online: state.requested_online,
                    actual_online: state.actual_online,
                    enforced: state.enforced,
                }),
                ..Default::default()
            },
            None => control_error(
                "cpu_resize_unavailable",
                "this VM booted without CPU capacity",
            ),
        };

        match request {
            ControlRequest::Capabilities => ControlResponse {
                control_protocols: Some(vec!["json".into(), "cbor".into()]),
                ok: true,
                capabilities: Some(ControlCapabilities {
                    resize_operations: true,
                    configuration_capture: true,
                    configuration_block_capacity: true,
                    configuration_exec_limits: true,
                    configuration_freeze_resources: true,
                    configuration_storage: true,
                    cpu_resize: self.vm.cpu_resize_supported(),
                    memory_resize: self.vm.memory_resize_supported(),
                    secrets_update: self.secrets_update_supported(),
                    checkpoint_create: true,
                    disk_checkpoint_create: true,
                    branch_create: cfg!(any(unix, windows)),
                    optional_disk_integrity: true,
                    guest_flush_policy: true,
                    branch_memfd: cfg!(target_os = "linux"),
                    disk_compact: true,
                    disk_compact_owned: true,
                    root_disk_grow: true,
                    pause_resume: self.vm.clock_sync_supported(),
                    // Discovery reports runtime support before the client chooses a transport.
                    network_modify: self.network_modify_supported(),
                    network_guest_trust: self.network_guest_trust_supported(),
                }),
                ..Default::default()
            },
            ControlRequest::MemoryTarget { total_mib } => {
                if self.vm.set_memory_target_mib(total_mib).is_none() {
                    return memory(None);
                }
                memory(self.vm.memory_state())
            }
            ControlRequest::MemoryState => memory(self.vm.memory_state()),
            ControlRequest::CpuTarget { online } => {
                if self.vm.set_cpu_target(online).is_none() {
                    return cpu(None);
                }
                cpu(self.vm.cpu_state())
            }
            ControlRequest::CpuState => cpu(self.vm.cpu_state()),
            ControlRequest::SecretsUpdate { changes } => self.handle_secrets_update(changes),
            ControlRequest::CheckpointCreate { .. }
            | ControlRequest::DiskCheckpointCreate { .. }
            | ControlRequest::BranchCreate { .. }
            | ControlRequest::BranchCreateMemfd { .. }
            | ControlRequest::Pause
            | ControlRequest::PauseWithGuestFlush { .. }
            | ControlRequest::Resume
            | ControlRequest::PauseState
            | ControlRequest::DiskCompact { .. }
            | ControlRequest::RootDiskGrow { .. } => {
                unreachable!("checkpoint requests are handled by the executor lifecycle path")
            }
        }
    }

    fn secrets_update_supported(&self) -> bool {
        #[cfg(feature = "net")]
        {
            self.secrets.is_some()
        }
        #[cfg(not(feature = "net"))]
        {
            false
        }
    }

    #[cfg(feature = "net")]
    fn handle_secrets_update(&self, changes: Vec<SecretLiveChange>) -> ControlResponse {
        let changes = changes
            .into_iter()
            .map(|change| match change {
                SecretLiveChange::Rotate { name, value } => {
                    microsandbox_protocol::control::SecretChange::Rotate {
                        name,
                        value: microsandbox_protocol::control::SecretValue(value.0.clone()),
                    }
                }
                SecretLiveChange::Remove { name } => {
                    microsandbox_protocol::control::SecretChange::Remove { name }
                }
                SecretLiveChange::SetAllowedHosts { name, hosts } => {
                    microsandbox_protocol::control::SecretChange::SetAllowedHosts { name, hosts }
                }
            })
            .collect();
        let response = super::handler::apply_secret_changes(self.secrets.as_ref(), changes);
        ControlResponse {
            ok: response.json.ok,
            error: response.json.error,
            error_code: (!response.json.ok).then(|| {
                if self.secrets.is_some() {
                    "secrets_update_failed"
                } else {
                    "secrets_update_unavailable"
                }
                .into()
            }),
            secret_result: match response.framed {
                super::handler::Reply::Secrets(result) => Some(result),
                _ => None,
            },
            ..Default::default()
        }
    }

    #[cfg(not(feature = "net"))]
    fn handle_secrets_update(&self, _changes: Vec<SecretLiveChange>) -> ControlResponse {
        control_error(
            "network_support_unavailable",
            "this runtime was built without network support",
        )
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn retained_source_after(
    mut source: serde_json::Value,
    request: &ControlRequest,
) -> Option<serde_json::Value> {
    match request {
        ControlRequest::CpuTarget { online } => {
            *source.get_mut("resources")?.get_mut("cpus")? = (*online).into();
        }
        ControlRequest::MemoryTarget { total_mib } => {
            *source.get_mut("resources")?.get_mut("memory_mib")? = (*total_mib).into();
        }
        ControlRequest::RootDiskGrow { size_bytes } => {
            let image = source.get_mut("image")?.get_mut("Oci")?;
            if image
                .get("root_disk")
                .is_none_or(serde_json::Value::is_null)
            {
                image["root_disk"] = serde_json::json!({"kind": "managed"});
            }
            let root = image.get_mut("root_disk")?;
            if !matches!(root.get("kind")?.as_str()?, "managed" | "flat") {
                return None;
            }
            if size_bytes % (1024 * 1024) != 0 {
                return None;
            }
            root["size_mib"] = (size_bytes / (1024 * 1024)).into();
        }
        ControlRequest::SecretsUpdate { changes } => {
            if changes.is_empty() {
                return Some(source);
            }
            let secrets = source.get_mut("network")?.get_mut("secrets")?;
            let mut config: microsandbox_types::SecretsConfig =
                serde_json::from_value(secrets.clone()).ok()?;
            for change in changes {
                match change {
                    SecretLiveChange::Remove { name } => {
                        config.secrets.retain(|entry| entry.env_var != *name);
                    }
                    SecretLiveChange::SetAllowedHosts { name, hosts } => {
                        let entry = config
                            .secrets
                            .iter_mut()
                            .find(|entry| entry.env_var == *name)?;
                        entry.allowed_hosts = hosts
                            .iter()
                            .map(|host| microsandbox_types::HostPattern::parse(host))
                            .collect();
                    }
                    SecretLiveChange::Rotate { .. } => {
                        // Legacy control carries resolved values, not source-reference provenance.
                        // Never persist that plaintext as user-declared source or keep a stale
                        // reference. The source-aware mutation handoff must supply this evidence.
                        return None;
                    }
                }
            }
            *secrets = serde_json::to_value(config).ok()?;
        }
        _ => {}
    }
    Some(source)
}

#[cfg(feature = "net")]
fn retained_source_after_network_modify(
    mut source: serde_json::Value,
    modification: &microsandbox_types::modify::NetworkModification,
    result: &NetworkModifyResult,
) -> Option<serde_json::Value> {
    let network_slot = source.get_mut("network")?;
    let mut network: microsandbox_types::NetworkSpec =
        serde_json::from_value(network_slot.clone()).ok()?;
    if let Some(policy) = &result.policy {
        network.policy = Some(policy.clone());
    }
    if let Some(ports) = &result.ports {
        network.ports = ports.clone();
    }
    if result.settings {
        modification.apply_settings(&mut network).ok()?;
    }
    *network_slot = serde_json::to_value(network).ok()?;
    Some(source)
}

/// Reject edits the runtime cannot apply in place, before preparing anything.
///
/// Policy and ports must arrive resolved, as complete replacements. NIC and device settings
/// need a restart; the caller's planner reports them that way. Guest trust changes are
/// checked against the guest agent once the prepared settings show what the guest must trust.
#[cfg(feature = "net")]
fn check_live_network_modification(
    modification: &microsandbox_types::modify::NetworkModification,
) -> Result<(), ControlError> {
    if modification.rules_replace.is_some()
        || !modification.rules_add.is_empty()
        || !modification.rules_prepend.is_empty()
        || !modification.rules_remove.is_empty()
        || modification.default_egress.is_some()
        || modification.default_ingress.is_some()
        || modification.ports_add.is_some()
        || modification.ports_remove.is_some()
    {
        return Err(ControlError::rejected(
            "invalid_modification",
            "live network edits must carry the complete policy and port list",
        ));
    }

    let restart_only = [
        ("enabled", modification.enabled.is_some()),
        (
            "interface",
            modification
                .interface
                .as_ref()
                .is_some_and(|interface| !interface.is_empty()),
        ),
        (
            "rate_limiter",
            modification
                .rate_limiter
                .as_ref()
                .is_some_and(|limits| limits.as_ref().is_none_or(|limits| !limits.is_empty())),
        ),
        (
            "tcp_accept_queue_size",
            modification.tcp_accept_queue_size.is_some(),
        ),
    ];
    if let Some((field, _)) = restart_only.iter().find(|(_, set)| *set) {
        return Err(ControlError::rejected(
            "unsupported_feature",
            format!("network.{field} cannot change while the sandbox is running"),
        ));
    }
    Ok(())
}

/// Convert and validate a complete tenant policy without installing it.
#[cfg(feature = "net")]
fn live_network_policy(
    policy: microsandbox_types::NetworkPolicy,
) -> Result<microsandbox_network::policy::NetworkPolicy, ControlError> {
    let value = serde_json::to_value(policy)
        .map_err(|_| ControlError::rejected("invalid_policy", "invalid network policy"))?;
    let policy: microsandbox_network::policy::NetworkPolicy = serde_json::from_value(value)
        .map_err(|_| ControlError::rejected("invalid_policy", "invalid network policy"))?;
    policy.validate().map_err(|error| {
        ControlError::rejected(
            "policy_update_rejected",
            format!("invalid network policy: {error}"),
        )
    })?;
    Ok(policy)
}

/// Convert the complete published-port list without binding anything.
#[cfg(feature = "net")]
fn live_port_mappings(
    ports: &[microsandbox_types::PublishedPortSpec],
) -> Result<Vec<microsandbox_network::config::PublishedPort>, ControlError> {
    use microsandbox_network::config::{PortProtocol, PublishedPort};

    ports
        .iter()
        .map(|port| {
            Ok(PublishedPort {
                host_port: port.host_port,
                guest_port: port.guest_port,
                host_bind: port.host_bind.parse().map_err(|_| {
                    ControlError::rejected(
                        "invalid_ports",
                        "published port bind address is invalid",
                    )
                })?,
                protocol: match port.protocol {
                    microsandbox_types::PortProtocol::Tcp => PortProtocol::Tcp,
                    microsandbox_types::PortProtocol::Udp => PortProtocol::Udp,
                },
            })
        })
        .collect()
}

/// Pair the caller-resolved password with the username named by the new proxy.
#[cfg(feature = "net")]
fn proxy_credentials(
    modification: &microsandbox_types::modify::NetworkModification,
    password: Option<microsandbox_protocol::control::SecretValue>,
) -> Result<Option<microsandbox_network::proxy::ResolvedProxyCredentials>, ControlError> {
    use microsandbox_network::proxy::{
        ResolvedHttpConnectCredentials, ResolvedProxyCredentials, ResolvedSocks5Credentials,
    };
    use microsandbox_types::OutboundProxy;

    let username = match &modification.outbound_proxy {
        Some(Some(OutboundProxy::HttpConnect {
            credentials: Some(credentials),
            ..
        })) => Some((true, credentials.username.as_str())),
        Some(Some(OutboundProxy::Socks5 {
            credentials: Some(credentials),
            ..
        })) => Some((false, credentials.username.as_str())),
        _ => None,
    };
    match (username, password) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(ControlError::rejected(
            "invalid_modification",
            "the outbound proxy credentials need a resolved password",
        )),
        (None, Some(_)) => Err(ControlError::rejected(
            "invalid_modification",
            "a proxy password requires outbound proxy credentials",
        )),
        (Some((true, username)), Some(password)) => {
            Ok(Some(ResolvedProxyCredentials::HttpConnect(
                ResolvedHttpConnectCredentials::new(username, password.0.as_str()),
            )))
        }
        (Some((false, username)), Some(password)) => Ok(Some(ResolvedProxyCredentials::Socks5(
            ResolvedSocks5Credentials::new(username, password.0.as_str()),
        ))),
    }
}

#[cfg(feature = "net")]
fn validate_network_modify_reply(
    result: &NetworkModifyResult,
    reply_limit: u32,
) -> Result<(), ControlError> {
    use microsandbox_protocol::{codec, control::NETWORK_MODIFY_REPLY_BYTES, wire::Envelope};

    let limit = reply_limit.min(NETWORK_MODIFY_REPLY_BYTES) as usize;
    let too_large = || {
        ControlError::rejected(
            "network_too_large",
            format!("network modification exceeds the {limit}-byte control reply limit"),
        )
    };
    let frame = Envelope::new(3, "control.network.modify.result", result)
        .and_then(|envelope| envelope.frame(0, 1))
        .map_err(|_| too_large())?;
    let mut encoded = Vec::new();
    codec::encode_raw_to_buf(&frame, &mut encoded).map_err(|_| too_large())?;
    if encoded.len() > limit {
        return Err(too_large());
    }
    Ok(())
}

#[cfg(all(feature = "net", unix))]
fn open_guest_tls_dir(dir: &Path, create: bool) -> std::io::Result<Option<std::fs::File>> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let parent = dir.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "guest trust directory has no parent",
        )
    })?;
    let name = dir.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "guest trust directory has no file name",
        )
    })?;
    let name_c = CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "guest trust directory name contains a NUL byte",
        )
    })?;
    if create {
        std::fs::create_dir_all(parent)?;
    }
    let parent_dir = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
    {
        Ok(file) => file,
        Err(error) if !create && error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if create {
        // SAFETY: `parent_dir` is a valid directory fd and `name_c` is NUL-terminated.
        let rc = unsafe { libc::mkdirat(parent_dir.as_raw_fd(), name_c.as_ptr(), 0o755) };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
    }
    // SAFETY: `parent_dir` is a valid directory fd and `name_c` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            parent_dir.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if !create && error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: `openat` returned a fresh owned file descriptor.
    Ok(Some(unsafe { std::fs::File::from_raw_fd(fd) }))
}

#[cfg(all(feature = "net", unix))]
fn read_guest_trust_file(dir: &std::fs::File, name: &str) -> std::io::Result<Option<Vec<u8>>> {
    use std::ffi::CString;
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    let name_c = CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "guest trust filename contains a NUL byte",
        )
    })?;
    // SAFETY: `dir` is a pinned directory fd and `name_c` is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name_c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: `openat` returned a fresh owned file descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("guest trust entry {name:?} is not a regular file"),
        ));
    }
    let mut bytes = Vec::new();
    file.take((MAX_GUEST_TRUST_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_GUEST_TRUST_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("guest trust file {name:?} exceeds {MAX_GUEST_TRUST_FILE_BYTES} bytes"),
        ));
    }
    Ok(Some(bytes))
}

#[cfg(all(feature = "net", unix))]
fn write_guest_trust_file(dir: &std::fs::File, name: &str, contents: &[u8]) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    let target_c = CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "guest trust filename contains a NUL byte",
        )
    })?;
    for _ in 0..8 {
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let staged_name = format!(".{name}.{}.tmp", hex::encode(nonce));
        let staged_c = CString::new(staged_name).expect("hex temp name has no NUL bytes");
        // SAFETY: `dir` is a pinned directory fd, `staged_c` is NUL-terminated, and
        // `O_CREAT | O_EXCL | O_NOFOLLOW` never follows links or opens an existing entry.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                staged_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644 as libc::c_uint,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(error);
        }
        // SAFETY: `openat` returned a fresh owned file descriptor.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        if let Err(error) = file.write_all(contents) {
            drop(file);
            // SAFETY: `dir` is valid and `staged_c` is NUL-terminated.
            unsafe {
                libc::unlinkat(dir.as_raw_fd(), staged_c.as_ptr(), 0);
            }
            return Err(error);
        }
        drop(file);
        // SAFETY: `dir` is valid and both names are NUL-terminated; `renameat` replaces
        // the destination directory entry atomically without following symlinks.
        let rc = unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                staged_c.as_ptr(),
                dir.as_raw_fd(),
                target_c.as_ptr(),
            )
        };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            // SAFETY: `dir` is valid and `staged_c` is NUL-terminated.
            unsafe {
                libc::unlinkat(dir.as_raw_fd(), staged_c.as_ptr(), 0);
            }
            return Err(error);
        }
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a fresh guest trust staging file",
    ))
}

#[cfg(all(feature = "net", unix))]
fn remove_guest_trust_file(dir: &std::fs::File, name: &str) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd as _;

    let name_c = CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "guest trust filename contains a NUL byte",
        )
    })?;
    // SAFETY: `dir` is a pinned directory fd and `name_c` is NUL-terminated.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), name_c.as_ptr(), 0) };
    if rc < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(all(feature = "net", not(unix)))]
fn open_guest_tls_dir(dir: &Path, create: bool) -> std::io::Result<Option<PathBuf>> {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "guest trust path is not a real directory",
            ));
        }
        Ok(_) => Ok(Some(dir.to_path_buf())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            std::fs::create_dir_all(dir)?;
            Ok(Some(dir.to_path_buf()))
        }
        Err(error) => Err(error),
    }
}

#[cfg(all(feature = "net", not(unix)))]
fn read_guest_trust_file(dir: &Path, name: &str) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;

    let path = dir.join(name);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("guest trust entry {name:?} is not a regular file"),
        ));
    }
    let file = std::fs::File::open(&path)?;
    let mut bytes = Vec::new();
    file.take((MAX_GUEST_TRUST_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_GUEST_TRUST_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("guest trust file {name:?} exceeds {MAX_GUEST_TRUST_FILE_BYTES} bytes"),
        ));
    }
    Ok(Some(bytes))
}

#[cfg(all(feature = "net", not(unix)))]
fn write_guest_trust_file(dir: &Path, name: &str, contents: &[u8]) -> std::io::Result<()> {
    let target = dir.join(name);
    for _ in 0..8 {
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let staged = dir.join(format!(".{name}.{}.tmp", hex::encode(nonce)));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        if let Err(error) = file.write_all(contents) {
            drop(file);
            let _ = std::fs::remove_file(&staged);
            return Err(error);
        }
        drop(file);
        if let Err(error) = std::fs::rename(&staged, &target) {
            let _ = std::fs::remove_file(&staged);
            return Err(error);
        }
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a fresh guest trust staging file",
    ))
}

#[cfg(all(feature = "net", not(unix)))]
fn remove_guest_trust_file(dir: &Path, name: &str) -> std::io::Result<()> {
    match std::fs::remove_file(dir.join(name)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

fn unsupported_lifecycle_request(
    request: &ControlRequest,
    clock_sync: bool,
) -> Option<ControlResponse> {
    (!clock_sync && matches!(request, ControlRequest::Pause | ControlRequest::PauseWithGuestFlush { .. } | ControlRequest::Resume)).then(|| {
        control_error(
            "pause_resume_unavailable",
            "resident pause/resume requires a runtime and guest kernel with clock-only resume support",
        )
    })
}

fn new_runtime_boot_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("boot_{}", hex::encode(bytes))
}

fn pause_response(state: &ExecutorState) -> ControlResponse {
    ControlResponse {
        ok: true,
        pause: Some(PauseControlState {
            paused: state.user_pause.is_some(),
            recovery_required: state.lifecycle == RuntimeLifecycle::Quiesced
                && state.user_pause.is_none(),
            capture_unavailable: state
                .user_pause
                .as_ref()
                .and_then(|paused| paused.capture_unavailable.clone()),
        }),
        ..Default::default()
    }
}

fn checkpoint_response(
    result: Option<CheckpointResult>,
    ok: bool,
    error_code: Option<String>,
    error: Option<String>,
) -> ControlResponse {
    let checkpoint = result.map(|result| CheckpointControlState {
        configuration: result.configuration,
        checkpoint_id: result.checkpoint_id,
        checkpoint_root: result.checkpoint_root,
        path: result.path,
        memory_mode: match result.memory_mode {
            microsandbox_image::checkpoint::MemoryCaptureMode::Full => "full",
            microsandbox_image::checkpoint::MemoryCaptureMode::Incremental => "incremental",
        }
        .into(),
        memory_logical_bytes: result.memory_logical_bytes,
        memory_emitted_bytes: result.memory_emitted_bytes,
    });
    ControlResponse {
        ok,
        error,
        error_code,
        checkpoint,
        ..Default::default()
    }
}

fn persist_runtime_boot_id(runtime_dir: &Path, boot_id: &str) -> std::io::Result<()> {
    microsandbox_utils::private_file::create_private_dir_all(runtime_dir)?;
    let target = runtime_dir.join(RUNTIME_BOOT_ID_FILE);
    let temporary = unique_temporary_path(runtime_dir, RUNTIME_BOOT_ID_FILE);
    let mut file = microsandbox_utils::private_file::create_new(&temporary)?;
    file.write_all(boot_id.as_bytes())?;
    file.write_all(b"\n")?;
    // This file is diagnostic/live discovery, not a restart journal. Fencing uses the new
    // in-memory identity on every boot; atomic visibility is sufficient here.
    drop(file);
    crate::checkpoint::replace_file(&temporary, &target)?;
    Ok(())
}

fn unique_temporary_path(directory: &Path, stem: &str) -> PathBuf {
    directory.join(format!(
        ".{stem}.{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ))
}

fn valid_control_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CONTROL_ID_BYTES
        && id.bytes().all(|byte| byte.is_ascii_graphic())
}

fn fingerprint(envelope: &ControlEnvelope) -> [u8; 32] {
    let bytes = serde_json::to_vec(envelope).unwrap_or_default();
    Sha256::digest(bytes).into()
}

fn snapshot_state(state: &ExecutorState) -> RuntimeControlState {
    RuntimeControlState {
        runtime_boot_id: state.runtime_boot_id.clone(),
        revision: state.revision,
        lifecycle: state.lifecycle,
    }
}

fn remember_response(
    state: &mut ExecutorState,
    request_id: String,
    fingerprint: [u8; 32],
    response: ControlEnvelopeResponse,
) {
    while state.dedup.len() >= MAX_DEDUP_RESPONSES {
        if let Some(oldest) = state.dedup_order.pop_front() {
            state.dedup.remove(&oldest);
        }
    }
    state.dedup_order.push_back(request_id.clone());
    state.dedup.insert(
        request_id,
        DedupEntry {
            fingerprint,
            response,
        },
    );
}

fn envelope_error(
    state: &ExecutorState,
    request_id: String,
    code: &str,
    message: impl Into<String>,
) -> ControlEnvelopeResponse {
    ControlEnvelopeResponse {
        request_id,
        runtime: snapshot_state(state),
        response: control_error(code, message),
    }
}

fn control_error(code: &str, message: impl Into<String>) -> ControlResponse {
    ControlResponse {
        ok: false,
        error_code: Some(code.to_string()),
        error: Some(message.into()),
        ..Default::default()
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_projection_preserves_ceilings_and_does_not_invent_secret_provenance() {
        let source = serde_json::json!({
            "resources": {"cpus": 1, "memory_mib": 256, "max_cpus": 4, "max_memory_mib": 1024},
            "image": {"Oci": {"reference": "alpine"}}
        });
        let cpu = retained_source_after(source.clone(), &ControlRequest::CpuTarget { online: 2 })
            .unwrap();
        assert_eq!(cpu["resources"]["cpus"], 2);
        assert_eq!(cpu["resources"]["max_cpus"], 4);
        let memory = retained_source_after(
            source.clone(),
            &ControlRequest::MemoryTarget { total_mib: 512 },
        )
        .unwrap();
        assert_eq!(memory["resources"]["memory_mib"], 512);
        assert_eq!(memory["resources"]["max_memory_mib"], 1024);
        let disk = retained_source_after(
            source.clone(),
            &ControlRequest::RootDiskGrow {
                size_bytes: 8192 * 1024 * 1024,
            },
        )
        .unwrap();
        assert_eq!(disk["image"]["Oci"]["root_disk"]["kind"], "managed");
        assert_eq!(disk["image"]["Oci"]["root_disk"]["size_mib"], 8192);
        assert!(
            retained_source_after(source, &ControlRequest::SecretsUpdate { changes: vec![] })
                .is_some()
        );
    }

    #[test]
    fn unsupported_pause_and_resume_refuse_before_idempotent_mutation() {
        for request in [ControlRequest::Pause, ControlRequest::Resume] {
            let refused = unsupported_lifecycle_request(&request, false).unwrap();
            assert!(!refused.ok);
            assert_eq!(
                refused.error_code.as_deref(),
                Some("pause_resume_unavailable")
            );
            assert!(refused.pause.is_none());
            assert!(unsupported_lifecycle_request(&request, true).is_none());
        }
        // Observation remains safe without a kernel clock callback.
        assert!(unsupported_lifecycle_request(&ControlRequest::PauseState, false).is_none());
        assert!(unsupported_lifecycle_request(&ControlRequest::Capabilities, false).is_none());
    }

    #[test]
    fn control_ids_are_bounded_and_printable() {
        assert!(valid_control_id("request_42"));
        assert!(!valid_control_id(""));
        assert!(!valid_control_id("contains space"));
        assert!(!valid_control_id(&"x".repeat(MAX_CONTROL_ID_BYTES + 1)));
    }

    #[test]
    fn runtime_boot_identity_is_published_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let first = new_runtime_boot_id();
        persist_runtime_boot_id(directory.path(), &first).unwrap();
        assert_eq!(
            std::fs::read_to_string(directory.path().join(RUNTIME_BOOT_ID_FILE)).unwrap(),
            format!("{first}\n")
        );

        let second = new_runtime_boot_id();
        persist_runtime_boot_id(directory.path(), &second).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            std::fs::read_to_string(directory.path().join(RUNTIME_BOOT_ID_FILE)).unwrap(),
            format!("{second}\n")
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn live_network_edits_must_be_resolved_and_restart_free() {
        use microsandbox_types::modify::NetworkModification;

        let edit = |value: serde_json::Value| -> NetworkModification {
            serde_json::from_value(value).unwrap()
        };
        let rule = serde_json::json!({
            "direction": "egress", "destination": "any", "action": "allow"
        });
        for value in [
            serde_json::json!({"rules_add": [rule]}),
            serde_json::json!({"rules_replace": []}),
            serde_json::json!({"default_egress": "allow"}),
            serde_json::json!({"ports_add": []}),
            serde_json::json!({"ports_remove": []}),
        ] {
            assert_eq!(
                check_live_network_modification(&edit(value))
                    .unwrap_err()
                    .code,
                "invalid_modification"
            );
        }
        for value in [
            serde_json::json!({"enabled": true}),
            serde_json::json!({"interface": {"mtu": 1400}}),
            serde_json::json!({"rate_limiter": null}),
            serde_json::json!({"tcp_accept_queue_size": 128}),
            serde_json::json!({"tcp_accept_queue_size": null}),
        ] {
            let error = check_live_network_modification(&edit(value)).unwrap_err();
            assert_eq!(error.code, "unsupported_feature");
            assert_eq!(
                error.effect,
                microsandbox_protocol::control::ErrorEffect::None
            );
        }
        for value in [
            serde_json::json!({}),
            serde_json::json!({"replace": {"rules": []}, "ports_replace": []}),
            serde_json::json!({"dns": {"query_timeout_ms": 500}, "strict": true}),
            serde_json::json!({"tls": {"enabled": true}, "trust_host_cas": true}),
            serde_json::json!({"interface": {}, "rate_limiter": {}}),
        ] {
            check_live_network_modification(&edit(value)).unwrap();
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn proxy_passwords_pair_with_the_requested_credentials() {
        use microsandbox_protocol::control::SecretValue;
        use microsandbox_types::modify::NetworkModification;

        let edit = |proxy: serde_json::Value| -> NetworkModification {
            serde_json::from_value(serde_json::json!({ "outbound_proxy": proxy })).unwrap()
        };
        let password = || Some(SecretValue("sentinel-proxy-password".into()));
        let authenticated = edit(serde_json::json!({
            "protocol": "socks5", "address": "127.0.0.1:1080",
            "credentials": {"username": "sandbox", "password": {"kind": "env", "var": "PROXY"}}
        }));
        let anonymous = edit(serde_json::json!({
            "protocol": "socks5", "address": "127.0.0.1:1080"
        }));

        assert!(
            proxy_credentials(&authenticated, password())
                .unwrap()
                .is_some()
        );
        assert!(proxy_credentials(&anonymous, None).unwrap().is_none());
        assert!(
            proxy_credentials(&edit(serde_json::Value::Null), None)
                .unwrap()
                .is_none()
        );
        for (modification, password) in [
            (&authenticated, None),
            (&anonymous, password()),
            (&NetworkModification::default(), password()),
        ] {
            assert_eq!(
                proxy_credentials(modification, password).unwrap_err().code,
                "invalid_modification"
            );
        }
    }

    #[cfg(feature = "net")]
    #[test]
    fn guest_trust_files_replace_and_remove_bundles() {
        let directory = tempfile::tempdir().unwrap();
        let tls = directory.path().join(GUEST_TLS_DIR);
        let empty = GuestTrustFiles::read(&tls).unwrap();
        assert!(empty.ca.is_none() && empty.host_cas.is_none());

        GuestTrustFiles {
            ca: Some(b"interception".to_vec()),
            host_cas: Some(b"host".to_vec()),
        }
        .write(&tls)
        .unwrap();
        let written = GuestTrustFiles::read(&tls).unwrap();
        assert_eq!(written.ca.as_deref(), Some(&b"interception"[..]));
        assert_eq!(written.host_cas.as_deref(), Some(&b"host"[..]));

        // Removal is idempotent and leaves no staging files behind.
        for _ in 0..2 {
            GuestTrustFiles {
                ca: None,
                host_cas: Some(b"rotated".to_vec()),
            }
            .write(&tls)
            .unwrap();
        }
        let rotated = GuestTrustFiles::read(&tls).unwrap();
        assert!(rotated.ca.is_none());
        assert_eq!(rotated.host_cas.as_deref(), Some(&b"rotated"[..]));
        assert_eq!(std::fs::read_dir(&tls).unwrap().count(), 1);
    }

    #[cfg(feature = "net")]
    #[test]
    fn retained_network_modify_updates_policy_ports_and_settings() {
        use microsandbox_types::modify::NetworkModification;

        let initial_network: microsandbox_types::NetworkSpec =
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "interface": {"mtu": 1400},
                "secrets": {
                    "secrets": [{
                        "env_var": "API_KEY",
                        "allowed_hosts": [{"exact": "api.example.com"}],
                        "placeholder": "$MSB_SECRET_API_KEY",
                        "source": {"kind": "env", "var": "HOST_API_KEY"}
                    }],
                    "violation_action": "block"
                }
            }))
            .unwrap();
        let source = serde_json::json!({
            "resources": {"cpus": 2, "memory_mib": 512},
            "image": {"Oci": {"reference": "alpine"}},
            "network": serde_json::to_value(&initial_network).unwrap(),
        });

        let modification: NetworkModification = serde_json::from_value(serde_json::json!({
            "dns": {"query_timeout_ms": 2500, "nameservers": ["1.1.1.1:53"]},
            "http": {"deny_response": true, "deny_message": "blocked"},
            "strict": true,
            "max_tcp_connections": 64,
            "max_inbound_tcp_connections": 16,
            "max_udp_connections": 32,
            "trust_host_cas": true,
            "outbound_proxy": {
                "protocol": "socks5",
                "address": "127.0.0.1:1080",
                "credentials": {
                    "username": "sandbox",
                    "password": {"kind": "env", "var": "PROXY_PASS"}
                }
            },
            "secret_violation_action": "block-and-log"
        }))
        .unwrap();
        let policy: microsandbox_types::NetworkPolicy = serde_json::from_value(serde_json::json!({
            "rules": [{"direction": "egress", "destination": {"domain": "example.com"}, "action": "allow"}],
            "default_egress": "deny",
            "default_ingress": "deny"
        }))
        .unwrap();
        let ports = vec![microsandbox_types::PublishedPortSpec {
            host_bind: "127.0.0.1".into(),
            host_port: 8080,
            guest_port: 80,
            protocol: microsandbox_types::PortProtocol::Tcp,
        }];
        let result = NetworkModifyResult {
            policy: Some(policy.clone()),
            ports: Some(ports.clone()),
            settings: true,
        };

        let updated = retained_source_after_network_modify(source, &modification, &result).unwrap();
        assert_eq!(updated["resources"]["cpus"], 2);
        assert_eq!(updated["image"]["Oci"]["reference"], "alpine");

        let mut expected_network = initial_network;
        expected_network.policy = Some(policy);
        expected_network.ports = ports;
        modification.apply_settings(&mut expected_network).unwrap();
        assert_eq!(
            updated["network"],
            serde_json::to_value(&expected_network).unwrap()
        );
        // Secret entries and restart-only interface overrides stay intact.
        assert_eq!(updated["network"]["interface"]["mtu"], 1400);
        assert_eq!(
            updated["network"]["secrets"]["secrets"][0]["env_var"],
            "API_KEY"
        );
        assert_eq!(
            updated["network"]["secrets"]["violation_action"],
            "block-and-log"
        );
        // Missing or malformed network section returns None rather than keeping stale data.
        assert!(
            retained_source_after_network_modify(serde_json::json!({}), &modification, &result)
                .is_none()
        );
        assert!(
            retained_source_after_network_modify(
                serde_json::json!({"network": "invalid"}),
                &modification,
                &result,
            )
            .is_none()
        );
    }

    #[cfg(all(feature = "net", unix))]
    #[tokio::test]
    async fn modify_network_fences_and_confirms_retention_journal() {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;

        use microsandbox_types::modify::NetworkModification;

        let root = tempfile::tempdir().unwrap();
        let vm = msb_krun::VmBuilder::new().build().unwrap();
        let config = VmConfig {
            libkrunfw_path: Default::default(),
            thp: Default::default(),
            nested_virt: Default::default(),
            guest_clock: Default::default(),
            memory_cache_dir: None,
            vcpus: 1,
            memory_mib: 256,
            max_cpus: 1,
            max_memory_mib: 256,
            cpu_placement: Default::default(),
            placement_profile_name: None,
            placement_profile: None,
            fs_state_limit_bytes: None,
            block_writeback_limit_bytes: None,
            rootfs_path: None,
            rootfs_follow_root_symlinks: false,
            rootfs_disk: None,
            rootfs_disk_format: None,
            rootfs_disk_readonly: false,
            rootfs_disk_spec: None,
            rootfs_disk_runtime_owned: false,
            rootfs_vmdk: None,
            rootfs_upper: None,
            rootfs_upper_spec: None,
            mounts: Vec::new(),
            file_mounts: Vec::new(),
            owned_volumes: Vec::new(),
            disks: Vec::new(),
            vsock: Vec::new(),
            backends: Vec::new(),
            init_path: None,
            bootstrap: Default::default(),
            exec_path: None,
            exec_args: Vec::new(),
            network: Default::default(),
            deployment_profile: Default::default(),
            multi_tenant: Default::default(),
            sandbox_slot: 1,
            checkpoint_restore: None,
        };
        let catalog_path = root.path().join("catalog.db");
        let db = microsandbox_db::DbWriteConnection::open(
            &catalog_path,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let initial_network = microsandbox_types::NetworkSpec {
            enabled: true,
            ..Default::default()
        };
        let initial_source = serde_json::json!({
            "network": serde_json::to_value(&initial_network).unwrap()
        });
        let initial_source_json = serde_json::to_string(&initial_source).unwrap();
        {
            use sea_orm::{ConnectionTrait, DbBackend, Statement};
            db.execute_unprepared(
                "CREATE TABLE sandbox (id INTEGER PRIMARY KEY, created_at TEXT, status TEXT, config TEXT, active_config TEXT); \
                 CREATE TABLE run (id INTEGER PRIMARY KEY, sandbox_id INTEGER, started_at TEXT, status TEXT, terminated_at TEXT, pid INTEGER);",
            )
            .await
            .unwrap();
            db.execute_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO sandbox VALUES (1, 'created', 'Running', ?, ?)",
                [
                    initial_source_json.clone().into(),
                    initial_source_json.into(),
                ],
            ))
            .await
            .unwrap();
            db.execute_raw(Statement::from_sql_and_values(
                DbBackend::Sqlite,
                "INSERT INTO run VALUES (1, 1, 'started', 'Running', NULL, ?)",
                [(std::process::id() as i64).into()],
            ))
            .await
            .unwrap();
        }
        let owner = crate::retention::RetentionOwner::for_run(
            &db,
            &catalog_path,
            1,
            1,
            new_runtime_boot_id(),
        )
        .await
        .unwrap();
        let retention =
            crate::retention::RetentionJournal::begin_start(root.path(), owner.clone()).unwrap();
        let policy_handle = NetworkPolicyHandle::new(microsandbox_network::policy::NetworkPolicy {
            rules: Vec::new(),
            default_egress: microsandbox_network::policy::Action::Deny,
            default_ingress: microsandbox_network::policy::Action::Deny,
        });
        let executor = RuntimeControlExecutor::new(
            vm.control_handle(),
            None,
            &root.path().join("run"),
            &config,
            &GuestBootstrap::default(),
            tokio::runtime::Handle::current(),
            &root.path().join("agent.sock"),
            Arc::new(crate::runner::relay::RelayIdleState::default()),
            crate::runner::workload_control::WorkloadControl::new(),
            Arc::new(AtomicBool::new(false)),
            None,
            Default::default(),
            ConfirmedMemoryLimit::boot(256 << 20, vm.metrics_handle()),
            None,
            Default::default(),
            retention,
            db,
        )
        .unwrap()
        .with_network_policy(Some(policy_handle));

        // Guest-visible TLS bundles live under the shared guest root, not runtime_dir directly.
        assert_eq!(
            executor.guest_tls_dir,
            crate::checkpoint::layout::guest_root(&root.path().join("run"))
                .unwrap()
                .join(GUEST_TLS_DIR)
        );

        let allow_example: NetworkModification = serde_json::from_value(serde_json::json!({
            "replace": {
                "rules": [{"direction": "egress", "destination": {"domain": "example.com"}, "action": "allow"}],
                "default_egress": "deny",
                "default_ingress": "deny"
            }
        }))
        .unwrap();

        // Activation has not confirmed yet: modify_network must be refused before mutation.
        let reply_limit = microsandbox_protocol::control::NETWORK_MODIFY_REPLY_BYTES;
        let busy = executor
            .modify_network(
                NetworkModify {
                    modification: allow_example.clone(),
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap_err();
        assert_eq!(busy.code, "runtime_busy");
        assert_eq!(
            crate::retention::RetentionJournal::read(root.path())
                .unwrap()
                .unwrap()
                .generation,
            1
        );

        // Confirm start with an initial active network configuration.
        executor
            .state
            .lock()
            .unwrap()
            .retention
            .confirm(Some(initial_source))
            .unwrap();

        // A negotiated reply limit smaller than the normalized reply rejects before mutating.
        let oversized = executor
            .modify_network(
                NetworkModify {
                    modification: allow_example.clone(),
                    outbound_proxy_password: None,
                },
                64,
            )
            .unwrap_err();
        assert_eq!(oversized.code, "network_too_large");
        assert_eq!(
            crate::retention::RetentionJournal::read(root.path())
                .unwrap()
                .unwrap()
                .generation,
            1
        );

        // No-op and pre-mutation validation errors must not dirty the retention journal.
        executor
            .modify_network(
                NetworkModify {
                    modification: NetworkModification::default(),
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap();
        let rejected = executor
            .modify_network(
                NetworkModify {
                    modification: serde_json::from_value(serde_json::json!({"enabled": false}))
                        .unwrap(),
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap_err();
        assert_eq!(rejected.code, "unsupported_feature");
        let after_noop = crate::retention::RetentionJournal::read(root.path())
            .unwrap()
            .unwrap();
        assert_eq!(after_noop.generation, 1);
        assert!(after_noop.current(&owner).is_some());

        // Live policy modification advances retention generation and updates confirmed source.
        let applied = executor
            .modify_network(
                NetworkModify {
                    modification: allow_example,
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap();
        let applied_policy = applied.policy.expect("normalized policy");

        let persisted = crate::retention::RetentionJournal::read(root.path())
            .unwrap()
            .unwrap();
        assert_eq!(persisted.generation, 2);
        let confirmed = persisted.current(&owner).expect("confirmed live source");
        let source = confirmed.source.as_ref().expect("source value");
        assert_eq!(
            source["network"]["policy"],
            serde_json::to_value(&applied_policy).unwrap()
        );

        // Mirror the SDK's active_config update and confirm live capture selection agrees.
        let mut updated_active_network = initial_network;
        updated_active_network.policy = Some(applied_policy);
        let updated_active_json = serde_json::to_string(&serde_json::json!({
            "network": serde_json::to_value(&updated_active_network).unwrap()
        }))
        .unwrap();
        {
            use sea_orm::{ConnectionTrait, DbBackend, Statement};
            executor
                .retention_db
                .execute_raw(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "UPDATE sandbox SET active_config = ? WHERE id = 1",
                    [updated_active_json.into()],
                ))
                .await
                .unwrap();
        }
        let executor = Arc::new(executor);
        let check_executor = Arc::clone(&executor);
        let selected = tokio::task::spawn_blocking(move || {
            let state = check_executor.state.lock().unwrap();
            check_executor
                .signal_runtime
                .block_on(
                    state
                        .retention
                        .select_live_configuration(&check_executor.retention_db),
                )
                .unwrap()
                .map(|selected| selected.configuration().generation)
        })
        .await
        .unwrap();
        assert_eq!(selected, Some(2));

        // Unknown prior provenance stays unknown after a later live network modification.
        {
            let mut state = executor.state.lock().unwrap();
            state.retention.begin_modify().unwrap();
            state.retention.confirm(None).unwrap();
        }
        let allow_other: NetworkModification = serde_json::from_value(serde_json::json!({
            "replace": {
                "rules": [{"direction": "egress", "destination": {"domain": "other.example"}, "action": "allow"}],
                "default_egress": "deny",
                "default_ingress": "deny"
            }
        }))
        .unwrap();
        executor
            .modify_network(
                NetworkModify {
                    modification: allow_other,
                    outbound_proxy_password: None,
                },
                reply_limit,
            )
            .unwrap();
        let after_unknown = crate::retention::RetentionJournal::read(root.path())
            .unwrap()
            .unwrap();
        assert_eq!(after_unknown.generation, 4);
        assert!(after_unknown.pending.is_none());
        assert!(
            after_unknown
                .confirmed
                .as_ref()
                .expect("confirmed record")
                .source
                .is_none()
        );
    }

    #[cfg(all(feature = "net", unix))]
    #[test]
    fn guest_trust_files_reject_symlinks_and_oversized_reads() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let host_victim = dir.path().join("host-secret.txt");
        std::fs::write(&host_victim, b"untouched").unwrap();

        let guest_root = dir.path().join("guest-state");
        let tls_dir = guest_root.join(GUEST_TLS_DIR);
        std::fs::create_dir_all(&tls_dir).unwrap();

        // A guest-planted symlink at the old static staging name must never be followed.
        symlink(&host_victim, tls_dir.join(".ca.pem.staged")).unwrap();
        GuestTrustFiles {
            ca: Some(b"new-ca".to_vec()),
            host_cas: None,
        }
        .write(&tls_dir)
        .unwrap();
        assert_eq!(std::fs::read(&host_victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::read(tls_dir.join(GUEST_TLS_CA_FILE)).unwrap(),
            b"new-ca"
        );

        // A guest-planted symlink at ca.pem must be rejected on read and replaced (not followed) on write.
        std::fs::remove_file(tls_dir.join(GUEST_TLS_CA_FILE)).unwrap();
        symlink(&host_victim, tls_dir.join(GUEST_TLS_CA_FILE)).unwrap();
        assert!(GuestTrustFiles::read(&tls_dir).is_err());
        GuestTrustFiles {
            ca: Some(b"replaced-ca".to_vec()),
            host_cas: None,
        }
        .write(&tls_dir)
        .unwrap();
        assert_eq!(std::fs::read(&host_victim).unwrap(), b"untouched");
        assert_eq!(
            std::fs::read(tls_dir.join(GUEST_TLS_CA_FILE)).unwrap(),
            b"replaced-ca"
        );

        // An oversized guest file must be rejected without unbounded allocation.
        std::fs::write(
            tls_dir.join(GUEST_TLS_CA_FILE),
            vec![b'x'; MAX_GUEST_TRUST_FILE_BYTES + 1],
        )
        .unwrap();
        assert!(GuestTrustFiles::read(&tls_dir).is_err());

        // Replacing the tls directory itself with a symlink must be rejected on both read and write.
        std::fs::remove_dir_all(&tls_dir).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &tls_dir).unwrap();
        assert!(GuestTrustFiles::read(&tls_dir).is_err());
        assert!(
            GuestTrustFiles {
                ca: Some(b"nope".to_vec()),
                host_cas: None,
            }
            .write(&tls_dir)
            .is_err()
        );
        assert!(!outside.join(GUEST_TLS_CA_FILE).exists());
    }
}

#[cfg(all(test, unix))]
#[path = "resize_read_tests.rs"]
mod resize_read_tests;
