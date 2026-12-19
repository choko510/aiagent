//! Tauri-independent Windows Device Service (`aiagent-device-service`).
//!
//! Owns the device state machine, pairing orchestration, WSS runtime supervisor,
//! durable configuration & policy store, SQLite WAL journal ownership, single-instance
//! lock, lock-free emergency stop, account/origin scope isolation, dedicated Named Pipe
//! IPC server, Windows per-user lifecycle management, Chrome/Edge/Brave Native Messaging
//! multi-browser bridge host, and versioned data migration.

#[cfg(all(feature = "integration-fixture", not(debug_assertions)))]
compile_error!("integration-fixture must not be enabled in release builds");

#[cfg(all(feature = "simulator-recovery", not(debug_assertions)))]
compile_error!("simulator-recovery must not be enabled in release builds");

pub mod artifact_uploader;
pub mod chrome_bridge_host;
pub mod dto;
pub mod ipc_server;
pub mod lifecycle;
pub mod migration;
pub mod service;
pub mod store;
pub mod supervisor;

pub use chrome_bridge_host::{
    build_native_messaging_manifest, default_chrome_bridge_dir, invoke_via_bridge,
    list_live_chrome_sessions, run_native_messaging_host_loop, select_session_for_request,
    ChromeBridgeError,
};
pub use dto::{
    ensure_debug_only_feature_allowed, guard_release_only_feature, AuditQueryFilter,
    AuditQueryResult, DevicePermissions, DeviceSnapshot, JournalEntryDto, LocalPolicyInput,
    NativeExecConfigInput, PairingChallengeDto, PairingStartRequest, ProfileBoundEnrollmentPlan,
    QrPairingBundle, ScopeBindingKey, ServiceError, SessionBootstrapDto, StartupPreferences,
    TargetWindowDto,
};
pub use ipc_server::{parse_ipc_account_scope, DeviceIpcServer};
pub use lifecycle::{
    AtomicSessionProbe, AutostartBackend, InMemoryAutostartBackend, InteractiveSessionGuard,
    InteractiveSessionProbe, InteractiveSessionState, LifecycleAction, LifecycleConfig,
    LifecycleManager, OsInteractiveSessionProbe, PlatformAutostartBackend, WINDOWS_HKCU_RUN_SUBKEY,
    WINDOWS_HKCU_RUN_VALUE_NAME,
};
pub use migration::{
    DataMigrator, MigrationOutcome, MigrationReport, MigrationState, MigrationStatus,
    CURRENT_DATA_SCHEMA_VERSION, MIGRATION_LOCK_FILENAME, MIGRATION_STATE_FILENAME,
};
pub use service::{
    current_os_user_identity, default_local_scope, is_gui_automation_envelope,
    purge_enrollment_and_identity_keys_for_target, DeviceCoreState, DeviceService,
    SharedGatewayHandler,
};
pub use store::{
    constant_time_eq, decode_hex_exact, default_identity_store_root, default_journal_path,
    derive_https_origin, enrollment_file_path, generate_csprng_token, generate_csprng_token_with,
    identity_key_filename_for_enrollment, is_unconnected_endpoint, load_service_state,
    purge_all_device_identity_keys, purge_device_identity_key_scoped, purge_device_identity_keys,
    save_service_state, securely_zeroize_and_delete_file, service_state_file_path,
    validate_ca_pin_sha256, validate_wss_endpoint, write_enrollment_atomic,
    PersistedConnectionConfig, PersistedControlState, PersistedEnrollment, PersistedLocalPolicy,
    PersistedNativeExecConfig, PersistedServiceState, ScopedPersistedState, SingleInstanceGuard,
    DEFAULT_UNCONNECTED_ENDPOINT,
};
pub use supervisor::{
    build_scope_from_enrollment, scope_binding_key_from_enrollment, sync_policy_to_driver_context,
    BoundWssEndpoint, EmergencyStopHandle, RuntimeSupervisor,
};
