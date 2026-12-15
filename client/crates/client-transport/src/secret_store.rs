//! OS secure storage boundary (`SecretStore`) for session cookies, CSRF tokens, and API tokens.
//!
//! Plaintext config files, CLI arguments, `SharedPreferences`, `UserDefaults`, and browser
//! `localStorage`/`sessionStorage` are strictly forbidden as secret storage backends.

use crate::auth::SecretString;
use crate::error::TransportError;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

/// Canonical secret key names used by `ProductClient` when persisting session credentials.
pub const SECRET_KEY_SESSION_COOKIE: &str = "aiagent.session.cookie";
pub const SECRET_KEY_CSRF_TOKEN: &str = "aiagent.session.csrf_token";
pub const SECRET_KEY_BEARER_TOKEN: &str = "aiagent.session.bearer_token";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretStoreBackend {
    Memory,
    WindowsDpapiCredentialManager,
    DesktopFailClosedMemory,
    AndroidKeystore,
    IosKeychain,
    WebEphemeralMemory,
}

/// Platform-agnostic secure secret storage contract.
///
/// Implementations must never log or serialize secret values in plaintext.
pub trait SecretStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<SecretString>, TransportError>;
    fn set(&self, key: &str, value: &SecretString) -> Result<(), TransportError>;
    fn delete(&self, key: &str) -> Result<(), TransportError>;
    fn purge_all(&self) -> Result<(), TransportError>;
    fn backend_kind(&self) -> SecretStoreBackend;
}

/// Builds a profile-scoped secret store key so credentials for distinct server profiles
/// are strictly isolated inside the same OS `SecretStore`.
pub fn scoped_secret_key(profile_id: &str, key: &str) -> Result<String, TransportError> {
    validate_secret_key(profile_id)?;
    validate_secret_key(key)?;
    let scoped = format!("profile:{profile_id}:{key}");
    validate_secret_key(&scoped)?;
    Ok(scoped)
}

pub fn validate_secret_key(key: &str) -> Result<(), TransportError> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Err(TransportError::SecretStoreError(
            "invalid secret store key".to_string(),
        ));
    }
    Ok(())
}

/// Thread-safe in-memory `SecretStore` for unit/integration tests and ephemeral web CSRF storage.
///
/// All stored `SecretString` entries are zeroed on `delete`, `purge_all`, and `Drop`.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<BTreeMap<String, SecretString>>,
    backend: Option<SecretStoreBackend>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            backend: Some(SecretStoreBackend::Memory),
        }
    }

    pub fn web_ephemeral() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            backend: Some(SecretStoreBackend::WebEphemeralMemory),
        }
    }

    /// Fail-closed in-memory zeroizing credential store for non-Windows desktop
    /// environments where OS DPAPI/Keychain is unavailable. Never writes plaintext
    /// credentials to disk.
    pub fn desktop_fail_closed() -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            backend: Some(SecretStoreBackend::DesktopFailClosedMemory),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemorySecretStore")
            .field("backend", &self.backend_kind())
            .field("entry_count", &self.len())
            .finish()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, key: &str) -> Result<Option<SecretString>, TransportError> {
        validate_secret_key(key)?;
        let guard = self.entries.lock().map_err(|_| {
            TransportError::SecretStoreError("secret store lock poisoned".to_string())
        })?;
        Ok(guard.get(key).cloned())
    }

    fn set(&self, key: &str, value: &SecretString) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        let mut guard = self.entries.lock().map_err(|_| {
            TransportError::SecretStoreError("secret store lock poisoned".to_string())
        })?;
        guard.insert(key.to_string(), value.clone());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        let mut guard = self.entries.lock().map_err(|_| {
            TransportError::SecretStoreError("secret store lock poisoned".to_string())
        })?;
        guard.remove(key);
        Ok(())
    }

    fn purge_all(&self) -> Result<(), TransportError> {
        let mut guard = self.entries.lock().map_err(|_| {
            TransportError::SecretStoreError("secret store lock poisoned".to_string())
        })?;
        guard.clear();
        Ok(())
    }

    fn backend_kind(&self) -> SecretStoreBackend {
        self.backend.unwrap_or(SecretStoreBackend::Memory)
    }
}

/// Native OS bridge trait implemented by platform FFI layers (Windows DPAPI / Credential Manager,
/// Android Keystore JNI bridge, iOS Keychain Swift/ObjC bridge).
pub trait PlatformSecretBridge: Send + Sync {
    fn read_secret(&self, service: &str, key: &str)
    -> Result<Option<SecretString>, TransportError>;
    fn write_secret(
        &self,
        service: &str,
        key: &str,
        value: &SecretString,
    ) -> Result<(), TransportError>;
    fn delete_secret(&self, service: &str, key: &str) -> Result<(), TransportError>;
    fn purge_service(&self, service: &str) -> Result<(), TransportError>;
}

/// Fail-closed policy metadata for Windows DPAPI + Windows Credential Manager integration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsCredentialStorePolicy {
    pub service_name: String,
    pub require_dpapi_current_user: bool,
    pub forbid_plaintext_fallback: bool,
}

impl Default for WindowsCredentialStorePolicy {
    fn default() -> Self {
        Self {
            service_name: "aiagent-client-desktop".to_string(),
            require_dpapi_current_user: true,
            forbid_plaintext_fallback: true,
        }
    }
}

/// Adapter contract for Windows DPAPI / Credential Manager (`CredWriteW` / `CryptProtectData`).
/// Fails closed if no OS bridge is attached (never falls back to plaintext files).
pub struct WindowsCredentialStoreAdapter {
    policy: WindowsCredentialStorePolicy,
    bridge: Option<Arc<dyn PlatformSecretBridge>>,
}

impl WindowsCredentialStoreAdapter {
    pub fn unattached(policy: WindowsCredentialStorePolicy) -> Self {
        Self {
            policy,
            bridge: None,
        }
    }

    pub fn with_bridge(
        policy: WindowsCredentialStorePolicy,
        bridge: Arc<dyn PlatformSecretBridge>,
    ) -> Result<Self, TransportError> {
        if !policy.require_dpapi_current_user || !policy.forbid_plaintext_fallback {
            return Err(TransportError::SecretStoreError(
                "WindowsCredentialStoreAdapter requires DPAPI current-user scope and no plaintext fallback".to_string(),
            ));
        }
        Ok(Self {
            policy,
            bridge: Some(bridge),
        })
    }

    pub fn policy(&self) -> &WindowsCredentialStorePolicy {
        &self.policy
    }

    fn require_bridge(&self) -> Result<&dyn PlatformSecretBridge, TransportError> {
        self.bridge.as_deref().ok_or_else(|| {
            TransportError::SecretStoreError(
                "Windows DPAPI/Credential Manager bridge is not attached (plaintext fallback forbidden)".to_string(),
            )
        })
    }
}

impl fmt::Debug for WindowsCredentialStoreAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsCredentialStoreAdapter")
            .field("policy", &self.policy)
            .field("bridge_attached", &self.bridge.is_some())
            .finish()
    }
}

impl SecretStore for WindowsCredentialStoreAdapter {
    fn get(&self, key: &str) -> Result<Option<SecretString>, TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .read_secret(&self.policy.service_name, key)
    }

    fn set(&self, key: &str, value: &SecretString) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .write_secret(&self.policy.service_name, key, value)
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .delete_secret(&self.policy.service_name, key)
    }

    fn purge_all(&self) -> Result<(), TransportError> {
        self.require_bridge()?
            .purge_service(&self.policy.service_name)
    }

    fn backend_kind(&self) -> SecretStoreBackend {
        SecretStoreBackend::WindowsDpapiCredentialManager
    }
}

/// Fail-closed policy metadata for Android Keystore (TEE / StrongBox + AES-256-GCM, `allowBackup=false`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidKeystorePolicy {
    pub key_alias: String,
    pub prefer_strongbox: bool,
    pub require_backup_excluded: bool,
}

impl Default for AndroidKeystorePolicy {
    fn default() -> Self {
        Self {
            key_alias: "aiagent.android.keystore.session".to_string(),
            prefer_strongbox: true,
            require_backup_excluded: true,
        }
    }
}

/// Adapter contract for Android Keystore + encrypted DataStore.
pub struct AndroidKeystoreAdapter {
    policy: AndroidKeystorePolicy,
    bridge: Option<Arc<dyn PlatformSecretBridge>>,
}

impl AndroidKeystoreAdapter {
    pub fn unattached(policy: AndroidKeystorePolicy) -> Self {
        Self {
            policy,
            bridge: None,
        }
    }

    pub fn with_bridge(
        policy: AndroidKeystorePolicy,
        bridge: Arc<dyn PlatformSecretBridge>,
    ) -> Result<Self, TransportError> {
        if !policy.require_backup_excluded {
            return Err(TransportError::SecretStoreError(
                "AndroidKeystoreAdapter requires backup exclusion (allowBackup=false)".to_string(),
            ));
        }
        Ok(Self {
            policy,
            bridge: Some(bridge),
        })
    }

    pub fn policy(&self) -> &AndroidKeystorePolicy {
        &self.policy
    }

    fn require_bridge(&self) -> Result<&dyn PlatformSecretBridge, TransportError> {
        self.bridge.as_deref().ok_or_else(|| {
            TransportError::SecretStoreError(
                "Android Keystore bridge is not attached (plaintext SharedPreferences fallback forbidden)".to_string(),
            )
        })
    }
}

impl fmt::Debug for AndroidKeystoreAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AndroidKeystoreAdapter")
            .field("policy", &self.policy)
            .field("bridge_attached", &self.bridge.is_some())
            .finish()
    }
}

impl SecretStore for AndroidKeystoreAdapter {
    fn get(&self, key: &str) -> Result<Option<SecretString>, TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .read_secret(&self.policy.key_alias, key)
    }

    fn set(&self, key: &str, value: &SecretString) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .write_secret(&self.policy.key_alias, key, value)
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .delete_secret(&self.policy.key_alias, key)
    }

    fn purge_all(&self) -> Result<(), TransportError> {
        self.require_bridge()?.purge_service(&self.policy.key_alias)
    }

    fn backend_kind(&self) -> SecretStoreBackend {
        SecretStoreBackend::AndroidKeystore
    }
}

/// Fail-closed policy metadata for iOS Keychain Services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosKeychainPolicy {
    pub service_name: String,
    pub accessibility: &'static str,
    pub synchronizable: bool,
}

impl Default for IosKeychainPolicy {
    fn default() -> Self {
        Self {
            service_name: "aiagent.ios.keychain.session".to_string(),
            accessibility: "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
            synchronizable: false,
        }
    }
}

/// Adapter contract for iOS Keychain (`SecItemAdd`/`SecItemCopyMatching`/`SecItemDelete`).
/// Rejects iCloud Keychain sync (`synchronizable = true`).
pub struct IosKeychainAdapter {
    policy: IosKeychainPolicy,
    bridge: Option<Arc<dyn PlatformSecretBridge>>,
}

impl IosKeychainAdapter {
    pub fn unattached(policy: IosKeychainPolicy) -> Self {
        Self {
            policy,
            bridge: None,
        }
    }

    pub fn with_bridge(
        policy: IosKeychainPolicy,
        bridge: Arc<dyn PlatformSecretBridge>,
    ) -> Result<Self, TransportError> {
        if policy.synchronizable {
            return Err(TransportError::SecretStoreError(
                "IosKeychainAdapter forbids iCloud Keychain sync (kSecAttrSynchronizable must be false)".to_string(),
            ));
        }
        Ok(Self {
            policy,
            bridge: Some(bridge),
        })
    }

    pub fn policy(&self) -> &IosKeychainPolicy {
        &self.policy
    }

    fn require_bridge(&self) -> Result<&dyn PlatformSecretBridge, TransportError> {
        self.bridge.as_deref().ok_or_else(|| {
            TransportError::SecretStoreError(
                "iOS Keychain bridge is not attached (plaintext UserDefaults fallback forbidden)"
                    .to_string(),
            )
        })
    }
}

impl fmt::Debug for IosKeychainAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IosKeychainAdapter")
            .field("policy", &self.policy)
            .field("bridge_attached", &self.bridge.is_some())
            .finish()
    }
}

impl SecretStore for IosKeychainAdapter {
    fn get(&self, key: &str) -> Result<Option<SecretString>, TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .read_secret(&self.policy.service_name, key)
    }

    fn set(&self, key: &str, value: &SecretString) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .write_secret(&self.policy.service_name, key, value)
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        validate_secret_key(key)?;
        self.require_bridge()?
            .delete_secret(&self.policy.service_name, key)
    }

    fn purge_all(&self) -> Result<(), TransportError> {
        self.require_bridge()?
            .purge_service(&self.policy.service_name)
    }

    fn backend_kind(&self) -> SecretStoreBackend {
        SecretStoreBackend::IosKeychain
    }
}

/// Purges all canonical session credential keys (`cookie`, `csrf_token`, `bearer_token`)
/// for a specific server profile (or the default unprofiled scope when `profile_id` is `None`).
/// Other server profiles stored in the same `SecretStore` remain isolated and intact.
pub fn purge_profile_credentials(
    store: &dyn SecretStore,
    profile_id: Option<&str>,
) -> Result<(), TransportError> {
    let mut first_err: Option<TransportError> = None;
    for base_key in [
        SECRET_KEY_SESSION_COOKIE,
        SECRET_KEY_CSRF_TOKEN,
        SECRET_KEY_BEARER_TOKEN,
    ] {
        let key = match profile_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(pid) => scoped_secret_key(pid, base_key)?,
            None => base_key.to_string(),
        };
        if let Err(err) = store.delete(&key)
            && first_err.is_none()
        {
            first_err = Some(err);
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
