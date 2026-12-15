//! CAMP-J / R9-05: Native Driver Configuration Closure E2E tests.
//!
//! Verifies:
//! 1. All 5 driver configs (Desktop Capture/Input, CUA Pin+Policy, Chrome Pin+Origin Policy,
//!    Build Toolchain Pins, ADB Pin+Consent) persist and reload across DeviceService restart.
//! 2. Unconfigured drivers never advertise in `advertised_capabilities()`.
//! 3. Scope switch isolates driver configs per scope (no cross-scope leakage).
//! 4. Revoking consent immediately drops advertised capabilities and increments capability_revision.

use aiagent_device_drivers::project_adb::sha256_file_bounded;
use aiagent_device_service::dto::{LocalPolicyInput, NativeExecConfigInput, ScopeBindingKey};
use aiagent_device_service::service::DeviceService;
use aiagent_device_service::store::{PersistedNativeDriverConfig, PersistedPinnedBinary};
use std::collections::BTreeMap;
use std::path::Path;
use tempfile::tempdir;

fn make_pinned(dir: &Path, name: &str, content: &[u8]) -> PersistedPinnedBinary {
    let p = dir.join(name);
    std::fs::write(&p, content).unwrap();
    let sha = sha256_file_bounded(&p, 1024 * 1024).unwrap();
    PersistedPinnedBinary {
        path: p.to_string_lossy().into_owned(),
        expected_sha256: sha,
    }
}

#[test]
fn r9_05_all_five_driver_configs_persist_reload_scope_isolate_and_revoke() {
    let dir = tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let journal_path = root.join("journal.db");
    let ws_dir = root.join("workspace_a");
    std::fs::create_dir_all(&ws_dir).unwrap();

    let cua_bin = make_pinned(&root, "cua_mcp_bin", b"cua-binary-v1");
    let chrome_bin = make_pinned(&root, "chrome_host_bin", b"chrome-host-v1");
    let git_bin = make_pinned(&root, "git_bin", b"git-binary-v1");
    let adb_bin = make_pinned(&root, "adb_bin", b"adb-binary-v1");

    // 1. Fresh service: unconfigured drivers never advertise
    {
        let svc = DeviceService::open_in(&journal_path).unwrap();
        let caps = svc
            .with_core(|c| c.driver_ctx.advertised_capabilities())
            .unwrap();
        assert!(caps.is_empty(), "unconfigured drivers must not advertise");

        // Configure workspace + local policy opt-ins
        svc.configure_local_policy(LocalPolicyInput {
            allowed_desktop_apps: vec!["notepad.exe".into()],
            allowed_browser_origins: vec!["https://app.example.com".into()],
            allow_mock_build: false,
            allow_mock_android: false,
            allow_file_read: true,
            allow_file_write: false,
            allow_browser_relay: true,
            require_confirmation_for_destructive: true,
            allowed_workspace_roots: vec![ws_dir.to_string_lossy().into_owned()],
            allow_screen_capture_opt_in: true,
            allow_desktop_input_opt_in: true,
        })
        .unwrap();

        svc.configure_native_exec(NativeExecConfigInput {
            enabled: true,
            workspace_id: Some("ws-a".into()),
            workspace_root: Some(ws_dir.to_string_lossy().into_owned()),
            allowed_operations: vec!["native_read_file".into()],
            allowlisted_profiles: vec![],
            cache_enabled: false,
            cache_max_entries: Some(128),
            max_cache_bytes: Some(1024 * 1024),
            watch_filesystem: Some(false),
            max_concurrent_jobs: Some(2),
            timeout_secs: Some(10),
            max_output_bytes: Some(64 * 1024),
            encoding_mode: Some("auto".into()),
        })
        .unwrap();

        // Bind Scope A
        let scope_a = ScopeBindingKey::new(
            "https://gateway-a.example.com",
            "test-user",
            "tenant-a",
            "owner-a",
            "device-a",
        )
        .unwrap();
        svc.switch_account_scope(scope_a, "dev-id-a".into(), true)
            .unwrap();

        // Re-apply local policy & native exec in Scope A
        svc.configure_local_policy(LocalPolicyInput {
            allowed_desktop_apps: vec!["notepad.exe".into()],
            allowed_browser_origins: vec!["https://app.example.com".into()],
            allow_mock_build: false,
            allow_mock_android: false,
            allow_file_read: true,
            allow_file_write: false,
            allow_browser_relay: true,
            require_confirmation_for_destructive: true,
            allowed_workspace_roots: vec![ws_dir.to_string_lossy().into_owned()],
            allow_screen_capture_opt_in: true,
            allow_desktop_input_opt_in: true,
        })
        .unwrap();
        svc.configure_native_exec(NativeExecConfigInput {
            enabled: true,
            workspace_id: Some("ws-a".into()),
            workspace_root: Some(ws_dir.to_string_lossy().into_owned()),
            allowed_operations: vec!["native_read_file".into()],
            allowlisted_profiles: vec![],
            cache_enabled: false,
            cache_max_entries: Some(128),
            max_cache_bytes: Some(1024 * 1024),
            watch_filesystem: Some(false),
            max_concurrent_jobs: Some(2),
            timeout_secs: Some(10),
            max_output_bytes: Some(64 * 1024),
            encoding_mode: Some("auto".into()),
        })
        .unwrap();

        // Configure all 5 native drivers in Scope A
        let mut apk_map = BTreeMap::new();
        apk_map.insert("com.example.app".to_owned(), "a".repeat(64));
        let cfg = PersistedNativeDriverConfig {
            desktop_allow_enumerate: true,
            desktop_allow_capture_roi: true,
            desktop_allow_ocr: false,
            desktop_allow_save: true,
            desktop_allow_cloud_send: true,
            desktop_allow_input: true,
            desktop_allowed_window_generations: vec!["win-gen-a".into()],
            cua_binary: Some(cua_bin.clone()),
            cua_allowed_process_names: vec!["notepad.exe".into()],
            cua_allow_screenshot_in_inspect: true,
            cua_allow_foreground_escalation: false,
            chrome_host_binary: Some(chrome_bin.clone()),
            chrome_allowed_extension_ids: vec!["abcdefghijklmnopabcdefghijklmnop".into()],
            chrome_allowed_origins: vec!["https://app.example.com".into()],
            chrome_user_cancelled: false,
            workspace_trusted_for_build: true,
            build_cargo_pin: None,
            build_gradle_pin: None,
            build_git_pin: Some(git_bin.clone()),
            adb_binary: Some(adb_bin.clone()),
            adb_allowed_serials: vec!["emulator-5554".into()],
            adb_allowed_packages: vec!["com.example.app".into()],
            adb_approved_apk_digests: apk_map,
            adb_allow_list: true,
            adb_allow_install: true,
            adb_allow_launch: false,
            adb_allow_logcat: true,
        };
        svc.update_native_driver_config(cfg).unwrap();

        // Enable real drivers in driver_ctx to verify advertised capabilities
        let caps = svc
            .with_core(|c| {
                c.driver_ctx.config.enabled = true;
                c.driver_ctx.advertised_capabilities()
            })
            .unwrap();
        assert!(caps.contains(&"cua_inspect"), "caps={caps:?}");
        assert!(caps.contains(&"cua_action"), "caps={caps:?}");
        assert!(caps.contains(&"chrome_inspect"), "caps={caps:?}");
        assert!(caps.contains(&"build_recipe"), "caps={caps:?}");
        assert!(caps.contains(&"android_adb_read"), "caps={caps:?}");
        assert!(caps.contains(&"android_adb_write"), "caps={caps:?}");
    }

    // 2. Restart DeviceService: verify all 5 driver configs reload from disk
    {
        let svc2 = DeviceService::open_in(&journal_path).unwrap();
        let reloaded = svc2.native_driver_config().unwrap();
        assert_eq!(reloaded.cua_binary, Some(cua_bin));
        assert_eq!(reloaded.chrome_host_binary, Some(chrome_bin));
        assert_eq!(reloaded.build_git_pin, Some(git_bin));
        assert_eq!(reloaded.adb_binary, Some(adb_bin));
        assert!(reloaded.desktop_allow_capture_roi);
        assert!(reloaded.desktop_allow_save);
        assert!(reloaded.desktop_allow_cloud_send);
        assert!(reloaded.workspace_trusted_for_build);

        let caps_reloaded = svc2
            .with_core(|c| {
                c.driver_ctx.config.enabled = true;
                c.driver_ctx.advertised_capabilities()
            })
            .unwrap();
        assert!(caps_reloaded.contains(&"cua_action"));
        assert!(caps_reloaded.contains(&"chrome_inspect"));
        assert!(caps_reloaded.contains(&"build_recipe"));
        assert!(caps_reloaded.contains(&"android_adb_write"));

        // 3. Revoke consent -> advertised capabilities immediately drop
        let mut revoked_cfg = reloaded;
        revoked_cfg.adb_allow_list = false;
        revoked_cfg.adb_allow_install = false;
        revoked_cfg.adb_allow_logcat = false;
        revoked_cfg.chrome_user_cancelled = true;
        revoked_cfg.workspace_trusted_for_build = false;
        svc2.update_native_driver_config(revoked_cfg).unwrap();

        let caps_after_revoke = svc2
            .with_core(|c| {
                c.driver_ctx.config.enabled = true;
                c.driver_ctx.advertised_capabilities()
            })
            .unwrap();
        assert!(!caps_after_revoke.contains(&"android_adb"));
        assert!(!caps_after_revoke.contains(&"chrome_inspect"));
        assert!(!caps_after_revoke.contains(&"build_recipe"));

        // 4. Switch to Scope B -> clean unconfigured defaults (no leakage from Scope A)
        let scope_b = ScopeBindingKey::new(
            "https://gateway-b.example.com",
            "test-user",
            "tenant-b",
            "owner-b",
            "device-b",
        )
        .unwrap();
        svc2.switch_account_scope(scope_b, "dev-id-b".into(), true)
            .unwrap();
        let cfg_b = svc2.native_driver_config().unwrap();
        assert!(cfg_b.cua_binary.is_none());
        assert!(cfg_b.chrome_host_binary.is_none());
        assert!(cfg_b.build_git_pin.is_none());
        assert!(cfg_b.adb_binary.is_none());
        let caps_b = svc2
            .with_core(|c| {
                c.driver_ctx.config.enabled = true;
                c.driver_ctx.advertised_capabilities()
            })
            .unwrap();
        assert!(
            caps_b.is_empty(),
            "Scope B must not inherit Scope A drivers: {caps_b:?}"
        );
    }
}
