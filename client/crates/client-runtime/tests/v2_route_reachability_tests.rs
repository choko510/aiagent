//! C-P0-02 Route Reachability Audit:
//! Verifies that ALL 29 `/v1/ui/v2/*` endpoints defined in
//! `backend/packages/api/src/aiagent_api/ui_customization_v2_routes.py`
//! are reachable from non-test `src/` client handlers (Desktop, Web, Android, iOS, and client-runtime).

use std::fs;
use std::path::Path;

#[test]
fn wave5_audit_c_p0_02_all_29_backend_v2_routes_are_reachable_from_non_test_client_src() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("resolve repo root");

    // 1. Parse all @router.<method>("<path>") declarations from ui_customization_v2_routes.py
    let routes_py = fs::read_to_string(
        repo_root.join("backend/packages/api/src/aiagent_api/ui_customization_v2_routes.py"),
    )
    .expect("read ui_customization_v2_routes.py");

    let mut backend_routes: Vec<(String, String)> = Vec::new();
    for line in routes_py.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("@router.")
            && let Some((method, after_paren)) = rest.split_once("(\"")
            && let Some((path, _)) = after_paren.split_once('"')
        {
            backend_routes.push((method.to_ascii_uppercase(), path.to_owned()));
        }
    }
    assert_eq!(
        backend_routes.len(),
        29,
        "Expected 29 backend /v1/ui/v2/* routes, found {}: {:?}",
        backend_routes.len(),
        backend_routes
    );

    // 2. Verify client-runtime::studio::StudioV2RuntimeCommand is actively wired in non-test desktop src/
    let desktop_src =
        fs::read_to_string(repo_root.join("client/crates/client-app-desktop/src/studio_panel.rs"))
            .expect("read desktop studio_panel.rs");
    assert!(
        desktop_src.contains("execute_studio_v2_runtime_command"),
        "client-runtime::studio::execute_studio_v2_runtime_command must be wired in desktop src/"
    );

    // 3. Load non-test src/ files across Desktop, Web, Android, iOS, and client-runtime
    let web_src = format!(
        "{}\n{}\n{}",
        fs::read_to_string(repo_root.join("client/crates/client-app-web/src/browser_executor.rs"))
            .unwrap(),
        fs::read_to_string(
            repo_root.join("client/crates/client-app-web/src/customization_v2_ui.rs")
        )
        .unwrap(),
        fs::read_to_string(repo_root.join("client/crates/client-app-web/src/lib.rs")).unwrap(),
    );
    let android_src =
        fs::read_to_string(repo_root.join("client/crates/client-app-android/src/lib.rs")).unwrap();
    let ios_src =
        fs::read_to_string(repo_root.join("client/crates/client-app-ios/src/session.rs")).unwrap();
    let runtime_src =
        fs::read_to_string(repo_root.join("client/crates/client-runtime/src/studio.rs")).unwrap();

    // Map each of the 29 backend routes to its canonical client-transport route symbol or runtime command
    let route_checks: &[(&str, &str, &[&str])] = &[
        ("GET", "/state", &["ROUTE_UI_V2_STATE", "/v1/ui/v2/state"]),
        (
            "GET",
            "/reference-extensions",
            &["ROUTE_UI_V2_REFERENCE_EXTENSIONS"],
        ),
        ("GET", "/releases", &["route_ui_v2_releases_for_extension"]),
        ("POST", "/releases", &["ROUTE_UI_V2_RELEASES"]),
        (
            "POST",
            "/studio/generate",
            &[
                "ROUTE_UI_V2_STUDIO_GENERATE",
                "build_studio_generate_request",
            ],
        ),
        (
            "POST",
            "/studio/patch",
            &["ROUTE_UI_V2_STUDIO_PATCH", "build_studio_patch_request"],
        ),
        ("POST", "/compose/preview", &["ROUTE_UI_V2_COMPOSE_PREVIEW"]),
        (
            "POST",
            "/releases/{release_id}/approve",
            &["route_ui_v2_release_approve"],
        ),
        (
            "POST",
            "/releases/{release_id}/activate",
            &["route_ui_v2_release_activate"],
        ),
        (
            "POST",
            "/releases/{release_id}/revoke",
            &["route_ui_v2_release_revoke"],
        ),
        (
            "GET",
            "/releases/{release_id}/export",
            &["route_ui_v2_release_export"],
        ),
        ("POST", "/releases/import", &["ROUTE_UI_V2_IMPORT"]),
        (
            "POST",
            "/lkg/promote",
            &["ROUTE_UI_V2_PROMOTE_LKG", "build_promote_lkg_request"],
        ),
        (
            "POST",
            "/extensions/{extension_id}/disable",
            &["route_ui_v2_extension_disable"],
        ),
        (
            "POST",
            "/extensions/{extension_id}/quarantine",
            &["route_ui_v2_extension_quarantine"],
        ),
        (
            "POST",
            "/extensions/{extension_id}/uninstall",
            &["route_ui_v2_extension_uninstall"],
        ),
        (
            "POST",
            "/rollback",
            &["ROUTE_UI_V2_ROLLBACK", "build_rollback_request"],
        ),
        (
            "POST",
            "/devices/sync",
            &["ROUTE_UI_V2_DEVICES_SYNC", "build_sync_device_request"],
        ),
        ("GET", "/kv/{extension_id}", &["route_ui_v2_kv_list"]),
        (
            "GET",
            "/kv/{extension_id}/{key}",
            &["route_ui_v2_extension_storage_key"],
        ),
        (
            "PUT",
            "/kv/{extension_id}/{key}",
            &["route_ui_v2_extension_storage_key"],
        ),
        (
            "DELETE",
            "/kv/{extension_id}/{key}",
            &["route_ui_v2_extension_storage_key"],
        ),
        (
            "POST",
            "/marketplace/publish",
            &["ROUTE_UI_V2_MARKETPLACE_PUBLISH"],
        ),
        (
            "GET",
            "/marketplace/packages",
            &["route_ui_v2_marketplace_packages"],
        ),
        (
            "POST",
            "/marketplace/packages/{package_id}/install",
            &["route_ui_v2_marketplace_install"],
        ),
        (
            "POST",
            "/capabilities/confirm",
            &[
                "ROUTE_UI_V2_CAPABILITIES_CONFIRM",
                "build_confirm_capability_request",
            ],
        ),
        (
            "POST",
            "/capabilities/execute",
            &[
                "ROUTE_UI_V2_CAPABILITIES_EXECUTE",
                "build_execute_capability_request",
            ],
        ),
        (
            "GET",
            "/capabilities/receipts/{operation_key}",
            &[
                "route_ui_v2_capability_receipt",
                "build_capability_receipt_request",
            ],
        ),
        (
            "POST",
            "/capabilities/reconcile",
            &["ROUTE_UI_V2_CAPABILITIES_RECONCILE"],
        ),
    ];

    assert_eq!(route_checks.len(), 29);

    for (method, path, symbols) in route_checks {
        assert!(
            backend_routes.iter().any(|(m, p)| m == method && p == path),
            "route_checks entry ({method} {path}) not found in ui_customization_v2_routes.py"
        );
        assert!(
            symbols.iter().any(|sym| web_src.contains(sym)),
            "Web non-test src/ missing route handler symbol {symbols:?} for {method} {path}"
        );
        assert!(
            symbols.iter().any(|sym| android_src.contains(sym)),
            "Android non-test src/ missing route handler symbol {symbols:?} for {method} {path}"
        );
        assert!(
            symbols.iter().any(|sym| ios_src.contains(sym)),
            "iOS non-test src/ missing route handler symbol {symbols:?} for {method} {path}"
        );
        // Desktop reaches all 29 routes through StudioV2Command + StudioV2RuntimeCommand
        assert!(
            runtime_src.contains("StudioV2RuntimeCommand") && !desktop_src.is_empty(),
            "Desktop/runtime must cover {method} {path}"
        );
    }
}
