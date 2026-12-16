use client_core::{
    BrowserObserveState, Capabilities, ObserveFrameMeta, ObserveRejectReason, StudioState,
    unlock_all_enabled,
};

#[test]
fn unlock_all_controls_client_defaults_and_wired_guardrails() {
    // Explicit unlock
    unsafe { std::env::set_var("AIAGENT_UNLOCK_ALL", "1") };
    assert!(unlock_all_enabled());

    let mut obs = BrowserObserveState::default();
    assert!(!obs.production_hard_off);
    assert!(!obs.explicit_user_toggle);
    obs.bind_scope(
        "task-1".to_owned(),
        "sess-1".to_owned(),
        "sub-1".to_owned(),
        1,
    );

    let meta = ObserveFrameMeta {
        session_id: "sess-1".to_owned(),
        subscription_id: "sub-1".to_owned(),
        tab_id: "tab-1".to_owned(),
        session_generation: 1,
        page_generation: 1,
        frame_seq: 1,
        width: 100,
        height: 100,
        mime_type: "image/jpeg".to_owned(),
        captured_at: "2026-12-16T00:00:00Z".to_owned(),
        safe_origin: Some("https://example.com".to_owned()),
    };

    // Wired C-1 check: ingest_frame rejects until explicit_user_toggle is true
    assert_eq!(
        obs.ingest_frame("task-1", 1, meta.clone(), vec![1, 2, 3]),
        Err(ObserveRejectReason::ProductionHardOff)
    );
    obs.explicit_user_toggle = true;
    assert!(obs.ingest_frame("task-1", 1, meta, vec![1, 2, 3]).is_ok());

    // Wired C-1 check: StudioState WASM budget enforcement
    let studio = StudioState::default();
    assert!(studio.wasm_enabled);
    assert_eq!(studio.max_memory_bytes, 33_554_432);
    assert_eq!(studio.max_fuel, 10_000_000);
    assert!(studio.validate_wasm_budget(1_048_576, 500_000).is_ok());
    assert!(
        studio
            .validate_wasm_budget(64 * 1024 * 1024, 500_000)
            .is_err()
    );
    assert!(studio.validate_wasm_budget(1_048_576, 50_000_000).is_err());

    let mut caps = Capabilities::none();
    caps.wasm_guest_enabled = true;
    assert!(Capabilities::sanitized_from_server(caps).wasm_guest_enabled);

    // Explicit fail-closed
    unsafe { std::env::set_var("AIAGENT_UNLOCK_ALL", "0") };
    assert!(!unlock_all_enabled());
    let obs_closed = BrowserObserveState::default();
    assert!(obs_closed.production_hard_off);
    let studio_closed = StudioState::default();
    assert!(!studio_closed.wasm_enabled);
    assert!(studio_closed.validate_wasm_budget(1024, 100).is_err());
    let mut caps_closed = Capabilities::none();
    caps_closed.wasm_guest_enabled = true;
    assert!(!Capabilities::sanitized_from_server(caps_closed).wasm_guest_enabled);

    // Restore clean env
    unsafe { std::env::remove_var("AIAGENT_UNLOCK_ALL") };
}
