use client_core::{BrowserObserveState, Capabilities, StudioState, unlock_all_enabled};

#[test]
fn unlock_all_controls_client_defaults_and_sanitization() {
    // Explicit unlock
    unsafe { std::env::set_var("AIAGENT_UNLOCK_ALL", "1") };
    assert!(unlock_all_enabled());
    let obs = BrowserObserveState::default();
    assert!(!obs.production_hard_off);
    assert!(!obs.explicit_user_toggle);
    let studio = StudioState::default();
    assert!(studio.wasm_enabled);
    assert_eq!(studio.max_memory_bytes, 33_554_432);
    assert_eq!(studio.max_fuel, 10_000_000);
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
    let mut caps_closed = Capabilities::none();
    caps_closed.wasm_guest_enabled = true;
    assert!(!Capabilities::sanitized_from_server(caps_closed).wasm_guest_enabled);

    // Restore clean env
    unsafe { std::env::remove_var("AIAGENT_UNLOCK_ALL") };
}
