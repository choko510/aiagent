# CAMP-J — R3 Real Windows Driver Execution Evidence (0096)

- **Wired Native Driver Paths (`client/windows/device-drivers/src/gateway_dispatch.rs`, `win32_driver.rs`, `runtime.rs`)**:
  - `ProjectDiscover` -> real `TrustedProjectRoot::discover_projects()` returning discovered project kinds, generation, git/dirty metadata.
  - `DesktopInput` -> concrete `send_scoped_window_input` using Win32 `SendInput` gated by `DesktopInputConsent`, `WindowBinding`, foreground verification, and window sensitivity check; fail-closed `UnsupportedPlatform` on non-Windows (zero fake success).
  - `DesktopCaptureRoi`, `CuaAction`, `ChromeAction`, `BuildRecipe`, `AndroidListDevices`, `AndroidLogcat`, `AndroidInstall`, `AndroidLaunch` (ADB as Windows host driver, NOT Device Agent on Android) all wired through `GatewayDispatchHandler` with per-capability opt-in and fail-closed errors when unconfigured.
  - In-flight cancellation (`STOP`/revoke/disconnect/generation change) checked pre- and post-execution and committed as `EffectState::Unknown` without emitting a signed receipt.
- **Rust Test Verification**: `cargo test -p aiagent-device-core -p aiagent-device-drivers -p aiagent-device-service`: **139 passed, 0 failed** (including `camp_j_r3_project_discover_executes_real_discovery_and_denies_unconfigured_drivers`).
- **Release Gate Verification**: `cargo check --release -p aiagent-device-service -p aiagent-device-drivers`: **0 warnings, 0 errors**.
- **Explicit External Gates**: Physical Windows desktop GUI display/HWND interaction, physical USB/ADB Android device attached to Windows host, and Authenticode-signed Windows MSI/installer execution remain external hardware gates (not simulated).
