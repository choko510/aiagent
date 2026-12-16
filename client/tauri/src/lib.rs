mod proxy;

use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

#[cfg(target_os = "windows")]
const WINDOWS_BROWSER_ARGS: &[&str] = &[
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-sync",
    "--disable-translate",
    "--disable-features=MediaRouter,OptimizationHints",
    "--renderer-process-limit=1",
];

#[cfg(target_os = "windows")]
fn set_windows_memory_target_low(window: &tauri::WebviewWindow, low: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
        ICoreWebView2_19,
    };
    use windows_core::Interface;

    let _ = window.with_webview(move |wv| unsafe {
        if let Ok(core) = wv.controller().CoreWebView2()
            && let Ok(wv19) = core.cast::<ICoreWebView2_19>()
        {
            let level = if low {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
            } else {
                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
            };
            let _ = wv19.SetMemoryUsageTargetLevel(level);
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let config_dir = app.path().app_config_dir().ok();
            let port = tauri::async_runtime::block_on(proxy::start_local_proxy(config_dir))
                .map_err(std::io::Error::other)?;

            let start_url: url::Url = format!("http://127.0.0.1:{port}/")
                .parse()
                .expect("valid localhost url");

            #[allow(unused_mut)]
            let mut builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::External(start_url));

            #[cfg(desktop)]
            {
                builder = builder
                    .title("aiagent-md — Spaces V8")
                    .inner_size(1360.0, 860.0)
                    .min_inner_size(720.0, 520.0);
            }

            #[cfg(target_os = "windows")]
            {
                builder = builder.additional_browser_args(&WINDOWS_BROWSER_ARGS.join(" "));
            }

            #[cfg_attr(not(target_os = "windows"), allow(unused_variables))]
            let main_window = builder.build()?;

            #[cfg(target_os = "windows")]
            {
                let win_for_events = main_window.clone();
                use std::sync::atomic::{AtomicBool, Ordering};
                let was_minimized = AtomicBool::new(false);
                main_window.on_window_event(move |event| {
                    if matches!(
                        event,
                        tauri::WindowEvent::Resized(_) | tauri::WindowEvent::Focused(_)
                    ) && let Ok(minimized) = win_for_events.is_minimized()
                    {
                        let prev = was_minimized.swap(minimized, Ordering::Relaxed);
                        if prev != minimized {
                            set_windows_memory_target_low(&win_for_events, minimized);
                        }
                    }
                });
            }

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running aiagent-md Tauri application");
}
