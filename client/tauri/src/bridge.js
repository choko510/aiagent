(function () {
  if (window.__AIAGENT_TAURI_BRIDGE__) return;
  window.__AIAGENT_TAURI_BRIDGE__ = true;

  let currentServerUrl = "http://127.0.0.1:8080";
  let syncedServerUrl = currentServerUrl;
  let submittingAfterSync = false;

  fetch("/_tauri/server", { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .then((data) => {
      if (data && data.serverUrl) {
        currentServerUrl = data.serverUrl;
        syncedServerUrl = data.serverUrl;
        const input = document.getElementById("v8-tauri-server-url");
        if (input && !input.dataset.dirty) {
          input.value = currentServerUrl;
        }
      }
    })
    .catch(() => {});

  async function syncServerUrl(url) {
    const trimmed = String(url || "").trim();
    if (!trimmed || trimmed === syncedServerUrl) return true;
    const res = await fetch("/_tauri/server", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ serverUrl: trimmed }),
    });
    if (res.ok) {
      const data = await res.json();
      currentServerUrl = data.serverUrl || trimmed;
      syncedServerUrl = currentServerUrl;
      return true;
    }
    return false;
  }

  function injectServerUrlField() {
    const form = document.getElementById("v8-login-form");
    if (!form || document.getElementById("v8-tauri-server-url")) return;

    const label = document.createElement("label");
    label.className = "v8-login-label";
    label.htmlFor = "v8-tauri-server-url";
    label.textContent = "接続先サーバー URL";

    const input = document.createElement("input");
    input.id = "v8-tauri-server-url";
    input.type = "url";
    input.className = "v8-login-input";
    input.placeholder = "http://127.0.0.1:8080";
    input.value = currentServerUrl;
    input.required = true;

    input.addEventListener("input", () => {
      input.dataset.dirty = "1";
      currentServerUrl = input.value.trim();
    });
    input.addEventListener("change", () => {
      syncServerUrl(input.value).catch(() => {});
    });

    form.insertBefore(input, form.firstChild);
    form.insertBefore(label, form.firstChild);

    if (!form.dataset.tauriSubmitHooked) {
      form.dataset.tauriSubmitHooked = "1";
      form.addEventListener(
        "submit",
        (ev) => {
          if (submittingAfterSync) {
            submittingAfterSync = false;
            return;
          }
          const val = input.value.trim();
          if (val && val !== syncedServerUrl) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            syncServerUrl(val)
              .then((ok) => {
                if (ok) {
                  submittingAfterSync = true;
                  form.requestSubmit();
                }
              })
              .catch(() => {});
          }
        },
        true
      );
    }
  }

  const obs = new MutationObserver(() => injectServerUrlField());
  obs.observe(document.documentElement, { childList: true, subtree: true });
  if (document.readyState !== "loading") {
    injectServerUrlField();
  } else {
    document.addEventListener("DOMContentLoaded", injectServerUrlField);
  }
})();
