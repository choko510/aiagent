(function () {
  if (window.__AIAGENT_TAURI_BRIDGE__) return;
  window.__AIAGENT_TAURI_BRIDGE__ = true;

  const BRIDGE_TOKEN = window.__AIAGENT_TAURI_BRIDGE_TOKEN__ || "";
  try {
    delete window.__AIAGENT_TAURI_BRIDGE_TOKEN__;
  } catch (_) {}
  let currentServerUrl = "http://127.0.0.1:8080";
  let syncedServerUrl = currentServerUrl;
  let submittingAfterSync = false;

  function bridgeHeaders(extra) {
    const h = Object.assign({}, extra || {});
    if (BRIDGE_TOKEN) {
      h["X-Tauri-Bridge-Token"] = BRIDGE_TOKEN;
    }
    return h;
  }

  function clearClientSessionState() {
    try {
      window.localStorage.clear();
    } catch (_) {}
    try {
      window.sessionStorage.clear();
    } catch (_) {}
    try {
      const cookies = document.cookie ? document.cookie.split(";") : [];
      for (const c of cookies) {
        const eq = c.indexOf("=");
        const name = (eq > -1 ? c.slice(0, eq) : c).trim();
        if (name) {
          document.cookie = `${name}=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/`;
        }
      }
    } catch (_) {}
  }

  fetch("/_tauri/server", { cache: "no-store", headers: bridgeHeaders() })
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

  async function syncServerUrl(url, inputEl) {
    const trimmed = String(url || "").trim();
    if (!trimmed || trimmed === syncedServerUrl) return true;
    const res = await fetch("/_tauri/server", {
      method: "POST",
      headers: bridgeHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ serverUrl: trimmed }),
    });
    if (res.ok) {
      const data = await res.json();
      const nextUrl = data.serverUrl || trimmed;
      if (nextUrl !== syncedServerUrl) {
        clearClientSessionState();
      }
      currentServerUrl = nextUrl;
      syncedServerUrl = nextUrl;
      if (inputEl) {
        inputEl.setCustomValidity("");
      }
      return true;
    }
    let errMsg = "接続先サーバー URL が無効です";
    try {
      const errData = await res.json();
      if (errData && errData.error) {
        errMsg = String(errData.error);
      }
    } catch (_) {}
    if (inputEl) {
      inputEl.setCustomValidity(errMsg);
      inputEl.reportValidity();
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
    input.placeholder = "https://your-server.example.com";
    input.value = currentServerUrl;
    input.required = true;

    input.addEventListener("input", () => {
      input.dataset.dirty = "1";
      input.setCustomValidity("");
      currentServerUrl = input.value.trim();
    });
    input.addEventListener("change", () => {
      syncServerUrl(input.value, input).catch(() => {});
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
            syncServerUrl(val, input)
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

  let scheduled = false;
  function scheduleInject() {
    if (scheduled) return;
    scheduled = true;
    window.requestAnimationFrame(() => {
      scheduled = false;
      injectServerUrlField();
    });
  }

  function startObserver() {
    injectServerUrlField();
    const root = document.getElementById("rust-v8-root") || document.body;
    if (!root) return;
    const obs = new MutationObserver(scheduleInject);
    obs.observe(root, { childList: true, subtree: true });
  }

  window.__AIAGENT_TAURI_CODEX__ = Object.freeze({
    async getCapabilities() {
      const res = await fetch("/_tauri/capabilities", {
        cache: "no-store",
        headers: bridgeHeaders(),
      });
      return res.ok ? res.json() : { platform: "other", codexImportSupported: false };
    },
    async inspectCodex() {
      const res = await fetch("/_tauri/codex/inspect", {
        cache: "no-store",
        headers: bridgeHeaders(),
      });
      return res.json();
    },
    async transferCodex(params) {
      const opts = typeof params === "string" ? { ticketId: params } : (params || {});
      const body = {
        ticketId: String(opts.ticketId || ""),
        deviceId: String(opts.deviceId || ""),
        serverId: String(opts.serverId || ""),
      };
      if (opts.targetGeneration !== undefined && opts.targetGeneration !== null) {
        body.targetGeneration = Number(opts.targetGeneration);
      }
      const extraHeaders = { "Content-Type": "application/json" };
      if (opts.csrfToken && String(opts.csrfToken).trim()) {
        extraHeaders["X-CSRF-Token"] = String(opts.csrfToken).trim();
      }
      const res = await fetch("/_tauri/codex/transfer", {
        method: "POST",
        headers: bridgeHeaders(extraHeaders),
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      return Object.assign({ ok: res.ok, httpStatus: res.status }, data);
    },
  });

  if (document.readyState !== "loading") {
    startObserver();
  } else {
    document.addEventListener("DOMContentLoaded", startObserver);
  }
})();
