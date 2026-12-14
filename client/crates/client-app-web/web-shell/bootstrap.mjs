// Minimal bootstrap glue for client-app-web (strictly <= 120 lines, zero business logic).
// Loads ONLY the pre-built static trusted application WASM package (./pkg/client_app_web.js or versioned ./pkg/* via asset-manifest.json; CUI-T18 compliant).
// Zero React fallback: failures route to the static React-free Recovery panel (/recovery).

const MANIFEST_PATH = "./asset-manifest.json";
const HEX64_RE = /^[0-9a-f]{64}$/;
const JS_PKG_RE = /^\.\/pkg\/[A-Za-z0-9_.-]+\.js$/;
const WASM_PKG_RE = /^\.\/pkg\/[A-Za-z0-9_.-]+\.wasm$/;
const RECOVERY_PATH = "/recovery";

function detectMissingCapabilities() {
  const missing = [];
  if (typeof WebAssembly !== "object") missing.push("WebAssembly");
  if (typeof ReadableStream !== "function") missing.push("ReadableStream");
  if (typeof fetch !== "function") missing.push("Fetch API");
  return missing;
}

function wireRecoveryResetButton() {
  const btn = document.getElementById("btn-recovery-reset");
  if (!btn || btn.dataset.wired === "1") return;
  btn.dataset.wired = "1";
  btn.addEventListener("click", () => {
    try {
      const toRemove = [];
      for (let i = 0; i < window.localStorage.length; i += 1) {
        const key = window.localStorage.key(i);
        if (key && key.startsWith("aiagent.v8.")) toRemove.push(key);
      }
      for (const key of toRemove) window.localStorage.removeItem(key);
    } catch (_err) {
      // Ignore storage errors in restricted contexts.
    }
    window.location.assign("/?safe_mode=1");
  });
}

function showRecoveryPanel(reasonText) {
  const root = document.getElementById("rust-v8-root");
  if (root) root.hidden = true;
  const panel = document.getElementById("rust-v8-recovery");
  const reason = document.getElementById("rust-v8-recovery-reason");
  if (reason) reason.textContent = reasonText;
  if (panel) panel.hidden = false;
  wireRecoveryResetButton();
}

async function resolveVersionedAssets() {
  const res = await fetch(MANIFEST_PATH, { cache: "no-store" });
  if (res.status === 404) throw new Error("ASSET_MANIFEST_MISSING");
  if (!res.ok) throw new Error(`ASSET_MANIFEST_HTTP_${res.status}`);
  const m = await res.json();
  if (!m || m.schemaVersion !== "rust-web-assets/1") throw new Error("ASSET_MANIFEST_INVALID");
  const jsPath = String(m.jsPath || "");
  const wasmPath = String(m.wasmPath || "");
  const jsSha = String(m.jsSha256 || "");
  const wasmSha = String(m.wasmSha256 || "");
  const rev = String(m.buildRevision || "");
  if (!JS_PKG_RE.test(jsPath) || !WASM_PKG_RE.test(wasmPath) || jsPath.includes("..") || wasmPath.includes("..")) {
    throw new Error("ASSET_MANIFEST_UNTRUSTED_PATH");
  }
  if (!HEX64_RE.test(jsSha) || !HEX64_RE.test(wasmSha) || rev !== `${wasmSha.slice(0, 12)}-${jsSha.slice(0, 12)}`) {
    throw new Error("ASSET_MANIFEST_REVISION_MISMATCH");
  }
  return { jsPath, wasmPath, buildRevision: rev };
}

async function boot() {
  const missing = detectMissingCapabilities();
  if (missing.length > 0) {
    showRecoveryPanel(
      `必須機能 (${missing.join(", ")}) が未対応です。静的リカバリページ (${RECOVERY_PATH}) または対応ブラウザをご利用ください。`,
    );
    return;
  }

  try {
    const assets = await resolveVersionedAssets();
    const mod = await import(assets.jsPath);
    let wasmExports = null;
    if (typeof mod.default === "function") {
      wasmExports = assets.wasmPath
        ? await mod.default(new URL(assets.wasmPath, window.location.href))
        : await mod.default();
    }
    window.__RUST_V8_DIAG__ = Object.freeze({
      buildRevision: assets.buildRevision,
      wasmMemoryBytes: () =>
        wasmExports && wasmExports.memory && wasmExports.memory.buffer
          ? wasmExports.memory.buffer.byteLength
          : 0,
      statusJson: () => (typeof mod.web_app_status_json === "function" ? mod.web_app_status_json() : "{}"),
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    showRecoveryPanel(
      `Rust/WASM アプリの起動に失敗しました (${msg})。Safe-Start または ${RECOVERY_PATH} をご利用ください。`,
    );
  }
}

boot();
