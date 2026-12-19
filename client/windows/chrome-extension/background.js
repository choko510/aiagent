/* AI Agent Scoped Browser Bridge — MV3 Service Worker (Chrome / Edge / Brave) */
"use strict";

const NATIVE_HOST_NAME = "dev.choko510.aiagent.chrome_bridge";
const MAX_RESPONSE_BYTES = 60 * 1024;
const HEARTBEAT_ALARM = "aiagent-bridge-heartbeat";

const FORBIDDEN_REQUEST_MARKERS = [
  "document.cookie",
  "chrome.cookies",
  "storagestate",
  "localstorage",
  "sessionstorage",
  "password",
  "savedpassword",
  "runtime.evaluate",
  "page.addscripttoevaluate",
  "debugger.",
  "network.getcookies",
  "executescript",
  "javascript:",
  "eval(",
  "function(",
  "raw_cdp",
  "cdp_proxy"
];

// Response values may legitimately contain benign page prose like "Forgot password?"
// or "function(x)" in docs, so check dangerous API / leak markers on values and
// strict secret/storage names on object keys.
const FORBIDDEN_RESPONSE_VALUE_MARKERS = [
  "document.cookie",
  "chrome.cookies",
  "storagestate",
  "localstorage",
  "sessionstorage",
  "savedpassword",
  "runtime.evaluate",
  "page.addscripttoevaluate",
  "debugger.",
  "network.getcookies",
  "executescript",
  "raw_cdp",
  "cdp_proxy"
];

const FORBIDDEN_RESPONSE_KEYS = new Set([
  "password",
  "savedpassword",
  "cookie",
  "cookies",
  "localstorage",
  "sessionstorage",
  "storagestate"
]);

let nativePort = null;
let hostConnected = false;
let hostInstanceId = null;
let lastHostError = null;
let reconnectTimer = null;
let reconnectBackoffMs = 1000;
let helloPromise = null;

// Promise-chain mutex serializing all chrome.storage.session grantedTabs mutations
let grantedTabsLock = Promise.resolve();
function withGrantedTabsLock(fn) {
  const next = grantedTabsLock.then(fn, fn);
  grantedTabsLock = next.catch(() => {});
  return next;
}

function randomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function newGenerationId() {
  return `doc-gen-${Date.now()}-${randomHex(4)}`;
}

async function detectBrowserKind() {
  try {
    if (navigator.brave && (await navigator.brave.isBrave())) {
      return "brave";
    }
  } catch (_) {
    // ignore
  }
  const brands = navigator.userAgentData?.brands || [];
  for (const b of brands) {
    const name = String(b.brand || "").toLowerCase();
    if (name.includes("edge")) return "edge";
    if (name.includes("brave")) return "brave";
  }
  const ua = String(navigator.userAgent || "").toLowerCase();
  if (ua.includes("edg/")) return "edge";
  if (ua.includes("brave")) return "brave";
  if (ua.includes("chrome/")) return "chrome";
  return "chromium";
}

function parseHttpOrigin(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (!u.hostname || u.username || u.password) return null;
    return u.origin;
  } catch (_) {
    return null;
  }
}

function containsForbiddenRequestMarker(val) {
  if (typeof val === "string") {
    const lower = val.toLowerCase();
    return FORBIDDEN_REQUEST_MARKERS.some((m) => lower.includes(m));
  }
  if (Array.isArray(val)) {
    return val.some((item) => containsForbiddenRequestMarker(item));
  }
  if (val && typeof val === "object") {
    for (const [k, v] of Object.entries(val)) {
      if (containsForbiddenRequestMarker(k) || containsForbiddenRequestMarker(v)) {
        return true;
      }
    }
  }
  return false;
}

function containsForbiddenResponseMarker(val) {
  if (typeof val === "string") {
    const lower = val.toLowerCase();
    return FORBIDDEN_RESPONSE_VALUE_MARKERS.some((m) => lower.includes(m));
  }
  if (Array.isArray(val)) {
    return val.some((item) => containsForbiddenResponseMarker(item));
  }
  if (val && typeof val === "object") {
    for (const [k, v] of Object.entries(val)) {
      const kLower = String(k).toLowerCase();
      if (
        FORBIDDEN_RESPONSE_KEYS.has(kLower) ||
        FORBIDDEN_RESPONSE_VALUE_MARKERS.some((m) => kLower.includes(m)) ||
        containsForbiddenResponseMarker(v)
      ) {
        return true;
      }
    }
  }
  return false;
}

async function getOrCreateProfileMeta() {
  const stored = await chrome.storage.local.get(["profileId", "profileLabel"]);
  let profileId = stored.profileId;
  if (!profileId || typeof profileId !== "string") {
    const browser = await detectBrowserKind();
    profileId = `${browser}-${randomHex(8)}`;
    await chrome.storage.local.set({ profileId });
  }
  const profileLabel = typeof stored.profileLabel === "string" ? stored.profileLabel : "";
  return { profileId, profileLabel };
}

async function getGrantedTabsMap() {
  const data = await chrome.storage.session.get(["grantedTabs"]);
  const raw = data.grantedTabs;
  if (raw && typeof raw === "object") {
    return raw;
  }
  return {};
}

async function saveGrantedTabsMap(map) {
  await chrome.storage.session.set({ grantedTabs: map });
}

function grantedTabsArray(map) {
  return Object.values(map).map((t) => ({
    tabId: String(t.tabId),
    origin: t.origin,
    documentGeneration: t.documentGeneration,
    title: String(t.title || "").slice(0, 120),
    url: String(t.url || "").slice(0, 512)
  }));
}

function postNativeSafe(payload) {
  if (!nativePort) return false;
  try {
    const encoded = new TextEncoder().encode(JSON.stringify(payload));
    if (encoded.byteLength > MAX_RESPONSE_BYTES) {
      nativePort.postMessage({
        kind: "op_response",
        requestId: payload.requestId || "",
        ok: false,
        errorCode: "CHROME_RESPONSE_TOO_LARGE",
        error: "Response exceeded 60 KiB native messaging safety budget"
      });
      return true;
    }
    nativePort.postMessage(payload);
    return true;
  } catch (err) {
    lastHostError = String(err?.message || err);
    return false;
  }
}

async function sendHello() {
  const browser = await detectBrowserKind();
  const { profileId, profileLabel } = await getOrCreateProfileMeta();
  const granted = await getGrantedTabsMap();
  postNativeSafe({
    kind: "extension_hello",
    extensionId: chrome.runtime.id,
    browser,
    profileId,
    profileLabel,
    allowedTabs: grantedTabsArray(granted)
  });
}

async function syncTabsToHost() {
  if (helloPromise) {
    try {
      await helloPromise;
    } catch (_) {
      // ignore
    }
  }
  const granted = await getGrantedTabsMap();
  postNativeSafe({
    kind: "tabs_sync",
    allowedTabs: grantedTabsArray(granted)
  });
}

function scheduleReconnect() {
  if (reconnectTimer !== null) return;
  const delay = reconnectBackoffMs;
  reconnectBackoffMs = Math.min(reconnectBackoffMs * 2, 30000);
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connectNativeHost();
  }, delay);
}

function connectNativeHost() {
  if (nativePort) return;
  if (reconnectTimer !== null) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  try {
    const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    nativePort = port;
    lastHostError = null;

    port.onMessage.addListener((msg) => {
      handleNativeMessage(msg).catch((err) => {
        lastHostError = String(err?.message || err);
      });
    });

    port.onDisconnect.addListener(() => {
      const err = chrome.runtime.lastError;
      lastHostError = err ? err.message : "Native host disconnected";
      nativePort = null;
      hostConnected = false;
      hostInstanceId = null;
      helloPromise = null;
      scheduleReconnect();
    });

    helloPromise = sendHello().catch((err) => {
      lastHostError = String(err?.message || err);
    });
  } catch (err) {
    lastHostError = String(err?.message || err);
    nativePort = null;
    hostConnected = false;
    helloPromise = null;
    scheduleReconnect();
  }
}

async function ensureContentScript(tabId) {
  await chrome.scripting.executeScript({
    target: { tabId },
    files: ["content.js"]
  });
}

async function handleOpRequest(msg) {
  const requestId = String(msg.requestId || "");
  const reply = (body) =>
    postNativeSafe({
      kind: "op_response",
      requestId,
      ...body
    });

  if (containsForbiddenRequestMarker(msg)) {
    reply({
      ok: false,
      errorCode: "CHROME_FORBIDDEN_CAPABILITY",
      error: "Request contained forbidden marker"
    });
    return;
  }

  const { profileId } = await getOrCreateProfileMeta();
  if (msg.extensionId !== chrome.runtime.id || msg.profileId !== profileId) {
    reply({
      ok: false,
      errorCode: "CHROME_SESSION_SCOPE_MISMATCH",
      error: "Extension ID or Profile ID mismatch"
    });
    return;
  }

  const tabIdStr = String(msg.tabId || "");
  const grant = await withGrantedTabsLock(async () => {
    const granted = await getGrantedTabsMap();
    return granted[tabIdStr] || null;
  });

  if (!grant) {
    reply({
      ok: false,
      errorCode: "CHROME_TAB_NOT_GRANTED",
      error: "Tab is not currently permitted by the user"
    });
    return;
  }
  if (grant.origin !== msg.origin || grant.documentGeneration !== msg.documentGeneration) {
    reply({
      ok: false,
      errorCode: "CHROME_TAB_GENERATION_OR_ORIGIN_MISMATCH",
      error: "Tab origin or documentGeneration no longer matches permitted binding"
    });
    return;
  }

  const numericTabId = Number(tabIdStr);
  if (!Number.isInteger(numericTabId) || numericTabId <= 0) {
    reply({ ok: false, errorCode: "INVALID_TAB_ID", error: "Invalid numeric tabId" });
    return;
  }

  let tab;
  try {
    tab = await chrome.tabs.get(numericTabId);
  } catch (_) {
    await withGrantedTabsLock(async () => {
      const granted = await getGrantedTabsMap();
      if (granted[tabIdStr]) {
        delete granted[tabIdStr];
        await saveGrantedTabsMap(granted);
      }
    });
    await syncTabsToHost();
    reply({ ok: false, errorCode: "CHROME_TAB_CLOSED", error: "Target tab no longer exists" });
    return;
  }

  const liveOrigin = parseHttpOrigin(tab.url || "");
  if (!liveOrigin || liveOrigin !== grant.origin) {
    await withGrantedTabsLock(async () => {
      const granted = await getGrantedTabsMap();
      if (granted[tabIdStr]) {
        delete granted[tabIdStr];
        await saveGrantedTabsMap(granted);
      }
    });
    await syncTabsToHost();
    reply({
      ok: false,
      errorCode: "CHROME_TAB_ORIGIN_CHANGED",
      error: "Tab navigated outside permitted origin; grant revoked"
    });
    return;
  }

  // Handle tab-level navigate strictly within permitted origin
  if (msg.op === "navigate") {
    const targetUrl = String(msg.url || "");
    const targetOrigin = parseHttpOrigin(targetUrl);
    if (!targetOrigin || targetOrigin !== grant.origin) {
      reply({
        ok: false,
        errorCode: "CHROME_NAVIGATE_ORIGIN_DENIED",
        error: "Navigation is restricted to the permitted tab origin"
      });
      return;
    }

    const nextGen = newGenerationId();
    const prevGen = grant.documentGeneration;
    const prevUrl = grant.url;

    // Record pendingNavigateUrl + nextGen atomically BEFORE chrome.tabs.update so
    // chrome.tabs.onUpdated recognizes our own navigation and avoids double-rotating.
    const prepared = await withGrantedTabsLock(async () => {
      const granted = await getGrantedTabsMap();
      const cur = granted[tabIdStr];
      if (!cur || cur.documentGeneration !== prevGen) {
        return false;
      }
      granted[tabIdStr] = {
        ...cur,
        url: targetUrl,
        documentGeneration: nextGen,
        pendingNavigateUrl: targetUrl
      };
      await saveGrantedTabsMap(granted);
      return true;
    });
    if (!prepared) {
      reply({
        ok: false,
        errorCode: "CHROME_TAB_GENERATION_OR_ORIGIN_MISMATCH",
        error: "Tab grant changed concurrently before navigation"
      });
      return;
    }

    try {
      await chrome.tabs.update(numericTabId, { url: targetUrl });
      await syncTabsToHost();
      reply({
        ok: true,
        op: "navigate",
        url: targetUrl,
        origin: targetOrigin,
        documentGeneration: nextGen
      });
    } catch (err) {
      await withGrantedTabsLock(async () => {
        const granted = await getGrantedTabsMap();
        const cur = granted[tabIdStr];
        if (cur && cur.documentGeneration === nextGen) {
          granted[tabIdStr] = {
            ...cur,
            url: prevUrl,
            documentGeneration: prevGen,
            pendingNavigateUrl: null
          };
          await saveGrantedTabsMap(granted);
        }
      });
      await syncTabsToHost();
      reply({
        ok: false,
        errorCode: "CHROME_NAVIGATE_FAILED",
        error: String(err?.message || err)
      });
    }
    return;
  }

  try {
    await ensureContentScript(numericTabId);
    const result = await chrome.tabs.sendMessage(numericTabId, {
      __aiagentOp: true,
      op: msg.op,
      selector: msg.selector ?? null,
      text: msg.text ?? null,
      clearFirst: Boolean(msg.clearFirst),
      maxElements: msg.maxElements ?? 80,
      includeText: msg.includeText !== false,
      limit: msg.limit ?? 25,
      timeoutMs: msg.timeoutMs ?? 3000,
      visible: msg.visible !== false,
      value: msg.value ?? null,
      label: msg.label ?? null,
      deltaX: Number(msg.deltaX || 0),
      deltaY: Number(msg.deltaY || 0),
      key: msg.key ?? null
    });

    if (containsForbiddenResponseMarker(result)) {
      reply({
        ok: false,
        errorCode: "CHROME_RESPONSE_SCRUBBED",
        error: "Content script result blocked by safety filter"
      });
      return;
    }

    reply({
      ok: Boolean(result?.ok),
      op: msg.op,
      data: result?.data ?? null,
      errorCode: result?.errorCode ?? undefined,
      error: result?.error ?? undefined
    });
  } catch (err) {
    reply({
      ok: false,
      errorCode: "CHROME_CONTENT_EXEC_FAILED",
      error: String(err?.message || err)
    });
  }
}

async function handleNativeMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  if (msg.kind === "host_hello" && msg.ok) {
    hostConnected = true;
    hostInstanceId = msg.instanceId || null;
    reconnectBackoffMs = 1000;
    return;
  }
  if (msg.kind === "op_request") {
    await handleOpRequest(msg);
  }
}

// Track tab navigation & closure to enforce strict origin & generation fencing
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (!changeInfo.url && changeInfo.status !== "complete") return;
  const key = String(tabId);
  withGrantedTabsLock(async () => {
    const granted = await getGrantedTabsMap();
    const existing = granted[key];
    if (!existing) return false;

    const effectiveUrl = changeInfo.url || tab.url || existing.url || "";
    const liveOrigin = parseHttpOrigin(effectiveUrl);
    if (!liveOrigin || liveOrigin !== existing.origin) {
      delete granted[key];
    } else {
      let nextGen = existing.documentGeneration;
      let pendingNav = existing.pendingNavigateUrl || null;
      if (changeInfo.url) {
        if (pendingNav && changeInfo.url === pendingNav) {
          // Matches our own navigate op; clear pending marker without double-rotating
          pendingNav = null;
        } else {
          nextGen = newGenerationId();
          pendingNav = null;
        }
      } else if (changeInfo.status === "complete" && pendingNav) {
        pendingNav = null;
      }
      granted[key] = {
        ...existing,
        title: tab.title || existing.title,
        url: effectiveUrl,
        documentGeneration: nextGen,
        pendingNavigateUrl: pendingNav
      };
    }
    await saveGrantedTabsMap(granted);
    return true;
  })
    .then((changed) => {
      if (changed) return syncTabsToHost();
    })
    .catch((err) => {
      lastHostError = String(err?.message || err);
    });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  const key = String(tabId);
  withGrantedTabsLock(async () => {
    const granted = await getGrantedTabsMap();
    if (!granted[key]) return false;
    delete granted[key];
    await saveGrantedTabsMap(granted);
    return true;
  })
    .then((changed) => {
      if (changed) return syncTabsToHost();
    })
    .catch((err) => {
      lastHostError = String(err?.message || err);
    });
});

// Popup UI message handler
chrome.runtime.onMessage.addListener((req, _sender, sendResponse) => {
  (async () => {
    const browser = await detectBrowserKind();
    const { profileId, profileLabel } = await getOrCreateProfileMeta();

    if (req?.type === "get_status") {
      if (!nativePort) connectNativeHost();
      const granted = await getGrantedTabsMap();
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const activeOrigin = activeTab?.url ? parseHttpOrigin(activeTab.url) : null;
      sendResponse({
        ok: true,
        browser,
        extensionId: chrome.runtime.id,
        profileId,
        profileLabel,
        hostConnected,
        hostInstanceId,
        lastHostError,
        grantedTabs: grantedTabsArray(granted),
        activeTab: activeTab
          ? {
              tabId: String(activeTab.id),
              title: activeTab.title || "",
              url: activeTab.url || "",
              origin: activeOrigin,
              isGranted: Boolean(granted[String(activeTab.id)])
            }
          : null
      });
      return;
    }

    if (req?.type === "grant_active_tab") {
      const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
      const origin = activeTab?.url ? parseHttpOrigin(activeTab.url) : null;
      if (!activeTab?.id || !origin) {
        sendResponse({ ok: false, error: "HTTP/HTTPS のタブでのみ許可できます。" });
        return;
      }
      const key = String(activeTab.id);
      const binding = await withGrantedTabsLock(async () => {
        const granted = await getGrantedTabsMap();
        granted[key] = {
          tabId: key,
          origin,
          documentGeneration: newGenerationId(),
          title: activeTab.title || "",
          url: activeTab.url || "",
          pendingNavigateUrl: null
        };
        await saveGrantedTabsMap(granted);
        return granted[key];
      });
      if (!nativePort) connectNativeHost();
      await syncTabsToHost();
      sendResponse({ ok: true, binding });
      return;
    }

    if (req?.type === "revoke_tab") {
      const key = String(req.tabId || "");
      await withGrantedTabsLock(async () => {
        const granted = await getGrantedTabsMap();
        delete granted[key];
        await saveGrantedTabsMap(granted);
      });
      await syncTabsToHost();
      sendResponse({ ok: true });
      return;
    }

    if (req?.type === "emergency_cancel_all") {
      await withGrantedTabsLock(async () => {
        await saveGrantedTabsMap({});
      });
      postNativeSafe({ kind: "user_cancel" });
      sendResponse({ ok: true });
      return;
    }

    if (req?.type === "set_profile_label") {
      const clean = String(req.label || "").trim().slice(0, 64);
      await chrome.storage.local.set({ profileLabel: clean });
      if (!nativePort) {
        connectNativeHost();
      } else {
        if (helloPromise) {
          try {
            await helloPromise;
          } catch (_) {
            // ignore
          }
        }
        postNativeSafe({ kind: "profile_label_update", profileLabel: clean });
      }
      sendResponse({ ok: true, profileLabel: clean });
      return;
    }

    if (req?.type === "reconnect_host") {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (nativePort) {
        try {
          nativePort.disconnect();
        } catch (_) {
          // ignore
        }
        nativePort = null;
      }
      hostConnected = false;
      helloPromise = null;
      reconnectBackoffMs = 1000;
      connectNativeHost();
      sendResponse({ ok: true });
      return;
    }

    sendResponse({ ok: false, error: "Unknown popup request" });
  })().catch((err) => {
    sendResponse({ ok: false, error: String(err?.message || err) });
  });
  return true;
});

chrome.alarms.get(HEARTBEAT_ALARM, (existing) => {
  if (!existing) {
    chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 1 });
  }
});
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== HEARTBEAT_ALARM) return;
  if (!nativePort) {
    connectNativeHost();
  } else {
    postNativeSafe({ kind: "heartbeat" });
  }
});

chrome.runtime.onStartup.addListener(() => connectNativeHost());
chrome.runtime.onInstalled.addListener(() => connectNativeHost());
connectNativeHost();
