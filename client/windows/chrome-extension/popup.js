"use strict";

let latestStatus = null;

function setFeedback(text) {
  const el = document.getElementById("feedbackMsg");
  if (el) el.textContent = text || "";
}

function sendBg(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp) => {
      resolve(resp || { ok: false, error: chrome.runtime.lastError?.message || "No response" });
    });
  });
}

function renderStatus(status) {
  latestStatus = status;
  const pill = document.getElementById("statusPill");
  const browserMeta = document.getElementById("browserMeta");
  const activeOrigin = document.getElementById("activeOrigin");
  const activeTitle = document.getElementById("activeTitle");
  const toggleBtn = document.getElementById("toggleTabBtn");
  const grantedCount = document.getElementById("grantedCount");
  const grantedList = document.getElementById("grantedList");
  const labelInput = document.getElementById("profileLabelInput");
  const extIdCode = document.getElementById("extIdCode");
  const profileIdCode = document.getElementById("profileIdCode");
  const browserLabel = String(status.browser || "unknown").toUpperCase();

  if (status.hostConnected) {
    pill.textContent = "接続済み";
    pill.className = "pill pill-ok";
    browserMeta.textContent = `${browserLabel} / ホスト稼働中`;
  } else {
    pill.textContent = "未接続";
    pill.className = "pill pill-off";
    browserMeta.textContent = `${browserLabel} / ${status.lastHostError || "ホスト未検出"}`;
  }

  extIdCode.textContent = status.extensionId || "-";
  profileIdCode.textContent = status.profileId || "-";
  if (document.activeElement !== labelInput) {
    labelInput.value = status.profileLabel || "";
  }

  const active = status.activeTab;
  if (active && active.origin) {
    activeOrigin.textContent = active.origin;
    activeTitle.textContent = active.title || active.url;
    toggleBtn.disabled = false;
    if (active.isGranted) {
      toggleBtn.textContent = "このタブの許可を取り消す";
      toggleBtn.className = "btn btn-danger";
    } else {
      toggleBtn.textContent = "このタブを AI に許可";
      toggleBtn.className = "btn btn-primary";
    }
  } else {
    activeOrigin.textContent = "対象外ページ";
    activeTitle.textContent = "HTTP/HTTPS のページで許可できます";
    toggleBtn.disabled = true;
    toggleBtn.textContent = "このタブを AI に許可";
    toggleBtn.className = "btn btn-primary";
  }

  const tabs = status.grantedTabs || [];
  grantedCount.textContent = String(tabs.length);
  grantedList.textContent = "";
  if (tabs.length === 0) {
    const empty = document.createElement("li");
    empty.className = "muted small";
    empty.textContent = "現在許可されているタブはありません。";
    grantedList.appendChild(empty);
  } else {
    for (const tab of tabs) {
      const li = document.createElement("li");
      li.className = "tab-item";

      const info = document.createElement("div");
      info.className = "tab-info";

      const orig = document.createElement("div");
      orig.className = "tab-origin";
      orig.textContent = `${tab.origin} (tab #${tab.tabId})`;

      const title = document.createElement("div");
      title.className = "muted small";
      title.textContent = tab.title || tab.url;

      info.appendChild(orig);
      info.appendChild(title);

      const revokeBtn = document.createElement("button");
      revokeBtn.className = "btn btn-secondary btn-xs";
      revokeBtn.textContent = "解除";
      revokeBtn.addEventListener("click", async () => {
        await sendBg({ type: "revoke_tab", tabId: tab.tabId });
        await refresh();
      });

      li.appendChild(info);
      li.appendChild(revokeBtn);
      grantedList.appendChild(li);
    }
  }
}

async function refresh() {
  const res = await sendBg({ type: "get_status" });
  if (res.ok) {
    renderStatus(res);
  } else {
    setFeedback(res.error || "状態取得に失敗しました");
  }
}

document.getElementById("toggleTabBtn").addEventListener("click", async () => {
  if (!latestStatus?.activeTab) return;
  if (latestStatus.activeTab.isGranted) {
    await sendBg({ type: "revoke_tab", tabId: latestStatus.activeTab.tabId });
    setFeedback("タブの許可を取り消しました。");
  } else {
    const res = await sendBg({ type: "grant_active_tab" });
    setFeedback(res.ok ? "このタブを AI に許可しました。" : res.error || "許可に失敗しました。");
  }
  await refresh();
});

document.getElementById("cancelAllBtn").addEventListener("click", async () => {
  await sendBg({ type: "emergency_cancel_all" });
  setFeedback("全タブの許可を即時解除しました。");
  await refresh();
});

document.getElementById("saveLabelBtn").addEventListener("click", async () => {
  const input = document.getElementById("profileLabelInput");
  const res = await sendBg({ type: "set_profile_label", label: input.value });
  setFeedback(res.ok ? "プロファイル表示名を保存しました。" : res.error);
  await refresh();
});

document.getElementById("copyIdsBtn").addEventListener("click", async () => {
  if (!latestStatus) return;
  const text = JSON.stringify(
    {
      browser: latestStatus.browser,
      extensionId: latestStatus.extensionId,
      profileId: latestStatus.profileId,
      profileLabel: latestStatus.profileLabel
    },
    null,
    2
  );
  try {
    await navigator.clipboard.writeText(text);
    setFeedback("Extension ID / Profile ID をコピーしました。");
  } catch (_) {
    setFeedback("クリップボードへのコピーに失敗しました。");
  }
});

document.getElementById("reconnectBtn").addEventListener("click", async () => {
  await sendBg({ type: "reconnect_host" });
  setFeedback("Native Messaging ホストへ再接続しました。");
  setTimeout(refresh, 400);
});

refresh();
