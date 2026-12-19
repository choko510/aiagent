/* AI Agent Scoped Browser Bridge — Content Script (Typed DOM Observer & Actor) */
(() => {
  "use strict";

  if (window.__AIAGENT_CONTENT_LOADED__) {
    return;
  }
  window.__AIAGENT_CONTENT_LOADED__ = true;

  const ALLOWED_PRESS_KEYS = new Set([
    "Enter",
    "Tab",
    "Escape",
    "Space",
    "Backspace",
    "Delete",
    "Home",
    "End",
    "PageUp",
    "PageDown",
    "ArrowUp",
    "ArrowDown",
    "ArrowLeft",
    "ArrowRight"
  ]);

  const INTERACTIVE_QUERY = [
    "a[href]",
    "button",
    "input",
    "select",
    "textarea",
    "[role='button']",
    "[role='link']",
    "[role='textbox']",
    "[role='combobox']",
    "[role='checkbox']",
    "[role='radio']",
    "[role='tab']",
    "[role='menuitem']"
  ].join(",");

  function isPasswordField(el) {
    if (!el || el.tagName !== "INPUT") return false;
    const type = String(el.getAttribute("type") || el.type || "").toLowerCase();
    if (type === "password") return true;
    const ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
    return ac.includes("password");
  }

  function isElementVisible(el) {
    if (!el || !el.isConnected) return false;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function cssEscapeIdent(val) {
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(val);
    }
    return String(val).replace(/([^\w-])/g, "\\$1");
  }

  function buildStableSelector(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) return "";
    if (el.id) {
      const byId = `#${cssEscapeIdent(el.id)}`;
      if (document.querySelectorAll(byId).length === 1) return byId;
    }
    const testId = el.getAttribute("data-testid") || el.getAttribute("data-test");
    if (testId) {
      const sel = `[data-testid="${cssEscapeIdent(testId)}"]`;
      if (document.querySelectorAll(sel).length === 1) return sel;
    }
    const nameAttr = el.getAttribute("name");
    if (nameAttr) {
      const tag = el.tagName.toLowerCase();
      const sel = `${tag}[name="${cssEscapeIdent(nameAttr)}"]`;
      if (document.querySelectorAll(sel).length === 1) return sel;
    }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === Node.ELEMENT_NODE && depth < 5) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) {
        parts.unshift(`#${cssEscapeIdent(cur.id)}`);
        break;
      }
      const parent = cur.parentElement;
      if (parent) {
        const siblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (siblings.length > 1) {
          const idx = siblings.indexOf(cur) + 1;
          part += `:nth-of-type(${idx})`;
        }
      }
      parts.unshift(part);
      cur = parent;
      depth += 1;
    }
    return parts.join(" > ");
  }

  function summarizeElement(el, includeText) {
    const rect = el.getBoundingClientRect();
    const isPwd = isPasswordField(el);
    const tag = el.tagName.toLowerCase();
    const text = includeText
      ? String(el.innerText || el.textContent || "")
          .replace(/\s+/g, " ")
          .trim()
          .slice(0, 140)
      : "";
    const out = {
      selector: buildStableSelector(el),
      tag,
      role: el.getAttribute("role") || null,
      ariaLabel: el.getAttribute("aria-label") || null,
      text,
      visible: isElementVisible(el),
      disabled: Boolean(el.disabled || el.getAttribute("aria-disabled") === "true"),
      rect: {
        x: Math.round(rect.left),
        y: Math.round(rect.top),
        width: Math.round(rect.width),
        height: Math.round(rect.height)
      }
    };
    if (tag === "a" && el.href) {
      out.href = String(el.href).slice(0, 256);
    }
    if (tag === "input" || tag === "textarea" || tag === "select") {
      out.inputType = isPwd ? "redacted" : String(el.getAttribute("type") || tag).toLowerCase();
      out.placeholder = el.getAttribute("placeholder") || null;
      out.value = isPwd ? "[REDACTED]" : String(el.value || "").slice(0, 200);
      if (el.type === "checkbox" || el.type === "radio") {
        out.checked = Boolean(el.checked);
      }
    }
    return out;
  }

  function setInputValueCompat(el, nextValue) {
    const proto =
      el.tagName === "TEXTAREA"
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && typeof desc.set === "function") {
      desc.set.call(el, nextValue);
    } else {
      el.value = nextValue;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function waitForSelector(selector, timeoutMs, requireVisible) {
    return new Promise((resolve) => {
      const check = () => {
        const el = document.querySelector(selector);
        if (el && (!requireVisible || isElementVisible(el))) {
          return el;
        }
        return null;
      };
      const initial = check();
      if (initial) {
        resolve({ ok: true, data: summarizeElement(initial, true) });
        return;
      }
      const bounded = Math.max(100, Math.min(8000, Number(timeoutMs || 3000)));
      const observer = new MutationObserver(() => {
        const found = check();
        if (found) {
          clearTimeout(timer);
          observer.disconnect();
          resolve({ ok: true, data: summarizeElement(found, true) });
        }
      });
      observer.observe(document.documentElement || document.body, {
        childList: true,
        subtree: true,
        attributes: true
      });
      const timer = setTimeout(() => {
        observer.disconnect();
        resolve({
          ok: false,
          errorCode: "CHROME_WAIT_SELECTOR_TIMEOUT",
          error: `Selector not found within ${bounded}ms`
        });
      }, bounded);
    });
  }

  async function executeOp(req) {
    const op = req.op;

    if (op === "get_page_state") {
      const active = document.activeElement;
      return {
        ok: true,
        data: {
          origin: window.location.origin,
          url: window.location.href,
          title: document.title || "",
          readyState: document.readyState,
          scrollX: Math.round(window.scrollX),
          scrollY: Math.round(window.scrollY),
          scrollWidth: document.documentElement?.scrollWidth || 0,
          scrollHeight: document.documentElement?.scrollHeight || 0,
          viewportWidth: window.innerWidth,
          viewportHeight: window.innerHeight,
          activeElement:
            active && active !== document.body ? buildStableSelector(active) : null
        }
      };
    }

    if (op === "snapshot") {
      const maxElements = Math.max(1, Math.min(200, Number(req.maxElements || 80)));
      const includeText = req.includeText !== false;
      const nodes = Array.from(document.querySelectorAll(INTERACTIVE_QUERY));
      const elements = [];
      for (const el of nodes) {
        if (elements.length >= maxElements) break;
        if (!isElementVisible(el)) continue;
        elements.push(summarizeElement(el, includeText));
      }
      return {
        ok: true,
        data: {
          title: document.title || "",
          url: window.location.href,
          totalInteractiveFound: nodes.length,
          returnedCount: elements.length,
          elements
        }
      };
    }

    if (op === "query_elements") {
      const limit = Math.max(1, Math.min(100, Number(req.limit || 25)));
      const nodes = Array.from(document.querySelectorAll(req.selector));
      const items = nodes.slice(0, limit).map((el) => summarizeElement(el, true));
      return {
        ok: true,
        data: {
          totalMatched: nodes.length,
          returnedCount: items.length,
          elements: items
        }
      };
    }

    if (op === "wait_for_selector") {
      return waitForSelector(req.selector, req.timeoutMs, req.visible !== false);
    }

    if (op === "read") {
      const el = document.querySelector(req.selector);
      if (!el) {
        return { ok: false, errorCode: "ELEMENT_NOT_FOUND", error: "Selector matched no element" };
      }
      if (isPasswordField(el)) {
        return {
          ok: false,
          errorCode: "CHROME_FORBIDDEN_CAPABILITY",
          error: "Reading credential input fields is blocked"
        };
      }
      return {
        ok: true,
        data: {
          ...summarizeElement(el, true),
          textContent: String(el.innerText || el.textContent || "").trim().slice(0, 4000)
        }
      };
    }

    if (op === "click") {
      const el = document.querySelector(req.selector);
      if (!el) {
        return { ok: false, errorCode: "ELEMENT_NOT_FOUND", error: "Selector matched no element" };
      }
      el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
      if (typeof el.focus === "function") el.focus();
      el.click();
      return { ok: true, data: { clicked: buildStableSelector(el) } };
    }

    if (op === "type") {
      const el = document.querySelector(req.selector);
      if (!el) {
        return { ok: false, errorCode: "ELEMENT_NOT_FOUND", error: "Selector matched no element" };
      }
      if (isPasswordField(el)) {
        return {
          ok: false,
          errorCode: "CHROME_FORBIDDEN_CAPABILITY",
          error: "Automated typing into credential input fields is blocked"
        };
      }
      el.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
      el.focus();
      const text = String(req.text || "");
      if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") {
        const nextVal = req.clearFirst ? text : `${el.value || ""}${text}`;
        setInputValueCompat(el, nextVal);
      } else if (el.isContentEditable) {
        el.textContent = req.clearFirst ? text : `${el.textContent || ""}${text}`;
        el.dispatchEvent(new Event("input", { bubbles: true }));
      } else {
        return {
          ok: false,
          errorCode: "ELEMENT_NOT_EDITABLE",
          error: "Target element is not an input, textarea, or contentEditable"
        };
      }
      return { ok: true, data: { typedInto: buildStableSelector(el), length: text.length } };
    }

    if (op === "select_option") {
      const el = document.querySelector(req.selector);
      if (!el || el.tagName !== "SELECT") {
        return { ok: false, errorCode: "SELECT_NOT_FOUND", error: "Selector did not match a <select> element" };
      }
      const options = Array.from(el.options);
      const match = options.find((opt) => {
        if (req.value && opt.value === req.value) return true;
        if (req.label && opt.textContent.trim() === req.label.trim()) return true;
        return false;
      });
      if (!match) {
        return { ok: false, errorCode: "OPTION_NOT_FOUND", error: "Requested option not found" };
      }
      el.value = match.value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return {
        ok: true,
        data: { selectedValue: match.value, selectedLabel: match.textContent.trim() }
      };
    }

    if (op === "scroll") {
      const dx = Number(req.deltaX || 0);
      const dy = Number(req.deltaY || 0);
      if (req.selector) {
        const el = document.querySelector(req.selector);
        if (!el) {
          return { ok: false, errorCode: "ELEMENT_NOT_FOUND", error: "Scroll target not found" };
        }
        el.scrollBy({ left: dx, top: dy, behavior: "instant" });
        return {
          ok: true,
          data: { scrollLeft: Math.round(el.scrollLeft), scrollTop: Math.round(el.scrollTop) }
        };
      }
      window.scrollBy({ left: dx, top: dy, behavior: "instant" });
      return {
        ok: true,
        data: { scrollX: Math.round(window.scrollX), scrollY: Math.round(window.scrollY) }
      };
    }

    if (op === "press_key") {
      const key = String(req.key || "");
      if (!ALLOWED_PRESS_KEYS.has(key)) {
        return { ok: false, errorCode: "PRESS_KEY_NOT_ALLOWLISTED", error: "Key not allowlisted" };
      }
      const target = req.selector ? document.querySelector(req.selector) : document.activeElement || document.body;
      if (!target) {
        return { ok: false, errorCode: "ELEMENT_NOT_FOUND", error: "Key target not found" };
      }
      if (typeof target.focus === "function") target.focus();
      const keyVal = key === "Space" ? " " : key;
      target.dispatchEvent(new KeyboardEvent("keydown", { key: keyVal, bubbles: true, cancelable: true }));
      target.dispatchEvent(new KeyboardEvent("keyup", { key: keyVal, bubbles: true, cancelable: true }));
      if (key === "Enter" && target.form && typeof target.form.requestSubmit === "function") {
        target.form.requestSubmit();
      }
      return { ok: true, data: { key, target: buildStableSelector(target) } };
    }

    return { ok: false, errorCode: "UNSUPPORTED_OP", error: `Unsupported op: ${op}` };
  }

  chrome.runtime.onMessage.addListener((req, _sender, sendResponse) => {
    if (!req || !req.__aiagentOp) return false;
    executeOp(req)
      .then((res) => sendResponse(res))
      .catch((err) =>
        sendResponse({
          ok: false,
          errorCode: "CONTENT_SCRIPT_EXCEPTION",
          error: String(err?.message || err)
        })
      );
    return true;
  });
})();
