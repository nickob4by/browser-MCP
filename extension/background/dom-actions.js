/**
 * Structured, self-contained DOM action functions injected via chrome.scripting.executeScript.
 *
 * Security invariants:
 * - ZERO dynamic code evaluation, ZERO arbitrary user script execution.
 * - Each function is strictly parameterized and operates only on structured DOM primitives.
 * - Password field values are NEVER echoed back to the caller (only valueLength + masked: true).
 */

/**
 * Show a sleek Antigravity automation viewport glow border + top-center banner
 * inside an isolated closed Shadow DOM with an instant Stop (Esc) abort control.
 */
export function injectedShowHud(payload) {
  const HOST_ID = "__chrome_mcp_pilot_hud__";
  const opts = typeof payload === "string" ? { action: payload } : payload || {};
  const action = String(opts.action || "Active");
  const agentLabel = String(opts.agentLabel || "").trim();
  const bannerTitle = agentLabel ? `Automated by ${agentLabel}` : "Automated by AI";
  const stopLabel = "■ Stop (Esc)";

  const triggerAbort = () => {
    try {
      chrome.runtime.sendMessage({ type: "HUD_ABORT" }).catch(() => {});
    } catch {}
    const currentHost = document.getElementById(HOST_ID);
    if (currentHost) {
      clearTimeout(currentHost.__mcpTimer);
      if (currentHost.__mcpEscHandler) {
        window.removeEventListener("keydown", currentHost.__mcpEscHandler, true);
      }
      currentHost.remove();
    }
  };

  let host = document.getElementById(HOST_ID);
  if (!host) {
    host = document.createElement("div");
    host.id = HOST_ID;
    host.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;pointer-events:none;transition:opacity 260ms ease;opacity:0;";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = [
      "@keyframes agyHudPulse{0%,100%{box-shadow:inset 0 0 0 2px #9588dc,inset 0 0 12px 2px #8772d644;}50%{box-shadow:inset 0 0 0 2px #9c9be9,inset 0 0 18px 3px #8080dd55;}}",
      "@keyframes agyDotBreathe{0%,100%{transform:scale(1);box-shadow:0 0 0 0 rgba(52,211,153,0.75);}50%{transform:scale(1.12);box-shadow:0 0 0 6px rgba(52,211,153,0);}}",
      ".frame{position:fixed;inset:0;pointer-events:none;border-radius:4px;animation:agyHudPulse 2.4s ease-in-out infinite;}",
      ".pill-wrap{position:fixed;top:10px;inset-inline:8px;display:flex;justify-content:center;pointer-events:none;}",
      ".pill{display:inline-flex;align-items:center;gap:8px;padding:6px 10px 6px 14px;border-radius:999px;" +
        "max-width:100%;box-sizing:border-box;background:rgba(28,29,44,0.95);" +
        "backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);" +
        "border:1px solid rgba(171,165,201,0.66);" +
        "box-shadow:0 3px 12px rgba(20,18,34,0.22),inset 0 1px 0 rgba(255,255,255,0.07);" +
        "color:#f8fafc;font:600 12px/1.3 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;white-space:nowrap;}",
      ".orb{width:8px;height:8px;border-radius:50%;background:#34d399;flex-shrink:0;animation:agyDotBreathe 1.8s ease-in-out infinite;}",
      ".spark{color:#a78bfa;font-size:13px;line-height:1;}",
      ".title{letter-spacing:0.01em;white-space:normal;}",
      ".sep{color:#aaa6bd;}",
      ".act{color:#c6c6e0;font-weight:500;max-width:190px;overflow:hidden;text-overflow:ellipsis;}",
      ".stop-btn{flex:none;pointer-events:auto;cursor:pointer;border:1px solid #805466;background:#51323e;" +
        "color:#ffd2da;font:650 11px/1.2 system-ui,sans-serif;padding:4px 9px;border-radius:999px;margin-left:2px;" +
        "transition:background 140ms ease,transform 100ms ease;}",
      ".stop-btn:hover{background:#693d4d;}",
      ".stop-btn:focus-visible{outline:2px solid white;outline-offset:2px;}",
      "@media(max-width:850px){.orb{display:none;}.act{position:absolute;top:calc(100% + 3px);left:50%;transform:translateX(-50%);max-width:90vw;padding:2px 8px;border-radius:6px;background:#191b2aeb;color:#deddeb;font-size:10px;}}",
      "@media(prefers-reduced-motion:reduce){.orb,.frame{animation:none;}.frame{box-shadow:inset 0 0 0 2px #9689e5,inset 0 0 14px #8477da55;}}",
      ".stop-btn:active{transform:scale(0.95);}",
    ].join("");

    const frame = document.createElement("div");
    frame.className = "frame";

    const pillWrap = document.createElement("div");
    pillWrap.className = "pill-wrap";

    const pill = document.createElement("div");
    pill.className = "pill";

    const orb = document.createElement("span");
    orb.className = "orb";

    const spark = document.createElement("span");
    spark.className = "spark";
    spark.textContent = "✦";

    const titleEl = document.createElement("span");
    titleEl.className = "title";

    const sep = document.createElement("span");
    sep.className = "sep";
    sep.textContent = "·";

    const actEl = document.createElement("span");
    actEl.className = "act";

    const stopBtn = document.createElement("button");
    stopBtn.type = "button";
    stopBtn.className = "stop-btn";
    stopBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      triggerAbort();
    });

    pill.append(orb, spark, titleEl, sep, actEl, stopBtn);
    pillWrap.appendChild(pill);
    shadow.append(style, frame, pillWrap);

    const escHandler = (ev) => {
      if (ev.key === "Escape" && host.__mcpActive) {
        triggerAbort();
      }
    };
    window.addEventListener("keydown", escHandler, true);

    host.__mcpTitle = titleEl;
    host.__mcpAction = actEl;
    host.__mcpStopBtn = stopBtn;
    host.__mcpEscHandler = escHandler;
    (document.documentElement || document.body)?.appendChild(host);
  }

  if (host.__mcpTitle) host.__mcpTitle.textContent = bannerTitle;
  if (host.__mcpAction) host.__mcpAction.textContent = action;
  if (host.__mcpStopBtn) host.__mcpStopBtn.textContent = stopLabel;

  host.__mcpActive = true;
  host.style.opacity = "1";
  clearTimeout(host.__mcpTimer);
  host.__mcpTimer = setTimeout(() => {
    host.__mcpActive = false;
    host.style.opacity = "0";
  }, 5500);
}

/**
 * Immediately remove the Antigravity automation HUD overlay (e.g. on Kill Switch or Disconnect).
 */
export function injectedClearHud() {
  const host = document.getElementById("__chrome_mcp_pilot_hud__");
  if (host) {
    clearTimeout(host.__mcpTimer);
    host.__mcpActive = false;
    if (host.__mcpEscHandler) {
      window.removeEventListener("keydown", host.__mcpEscHandler, true);
    }
    host.remove();
  }
}

/**
 * Capture a lightweight interactive DOM & accessibility snapshot.
 * Tags every interactive element with data-mcp-pilot-ref="eN" (including open Shadow DOM).
 */
export function injectedSnapshot(options) {
  const maxElements = Math.min(Math.max(Number(options?.maxElements) || 150, 10), 500);
  const filterText = String(options?.filterText || "").trim().toLowerCase();
  const includeViewportOnly = Boolean(options?.includeViewportOnly);
  const scopedSelector = String(options?.selector || "").trim();
  const compact = Boolean(options?.compact);

  const scopeRoot = scopedSelector ? document.querySelector(scopedSelector) : document;
  if (scopedSelector && !scopeRoot) {
    throw new Error(`Snapshot container selector not found: ${scopedSelector}`);
  }

  const INTERACTIVE_SELECTOR = [
    "a[href]",
    "button",
    "input",
    "textarea",
    "select",
    "summary",
    "[role='button']",
    "[role='link']",
    "[role='textbox']",
    "[role='searchbox']",
    "[role='checkbox']",
    "[role='radio']",
    "[role='switch']",
    "[role='tab']",
    "[role='menuitem']",
    "[role='combobox']",
    "[role='option']",
    "[contenteditable='true']",
    "[contenteditable='']",
    "[tabindex]:not([tabindex='-1'])",
  ].join(",");

  const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
  const vh = window.innerHeight || document.documentElement.clientHeight || 800;

  // Clear previous ref tags cleanly before re-indexing
  const clearOldRefs = (root) => {
    for (const el of root.querySelectorAll("[data-mcp-pilot-ref]")) {
      el.removeAttribute("data-mcp-pilot-ref");
    }
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) clearOldRefs(el.shadowRoot);
    }
  };
  clearOldRefs(document);

  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    if (includeViewportOnly) {
      if (rect.bottom < 0 || rect.top > vh || rect.right < 0 || rect.left > vw) return false;
    }
    return true;
  };

  const getAccessibleName = (el) => {
    const ariaLabel = el.getAttribute("aria-label");
    if (ariaLabel && ariaLabel.trim()) return ariaLabel.trim();

    const labelledBy = el.getAttribute("aria-labelledby");
    if (labelledBy) {
      const joined = labelledBy
        .split(/\s+/)
        .map((id) => document.getElementById(id)?.innerText?.trim() || "")
        .filter(Boolean)
        .join(" ");
      if (joined) return joined;
    }

    if (el.id) {
      const explicitLabel = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (explicitLabel?.innerText?.trim()) return explicitLabel.innerText.trim();
    }

    const parentLabel = el.closest("label");
    if (parentLabel?.innerText?.trim()) {
      return parentLabel.innerText.trim().slice(0, 120);
    }

    const placeholder = el.getAttribute("placeholder");
    if (placeholder && placeholder.trim()) return placeholder.trim();

    const title = el.getAttribute("title");
    if (title && title.trim()) return title.trim();

    const alt = el.getAttribute("alt") || el.querySelector("img[alt]")?.getAttribute("alt");
    if (alt && alt.trim()) return alt.trim();

    const inner = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
    if (inner) return inner.slice(0, 120);

    const nameAttr = el.getAttribute("name");
    if (nameAttr) return nameAttr;

    return "";
  };

  const collected = [];
  const seen = new Set();
  let seq = 0;

  const visitRoot = (root) => {
    const nodes = root.querySelectorAll(INTERACTIVE_SELECTOR);
    for (const el of nodes) {
      if (collected.length >= maxElements) return;
      if (seen.has(el)) continue;
      seen.add(el);
      if (el.id === "__chrome_mcp_pilot_hud__") continue;
      if (!isVisible(el)) continue;

      const tag = el.tagName.toLowerCase();
      const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : "";
      if (inputType === "hidden") continue;

      const role = el.getAttribute("role") || (tag === "a" ? "link" : tag === "button" ? "button" : tag);
      const name = getAccessibleName(el).slice(0, 120);
      const placeholder = (el.getAttribute("placeholder") || "").slice(0, 80);

      if (filterText) {
        const hay = `${role} ${inputType} ${name} ${placeholder} ${el.getAttribute("name") || ""}`.toLowerCase();
        if (!hay.includes(filterText)) continue;
      }

      seq += 1;
      const ref = `e${seq}`;
      el.setAttribute("data-mcp-pilot-ref", ref);

      const rect = el.getBoundingClientRect();
      const item = {
        ref,
        tag,
        role,
        name,
        rect: {
          x: Math.round(rect.left),
          y: Math.round(rect.top),
          w: Math.round(rect.width),
          h: Math.round(rect.height),
        },
      };

      if (inputType) item.type = inputType;
      if (placeholder && placeholder !== name) item.placeholder = placeholder;
      if (el.disabled || el.getAttribute("aria-disabled") === "true") item.disabled = true;

      if (tag === "a" && el.getAttribute("href")) {
        item.href = String(el.href || el.getAttribute("href")).slice(0, 200);
      }

      if (tag === "input") {
        if (inputType === "checkbox" || inputType === "radio") {
          item.checked = Boolean(el.checked);
        } else if (inputType === "password") {
          // SECURITY: never read back password plaintexts into LLM context
          item.masked = true;
          item.valueLength = (el.value || "").length;
        } else if (el.value) {
          item.value = String(el.value).slice(0, 120);
        }
      } else if (tag === "textarea" && el.value) {
        item.value = String(el.value).slice(0, 120);
      } else if (tag === "select") {
        item.value = el.value;
        item.options = Array.from(el.options || [])
          .slice(0, 25)
          .map((o) => ({ value: o.value, label: (o.textContent || "").trim().slice(0, 60), selected: o.selected }));
      } else if (el.isContentEditable) {
        item.contentEditable = true;
        const txt = (el.innerText || "").trim();
        if (txt) item.value = txt.slice(0, 120);
      }

      collected.push(item);
    }

    // Traverse open shadow roots
    for (const el of root.querySelectorAll("*")) {
      if (collected.length >= maxElements) return;
      if (el.shadowRoot) visitRoot(el.shadowRoot);
    }
  };

  visitRoot(scopeRoot);

  const headings = Array.from(scopeRoot.querySelectorAll("h1, h2, h3"))
    .filter(isVisible)
    .slice(0, 12)
    .map((h) => `${h.tagName.toLowerCase()}: ${(h.innerText || "").replace(/\s+/g, " ").trim().slice(0, 100)}`);

  const scrollInfo = {
    x: Math.round(window.scrollX),
    y: Math.round(window.scrollY),
    maxY: Math.max(0, Math.round((document.documentElement.scrollHeight || 0) - vh)),
  };

  if (compact) {
    const lines = [
      "[UNTRUSTED_PAGE_SNAPSHOT]",
      `Title: ${document.title || ""}`,
      `URL: ${location.href}`,
      `Scope: ${scopedSelector || "document"} | Elements: ${collected.length} | ScrollY: ${scrollInfo.y}/${scrollInfo.maxY}`,
    ];
    if (headings.length > 0) {
      lines.push(`Headings: ${headings.slice(0, 6).join(" | ")}`);
    }
    for (const item of collected) {
      const kind = item.type ? `${item.tag}(${item.type})` : item.role !== item.tag ? `${item.tag}/${item.role}` : item.tag;
      const parts = [`[${item.ref}]`, kind];
      if (item.name) parts.push(`"${item.name}"`);
      else if (item.placeholder) parts.push(`placeholder="${item.placeholder}"`);
      if (item.disabled) parts.push("[disabled]");
      if (item.checked !== undefined) parts.push(item.checked ? "[checked]" : "[unchecked]");
      if (item.masked) parts.push(`[masked len=${item.valueLength || 0}]`);
      else if (item.value) parts.push(`val="${String(item.value).slice(0, 60)}"`);
      if (item.href) parts.push(`-> ${item.href.slice(0, 100)}`);
      lines.push(parts.join(" "));
    }
    return {
      title: document.title || "",
      url: location.href,
      scopedSelector: scopedSelector || "document",
      elementCount: collected.length,
      compactText: lines.join("\n"),
    };
  }

  return {
    title: document.title || "",
    url: location.href,
    scopedSelector: scopedSelector || "document",
    viewport: { width: vw, height: vh },
    scroll: scrollInfo,
    headings,
    elementCount: collected.length,
    elements: collected,
  };
}

/**
 * Extract readable text content from the page or a scoped selector.
 */
export function injectedReadPage(options) {
  const selector = String(options?.selector || "").trim();
  const maxChars = Math.min(Math.max(Number(options?.maxChars) || 12000, 500), 50000);
  const offset = Math.max(0, Number(options?.offset) || 0);

  const root = selector ? document.querySelector(selector) : document.body;
  if (!root) {
    throw new Error(`Selector not found: ${selector}`);
  }

  const rawText = (root.innerText || root.textContent || "")
    .replace(/\r\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const slice = rawText.slice(offset, offset + maxChars);
  return {
    title: document.title || "",
    url: location.href,
    totalChars: rawText.length,
    offset,
    returnedChars: slice.length,
    truncated: offset + slice.length < rawText.length,
    text: slice,
  };
}

/**
 * Click an element by snapshot ref or CSS selector (supports open Shadow DOM).
 */
export function injectedClick(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  const el = findTarget(document, options?.ref, options?.selector);
  if (!el) {
    throw new Error(`Element not found (${options?.ref || options?.selector}). Call browser_snapshot first.`);
  }

  el.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
  const rect = el.getBoundingClientRect();
  const cx = rect.left + rect.width / 2;
  const cy = rect.top + rect.height / 2;
  const buttonCode = options?.button === "right" ? 2 : 0;

  if (typeof el.focus === "function") el.focus({ preventScroll: true });

  const common = {
    bubbles: true,
    cancelable: true,
    composed: true,
    clientX: cx,
    clientY: cy,
    button: buttonCode,
    buttons: buttonCode === 2 ? 2 : 1,
  };

  el.dispatchEvent(new PointerEvent("pointerdown", common));
  el.dispatchEvent(new MouseEvent("mousedown", common));
  el.dispatchEvent(new PointerEvent("pointerup", { ...common, buttons: 0 }));
  el.dispatchEvent(new MouseEvent("mouseup", { ...common, buttons: 0 }));

  if (buttonCode === 2) {
    el.dispatchEvent(new MouseEvent("contextmenu", common));
  } else {
    el.click();
    if (options?.doubleClick) {
      el.dispatchEvent(new MouseEvent("dblclick", common));
    }
  }

  return {
    ok: true,
    tag: el.tagName.toLowerCase(),
    text: (el.innerText || el.getAttribute("aria-label") || "").trim().slice(0, 80),
    url: location.href,
  };
}

/**
 * Type text into an input, textarea, password box, or contenteditable node.
 * Uses native value setters for React / Vue / Angular compatibility.
 */
export function injectedType(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  const el = findTarget(document, options?.ref, options?.selector);
  if (!el) {
    throw new Error(`Input element not found (${options?.ref || options?.selector}). Call browser_snapshot first.`);
  }

  const text = String(options?.text ?? "");
  const clearFirst = options?.clearFirst !== false;
  const pressEnter = Boolean(options?.pressEnter);

  el.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
  if (typeof el.focus === "function") el.focus({ preventScroll: true });

  const tag = el.tagName.toLowerCase();
  const isPassword = tag === "input" && (el.getAttribute("type") || "").toLowerCase() === "password";

  if (el.isContentEditable) {
    if (clearFirst) el.textContent = "";
    const next = clearFirst ? text : `${el.textContent || ""}${text}`;
    el.textContent = next;
    el.dispatchEvent(new InputEvent("input", { bubbles: true, cancelable: true, data: text, inputType: "insertText" }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  } else if (tag === "input" || tag === "textarea") {
    const proto = tag === "textarea" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const nativeSetter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    const nextValue = clearFirst ? text : `${el.value || ""}${text}`;
    if (nativeSetter) {
      nativeSetter.call(el, nextValue);
    } else {
      el.value = nextValue;
    }
    el.dispatchEvent(new InputEvent("input", { bubbles: true, cancelable: true, data: text, inputType: "insertText" }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  } else {
    throw new Error(`Target element <${tag}> is not an editable input, textarea, or contenteditable element.`);
  }

  if (pressEnter) {
    const keyOpts = { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true };
    el.dispatchEvent(new KeyboardEvent("keydown", keyOpts));
    el.dispatchEvent(new KeyboardEvent("keypress", keyOpts));
    el.dispatchEvent(new KeyboardEvent("keyup", keyOpts));
    const form = el.closest("form");
    if (form && typeof form.requestSubmit === "function") {
      try {
        form.requestSubmit();
      } catch {}
    }
  }

  return {
    ok: true,
    tag,
    isPassword,
    length: text.length,
    pressEnter,
  };
}

/**
 * Batch-fill form fields (text, email, password, checkbox, radio, select) and optionally submit.
 */
export function injectedFillForm(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  const fields = Array.isArray(options?.fields) ? options.fields : [];
  const results = [];
  let lastEl = null;
  let touchedPassword = false;

  for (const field of fields) {
    const el = findTarget(document, field.ref, field.selector);
    if (!el) {
      throw new Error(`Form field not found (${field.ref || field.selector}).`);
    }
    lastEl = el;
    el.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
    if (typeof el.focus === "function") el.focus({ preventScroll: true });

    const tag = el.tagName.toLowerCase();
    const type = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : "";

    if (tag === "input" && (type === "checkbox" || type === "radio")) {
      const desired = Boolean(field.value);
      if (el.checked !== desired) {
        el.click();
        el.checked = desired;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
      }
      results.push({ target: field.ref || field.selector, type, checked: Boolean(el.checked) });
    } else if (tag === "select") {
      const strVal = String(field.value ?? "");
      const opt = Array.from(el.options).find(
        (o) => o.value === strVal || (o.textContent || "").trim().toLowerCase() === strVal.toLowerCase()
      );
      if (!opt) throw new Error(`Option "${strVal}" not found in <select> (${field.ref || field.selector}).`);
      el.value = opt.value;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      results.push({ target: field.ref || field.selector, type: "select", value: opt.value });
    } else if (el.isContentEditable) {
      const strVal = String(field.value ?? "");
      el.textContent = strVal;
      el.dispatchEvent(new InputEvent("input", { bubbles: true, data: strVal, inputType: "insertText" }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      results.push({ target: field.ref || field.selector, type: "contenteditable", length: strVal.length });
    } else if (tag === "input" || tag === "textarea") {
      const strVal = String(field.value ?? "");
      if (type === "password") touchedPassword = true;
      const proto = tag === "textarea" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const nativeSetter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
      if (nativeSetter) nativeSetter.call(el, strVal);
      else el.value = strVal;
      el.dispatchEvent(new InputEvent("input", { bubbles: true, data: strVal, inputType: "insertText" }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      results.push({
        target: field.ref || field.selector,
        type: type || tag,
        masked: type === "password",
        length: strVal.length,
      });
    } else {
      throw new Error(`Unsupported form element <${tag}> for ${field.ref || field.selector}.`);
    }
  }

  let submitted = false;
  if (options?.submitRef || options?.submitSelector) {
    const btn = findTarget(document, options.submitRef, options.submitSelector);
    if (!btn) {
      throw new Error(`Submit element not found (${options.submitRef || options.submitSelector}).`);
    }
    btn.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
    btn.click();
    submitted = true;
  } else if (options?.pressEnterOnLast && lastEl) {
    const keyOpts = { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true };
    lastEl.dispatchEvent(new KeyboardEvent("keydown", keyOpts));
    lastEl.dispatchEvent(new KeyboardEvent("keyup", keyOpts));
    const form = lastEl.closest("form");
    if (form && typeof form.requestSubmit === "function") {
      try {
        form.requestSubmit();
      } catch {}
    }
    submitted = true;
  }

  return { ok: true, filledCount: results.length, touchedPassword, submitted, fields: results };
}

/**
 * Select an option in a <select> dropdown.
 */
export function injectedSelect(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  const el = findTarget(document, options?.ref, options?.selector);
  if (!el || el.tagName.toLowerCase() !== "select") {
    throw new Error(`Select element not found (${options?.ref || options?.selector}).`);
  }
  const wanted = String(options?.value ?? "");
  const opt = Array.from(el.options).find(
    (o) => o.value === wanted || (o.textContent || "").trim().toLowerCase() === wanted.toLowerCase()
  );
  if (!opt) {
    throw new Error(`Option "${wanted}" not found in select element.`);
  }
  el.value = opt.value;
  el.dispatchEvent(new Event("input", { bubbles: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
  return { ok: true, value: opt.value, label: (opt.textContent || "").trim() };
}

/**
 * Dispatch keyboard key events on target or activeElement.
 */
export function injectedPressKey(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  const target =
    (options?.ref || options?.selector ? findTarget(document, options.ref, options.selector) : null) ||
    document.activeElement ||
    document.body;

  if (typeof target.focus === "function") target.focus({ preventScroll: true });

  const key = String(options?.key || "Enter");
  const init = {
    key,
    code: key.length === 1 ? `Key${key.toUpperCase()}` : key,
    ctrlKey: Boolean(options?.ctrlKey),
    shiftKey: Boolean(options?.shiftKey),
    altKey: Boolean(options?.altKey),
    metaKey: Boolean(options?.metaKey),
    bubbles: true,
    cancelable: true,
  };
  target.dispatchEvent(new KeyboardEvent("keydown", init));
  target.dispatchEvent(new KeyboardEvent("keypress", init));
  target.dispatchEvent(new KeyboardEvent("keyup", init));

  if (key === "Enter" && target.closest?.("form")) {
    try {
      target.closest("form").requestSubmit();
    } catch {}
  }

  return { ok: true, key, targetTag: target.tagName?.toLowerCase() || "document" };
}

/**
 * Hover over a target element.
 */
export function injectedHover(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  const el = findTarget(document, options?.ref, options?.selector);
  if (!el) throw new Error(`Hover target not found (${options?.ref || options?.selector}).`);

  el.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
  const rect = el.getBoundingClientRect();
  const init = {
    bubbles: true,
    cancelable: true,
    composed: true,
    clientX: rect.left + rect.width / 2,
    clientY: rect.top + rect.height / 2,
  };
  el.dispatchEvent(new PointerEvent("pointerover", init));
  el.dispatchEvent(new PointerEvent("pointerenter", { ...init, bubbles: false }));
  el.dispatchEvent(new MouseEvent("mouseover", init));
  el.dispatchEvent(new MouseEvent("mouseenter", { ...init, bubbles: false }));
  el.dispatchEvent(new MouseEvent("mousemove", init));
  return { ok: true, tag: el.tagName.toLowerCase() };
}

/**
 * Scroll page or scroll a target element into view.
 */
export function injectedScroll(options) {
  const findTarget = (root, ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = root.querySelector(query);
    if (direct) return direct;
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot) {
        const hit = findTarget(el.shadowRoot, ref, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  if (options?.ref || options?.selector) {
    const el = findTarget(document, options.ref, options.selector);
    if (!el) throw new Error(`Scroll target not found (${options.ref || options.selector}).`);
    el.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
  } else {
    const dir = String(options?.direction || "down");
    const amount = Math.min(Math.max(Number(options?.amount) || 600, 50), 10000);
    if (dir === "top") window.scrollTo(0, 0);
    else if (dir === "bottom") window.scrollTo(0, document.documentElement.scrollHeight || 999999);
    else if (dir === "up") window.scrollBy(0, -amount);
    else window.scrollBy(0, amount);
  }

  return {
    ok: true,
    scrollX: Math.round(window.scrollX),
    scrollY: Math.round(window.scrollY),
    maxY: Math.max(0, Math.round((document.documentElement.scrollHeight || 0) - window.innerHeight)),
  };
}

/**
 * Check a single wait condition (polled from the service worker).
 */
export function injectedCheckWaitCondition(options) {
  const bodyText = document.body?.innerText || "";
  if (options?.text && !bodyText.includes(String(options.text))) {
    return { matched: false };
  }
  if (options?.textGone && bodyText.includes(String(options.textGone))) {
    return { matched: false };
  }
  if (options?.selector && !document.querySelector(String(options.selector))) {
    return { matched: false };
  }
  return { matched: true, url: location.href, title: document.title || "" };
}
