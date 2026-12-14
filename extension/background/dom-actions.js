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
 * inside an isolated closed Shadow DOM with Take Over / Done and Stop controls.
 */
export function injectedShowHud(payload) {
  const HOST_ID = "__chrome_mcp_pilot_hud__";
  const opts = typeof payload === "string" ? { action: payload } : payload || {};
  const mode = opts.mode === "takeover" ? "takeover" : "active";
  const action = String(opts.action || "Active");
  const reason = String(opts.reason || "Complete your input, then click Done");
  const agentLabel = String(opts.agentLabel || "").trim();
  const activeTitle = agentLabel ? `Automated by ${agentLabel}` : "Automated by AI";
  const takeoverTitle = agentLabel ? `Your Turn · ${agentLabel} Paused` : "Your Turn · AI Paused";

  const removeHost = () => {
    const currentHost = document.getElementById(HOST_ID);
    if (currentHost) {
      clearTimeout(currentHost.__mcpTimer);
      currentHost.__mcpTimer = null;
      currentHost.__mcpActive = false;
      if (currentHost.__mcpEscHandler) {
        window.removeEventListener("keydown", currentHost.__mcpEscHandler, true);
      }
      currentHost.remove();
    }
  };

  const triggerAbort = () => {
    try {
      chrome.runtime.sendMessage({ type: "HUD_ABORT" }).catch(() => {});
    } catch {}
    removeHost();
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
      ".frame.takeover{animation:none;box-shadow:inset 0 0 0 2px rgba(245,158,11,0.85),inset 0 0 16px 2px rgba(245,158,11,0.22);}",
      ".pill-wrap{position:fixed;top:10px;inset-inline:8px;display:flex;justify-content:center;pointer-events:none;}",
      ".pill{display:inline-flex;align-items:center;gap:8px;padding:6px 10px 6px 14px;border-radius:999px;" +
        "max-width:100%;box-sizing:border-box;background:rgba(28,29,44,0.95);" +
        "backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);" +
        "border:1px solid rgba(171,165,201,0.66);" +
        "box-shadow:0 3px 12px rgba(20,18,34,0.22),inset 0 1px 0 rgba(255,255,255,0.07);" +
        "color:#f8fafc;font:600 12px/1.3 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;white-space:nowrap;}",
      ".pill.takeover{border-color:rgba(245,158,11,0.75);box-shadow:0 4px 16px rgba(245,158,11,0.2),inset 0 1px 0 rgba(255,255,255,0.08);}",
      ".orb{width:8px;height:8px;border-radius:50%;background:#34d399;flex-shrink:0;animation:agyDotBreathe 1.8s ease-in-out infinite;}",
      ".orb.takeover{background:#fbbf24;animation:none;box-shadow:0 0 0 3px rgba(251,191,36,0.25);}",
      ".spark{color:#a78bfa;font-size:13px;line-height:1;}",
      ".spark.takeover{color:#fbbf24;}",
      ".title{letter-spacing:0.01em;white-space:normal;}",
      ".sep{color:#aaa6bd;}",
      ".act{color:#c6c6e0;font-weight:500;max-width:220px;overflow:hidden;text-overflow:ellipsis;}",
      ".takeover-btn,.done-btn,.stop-btn{flex:none;pointer-events:auto;cursor:pointer;font:650 11px/1.2 system-ui,sans-serif;" +
        "padding:4px 9px;border-radius:999px;margin-left:2px;transition:background 140ms ease,transform 100ms ease;}",
      ".takeover-btn{border:1px solid rgba(245,158,11,0.65);background:rgba(120,53,15,0.55);color:#fde68a;}",
      ".takeover-btn:hover{background:rgba(146,64,14,0.75);}",
      ".done-btn{border:1px solid rgba(52,211,153,0.72);background:rgba(6,95,70,0.78);color:#d1fae5;}",
      ".done-btn:hover{background:rgba(4,120,87,0.9);}",
      ".stop-btn{border:1px solid #805466;background:#51323e;color:#ffd2da;}",
      ".stop-btn:hover{background:#693d4d;}",
      ".takeover-btn:focus-visible,.done-btn:focus-visible,.stop-btn:focus-visible{outline:2px solid white;outline-offset:2px;}",
      ".takeover-btn:active,.done-btn:active,.stop-btn:active{transform:scale(0.95);}",
      "@media(max-width:850px){.orb{display:none;}.act{position:absolute;top:calc(100% + 3px);left:50%;transform:translateX(-50%);max-width:90vw;padding:2px 8px;border-radius:6px;background:#191b2aeb;color:#deddeb;font-size:10px;}}",
      "@media(prefers-reduced-motion:reduce){.orb,.frame{animation:none;}.frame{box-shadow:inset 0 0 0 2px #9689e5,inset 0 0 14px #8477da55;}}",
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

    const takeoverBtn = document.createElement("button");
    takeoverBtn.type = "button";
    takeoverBtn.className = "takeover-btn";
    takeoverBtn.textContent = "Take Over";

    const doneBtn = document.createElement("button");
    doneBtn.type = "button";
    doneBtn.className = "done-btn";
    doneBtn.textContent = "✓ Done";

    const stopBtn = document.createElement("button");
    stopBtn.type = "button";
    stopBtn.className = "stop-btn";

    pill.append(orb, spark, titleEl, sep, actEl, takeoverBtn, doneBtn, stopBtn);
    pillWrap.appendChild(pill);
    shadow.append(style, frame, pillWrap);

    const applyState = (nextMode, nextTitle, nextDetail) => {
      const isTakeover = nextMode === "takeover";
      host.__mcpMode = nextMode;
      host.__mcpActive = true;
      host.style.opacity = "1";
      frame.className = isTakeover ? "frame takeover" : "frame";
      pill.className = isTakeover ? "pill takeover" : "pill";
      orb.className = isTakeover ? "orb takeover" : "orb";
      spark.className = isTakeover ? "spark takeover" : "spark";
      spark.textContent = isTakeover ? "✋" : "✦";
      titleEl.textContent = nextTitle;
      actEl.textContent = nextDetail;
      takeoverBtn.style.display = isTakeover ? "none" : "inline-flex";
      doneBtn.style.display = isTakeover ? "inline-flex" : "none";
      stopBtn.textContent = isTakeover ? "■ Stop" : "■ Stop (Esc)";

      clearTimeout(host.__mcpTimer);
      host.__mcpTimer = null;
      if (!isTakeover) {
        host.__mcpTimer = setTimeout(() => {
          host.__mcpActive = false;
          host.style.opacity = "0";
        }, 5500);
      }
    };

    takeoverBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      try {
        chrome.runtime.sendMessage({ type: "HUD_TAKEOVER" }).catch(() => {});
      } catch {}
      applyState("takeover", host.__mcpTakeoverTitle || "Your Turn · AI Paused", "Complete your input, then click Done");
    });

    doneBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      try {
        chrome.runtime.sendMessage({ type: "HUD_TAKEOVER_DONE" }).catch(() => {});
      } catch {}
      removeHost();
    });

    stopBtn.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      triggerAbort();
    });

    const escHandler = (ev) => {
      if (ev.key === "Escape" && host.__mcpActive && host.__mcpMode !== "takeover") {
        triggerAbort();
      }
    };
    window.addEventListener("keydown", escHandler, true);

    host.__mcpTitle = titleEl;
    host.__mcpAction = actEl;
    host.__mcpTakeoverBtn = takeoverBtn;
    host.__mcpDoneBtn = doneBtn;
    host.__mcpStopBtn = stopBtn;
    host.__mcpApplyState = applyState;
    host.__mcpEscHandler = escHandler;
    (document.documentElement || document.body)?.appendChild(host);
  }

  host.__mcpTakeoverTitle = takeoverTitle;
  if (typeof host.__mcpApplyState === "function") {
    host.__mcpApplyState(
      mode,
      mode === "takeover" ? takeoverTitle : activeTitle,
      mode === "takeover" ? reason : action
    );
  }
}

/**
 * Immediately remove the Antigravity automation HUD overlay (e.g. on Kill Switch or Disconnect).
 */
export function injectedClearHud() {
  const host = document.getElementById("__chrome_mcp_pilot_hud__");
  if (host) {
    clearTimeout(host.__mcpTimer);
    host.__mcpTimer = null;
    host.__mcpActive = false;
    if (host.__mcpEscHandler) {
      window.removeEventListener("keydown", host.__mcpEscHandler, true);
    }
    host.remove();
  }
}

/**
 * Capture a lightweight interactive DOM & accessibility snapshot.
 * Tags every interactive element with a snapshot-specific data-mcp-pilot-ref (including open Shadow DOM).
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

  const collectRoots = (startRoot) => {
    const roots = [startRoot];
    if (startRoot.shadowRoot) roots.push(startRoot.shadowRoot);
    for (let idx = 0; idx < roots.length; idx += 1) {
      const r = roots[idx];
      for (const el of r.querySelectorAll("*")) {
        if (el.shadowRoot) roots.push(el.shadowRoot);
      }
    }
    return roots;
  };

  // Isolated-world state survives executeScript calls for this document only.
  // Weak references avoid retaining detached controls between snapshots.
  const state = globalThis.__pilotSnapshotState ??= {
    tagged: [], sequence: 0, prefix: crypto.getRandomValues(new Uint32Array(1))[0].toString(36)
  };
  const diff = options?.diff === true;
  const signature = JSON.stringify([scopedSelector, filterText, maxElements, includeViewportOnly, options?.owner, location.href]);
  const previous = diff && options.since && options.since === state.delta?.id &&
    state.delta.signature === signature ? state.delta : null;
  state.delta = null;
  for (const weak of state.tagged) weak.deref()?.removeAttribute("data-mcp-pilot-ref");
  state.tagged = [];

  // Phase 2 (read-only): measure visibility/rect/text without DOM mutations (prevents layout thrashing)
  const getVisibleRect = (el) => {
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    if (includeViewportOnly) {
      if (rect.bottom < 0 || rect.top > vh || rect.right < 0 || rect.left > vw) return null;
    }
    const style = window.getComputedStyle(el);
    if (
      !style ||
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.opacity === "0" ||
      parseFloat(style.opacity) === 0
    ) {
      return null;
    }
    return rect;
  };

  const getAccessibleName = (el, tag) => {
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

    if (el.labels !== undefined) {
      if (el.labels && el.labels.length > 0) {
        for (const lbl of el.labels) {
          const lblText = lbl.innerText?.trim();
          if (lblText) return lblText.slice(0, 120);
        }
      }
    } else {
      if (el.id) {
        const explicitLabel = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (explicitLabel?.innerText?.trim()) return explicitLabel.innerText.trim();
      }
      const parentLabel = el.closest("label");
      if (parentLabel?.innerText?.trim()) {
        return parentLabel.innerText.trim().slice(0, 120);
      }
    }

    const placeholder = el.getAttribute("placeholder");
    if (placeholder && placeholder.trim()) return placeholder.trim();

    const title = el.getAttribute("title");
    if (title && title.trim()) return title.trim();

    const alt = el.getAttribute("alt") || (el.firstElementChild ? el.querySelector("img[alt]")?.getAttribute("alt") : "");
    if (alt && alt.trim()) return alt.trim();

    if (tag !== "input" && el.childNodes.length > 0) {
      const inner = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim();
      if (inner) return inner.slice(0, 120);
    }

    const nameAttr = el.getAttribute("name");
    if (nameAttr) return nameAttr;

    return "";
  };

  const collected = [];
  const pendingRefs = [];
  const seen = new Set();


  const visitRoot = (root) => {
    const nodes = root.querySelectorAll(INTERACTIVE_SELECTOR);
    for (const el of nodes) {
      if (collected.length >= maxElements) return;
      if (seen.has(el)) continue;
      seen.add(el);
      if (el.id === "__chrome_mcp_pilot_hud__") continue;
      const rect = getVisibleRect(el);
      if (!rect && !el.matches('input[type="file"]')) continue;

      const tag = el.tagName.toLowerCase();
      const inputType = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : "";
      if (inputType === "hidden") continue;

      const role = el.getAttribute("role") || (tag === "a" ? "link" : tag === "button" ? "button" : tag);
      const name = getAccessibleName(el, tag).slice(0, 120);
      const placeholder = (el.getAttribute("placeholder") || "").slice(0, 80);

      if (filterText) {
        const hay = `${role} ${inputType} ${name} ${placeholder} ${el.getAttribute("name") || ""}`.toLowerCase();
        if (!hay.includes(filterText)) continue;
      }

      const ref = previous?.refs.get(el) || `e${state.prefix}_${++state.sequence}`;
      pendingRefs.push([el, ref]);

      const item = {
        ref,
        tag,
        role,
        name,
      };
      if (inputType === "file") {
        item.accept = el.accept.slice(0, 160);
        item.multiple = el.multiple;
        item.fileCount = el.files.length;
        item.hidden = !rect;
      }
      if (!compact && !diff && rect) {
        item.rect = {
          x: Math.round(rect.left),
          y: Math.round(rect.top),
          w: Math.round(rect.width),
          h: Math.round(rect.height),
        };
      }

      if (["checkbox", "radio", "switch"].includes(role)) {
        const checked = el.getAttribute("aria-checked");
        if (checked === "mixed") item.checked = "mixed";
        else if (checked === "true" || checked === "false") item.checked = checked === "true";
      }
      if (inputType) item.type = inputType;
      if (placeholder && placeholder !== name) item.placeholder = placeholder;
      if (el.disabled || el.getAttribute("aria-disabled") === "true") item.disabled = true;

      if (tag === "a" && el.hasAttribute("href")) {
        item.href = String(el.href || el.getAttribute("href")).slice(0, 200);
      }

      if (tag === "input") {
        if (inputType === "checkbox" || inputType === "radio") {
          item.checked = el.indeterminate ? "mixed" : Boolean(el.checked);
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
        if (!compact) {
          item.options = Array.from(el.options || [])
            .slice(0, 25)
            .map((o) => ({ value: o.value, label: (o.textContent || "").trim().slice(0, 60), selected: o.selected }));
        }
      } else if (el.isContentEditable) {
        item.contentEditable = true;
        const txt = (el.innerText || "").trim();
        if (txt) item.value = txt.slice(0, 120);
      }

      collected.push(item);
    }
  };

  const targetRoots = collectRoots(scopeRoot);
  for (const r of targetRoots) {
    if (collected.length >= maxElements) break;
    visitRoot(r);
  }

  const headings = [];
  const headingLimit = compact ? 6 : 12;
  for (const heading of scopeRoot.querySelectorAll("h1, h2, h3")) {
    if (!getVisibleRect(heading)) continue;
    headings.push(`${heading.tagName.toLowerCase()}: ${(heading.innerText || "").replace(/\s+/g, " ").trim().slice(0, 100)}`);
    if (headings.length >= headingLimit) break;
  }

  const scrollInfo = {
    x: Math.round(window.scrollX),
    y: Math.round(window.scrollY),
    maxY: Math.max(0, Math.round((document.documentElement.scrollHeight || 0) - vh)),
  };

  // Phase 3 (write-only): apply data-mcp-pilot-ref tags after all reads finish
  for (const [el, ref] of pendingRefs) {
    el.setAttribute("data-mcp-pilot-ref", ref);
    state.tagged.push(new WeakRef(el));
  }

  if (diff) {
    // Keep only the last scoped generation in the extension isolated world.
    const refs = new WeakMap(pendingRefs);
    const items = new Map(collected.map(item => [item.ref, JSON.stringify(item)]));
    const id = `${state.prefix}-${++state.sequence}`;
    state.delta = { id, signature, refs, items };
    const changes = collected.filter(item => items.get(item.ref) !== previous?.items.get(item.ref));
    const removed = previous ? [...previous.items.keys()].filter(key => !items.has(key)) : [];
    const order = [...items.keys()];
    const moved = previous && order.join() !== [...previous.items.keys()].join();
    return {
      snapshotId: id, reset: !previous, changes, removed, elementCount: items.size,
      ...(moved ? { order } : {}), ...(items.size === maxElements ? { limitReached: true } : {}),
    };
  }

  if (compact) {
    const lines = [
      "[UNTRUSTED_PAGE_SNAPSHOT]",
      `Title: ${document.title || ""}`,
      `URL: ${location.href}`,
      `Scope: ${scopedSelector || "document"} | Elements: ${collected.length} | ScrollY: ${scrollInfo.y}/${scrollInfo.maxY}`,
    ];
    if (headings.length > 0) {
      lines.push(`Headings: ${headings.join(" | ")}`);
    }
    for (const item of collected) {
      const kind = item.type ? `${item.tag}(${item.type})` : item.role !== item.tag ? `${item.tag}/${item.role}` : item.tag;
      const parts = [`[${item.ref}]`, kind];
      if (item.name) parts.push(`"${item.name}"`);
      else if (item.placeholder) parts.push(`placeholder="${item.placeholder}"`);
      if (item.type === "file") {
        parts.push("use browser_set_files", `selected=${item.fileCount}`);
        if (item.hidden) parts.push("[hidden]");
        if (item.accept) parts.push(`accept="${item.accept}"`);
        if (item.multiple) parts.push("[multiple]");
      }
      if (item.disabled) parts.push("[disabled]");
      if (item.checked !== undefined) parts.push(item.checked === "mixed" ? "[mixed]" : item.checked ? "[checked]" : "[unchecked]");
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
    if (options?.reportErrors) return { ok: false, error: `Selector not found: ${selector}` };
    throw new Error(`Selector not found: ${selector}`);
  }

  let history;
  if (options?.conversation) {
    const { header, recipient, outgoing } = options.conversation;
    const headers = root.querySelectorAll(header);
    if (!selector || document.querySelectorAll(selector).length !== 1 || headers.length !== 1 ||
        !headers[0].getClientRects().length || headers[0].innerText.trim() !== recipient.trim()) {
      if (options.reportErrors) return { ok: false, error: "Conversation target ambiguous or recipient mismatch." };
      throw new Error("Conversation target ambiguous or recipient mismatch.");
    }
    const count = [...root.querySelectorAll(outgoing)].filter(el => el.getClientRects().length).length;
    history = { recipient, renderedOutgoing: count, priorContact: count ? "observed" : "unknown" };
  }

  const rawText = (root.innerText || root.textContent || "")
    .replace(/\r\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const slice = rawText.slice(offset, offset + maxChars);
  return {
    title: document.title || "",
    url: location.href,
    ...(history ? { history } : {}),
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

  if (el.matches(":disabled") || el.closest('[aria-disabled="true"]')) {
    return { ok: false, error: "Click target is disabled." };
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

  if (el.matches(":disabled, [readonly]") || el.closest('[aria-disabled="true"]')) {
    return { ok: false, error: "Input cannot be edited." };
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
    const proceed = el.dispatchEvent(new KeyboardEvent("keydown", keyOpts));
    el.dispatchEvent(new KeyboardEvent("keypress", keyOpts));
    el.dispatchEvent(new KeyboardEvent("keyup", keyOpts));
    const form = el.closest("form");
    if (proceed && form && typeof form.requestSubmit === "function") form.requestSubmit();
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
export async function injectedFillForm(options) {
  let cachedRoots = null;
  const findTarget = (ref, selector) => {
    const query = ref ? `[data-mcp-pilot-ref="${CSS.escape(ref)}"]` : selector;
    if (!query) return null;
    const direct = document.querySelector(query);
    if (direct) return direct;
    if (!cachedRoots) {
      cachedRoots = [];
      const queue = [document];
      for (let i = 0; i < queue.length; i += 1) {
        for (const node of queue[i].querySelectorAll("*")) {
          if (node.shadowRoot) {
            cachedRoots.push(node.shadowRoot);
            queue.push(node.shadowRoot);
          }
        }
      }
    }
    for (const sr of cachedRoots) {
      const hit = sr.querySelector(query);
      if (hit) return hit;
    }
    return null;
  };

  const fields = Array.isArray(options?.fields) ? options.fields : [];
  const results = [];
  let lastEl = null;
  let touchedPassword = false;

  const checkDeadline = () => {
    if (Date.now() >= options.deadlineAt) throw new Error("Form deadline reached. Verify partially applied fields.");
  };
  for (const field of fields) {
    checkDeadline();
    const el = findTarget(field.ref, field.selector);
    if (!el) {
      throw new Error(`Form field not found (${field.ref || field.selector}).`);
    }
    lastEl = el;
    el.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
    if (typeof el.focus === "function") el.focus({ preventScroll: true });

    const tag = el.tagName.toLowerCase();
    const type = tag === "input" ? (el.getAttribute("type") || "text").toLowerCase() : "";

    const nativeChoice = tag === "input" && ["checkbox", "radio"].includes(type);
    const role = nativeChoice ? type : el.getAttribute("role");
    if (["checkbox", "radio", "switch"].includes(role)) {
      if (typeof field.value !== "boolean") throw new Error("Choice fields require a boolean.");
      const desired = field.value;
      const read = () => nativeChoice ? (el.indeterminate ? "mixed" : String(el.checked)) : el.getAttribute("aria-checked");
      if (read() !== String(desired)) {
        if (el.disabled || el.getAttribute("aria-disabled") === "true" ||
            !["true", "false", "mixed"].includes(read()) || (role === "radio" && !desired)) {
          throw new Error("Cannot safely change this choice. Check its state or select another radio.");
        }
        el.click();
        for (let i = 0; i < 10 && read() !== String(desired); i++) await new Promise(r => setTimeout(r, 25));
        if (!el.isConnected || read() !== String(desired)) throw new Error("Choice change unverified. Refresh the snapshot.");
      }
      results.push({ target: field.ref || field.selector, type: role, checked: desired });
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

  checkDeadline();
  let submitted = false;
  if (options?.submitRef || options?.submitSelector) {
    const btn = findTarget(options.submitRef, options.submitSelector);
    if (!btn) {
      throw new Error(`Submit element not found (${options.submitRef || options.submitSelector}).`);
    }
    if (btn.matches(":disabled") || btn.closest('[aria-disabled="true"]')) {
      return { ok: false, error: "Submit target is disabled." };
    }
    btn.scrollIntoView({ behavior: "instant", block: "center", inline: "center" });
    btn.click();
    submitted = true;
  } else if (options?.pressEnterOnLast && lastEl) {
    const keyOpts = { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true };
    const proceed = lastEl.dispatchEvent(new KeyboardEvent("keydown", keyOpts));
    lastEl.dispatchEvent(new KeyboardEvent("keyup", keyOpts));
    const form = lastEl.closest("form");
    if (proceed && form && typeof form.requestSubmit === "function") form.requestSubmit();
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
  const proceed = target.dispatchEvent(new KeyboardEvent("keydown", init));
  target.dispatchEvent(new KeyboardEvent("keypress", init));
  target.dispatchEvent(new KeyboardEvent("keyup", init));

  if (proceed && key === "Enter" && target.closest?.("form")) target.closest("form").requestSubmit();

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
  if (options?.selector && !document.querySelector(String(options.selector))) {
    return { matched: false };
  }
  if (options?.text || options?.textGone) {
    const bodyText = document.body?.innerText || "";
    if (options?.text && !bodyText.includes(String(options.text))) {
      return { matched: false };
    }
    if (options?.textGone && bodyText.includes(String(options.textGone))) {
      return { matched: false };
    }
  }
  return { matched: true, url: location.href, title: document.title || "" };
}

/**
 * Wait inside the tab using a MutationObserver + short fallback poll for up to sliceMs.
 * Resolves as soon as the condition matches, avoiding 250ms blind-poll latency and excess IPC calls.
 */
export function injectedWaitForSlice(options) {
  const selector = options?.selector ? String(options.selector) : "";
  const wantedText = options?.text ? String(options.text) : "";
  const goneText = options?.textGone ? String(options.textGone) : "";
  const sliceMs = Math.min(Math.max(Number(options?.sliceMs) || 1500, 100), 5000);

  const checkNow = () => {
    const scope = options?.scope ? document.querySelector(options.scope) : document;
    if (!scope || (selector && !scope.querySelector(selector))) return false;
    if (wantedText || goneText) {
      const bodyText = (scope === document ? document.body : scope)?.innerText || "";
      if (wantedText && !bodyText.includes(wantedText)) return false;
      if (goneText && bodyText.includes(goneText)) return false;
    }
    return true;
  };

  if (checkNow()) {
    return { matched: true, url: location.href, title: document.title || "" };
  }

  return new Promise((resolve) => {
    let settled = false;
    let microPending = false;
    let lastCheckAt = Date.now();
    let observer = null;
    let pollTimer = null;
    let sliceTimer = null;
    let trailingTimer = null;

    const finish = (matched) => {
      if (settled) return;
      settled = true;
      if (observer) observer.disconnect();
      if (pollTimer) clearInterval(pollTimer);
      if (sliceTimer) clearTimeout(sliceTimer);
      if (trailingTimer) clearTimeout(trailingTimer);
      resolve(
        matched
          ? { matched: true, url: location.href, title: document.title || "" }
          : { matched: false }
      );
    };

    const runCheck = () => {
      lastCheckAt = Date.now();
      if (!settled && checkNow()) finish(true);
    };

    const scheduleCheck = () => {
      if (settled) return;
      const elapsed = Date.now() - lastCheckAt;
      if (elapsed >= 24) {
        if (!microPending) {
          microPending = true;
          queueMicrotask(() => {
            microPending = false;
            runCheck();
          });
        }
      } else if (!trailingTimer) {
        trailingTimer = setTimeout(() => {
          trailingTimer = null;
          runCheck();
        }, 24 - elapsed);
      }
    };

    const root = document.documentElement || document.body;
    if (root && typeof MutationObserver === "function") {
      observer = new MutationObserver(scheduleCheck);
      observer.observe(root, {
        childList: true,
        subtree: true,
        ...(wantedText || goneText ? { characterData: true } : {}),
        ...(selector ? { attributes: true } : {}),
      });
    }

    pollTimer = setInterval(() => {
      if (checkNow()) finish(true);
    }, 200);

    sliceTimer = setTimeout(() => finish(checkNow()), sliceMs);
  });
}


// Self-contained for chrome.scripting.executeScript. No page-supplied code is run.
export function injectedObserve(options) {
  try {
    const nodes = document.querySelectorAll(options.selector);
    if (nodes.length > 1) return { ok: false, error: "Ambiguous target. Use a unique selector." };
    const node = nodes[0];
    if (!node) return { matched: false };
    if (!options.stable) {
      const visible = node.getClientRects().length > 0 && getComputedStyle(node).visibility === "visible";
      const matched = options.filename !== undefined
        ? node.type === "file" && [...node.files].some(file => file.name === options.filename)
        : visible && (options.text === undefined || node.innerText?.includes(options.text)) &&
          (options.checked === undefined || (node.matches('input[type="checkbox"],input[type="radio"]')
            ? !node.indeterminate && node.checked === options.checked
            : node.getAttribute("aria-checked") === String(options.checked)));
      return { matched: Boolean(matched) };
    }
    return new Promise(resolve => {
      let quiet;
      const finish = matched => {
        observer.disconnect();
        clearTimeout(quiet);
        clearTimeout(limit);
        resolve({ matched });
      };
      const restart = () => {
        clearTimeout(quiet);
        quiet = setTimeout(() => finish(node.isConnected && document.querySelectorAll(options.selector).length === 1 &&
          document.querySelector(options.selector) === node && node.getAttribute("aria-busy") !== "true"), options.quietMs);
      };
      const observer = new MutationObserver(restart);
      observer.observe(node, { subtree: true, childList: true, characterData: true, attributes: true });
      const limit = setTimeout(() => finish(false), options.sliceMs);
      restart();
    });
  } catch {
    return { ok: false, error: "Invalid target selector." };
  }
}

export function injectedExtract({ selector, fields, maxRows }) {
  try {
    const rows = document.querySelectorAll(selector);
    if (!rows.length) return { ok: false, error: "No rows matched the requested selector." };
    const data = [];
    for (const row of rows) {
      if (data.length === maxRows) break;
      data.push(Object.fromEntries(Object.entries(fields).map(([key, css]) => {
        const el = css === ":scope" ? row : row.querySelector(css);
        return [key, el?.innerText?.trim().slice(0, 300) ?? null];
      })));
    }
    return { rows: data, truncated: rows.length > data.length, url: location.href, title: document.title };
  } catch {
    return { ok: false, error: "Invalid row or field selector." };
  }
}
