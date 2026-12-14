/**
 * Browser MCP (Multi-Agent Chrome Bridge) — English-only 3-tab Side Panel Controller.
 * Zero inline scripts, strict CSP compliant.
 */

const keepalivePort = chrome.runtime.connect({ name: "sidepanel-keepalive" });
keepalivePort.onDisconnect.addListener(() => {});

const MODE_DESCRIPTIONS = {
  full: "Allow clicks, typing, sign-in, and tab management.",
  confirm: "Read freely. Approve clicks, typing, and navigation before running.",
  readonly: "Allow page reads, snapshots, and screenshots only.",
};

const els = {
  statusPill: document.getElementById("status-pill"),
  statusText: document.getElementById("status-text"),
  btnTheme: document.getElementById("btn-theme"),
  btnTakeover: document.getElementById("btn-takeover"),
  btnKill: document.getElementById("btn-kill"),
  btnReleaseKill: document.getElementById("btn-release-kill"),

  takeoverCard: document.getElementById("takeover-card"),
  takeoverReason: document.getElementById("takeover-reason"),
  takeoverUrl: document.getElementById("takeover-url"),
  btnTakeoverDone: document.getElementById("btn-takeover-done"),

  approvalCard: document.getElementById("approval-card"),
  approvalTool: document.getElementById("approval-tool"),
  approvalUrl: document.getElementById("approval-url"),
  btnApprove: document.getElementById("btn-approve"),
  btnDeny: document.getElementById("btn-deny"),

  tabBtns: Array.from(document.querySelectorAll(".tab-btn")),
  panels: {
    connect: document.getElementById("panel-connect"),
    safety: document.getElementById("panel-safety"),
    logs: document.getElementById("panel-logs"),
  },

  badgeTokenStep: document.getElementById("badge-token-step"),
  inputToken: document.getElementById("input-token"),
  btnToggleToken: document.getElementById("btn-toggle-token"),
  btnConnect: document.getElementById("btn-connect"),
  btnDisconnect: document.getElementById("btn-disconnect"),
  connError: document.getElementById("conn-error"),
  inputExtId: document.getElementById("input-ext-id"),
  btnCopyExtId: document.getElementById("btn-copy-ext-id"),
  chkAutoconnect: document.getElementById("chk-autoconnect"),

  hubRows: {
    antigravity: {
      port: document.getElementById("input-port-antigravity"),
      status: document.getElementById("hub-status-antigravity"),
      btn: document.getElementById("btn-hub-antigravity"),
    },
    opencode: {
      port: document.getElementById("input-port-opencode"),
      status: document.getElementById("hub-status-opencode"),
      btn: document.getElementById("btn-hub-opencode"),
    },
    codex: {
      port: document.getElementById("input-port-codex"),
      status: document.getElementById("hub-status-codex"),
      btn: document.getElementById("btn-hub-codex"),
    },
  },

  agentPills: Array.from(document.querySelectorAll(".agent-pill")),
  agentConfigCode: document.getElementById("agent-config-code"),
  btnCopyAgentConfig: document.getElementById("btn-copy-agent-config"),

  selectMode: document.getElementById("select-mode"),
  modeDescription: document.getElementById("mode-description"),
  chkTabGroup: document.getElementById("chk-tabgroup"),
  selectMaxTabs: document.getElementById("select-max-tabs"),
  selectIdleClose: document.getElementById("select-idle-close"),
  lblTabCapHint: document.getElementById("lbl-tab-cap-hint"),
  btnCloseAiTabs: document.getElementById("btn-close-ai-tabs"),
  chkBgTabs: document.getElementById("chk-bg-tabs"),
  chkHud: document.getElementById("chk-hud"),
  chkPaymentGuard: document.getElementById("chk-payment-guard"),
  selectDomainMode: document.getElementById("select-domain-mode"),
  textareaDenylist: document.getElementById("textarea-denylist"),
  btnSavePolicy: document.getElementById("btn-save-policy"),
  policySaved: document.getElementById("policy-saved"),

  auditNote: document.getElementById("audit-note"),
  selectAuditRetention: document.getElementById("select-audit-retention"),
  btnExportLogs: document.getElementById("btn-export-logs"),
  btnClearLogs: document.getElementById("btn-clear-logs"),
  auditList: document.getElementById("audit-list"),
};

let currentApprovalId = null;
let latestLogs = [];
let lastAuditSignature = "";
let activeAgent = "antigravity";

function sendBg(msg) {
  return chrome.runtime.sendMessage(msg).catch((err) => ({ ok: false, error: err?.message || "Extension error" }));
}

function getHubPort(hubId) {
  const defaults = { antigravity: 18765, opencode: 18767, codex: 18768, claude: 18765 };
  const row = els.hubRows[hubId];
  return Number(row?.port?.value) || defaults[hubId] || 18765;
}

function getAgentConfigText(agent) {
  const p = String(getHubPort(agent));
  const serverPath = "<absolute path to this Browser MCP clone>/server/index.mjs";
  const targetHint = {
    antigravity: "your Antigravity MCP config (~/.gemini/config/mcp_config.json)",
    opencode: "your OpenCode MCP config (opencode.json)",
    codex: "your Codex MCP config (~/.codex/config.toml)",
    claude: "your Claude MCP config (claude_desktop_config.json or .mcp.json)",
  }[agent] || "your MCP config";

  return `Add the "browser-mcp" stdio MCP server to ${targetHint} using my local Browser MCP installation. Keep existing servers and reload MCP. Use these settings:\n- command: node\n- args: ["${serverPath}"]\n- env: { "CHROME_MCP_PORT": "${p}" }`;
}

function renderAgentConfig() {
  els.agentConfigCode.textContent = getAgentConfigText(activeAgent);
}

function switchTab(tabName) {
  for (const btn of els.tabBtns) {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  }
  for (const [name, panel] of Object.entries(els.panels)) {
    panel.classList.toggle("hidden", name !== tabName);
  }
}

function showError(text) {
  if (!text) {
    els.connError.textContent = "";
    els.connError.classList.add("hidden");
    return;
  }
  els.connError.textContent = text;
  els.connError.classList.remove("hidden");
}

function flashPolicySaved(label = "Saved") {
  els.policySaved.textContent = label;
  setTimeout(() => {
    els.policySaved.textContent = "";
  }, 2000);
}

function updateModeDescription() {
  els.modeDescription.textContent = MODE_DESCRIPTIONS[els.selectMode.value] || MODE_DESCRIPTIONS.full;
}

function updateTabCapHint() {
  const val = Number(els.selectMaxTabs.value);
  els.lblTabCapHint.textContent =
    val === 0 ? "Unlimited AI tabs · Close anytime below" : "Oldest AI tab closes when limit is reached";
}

function updateDomainPlaceholder() {
  els.textareaDenylist.placeholder =
    els.selectDomainMode.value === "allowlist"
      ? "github.com\nlocalhost"
      : "bank.example.com\nvault.bitwarden.com";
}

function updateCloseAiTabsButton(count) {
  const n = Number(count) || 0;
  els.btnCloseAiTabs.textContent = `Close AI Tabs (${n})`;
  els.btnCloseAiTabs.disabled = n === 0;
}

function renderAuditLogs(logs) {
  latestLogs = logs;
  const sig = `${logs?.length || 0}:${logs?.[0]?.id || ""}:${logs?.[0]?.time || logs?.[0]?.ts || ""}`;
  if (sig === lastAuditSignature) return;
  lastAuditSignature = sig;
  els.auditList.textContent = "";
  if (!logs || logs.length === 0) {
    const li = document.createElement("li");
    li.className = "muted small";
    li.textContent = "No activity yet. AI tool calls appear here.";
    els.auditList.appendChild(li);
    return;
  }

  for (const entry of logs) {
    const li = document.createElement("li");
    li.className = "audit-item";

    const top = document.createElement("div");
    top.className = "audit-top";
    const tool = document.createElement("span");
    tool.className = "mono";
    const agentPrefix = entry.agent ? `[${entry.agent}] ` : "";
    tool.textContent = `${entry.ok === false ? "✗ " : "✓ "}${agentPrefix}${entry.tool || "action"}`;
    const time = document.createElement("span");
    time.className = "audit-time";
    const rawTime = entry.time || entry.ts;
    time.textContent = rawTime ? new Date(rawTime).toLocaleTimeString() : "";
    top.append(tool, time);
    li.appendChild(top);

    if (entry.url) {
      const urlEl = document.createElement("div");
      urlEl.className = "audit-url";
      urlEl.textContent = entry.url;
      li.appendChild(urlEl);
    }
    if (entry.error) {
      const errEl = document.createElement("div");
      errEl.className = "audit-err";
      errEl.textContent = entry.error;
      li.appendChild(errEl);
    }

    els.auditList.appendChild(li);
  }
}

function renderState(payload) {
  const { settings, runtimeState: rs, auditLogs, extensionId } = payload;
  if (!settings || !rs) return;

  if (extensionId) els.inputExtId.value = extensionId;
  for (const [hubId, row] of Object.entries(els.hubRows)) {
    const cfgPort = settings.hubs?.[hubId]?.port;
    if (cfgPort && document.activeElement !== row.port) {
      row.port.value = String(cfgPort);
    }
    const hubState = rs.hubs?.[hubId] || {};
    if (hubState.connected) {
      row.status.textContent = "Connected";
      row.btn.textContent = "Disconnect";
      row.btn.className = "btn btn-compact btn-secondary";
    } else if (hubState.connecting) {
      row.status.textContent = "Connecting...";
      row.btn.textContent = "Connecting";
      row.btn.className = "btn btn-compact btn-secondary";
    } else {
      row.status.textContent = settings.hubs?.[hubId]?.enabled === false ? "Paused" : "Offline";
      row.btn.textContent = "Connect";
      row.btn.className = "btn btn-compact btn-primary";
    }
  }
  renderAgentConfig();
  if (document.activeElement !== els.inputToken && settings.token) {
    els.inputToken.value = settings.token;
  }
  els.chkAutoconnect.checked = Boolean(settings.autoConnect);

  const hasToken = Boolean(settings.hasToken || settings.token?.trim().length >= 16);
  els.badgeTokenStep.textContent = rs.connected || hasToken ? "Paired" : "Step 1";

  els.selectMode.value = settings.permissionMode || "full";
  updateModeDescription();
  els.chkTabGroup.checked = settings.autoTabGroup !== false;
  els.selectMaxTabs.value = String(settings.maxAiTabs ?? 3);
  updateTabCapHint();
  els.selectIdleClose.value = String(settings.idleCloseMinutes ?? 0);
  els.chkBgTabs.checked = Boolean(settings.backgroundTabs);
  els.chkHud.checked = settings.showHud !== false;
  els.chkPaymentGuard.checked = settings.protectPaymentPages !== false;
  els.selectDomainMode.value = settings.domainPolicyMode || "denylist";
  updateDomainPlaceholder();
  els.selectAuditRetention.value = String(settings.auditRetentionHours ?? 168);

  if (document.activeElement !== els.textareaDenylist) {
    els.textareaDenylist.value = (settings.denylist || []).join("\n");
  }

  updateCloseAiTabsButton(rs.aiTabCount);

  els.statusPill.className = "status-pill";
  const takeoverActive = Boolean(rs.takeover?.active && !rs.killSwitchActive);
  if (rs.killSwitchActive) {
    els.statusPill.classList.add("status-stopped");
    els.statusText.textContent = "Stopped";
  } else if (takeoverActive) {
    els.statusPill.classList.add("status-takeover");
    els.statusText.textContent = "Your Turn";
  } else if (rs.connected) {
    els.statusPill.classList.add("status-online");
    els.statusText.textContent = "Connected";
  } else if (rs.connecting) {
    els.statusPill.classList.add("status-connecting");
    els.statusText.textContent = "Connecting...";
  } else {
    els.statusPill.classList.add("status-offline");
    els.statusText.textContent = "Disconnected";
  }

  els.btnConnect.classList.toggle("hidden", Boolean(rs.connected));
  els.btnDisconnect.classList.toggle("hidden", !rs.connected);
  els.btnTakeover.classList.toggle("hidden", !rs.connected || Boolean(rs.killSwitchActive) || takeoverActive);
  els.btnKill.classList.toggle("hidden", Boolean(rs.killSwitchActive));
  els.btnReleaseKill.classList.toggle("hidden", !rs.killSwitchActive);

  if (takeoverActive) {
    els.takeoverReason.textContent = rs.takeover.reason || "Complete your input, then click Done.";
    els.takeoverUrl.textContent = rs.takeover.tabUrl || "";
    els.takeoverCard.classList.remove("hidden");
  } else {
    els.takeoverCard.classList.add("hidden");
  }

  if (rs.lastError) showError(rs.lastError);

  if (rs.pendingApproval) {
    currentApprovalId = rs.pendingApproval.id;
    els.approvalTool.textContent = rs.pendingApproval.summary || rs.pendingApproval.tool;
    els.approvalUrl.textContent = rs.pendingApproval.tabUrl || "";
    els.approvalCard.classList.remove("hidden");
  } else {
    currentApprovalId = null;
    els.approvalCard.classList.add("hidden");
  }

  const metrics = payload.performance;
  if (metrics) {
    const format = m => `${m.calls} calls  /  ${m.failures} failed  /  ${m.pauses} paused  /  median ${m.medianMs} ms  /  p95 ${m.p95Ms} ms  /  ${(m.outputBytes / 1024).toFixed(1)} KiB`;
    document.getElementById("performance-summary").textContent = format(metrics);
    const rows = Object.entries(metrics.tools).map(([name, data]) => {
      const row = document.createElement("p");
      row.textContent = name.replace(/^browser_/, "") + "  " + format(data);
      return row;
    });
    document.getElementById("performance-tools").replaceChildren(...rows);
  }
  renderAuditLogs(auditLogs || []);
}

for (const btn of els.tabBtns) {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
}

for (const pill of els.agentPills) {
  pill.addEventListener("click", () => {
    activeAgent = pill.dataset.agent;
    for (const p of els.agentPills) p.classList.toggle("active", p === pill);
    renderAgentConfig();
  });
}

els.btnCopyAgentConfig.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(els.agentConfigCode.textContent);
    els.btnCopyAgentConfig.textContent = "Copied!";
    setTimeout(() => {
      els.btnCopyAgentConfig.textContent = "Copy Prompt";
    }, 1500);
  } catch {}
});

els.chkAutoconnect.addEventListener("change", async () => {
  const autoConnect = els.chkAutoconnect.checked;
  const res = await sendBg({ type: "SAVE_SETTINGS", payload: { autoConnect } });
  if (!res?.ok) {
    els.chkAutoconnect.checked = !autoConnect;
    showError(res?.error || "Could not save automatic connection settings.");
  }
});

for (const [hubId, row] of Object.entries(els.hubRows)) {
  row.port.addEventListener("input", renderAgentConfig);
  row.btn.addEventListener("click", async () => {
    showError("");
    const isConnected = row.btn.textContent === "Disconnect";
    if (isConnected) {
      await sendBg({ type: "DISCONNECT_HUB", hubId });
      return;
    }
    const port = Number(row.port.value) || getHubPort(hubId);
    const token = els.inputToken.value.trim();
    const autoConnect = els.chkAutoconnect.checked;
    const res = await sendBg({
      type: "CONNECT_HUB",
      hubId,
      payload: { token, autoConnect, port },
    });
    if (!res?.ok && res?.error) showError(res.error);
  });
}

els.btnToggleToken.addEventListener("click", () => {
  const isPwd = els.inputToken.type === "password";
  els.inputToken.type = isPwd ? "text" : "password";
  els.btnToggleToken.textContent = isPwd ? "Hide" : "Show";
});

els.btnCopyExtId.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(els.inputExtId.value);
    els.btnCopyExtId.textContent = "Copied";
    setTimeout(() => {
      els.btnCopyExtId.textContent = "Copy";
    }, 1500);
  } catch {}
});

els.btnConnect.addEventListener("click", async () => {
  showError("");
  const token = els.inputToken.value.trim();
  const autoConnect = els.chkAutoconnect.checked;
  const hubs = {
    antigravity: { port: getHubPort("antigravity"), enabled: true },
    opencode: { port: getHubPort("opencode"), enabled: true },
    codex: { port: getHubPort("codex"), enabled: true },
  };
  const res = await sendBg({ type: "CONNECT_ALL", payload: { token, autoConnect, hubs } });
  if (!res?.ok && res?.error) showError(res.error);
});

els.btnDisconnect.addEventListener("click", async () => {
  await sendBg({ type: "DISCONNECT_ALL" });
});

els.btnTakeover.addEventListener("click", async () => {
  await sendBg({ type: "TAKEOVER_START" });
});

els.btnTakeoverDone.addEventListener("click", async () => {
  await sendBg({ type: "TAKEOVER_DONE" });
});

els.btnKill.addEventListener("click", async () => {
  await sendBg({ type: "KILL_SWITCH" });
});

els.btnReleaseKill.addEventListener("click", async () => {
  await sendBg({ type: "RELEASE_KILL_SWITCH" });
});

els.btnApprove.addEventListener("click", async () => {
  if (!currentApprovalId) return;
  await sendBg({ type: "RESOLVE_APPROVAL", approvalId: currentApprovalId, approved: true });
});

els.btnDeny.addEventListener("click", async () => {
  if (!currentApprovalId) return;
  await sendBg({ type: "RESOLVE_APPROVAL", approvalId: currentApprovalId, approved: false });
});

els.selectMode.addEventListener("change", updateModeDescription);

els.selectMaxTabs.addEventListener("change", async () => {
  updateTabCapHint();
  const res = await sendBg({ type: "SAVE_SETTINGS", payload: { maxAiTabs: Number(els.selectMaxTabs.value) } });
  if (res?.ok) flashPolicySaved();
});

els.selectIdleClose.addEventListener("change", async () => {
  const res = await sendBg({ type: "SAVE_SETTINGS", payload: { idleCloseMinutes: Number(els.selectIdleClose.value) } });
  if (res?.ok) flashPolicySaved();
});

els.chkBgTabs.addEventListener("change", async () => {
  const res = await sendBg({ type: "SAVE_SETTINGS", payload: { backgroundTabs: els.chkBgTabs.checked } });
  if (res?.ok) flashPolicySaved();
});

els.selectDomainMode.addEventListener("change", updateDomainPlaceholder);

els.btnCloseAiTabs.addEventListener("click", async () => {
  const res = await sendBg({ type: "CLOSE_AI_TABS" });
  if (res?.ok) {
    updateCloseAiTabsButton(0);
    if (res.closedCount > 0) flashPolicySaved(`Closed ${res.closedCount} tab(s)`);
  }
});

els.btnSavePolicy.addEventListener("click", async () => {
  const denylist = els.textareaDenylist.value
    .split(/\r?\n/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const res = await sendBg({
    type: "SAVE_SETTINGS",
    payload: {
      permissionMode: els.selectMode.value,
      autoTabGroup: els.chkTabGroup.checked,
      maxAiTabs: Number(els.selectMaxTabs.value),
      idleCloseMinutes: Number(els.selectIdleClose.value),
      backgroundTabs: els.chkBgTabs.checked,
      showHud: els.chkHud.checked,
      protectPaymentPages: els.chkPaymentGuard.checked,
      domainPolicyMode: els.selectDomainMode.value,
      denylist,
      autoConnect: els.chkAutoconnect.checked,
    },
  });
  if (res?.ok) flashPolicySaved();
});

els.selectAuditRetention.addEventListener("change", async () => {
  const res = await sendBg({ type: "SAVE_SETTINGS", payload: { auditRetentionHours: Number(els.selectAuditRetention.value) } });
  if (res?.ok) {
    els.auditNote.textContent = "Password fields redacted · Retention updated";
    setTimeout(() => {
      els.auditNote.textContent = "Password fields are redacted.";
    }, 2000);
  }
});

els.btnClearLogs.addEventListener("click", async () => {
  await sendBg({ type: "CLEAR_LOGS" });
});

els.btnExportLogs.addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(latestLogs, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `browser-mcp-audit-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type === "STATE_UPDATE") {
    renderState(message);
  }
});

function resolveEffectiveTheme(pref) {
  if (pref === "light" || pref === "dark") return pref;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyTheme(pref) {
  const effective = resolveEffectiveTheme(pref);
  document.documentElement.dataset.theme = effective;
  els.btnTheme.textContent = effective === "dark" ? "Light" : "Dark";
}

chrome.storage.local.get(["uiTheme"], ({ uiTheme }) => {
  applyTheme(uiTheme || "system");
});

els.btnTheme.addEventListener("click", () => {
  const current = document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  const next = current === "dark" ? "light" : "dark";
  applyTheme(next);
  chrome.storage.local.set({ uiTheme: next });
});

renderAgentConfig();
const initial = await sendBg({ type: "GET_STATE" });
if (initial?.ok) {
  renderState(initial);
}
