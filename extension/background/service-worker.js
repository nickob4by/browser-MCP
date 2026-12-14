/**
 * Antigravity-Chrome (Antigravity Net.Coffee Extension) — Manifest V3 Service Worker
 *
 * Security & MV3 reliability guarantees:
 * - Zero global-only persistent state (settings/logs in chrome.storage.local,
 *   ephemeral runtime/approval status synced to chrome.storage.session).
 * - Connects ONLY to ws://127.0.0.1:<port>/bridge using first-frame Pairing Token auth.
 * - Hard-blocks privileged schemes (chrome://, chrome-extension://, file://, javascript:, data:).
 * - Enforces Permission Mode (full / confirm / readonly), Domain Denylist (including tab switch/close),
 *   and instant Kill Switch.
 * - Redacts password values in local audit logs — both heuristically AND whenever DOM confirms
 *   target input type === "password" (even when targeted only by ref).
 * - Reconciles live WebSocket state across MV3 worker restarts + chrome.runtime.onStartup auto-reconnect.
 */
import {
  injectedObserve, injectedExtract,
  injectedCheckWaitCondition,
  injectedClearHud,
  injectedClick,
  injectedFillForm,
  injectedHover,
  injectedPressKey,
  injectedReadPage,
  injectedScroll,
  injectedSelect,
  injectedShowHud,
  injectedSnapshot,
  injectedType,
  injectedWaitForSlice,
} from "./dom-actions.js";

import { measure, stats, checkpoint, consume, forgetPending } from "./workflow-state.js";

const DEFAULT_HUBS = {
  antigravity: { label: "Antigravity", port: 18765, groupTitle: "antigravity", groupColor: "purple", enabled: true },
  opencode: { label: "OpenCode", port: 18767, groupTitle: "opencode", groupColor: "blue", enabled: true },
  codex: { label: "Codex", port: 18768, groupTitle: "codex", groupColor: "green", enabled: true },
};

const DEFAULT_SETTINGS = {
  port: 18765,
  hubs: DEFAULT_HUBS,
  token: "",
  autoConnect: true,
  permissionMode: "full", // "full" | "confirm" | "readonly"
  showHud: true,
  autoTabGroup: true,
  maxAiTabs: 3, // 0 = unlimited, 1 | 2 | 3 | 5
  idleCloseMinutes: 0, // 0 = off, 5 | 15 | 30
  backgroundTabs: true, // true = open AI tabs in background without stealing focus
  domainPolicyMode: "denylist", // "denylist" | "allowlist"
  protectPaymentPages: true,
  auditRetentionHours: 168, // 0 = manual, 1, 8, 24, 168 (7d), 720 (30d)
  dismissedQuickstart: false,
  denylist: [],
  uiLang: "en",
};

const ALLOWED_AUDIT_RETENTION_HOURS = new Set([0, 1, 8, 24, 168, 720]);
const ALLOWED_MAX_AI_TABS = new Set([0, 1, 2, 3, 5]);
const ALLOWED_IDLE_CLOSE_MINUTES = new Set([0, 5, 15, 30]);

const READ_ONLY_TOOLS = new Set([
  "browser_status",
  "browser_list_tabs",
  "browser_snapshot",
  "browser_read_page",
  "browser_batch_read",
  "browser_batch_extract",
  "browser_verify_action",
  "browser_snapshot_diff",
  "browser_wait_until_stable",
  "browser_performance_stats",
  "browser_hover",
  "browser_scroll",
  "browser_wait_for",
  "browser_screenshot",
  "browser_request_takeover",
]);

const BUILTIN_PAYMENT_HOSTS = [
  "alipay.com",
  "pay.weixin.qq.com",
  "wx.tenpay.com",
  "checkout.stripe.com",
  "paypal.com",
  "icbc.com.cn",
  "cmbchina.com",
  "ccb.com",
  "abchina.com",
  "boc.cn",
  "bankcomm.com",
];

const BUILTIN_PAYMENT_PATHS = ["/checkout", "/cashier", "/pay/", "/payment", "/billing/pay"];

const RECONNECT_ALARM = "chrome-mcp-pilot-watchdog";
const AUDIT_PRUNE_ALARM = "antigravity-chrome-audit-prune";
const IDLE_TAB_CLEANUP_ALARM = "antigravity-chrome-idle-tabs";
const MAX_AUDIT_ENTRIES = 200;

const hubSockets = new Map(); // hubId -> { ws, heartbeatTimer }
const pendingApprovals = new Map();
const takeoverWaiters = new Set(); // { resolve, reject }

// Synchronous top-level MV3 setup
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});

function sanitizeSettingsPatch(raw = {}) {
  const clean = {};
  if (raw.port !== undefined) {
    const p = Number(raw.port);
    if (Number.isInteger(p) && p >= 1024 && p <= 65535) clean.port = p;
  }
  if (typeof raw.token === "string") {
    clean.token = raw.token.trim().slice(0, 256);
  }
  if (raw.autoConnect !== undefined) {
    clean.autoConnect = Boolean(raw.autoConnect);
  }
  if (["full", "confirm", "readonly"].includes(raw.permissionMode)) {
    clean.permissionMode = raw.permissionMode;
  }
  if (raw.showHud !== undefined) {
    clean.showHud = Boolean(raw.showHud);
  }
  if (raw.autoTabGroup !== undefined) {
    clean.autoTabGroup = Boolean(raw.autoTabGroup);
  }
  if (raw.maxAiTabs !== undefined) {
    const cap = Number(raw.maxAiTabs);
    if (ALLOWED_MAX_AI_TABS.has(cap)) {
      clean.maxAiTabs = cap;
    }
  }
  if (raw.idleCloseMinutes !== undefined) {
    const mins = Number(raw.idleCloseMinutes);
    if (ALLOWED_IDLE_CLOSE_MINUTES.has(mins)) {
      clean.idleCloseMinutes = mins;
    }
  }
  if (raw.backgroundTabs !== undefined) {
    clean.backgroundTabs = Boolean(raw.backgroundTabs);
  }
  if (["denylist", "allowlist"].includes(raw.domainPolicyMode)) {
    clean.domainPolicyMode = raw.domainPolicyMode;
  }
  if (raw.protectPaymentPages !== undefined) {
    clean.protectPaymentPages = Boolean(raw.protectPaymentPages);
  }
  if (raw.auditRetentionHours !== undefined) {
    const hrs = Number(raw.auditRetentionHours);
    if (ALLOWED_AUDIT_RETENTION_HOURS.has(hrs)) {
      clean.auditRetentionHours = hrs;
    }
  }
  if (raw.dismissedQuickstart !== undefined) {
    clean.dismissedQuickstart = Boolean(raw.dismissedQuickstart);
  }
  if (Array.isArray(raw.denylist)) {
    clean.denylist = Array.from(
      new Set(
        raw.denylist
          .map((item) => String(item || "").trim().toLowerCase().slice(0, 128))
          .filter(Boolean)
      )
    ).slice(0, 200);
  }
  if (["auto", "zh", "en"].includes(raw.uiLang)) {
    clean.uiLang = raw.uiLang;
  }
  if (raw.hubs && typeof raw.hubs === "object") {
    const cleanHubs = {};
    for (const [hubId, def] of Object.entries(DEFAULT_HUBS)) {
      const incoming = raw.hubs[hubId] || {};
      const p = Number(incoming.port);
      cleanHubs[hubId] = {
        ...def,
        port: Number.isInteger(p) && p >= 1024 && p <= 65535 ? p : def.port,
        enabled: incoming.enabled !== undefined ? Boolean(incoming.enabled) : def.enabled,
      };
    }
    clean.hubs = cleanHubs;
  }
  return clean;
}

async function getSettings() {
  const { settings } = await chrome.storage.local.get({ settings: DEFAULT_SETTINGS });
  const mergedHubs = {};
  for (const [hubId, def] of Object.entries(DEFAULT_HUBS)) {
    mergedHubs[hubId] = { ...def, ...(settings?.hubs?.[hubId] || {}) };
  }
  if (settings?.port && !settings?.hubs?.antigravity?.port) {
    mergedHubs.antigravity.port = settings.port;
  }
  return { ...DEFAULT_SETTINGS, ...(settings || {}), hubs: mergedHubs };
}

async function saveSettings(partial) {
  const current = await getSettings();
  const sanitized = sanitizeSettingsPatch(partial);
  const nextHubs = sanitized.hubs
    ? sanitized.hubs
    : current.hubs;
  if (sanitized.port && !sanitized.hubs) {
    nextHubs.antigravity = { ...nextHubs.antigravity, port: sanitized.port };
  }
  const next = { ...current, ...sanitized, hubs: nextHubs };
  await chrome.storage.local.set({ settings: next });
  await broadcastState({ settings: next });
  return next;
}

async function getRuntimeState() {
  const { runtimeState } = await chrome.storage.session.get({
    runtimeState: {
      connected: false,
      connecting: false,
      killSwitchActive: false,
      lastError: "",
      connectedAt: null,
      pendingApproval: null,
      takeover: null,
      hubs: {},
    },
  });
  const prevHubs = runtimeState.hubs || {};
  const nextHubs = {};
  let anyConnected = false;
  let anyConnecting = false;
  let changed = false;

  for (const hubId of Object.keys(DEFAULT_HUBS)) {
    const entry = hubSockets.get(hubId);
    const ws = entry?.ws || null;
    const liveConnected = Boolean(entry?.authenticated && ws?.readyState === WebSocket.OPEN);
    const liveConnecting = Boolean(ws && (ws.readyState === WebSocket.CONNECTING || (ws.readyState === WebSocket.OPEN && !liveConnected)));
    const prev = prevHubs[hubId] || { connected: false, connecting: false, lastError: "", connectedAt: null };
    if (prev.connected !== liveConnected || prev.connecting !== liveConnecting) {
      changed = true;
    }
    nextHubs[hubId] = {
      ...prev,
      connected: liveConnected,
      connecting: liveConnecting,
      ...(liveConnected ? {} : { connectedAt: null }),
    };
    if (liveConnected) anyConnected = true;
    if (liveConnecting) anyConnecting = true;
  }

  const liveAnyConnecting = anyConnecting && !anyConnected;
  if (changed || runtimeState.connected !== anyConnected || runtimeState.connecting !== liveAnyConnecting) {
    const reconciled = {
      ...runtimeState,
      connected: anyConnected,
      connecting: liveAnyConnecting,
      hubs: nextHubs,
      ...(anyConnected ? {} : { connectedAt: null }),
    };
    await chrome.storage.session.set({ runtimeState: reconciled });
    await updateActionBadge(reconciled);
    return reconciled;
  }
  return { ...runtimeState, hubs: nextHubs };
}

async function updateRuntimeState(partial) {
  const prev = await getRuntimeState();
  const next = { ...prev, ...partial };
  await chrome.storage.session.set({ runtimeState: next });
  await updateActionBadge(next);
  await broadcastState();
  return next;
}

const DEFAULT_ACTION_ICONS = {
  16: "icons/icon-16.png",
  48: "icons/icon-48.png",
  128: "icons/icon-128.png",
};

const ONLINE_ACTION_ICONS = {
  16: "icons/icon-16-on.png",
  48: "icons/icon-48-on.png",
  128: "icons/icon-128-on.png",
};

async function updateActionBadge(state) {
  try {
    if (state.killSwitchActive) {
      await chrome.action.setIcon({ path: DEFAULT_ACTION_ICONS });
      await chrome.action.setBadgeText({ text: "×" });
      await chrome.action.setBadgeBackgroundColor({ color: "#e11d48" });
      await chrome.action.setBadgeTextColor?.({ color: "#ffffff" });
      await chrome.action.setTitle({ title: "Browser MCP · Stopped (Click to resume)" });
    } else if (state.takeover?.active) {
      await chrome.action.setIcon({ path: ONLINE_ACTION_ICONS });
      await chrome.action.setBadgeText({ text: "||" });
      await chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
      await chrome.action.setBadgeTextColor?.({ color: "#ffffff" });
      await chrome.action.setTitle({ title: "Browser MCP · Your Turn (Click Done when ready)" });
    } else if (state.connected) {
      await chrome.action.setIcon({ path: ONLINE_ACTION_ICONS });
      await chrome.action.setBadgeText({ text: "" });
      await chrome.action.setTitle({ title: "Browser MCP · Connected" });
    } else if (state.connecting) {
      await chrome.action.setIcon({ path: DEFAULT_ACTION_ICONS });
      await chrome.action.setBadgeText({ text: "·" });
      await chrome.action.setBadgeBackgroundColor({ color: "#4f46d9" });
      await chrome.action.setBadgeTextColor?.({ color: "#ffffff" });
      await chrome.action.setTitle({ title: "Browser MCP · Connecting..." });
    } else {
      await chrome.action.setIcon({ path: DEFAULT_ACTION_ICONS });
      await chrome.action.setBadgeText({ text: "" });
      await chrome.action.setTitle({ title: "Browser MCP · Chrome Bridge" });
    }
  } catch {}
}

function pruneAuditLogs(logs = [], retentionHours = 168, nowMs = Date.now()) {
  if (!Array.isArray(logs)) return [];
  if (!retentionHours || retentionHours <= 0) return logs;
  const cutoff = nowMs - retentionHours * 3_600_000;
  return logs.filter((entry) => {
    const ts = Date.parse(entry?.time || "");
    return Number.isFinite(ts) && ts >= cutoff;
  });
}

async function pruneStoredAuditLogs(retentionHoursOverride = null) {
  const settings = retentionHoursOverride === null ? await getSettings() : null;
  const retentionHours =
    retentionHoursOverride !== null ? retentionHoursOverride : settings.auditRetentionHours;
  const { auditLogs = [] } = await chrome.storage.local.get({ auditLogs: [] });
  const pruned = pruneAuditLogs(auditLogs, retentionHours);
  if (pruned.length !== auditLogs.length) {
    await chrome.storage.local.set({ auditLogs: pruned });
  }
  return pruned;
}

async function appendAuditLog(entry, prefetchedSettings = null) {
  const [settings, { auditLogs = [] }] = await Promise.all([
    prefetchedSettings ? Promise.resolve(prefetchedSettings) : getSettings(),
    chrome.storage.local.get({ auditLogs: [] }),
  ]);
  const next = pruneAuditLogs(
    [
      {
        id: crypto.randomUUID(),
        time: new Date().toISOString(),
        ...entry,
      },
      ...auditLogs,
    ],
    settings.auditRetentionHours
  ).slice(0, MAX_AUDIT_ENTRIES);
  await chrome.storage.local.set({ auditLogs: next });
  await broadcastState({ settings, auditLogs: next });
}

function publicSettingsView(settings) {
  const { token, ...rest } = settings;
  return {
    ...rest,
    hasToken: Boolean(token && token.length >= 16),
  };
}

async function syncIdleCleanupAlarm(idleCloseMinutes) {
  try {
    if (idleCloseMinutes && idleCloseMinutes > 0) {
      await chrome.alarms.create(IDLE_TAB_CLEANUP_ALARM, { periodInMinutes: 1 });
    } else {
      await chrome.alarms.clear(IDLE_TAB_CLEANUP_ALARM);
    }
  } catch {}
}

async function getManagedAiTabIds() {
  const { managedAiTabs = [] } = await chrome.storage.session.get({ managedAiTabs: [] });
  return Array.isArray(managedAiTabs) ? managedAiTabs.filter((id) => Number.isInteger(id) && id > 0) : [];
}

async function saveManagedAiTabIds(ids) {
  const unique = Array.from(new Set(ids.filter((id) => Number.isInteger(id) && id > 0)));
  await chrome.storage.session.set({ managedAiTabs: unique });
  return unique;
}

async function touchToolActivity() {
  await chrome.storage.session.set({ lastToolActivityAt: Date.now() }).catch(() => {});
}

async function reconcileManagedTabs() {
  const [savedIds, allTabs] = await Promise.all([
    getManagedAiTabIds(),
    chrome.tabs.query({}).catch(() => []),
  ]);
  const liveById = new Map(allTabs.map((t) => [t.id, t]));
  const liveManagedIds = savedIds.filter((id) => {
    const tab = liveById.get(id);
    return Boolean(tab && !tab.pinned);
  });
  if (liveManagedIds.length !== savedIds.length) {
    await saveManagedAiTabIds(liveManagedIds);
  }
  return { managedIds: liveManagedIds, allTabs, liveById };
}

async function getAntigravityGroupTabIds(allTabs = null) {
  if (!chrome.tabGroups?.query) return [];
  try {
    const titles = new Set([
      ...Object.values(DEFAULT_HUBS).map((h) => h.groupTitle),
      "AI",
      "Antigravity",
    ]);
    const allGroups = await chrome.tabGroups.query({});
    const groupIds = new Set(allGroups.filter((g) => titles.has(g.title)).map((g) => g.id));
    if (groupIds.size === 0) return [];
    const tabs = allTabs || (await chrome.tabs.query({}));
    return tabs.filter((t) => t.id && !t.pinned && groupIds.has(t.groupId)).map((t) => t.id);
  } catch {
    return [];
  }
}

async function getAiTabStats() {
  const { managedIds, allTabs } = await reconcileManagedTabs();
  const groupIds = await getAntigravityGroupTabIds(allTabs);
  const closeable = new Set([...managedIds, ...groupIds]);
  return {
    managedCount: managedIds.length,
    groupCount: groupIds.length,
    closeableCount: closeable.size,
  };
}

async function ownsWindow(tab) {
  const key = `aiWindowForTab:${tab.id}`;
  const saved = await chrome.storage.session.get({ [key]: null });
  return saved[key] === tab.windowId;
}

async function safeRemoveTabs(tabIds) {
  const uniqueIds = Array.from(new Set(tabIds.filter((id) => Number.isInteger(id) && id > 0)));
  if (uniqueIds.length === 0) return [];
  const allTabs = await chrome.tabs.query({}).catch(() => []);
  const liveById = new Map(allTabs.map((t) => [t.id, t]));
  const toClose = uniqueIds.filter((id) => liveById.has(id));
  if (toClose.length === 0) return [];

  // Prevent accidentally closing an entire Chrome window if all its tabs are in toClose
  const byWindowTotal = new Map();
  const byWindowClose = new Map();
  for (const t of allTabs) {
    byWindowTotal.set(t.windowId, (byWindowTotal.get(t.windowId) || 0) + 1);
  }
  for (const id of toClose) {
    const wId = liveById.get(id).windowId;
    byWindowClose.set(wId, (byWindowClose.get(wId) || 0) + 1);
  }
  for (const [wId, closeCount] of byWindowClose.entries()) {
    if (closeCount >= (byWindowTotal.get(wId) || 0)) {
      // Closing the last managed tab should also close its dedicated window.
      const windowTabs = allTabs.filter((tab) => tab.windowId === wId);
      if (windowTabs.length === 1 && await ownsWindow(windowTabs[0])) continue;
      await chrome.tabs.create({ windowId: wId, active: false }).catch(() => {});
    }
  }

  await chrome.tabs.remove(toClose).catch(async () => {
    for (const id of toClose) {
      await chrome.tabs.remove(id).catch(() => {});
    }
  });

  const closedSet = new Set(toClose);
  const prevManaged = await getManagedAiTabIds();
  await saveManagedAiTabIds(prevManaged.filter((id) => !closedSet.has(id)));
  return toClose;
}

async function enforceAiTabCapBeforeOpen(settings) {
  const cap = Number(settings?.maxAiTabs) || 0;
  if (cap <= 0) return [];
  const { managedIds, liveById } = await reconcileManagedTabs();
  if (managedIds.length < cap) return [];

  const needToClose = managedIds.length - cap + 1;
  // Prefer evicting oldest inactive AI-opened tabs first, then oldest active AI-opened tabs
  const ordered = [
    ...managedIds.filter((id) => !liveById.get(id)?.active),
    ...managedIds.filter((id) => liveById.get(id)?.active),
  ];
  const victims = ordered.slice(0, needToClose);
  return await safeRemoveTabs(victims);
}

async function closeAllAiTabs({ includeGroupTabs = true, reason = "manual" } = {}) {
  const { managedIds, allTabs } = await reconcileManagedTabs();
  const groupIds = includeGroupTabs ? await getAntigravityGroupTabIds(allTabs) : [];
  const targets = Array.from(new Set([...managedIds, ...groupIds]));
  if (targets.length === 0) {
    await broadcastState();
    return { ok: true, closedCount: 0, closedTabIds: [] };
  }
  const closedTabIds = await safeRemoveTabs(targets);
  await appendAuditLog({
    tool: reason === "idle" ? "IDLE_AUTO_CLOSE_TABS" : "CLOSE_AI_TABS",
    ok: true,
    args: { closedCount: closedTabIds.length, reason },
  });
  return { ok: true, closedCount: closedTabIds.length, closedTabIds };
}

async function broadcastState(prefetched = null) {
  try {
    if (typeof chrome.runtime.getContexts === "function") {
      const panels = await chrome.runtime.getContexts({ contextTypes: ["SIDE_PANEL"] });
      if (!panels || panels.length === 0) return;
    }
    const [settings, runtimeState, auditStore, aiTabStats] = await Promise.all([
      prefetched?.settings ? Promise.resolve(prefetched.settings) : getSettings(),
      prefetched?.runtimeState ? Promise.resolve(prefetched.runtimeState) : getRuntimeState(),
      prefetched?.auditLogs
        ? Promise.resolve({ auditLogs: prefetched.auditLogs })
        : chrome.storage.local.get({ auditLogs: [] }),
      getAiTabStats(),
    ]);
    const auditLogs = auditStore.auditLogs || [];
    await chrome.runtime.sendMessage({
      type: "STATE_UPDATE",
      settings: publicSettingsView(settings),
      runtimeState: { ...runtimeState, aiTabCount: aiTabStats.closeableCount, managedAiTabCount: aiTabStats.managedCount },
      performance: stats(), auditLogs: auditLogs.slice(0, 60),
      extensionId: chrome.runtime.id,
    });
  } catch {
    // Side panel may not be open — safe to ignore
  }
}

function isAllowedHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function matchesDomainRule(rawUrl, rules = []) {
  if (!Array.isArray(rules) || rules.length === 0) return "";
  let host = "";
  try {
    host = new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return "";
  }
  for (const rawPattern of rules) {
    const pattern = String(rawPattern || "").trim().toLowerCase();
    if (!pattern) continue;
    const clean = pattern.replace(/^\*\./, "");
    if (host === clean || host.endsWith(`.${clean}`)) {
      return pattern;
    }
  }
  return "";
}

function getDomainPolicyBlockReason(rawUrl, settings) {
  const mode = settings?.domainPolicyMode === "allowlist" ? "allowlist" : "denylist";
  const rules = Array.isArray(settings?.denylist) ? settings.denylist : [];
  if (mode === "allowlist") {
    if (rules.length === 0) {
      return "Allowlist mode is active with no allowed domains configured in Antigravity-Chrome Side Panel.";
    }
    if (!matchesDomainRule(rawUrl, rules)) {
      return `Blocked by user domain allowlist (${rawUrl}).`;
    }
    return "";
  }
  const denied = matchesDomainRule(rawUrl, rules);
  if (denied) {
    return `Blocked by user domain denylist rule "${denied}" (${rawUrl}).`;
  }
  return "";
}

function matchesPaymentGuard(rawUrl, settings) {
  if (settings?.protectPaymentPages === false) return "";
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return "";
  }
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname.toLowerCase();
  for (const domain of BUILTIN_PAYMENT_HOSTS) {
    if (host === domain || host.endsWith(`.${domain}`)) {
      return `payment host "${domain}"`;
    }
  }
  for (const prefix of BUILTIN_PAYMENT_PATHS) {
    if (pathname === prefix || pathname.startsWith(prefix)) {
      return `checkout route "${prefix}"`;
    }
  }
  return "";
}

function assertUrlPermitted(rawUrl, settings) {
  if (!isAllowedHttpUrl(rawUrl)) {
    throw new Error(
      `Blocked privileged or non-HTTP(S) URL (${rawUrl || "unknown"}). Antigravity-Chrome only accesses http:// and https:// pages.`
    );
  }
  const domainErr = getDomainPolicyBlockReason(rawUrl, settings);
  if (domainErr) {
    throw new Error(domainErr);
  }
  const paymentHit = matchesPaymentGuard(rawUrl, settings);
  if (paymentHit) {
    throw new Error(
      `Blocked by built-in Payment & Checkout Guard (${paymentHit}). Disable this guard in Antigravity-Chrome Side Panel only if you intentionally want AI on payment pages.`
    );
  }
}

function redactArgsForAudit(tool, args, executionResult = null) {
  if (!args || typeof args !== "object") return {};
  const clone = { ...args };
  if (tool === "browser_resume_workflow") return { resumed: true };
  if (tool === "browser_verify_action") return { tabId: args.tabId, verification: true };
  if (clone.conversation) clone.conversation = { verification: true };
  if (tool === "browser_type") {
    const sel = String(clone.selector || "").toLowerCase();
    const isSensitiveByName =
      sel.includes("pass") || sel.includes("pwd") || sel.includes("secret") || sel.includes("token");
    if (executionResult?.isPassword || isSensitiveByName) {
      clone.text = "•••••• (password)";
    } else if (typeof clone.text === "string" && clone.text.length > 48) {
      clone.text = `${clone.text.slice(0, 48)}… (${clone.text.length} chars)`;
    }
  }
  if (tool === "browser_fill_form" && Array.isArray(clone.fields)) {
    clone.fields = clone.fields.map((f) => ({
      ref: f.ref,
      selector: f.selector,
      value: typeof f.value === "boolean" ? f.value : "•••••• (form field)",
    }));
  }
  if (tool === "browser_run_workflow" && Array.isArray(clone.steps)) {
    clone.steps = clone.steps.map((s) => ({
      action: s.action,
      params: redactArgsForAudit(`browser_${s.action}`, s.params || {}),
    }));
  }
  return clone;
}

async function getAgentGroupIds(agentCtx) {
  if (!agentCtx?.groupTitle || !chrome.tabGroups?.query) return null;
  try {
    const groups = await chrome.tabGroups.query({ title: agentCtx.groupTitle });
    return new Set(groups.map((g) => g.id));
  } catch {
    return new Set();
  }
}

async function assertTabInAgentGroup(tab, agentCtx) {
  if (!agentCtx?.groupTitle) return;
  const groupIds = await getAgentGroupIds(agentCtx);
  if (!groupIds || !groupIds.has(tab?.groupId)) {
    throw new Error(
      `Tab ${tab?.id ?? "unknown"} is outside the "${agentCtx.groupTitle}" tab group. Open a tab with browser_open_tab or target a tab inside your group.`
    );
  }
}

async function resolveTargetTab(tabId, agentCtx = null) {
  if (Number.isInteger(tabId) && tabId > 0) {
    const tab = await chrome.tabs.get(tabId);
    if (!tab) throw new Error(`Tab ${tabId} not found.`);
    await assertTabInAgentGroup(tab, agentCtx);
    return tab;
  }

  if (agentCtx?.groupTitle) {
    const groupIds = await getAgentGroupIds(agentCtx);
    if (groupIds && groupIds.size > 0) {
      const allTabs = await chrome.tabs.query({});
      const groupTabs = allTabs.filter((t) => groupIds.has(t.groupId));
      if (groupTabs.length > 0) {
        const activeInGroup = groupTabs.find((t) => t.active);
        return activeInGroup || groupTabs[groupTabs.length - 1];
      }
    }
    throw new Error(
      `No tabs exist in the "${agentCtx.groupTitle}" group yet. Call browser_open_tab first.`
    );
  }

  const win = await chrome.windows.getLastFocused({ populate: true });
  const activeTab = win?.tabs?.find((t) => t.active);
  if (activeTab) return activeTab;

  const [fallback] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!fallback) throw new Error("No active Chrome tab found.");
  return fallback;
}

function assertTabAccessible(tab, settings) {
  assertUrlPermitted(tab?.url || "", settings);
}

function waitForTabComplete(tabId, timeoutMs = 20_000) {
  return new Promise((resolve) => {
    let current = null;
    let settled = false;
    const finish = (tab) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      chrome.tabs.onUpdated.removeListener(onUpdated);
      chrome.tabs.onRemoved.removeListener(onRemoved);
      resolve(tab);
    };
    const onUpdated = (updatedId, changeInfo, tab) => {
      if (updatedId === tabId && changeInfo.status === "complete") {
        finish(tab);
      }
    };
    const onRemoved = (removedId) => {
      if (removedId === tabId) {
        finish(null);
      }
    };
    const timer = setTimeout(async () => {
      finish(await chrome.tabs.get(tabId).catch(() => current));
    }, timeoutMs);
    chrome.tabs.onUpdated.addListener(onUpdated);
    chrome.tabs.onRemoved.addListener(onRemoved);
    (async () => {
      try {
        const tab = await chrome.tabs.get(tabId);
        current = tab;
        if (tab?.status === "complete" && !tab?.pendingUrl) finish(tab);
      } catch {
        finish(null);
      }
    })();
  });
}

async function requestHumanApproval({ tool, summary, tabUrl }) {
  const approvalId = crypto.randomUUID();
  const payload = {
    id: approvalId,
    tool,
    summary,
    tabUrl: tabUrl || "",
    requestedAt: new Date().toISOString(),
  };

  await updateRuntimeState({ pendingApproval: payload });

  return await new Promise((resolve, reject) => {
    const timer = setTimeout(async () => {
      pendingApprovals.delete(approvalId);
      const cur = await getRuntimeState();
      if (cur.pendingApproval?.id === approvalId) {
        await updateRuntimeState({ pendingApproval: null });
      }
      reject(new Error("User approval timed out (60s) in Antigravity-Chrome Side Panel."));
    }, 60_000);

    pendingApprovals.set(approvalId, {
      resolve: async (approved) => {
        clearTimeout(timer);
        pendingApprovals.delete(approvalId);
        await updateRuntimeState({ pendingApproval: null });
        if (approved) resolve(true);
        else reject(new Error("Action denied by user in Antigravity-Chrome Side Panel."));
      },
    });
  });
}

// Only observations may retry a transient content-script transport failure.
async function readWithRetry(tab, func, options, settings, check) {
  for (let attempt = 0; ; attempt++) {
    check();
    try {
      return await runInTab(tab.id, func, [options]);
    } catch (error) {
      if (attempt >= 2 || !/frame .*removed|frame .*not found|context .*invalidated|document .*unloaded|receiving end does not exist/i.test(error.message)) throw error;
      await new Promise(resolve => setTimeout(resolve, 100 * (attempt + 1)));
      const current = await chrome.tabs.get(tab.id);
      const state = await getRuntimeState();
      if (state.takeover?.active || state.killSwitchActive || current.pendingUrl || current.url !== tab.url) throw error;
      assertTabAccessible(current, settings);
    }
  }
}

async function runInTab(tabId, func, args = []) {
  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func,
    args,
  });
  const first = results?.[0];
  if (!first) {
    throw new Error("Script execution returned no result.");
  }
  if (first.error) throw new Error(first.error.message || "Page script failed.");
  if (first.result == null && func !== injectedShowHud && func !== injectedClearHud) {
    throw new Error(`${func.name} returned no result. Verify the target before retrying.`);
  }
  if (first.result?.ok === false) throw new Error(first.result.error || "Page action failed.");
  return first.result;
}

// Set files on an <input type="file"> via CDP DOM.setFileInputFiles.
// Synthetic DOM events cannot open the native picker or assign files from disk,
// so this temporarily attaches chrome.debugger (requires the "debugger"
// permission) and detaches again when done.
async function setFilesViaDebugProtocol(tab, args, check, settings) {
  const files = Array.isArray(args.files) ? args.files : [];
  if (!files.length) {
    throw new Error("browser_set_files requires at least one file path.");
  }
  const index = Number.isInteger(args.index) && args.index >= 0 ? args.index : 0;
  let selector = args.selector || null;
  if (args.ref) {
    if (!/^[A-Za-z0-9_-]+$/.test(args.ref)) {
      throw new Error(`Invalid ref: ${args.ref}`);
    }
    selector = `[data-mcp-pilot-ref="${args.ref}"]`;
  }
  if (!selector) {
    throw new Error("browser_set_files requires either 'ref' or 'selector'.");
  }

  const target = { tabId: tab.id };
  let attached = false;
  try {
    await chrome.debugger.attach(target, "1.3");
    attached = true;
  } catch (err) {
    throw new Error(
      `Failed to attach debugger (is DevTools already open on this tab?): ${err?.message || err}`,
    );
  }
  try {
    const send = (method, params = {}) => chrome.debugger.sendCommand(target, method, params);
    await send("DOM.enable");
    const doc = await send("DOM.getDocument", { depth: -1, pierce: true });
    let root = doc?.root;
    if (args.frameSelector) {
      const frames = await send("DOM.querySelectorAll", { nodeId: root.nodeId, selector: args.frameSelector });
      if (frames.nodeIds.length !== 1) throw new Error("Select exactly one upload iframe.");
      const queue = [root];
      let frame;
      while (queue.length) {
        const node = queue.pop();
        if (node.nodeId === frames.nodeIds[0]) { frame = node; break; }
        for (const child of node.children || []) queue.push(child);
      }
      root = frame?.contentDocument;
      if (frame?.nodeName !== "IFRAME" || !root?.nodeId || !root.documentURL ||
          new URL(root.documentURL).origin !== new URL(tab.url).origin) {
        throw new Error("Isolated or cross-origin upload picker. Use browser_request_takeover.");
      }
      assertUrlPermitted(root.documentURL, settings);
    }
    const rootNodeId = root?.nodeId;
    if (!rootNodeId) {
      throw new Error("DOM.getDocument returned no root node.");
    }
    const found = await send("DOM.querySelectorAll", { nodeId: rootNodeId, selector });
    const nodeIds = found?.nodeIds || [];
    // Match snapshot order, visiting open roots without entering child frames.
    if (args.index == null || index >= nodeIds.length) {
      const roots = [root];
      const selectedDocument = root;
      for (const root of roots) {
        if (root !== selectedDocument) {
          const matches = await send("DOM.querySelectorAll", { nodeId: root.nodeId, selector });
          nodeIds.push(...matches.nodeIds);
          if (args.index != null && index < nodeIds.length) break;
        }
        const stack = [root];
        while (stack.length) {
          const node = stack.pop();
          for (const shadow of node.shadowRoots || []) {
            if (shadow.shadowRootType === "open") roots.push(shadow);
          }
          for (let i = (node.children?.length || 0) - 1; i >= 0; i--) stack.push(node.children[i]);
        }
      }
    }
    if (!nodeIds.length) throw new Error("No matching file input. For embedded pickers use frameSelector or browser_request_takeover.");
    if (nodeIds.length > 1 && args.index == null) throw new Error("Ambiguous upload. Specify a unique selector or index.");
    if (index >= nodeIds.length) {
      throw new Error(
        `index ${index} is out of range: selector "${selector}" matched ${nodeIds.length} element(s).`,
      );
    }
    const nodeId = nodeIds[index];
    const desc = await send("DOM.describeNode", { nodeId });
    const node = desc?.node;
    const attrs = node?.attributes || [];
    let typeAttr = "";
    for (let i = 0; i + 1 < attrs.length; i += 2) {
      if (attrs[i] === "type") typeAttr = attrs[i + 1];
    }
    if ((node?.nodeName || "").toUpperCase() !== "INPUT" || typeAttr.toLowerCase() !== "file") {
      throw new Error(
        `Target element is not an <input type="file"> (got ${node?.nodeName || "?"} type="${typeAttr || "none"}").`,
      );
    }
    const names = new Set(attrs.filter((_, i) => i % 2 === 0));
    if (names.has("disabled")) throw new Error("The file input is disabled.");
    if (files.length > 1 && !names.has("multiple")) throw new Error("This input accepts only one file.");
    const latest = await chrome.tabs.get(tab.id);
    const current = await getRuntimeState();
    if (current.killSwitchActive || current.takeover?.active) throw new Error("Upload interrupted before assignment.");
    assertTabAccessible(latest, settings);
    if (latest.pendingUrl || latest.url !== tab.url) throw new Error("Page changed before upload.");
    check();
    await send("DOM.setFileInputFiles", { files, nodeId });
    return {
      ok: true,
      selector,
      index,
      nodeId,
      files: files.map((p) => String(p).split(/[\\/]/).pop()),
    };
  } finally {
    if (attached) {
      await chrome.debugger.detach(target).catch(() => {});
    }
  }
}

const ANTIGRAVITY_GROUP_TITLE = "AI";

function resolveUiLang(settings) {
  if (settings?.uiLang === "zh" || settings?.uiLang === "en") return settings.uiLang;
  try {
    const uiLocale = chrome.i18n?.getUILanguage?.() || "";
    return uiLocale.toLowerCase().startsWith("zh") ? "zh" : "en";
  } catch {
    return "zh";
  }
}

async function ensureAntigravityTabGroup(tab, settings, agentCtx = null) {
  const tabId = tab?.id;
  if (!settings?.autoTabGroup || !Number.isInteger(tabId) || tabId <= 0 || tab.pinned) return null;
  if (!chrome.tabs?.group) return null;
  const groupTitle = agentCtx?.groupTitle || ANTIGRAVITY_GROUP_TITLE;
  const groupColor = agentCtx?.groupColor || "purple";
  const collapsed = Boolean(settings.backgroundTabs) && !(tab.active && await ownsWindow(tab));
  try {
    let targetGroup = null;
    if (tab.groupId > 0 && chrome.tabGroups?.get) {
      const currentGroup = await chrome.tabGroups.get(tab.groupId).catch(() => null);
      if (currentGroup && currentGroup.windowId === tab.windowId && currentGroup.title === groupTitle) {
        targetGroup = currentGroup;
      }
    }
    if (!targetGroup && chrome.tabGroups?.query) {
      const groups = await chrome.tabGroups.query({
        windowId: tab.windowId,
        title: groupTitle,
      });
      targetGroup = groups[0];
    }

    if (targetGroup) {
      const needsMove = tab.groupId !== targetGroup.id;
      if (needsMove) {
        await chrome.tabs.group({ groupId: targetGroup.id, tabIds: [tabId] });
      }
      if (chrome.tabGroups?.update && (needsMove || targetGroup.color !== groupColor || targetGroup.collapsed !== collapsed)) {
        await chrome.tabGroups.update(targetGroup.id, {
          title: groupTitle,
          color: groupColor,
          collapsed,
        });
      }
      return targetGroup.id;
    }

    const newGroupId = await chrome.tabs.group({
      tabIds: [tabId],
      createProperties: { windowId: tab.windowId },
    });
    if (chrome.tabGroups?.update) {
      await chrome.tabGroups.update(newGroupId, {
        title: groupTitle,
        color: groupColor,
        collapsed,
      });
    }
    return newGroupId;
  } catch {
    return null;
  }
}

async function maybeShowHud(tabId, settings, zhText, enText, agentCtx = null) {
  if (!settings.showHud) return;
  const state = await getRuntimeState();
  if (state.takeover?.active || state.killSwitchActive) return;
  const action = enText || zhText;
  try {
    await runInTab(tabId, injectedShowHud, [
      { action, agentLabel: agentCtx?.label || "" },
    ]);
  } catch {}
}

async function clearHudOnActiveTabs(extraTabId = null) {
  try {
    const tabs = await chrome.tabs.query({ active: true });
    const targets = new Map();
    for (const t of tabs) {
      if (t.id && isAllowedHttpUrl(t.url)) targets.set(t.id, t);
    }
    if (Number.isInteger(extraTabId) && extraTabId > 0 && !targets.has(extraTabId)) {
      const extra = await chrome.tabs.get(extraTabId).catch(() => null);
      if (extra?.id && isAllowedHttpUrl(extra.url)) targets.set(extra.id, extra);
    }
    await Promise.all(
      Array.from(targets.keys()).map((id) => runInTab(id, injectedClearHud, []).catch(() => {}))
    );
  } catch {}
}

async function maybeShowTakeoverHud(tabId, settings, takeover) {
  if (!settings?.showHud || !Number.isInteger(tabId) || tabId <= 0) return;
  try {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (!tab || !isAllowedHttpUrl(tab.url)) return;
    await runInTab(tabId, injectedShowHud, [
      {
        mode: "takeover",
        reason: takeover?.reason || "Complete your input, then click Done",
        agentLabel: takeover?.agentLabel || "",
      },
    ]);
  } catch {}
}

async function enterTakeover({
  reason = "Complete your input, then click Done",
  tabId = null,
  tabUrl = "",
  agentLabel = "",
  requestedBy = "user",
  focusTab = false,
} = {}) {
  const [settings, curState] = await Promise.all([getSettings(), getRuntimeState()]);
  if (curState.killSwitchActive) {
    throw new Error("Kill Switch is active. Release Kill Switch before starting Take Over.");
  }

  const prev = curState.takeover;
  const explicitTabId = Number.isInteger(tabId) && tabId > 0 ? tabId : null;
  const targetTabId = explicitTabId ?? (prev?.active && Number.isInteger(prev.tabId) && prev.tabId > 0 ? prev.tabId : null);

  let resolvedTab = null;
  if (targetTabId) {
    resolvedTab = await chrome.tabs.get(targetTabId).catch(() => null);
  }
  if (!resolvedTab && !prev?.active) {
    const win = await chrome.windows.getLastFocused({ populate: true }).catch(() => null);
    resolvedTab = win?.tabs?.find((t) => t.active) || null;
  }

  if (!prev?.active && focusTab && resolvedTab?.id) {
    await chrome.tabs.update(resolvedTab.id, { active: true }).catch(() => {});
    if (resolvedTab.windowId) {
      await chrome.windows.update(resolvedTab.windowId, { focused: true }).catch(() => {});
    }
  }

  const takeover = {
    active: true,
    reason: String(reason || prev?.reason || "Complete your input, then click Done").trim().slice(0, 300),
    tabId: resolvedTab?.id ?? prev?.tabId ?? null,
    tabUrl: resolvedTab?.url || tabUrl || prev?.tabUrl || "",
    agentLabel: agentLabel || prev?.agentLabel || "",
    requestedBy: prev?.active ? prev.requestedBy : requestedBy,
    startedAt: prev?.active ? prev.startedAt : new Date().toISOString(),
  };

  await updateRuntimeState({ takeover });
  if (takeover.tabId) {
    await maybeShowTakeoverHud(takeover.tabId, settings, takeover);
  }
  if (!prev?.active) {
    await appendAuditLog({
      agent: takeover.agentLabel || undefined,
      tool: "TAKEOVER_START",
      ok: true,
      tabId: takeover.tabId,
      url: takeover.tabUrl,
      args: { requestedBy: takeover.requestedBy, reason: takeover.reason },
    }, settings);
  }
  return takeover;
}

async function releaseTakeover(source = "user") {
  const cur = await getRuntimeState();
  const prevTakeover = cur.takeover;
  await updateRuntimeState({ takeover: null });

  for (const waiter of Array.from(takeoverWaiters)) {
    takeoverWaiters.delete(waiter);
    waiter.resolve({ done: true, source });
  }

  await clearHudOnActiveTabs(prevTakeover?.tabId ?? null);
  if (prevTakeover?.active) {
    await appendAuditLog({
      agent: prevTakeover.agentLabel || undefined,
      tool: "TAKEOVER_DONE",
      ok: true,
      tabId: prevTakeover.tabId ?? null,
      url: prevTakeover.tabUrl || "",
      args: { source },
    });
  }
  return { ok: true, wasActive: Boolean(prevTakeover?.active) };
}

async function waitForTakeoverRelease(timeoutMs) {
  const cur = await getRuntimeState();
  if (!cur.takeover?.active) {
    return { done: true };
  }
  return await new Promise((resolve, reject) => {
    const waiter = {};
    const timer = setTimeout(() => {
      takeoverWaiters.delete(waiter);
      resolve({ done: false, timedOut: true });
    }, timeoutMs);
    waiter.resolve = (val) => {
      clearTimeout(timer);
      takeoverWaiters.delete(waiter);
      resolve(val);
    };
    waiter.reject = (err) => {
      clearTimeout(timer);
      takeoverWaiters.delete(waiter);
      reject(err);
    };
    takeoverWaiters.add(waiter);
  });
}

// The bridge and extension share the local wall clock. Never replay a timed-out write.
function checkBudget(deadlineAt, connected) {
  if (!connected() || Date.now() >= deadlineAt) {
    throw new Error("Request expired or disconnected. Verify any in-flight action before retrying.");
  }
}

async function boundedStep(run, deadlineAt) {
  let timer;
  try {
    return await Promise.race([
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("Workflow deadline reached. Verify the last action.")),
          Math.max(0, deadlineAt - Date.now()));
      }),
      run(),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function executeTool(
  tool,
  args = {},
  { skipApproval = false, agentCtx = null, preloadedSettings = null, skipTouch = false, ensureGroupOnce = true, deadlineAt = Infinity, connected = () => true } = {}
) {
  const check = () => checkBudget(deadlineAt, connected);
  check();
  const [settings, state] = await Promise.all([
    preloadedSettings ? Promise.resolve(preloadedSettings) : getSettings(),
    getRuntimeState(),
  ]);

  if (state.killSwitchActive && tool !== "browser_status") {
    throw new Error("Kill Switch is active. Disable Kill Switch in Antigravity-Chrome Side Panel to resume.");
  }

  const hub = agentCtx?.hubId || "local";
  if (tool === "browser_performance_stats") return { ok: true, ...stats(hub) };
  if (tool === "browser_resume_workflow") {
    if (state.takeover?.active) return { ok: false, paused: true, takeoverActive: true, reason: "Wait for Done." };
    const remaining = await consume(hub, args.resumeToken);
    return executeTool("browser_run_workflow", remaining, { agentCtx, deadlineAt, connected });
  }
  const isReadOnly =
    tool === "browser_run_workflow"
      ? Array.isArray(args.steps) && args.steps.every((s) => READ_ONLY_TOOLS.has(`browser_${s.action}`))
      : READ_ONLY_TOOLS.has(tool);
  if (settings.permissionMode === "readonly" && !isReadOnly) {
    throw new Error(`Tool "${tool}" is blocked because Antigravity-Chrome is in Read-Only mode.`);
  }

  if (tool === "browser_status") {
    const [tab, aiTabStats] = await Promise.all([
      resolveTargetTab(null, agentCtx).catch(() => null),
      getAiTabStats(),
    ]);
    return {
      ok: true,
      extensionName: chrome.runtime.getManifest().name,
      extensionVersion: chrome.runtime.getManifest().version,
      permissionMode: settings.permissionMode,
      domainPolicyMode: settings.domainPolicyMode === "allowlist" ? "allowlist" : "denylist",
      protectPaymentPages: settings.protectPaymentPages !== false,
      autoTabGroup: settings.autoTabGroup !== false,
      backgroundTabs: Boolean(settings.backgroundTabs),
      maxAiTabs: Number(settings.maxAiTabs ?? 3),
      idleCloseMinutes: Number(settings.idleCloseMinutes ?? 0),
      managedAiTabCount: aiTabStats.managedCount,
      aiTabCount: aiTabStats.closeableCount,
      killSwitchActive: state.killSwitchActive,
      takeover: state.takeover || null,
      denylistCount: settings.denylist.length,
      activeTab: tab ? { tabId: tab.id, title: tab.title, url: tab.url } : null,
    };
  }

  if (tool === "browser_request_takeover") {
    const startedMs = Date.now();
    let targetTab = null;
    if (Number.isInteger(args.tabId) && args.tabId > 0) {
      targetTab = await resolveTargetTab(args.tabId, agentCtx);
    } else if (state.takeover?.active && Number.isInteger(state.takeover.tabId) && state.takeover.tabId > 0) {
      targetTab = await chrome.tabs.get(state.takeover.tabId).catch(() => null);
    } else if (!state.takeover?.active) {
      targetTab = await resolveTargetTab(null, agentCtx).catch(() => null);
    }
    const reason = String(
      args.reason || state.takeover?.reason || "Complete your input, then click Done"
    ).trim();
    const takeover = await enterTakeover({
      reason,
      tabId: targetTab?.id ?? state.takeover?.tabId ?? null,
      tabUrl: targetTab?.url || state.takeover?.tabUrl || "",
      agentLabel: agentCtx?.label || state.takeover?.agentLabel || "",
      requestedBy: "ai",
      focusTab: !state.takeover?.active && args.focusTab !== false,
    });
    const waitMs = Math.min(Math.max(Number(args.waitTimeoutMs) || 45_000, 50), 55_000);
    const waitRes = await waitForTakeoverRelease(waitMs);
    if (waitRes.done) {
      const latestTab = takeover.tabId
        ? await chrome.tabs.get(takeover.tabId).catch(() => targetTab)
        : targetTab;
      return {
        ok: true,
        status: "done",
        resumed: true,
        tabId: latestTab?.id ?? takeover.tabId ?? null,
        title: latestTab?.title || "",
        url: latestTab?.url || "",
      };
    }
    return {
      ok: true,
      status: "waiting_for_user",
      reason: takeover.reason,
      tabId: takeover.tabId,
      elapsedMs: Date.now() - startedMs,
      nextAction: "User is still completing input. Call browser_request_takeover again to continue waiting until the user clicks Done.",
    };
  }

  if (!skipTouch && settings.idleCloseMinutes > 0) {
    void touchToolActivity();
  }

  if (tool === "browser_list_tabs") {
    const queryOpts = args.currentWindowOnly ? { currentWindow: true } : {};
    let tabs = await chrome.tabs.query(queryOpts);
    if (agentCtx?.groupTitle) {
      const groupIds = await getAgentGroupIds(agentCtx);
      tabs = groupIds && groupIds.size > 0 ? tabs.filter((t) => groupIds.has(t.groupId)) : [];
    }
    return {
      ok: true,
      count: tabs.length,
      tabs: tabs.map((t) => ({
        tabId: t.id,
        windowId: t.windowId,
        index: t.index,
        active: Boolean(t.active),
        pinned: Boolean(t.pinned),
        status: t.status || "",
        title: t.title || "",
        url: t.url || "",
        blocked:
          !isAllowedHttpUrl(t.url) ||
          Boolean(getDomainPolicyBlockReason(t.url, settings)) ||
          Boolean(matchesPaymentGuard(t.url, settings)),
      })),
    };
  }

  const pausedResult = takeover => ({
    ok: false, paused: true, takeoverActive: true, tool, reason: takeover.reason,
    tabId: args.tabId ?? takeover.tabId,
    ...(tool === "browser_run_workflow" ? {
      completedSteps: 0, failedStep: 1, totalSteps: args.steps.length, steps: [],
    } : {}),
    nextAction: "Wait with browser_request_takeover until Done, then retry.",
  });
  if (state.takeover?.active) {
    const paused = pausedResult(state.takeover);
    if (tool === "browser_run_workflow" && args.tabId) {
      const original = await resolveTargetTab(args.tabId, agentCtx);
      Object.assign(paused, checkpoint(hub, original, args, 0));
    }
    return paused;
  }

  // Enforce human approval in "confirm" mode for all state-changing actions
  if (!skipApproval && settings.permissionMode === "confirm" && !isReadOnly) {
    const previewTab = args.tabId
      ? await chrome.tabs.get(args.tabId).catch(() => null)
      : await resolveTargetTab(null, agentCtx).catch(() => null);
    const workflowHint =
      tool === "browser_run_workflow" && Array.isArray(args.steps)
        ? `workflow(${args.steps.map((s) => s.action).join(" -> ")})`
        : `${tool} ${JSON.stringify(redactArgsForAudit(tool, args)).slice(0, 140)}`;
    await requestHumanApproval({
      tool,
      summary: workflowHint,
      tabUrl: args.url || previewTab?.url || "",
    });
    const afterApproval = await getRuntimeState();
    if (afterApproval.killSwitchActive) throw new Error("Kill Switch is active.");
    if (afterApproval.takeover?.active) return pausedResult(afterApproval.takeover);
  }

  check();
  if (tool === "browser_run_workflow") {
    deadlineAt = Math.min(deadlineAt, Date.now() + 50_000);
    const steps = Array.isArray(args.steps) ? args.steps : [];
    const stopOnError = args.stopOnError !== false;
    const compactOutput = args.compactOutput !== false;
    const startsWithOpenTab = !args.tabId && steps[0]?.action === "open_tab";
    const baseTab = startsWithOpenTab ? null : await resolveTargetTab(args.tabId, agentCtx);
    let currentTabId = baseTab ? baseTab.id : null;

    const summaries = [];
    let lastContentResult = null;
    let lastMeta = { title: baseTab?.title || "", url: baseTab?.url || "" };

    let verifiedGroupTabId = null;
    const workflowStartedAt = Date.now();
    const saveRemaining = async index => {
      if (summaries.some(s => !s.ok)) return {};
      const target = await chrome.tabs.get(currentTabId).catch(() => null);
      return checkpoint(hub, target, args, index);
    };

    for (let i = 0; i < steps.length; i += 1) {
      const { runtimeState: liveState } = await chrome.storage.session.get({ runtimeState: {} });
      if (liveState?.killSwitchActive) {
        throw new Error(`Workflow aborted at step #${i + 1} because Kill Switch / Esc stop was triggered.`);
      }
      const stepStarted = Date.now();
      if (liveState?.takeover?.active) {
        return {
          ok: false,
          paused: true,
          takeoverActive: true,
          tabId: currentTabId,
          completedSteps: summaries.filter(s => s.ok).length,
          totalSteps: steps.length,
          failedStep: i + 1,
          ...await saveRemaining(i),
          reason: liveState.takeover.reason || "User took over the browser",
          nextAction: "User took over the browser. Call browser_request_takeover to wait until the user clicks Done, then resume.",
          steps: summaries,
          ...lastMeta,
        };
      }
      const step = steps[i];
      const subTool = `browser_${step.action}`;
      const subArgs = { ...(step.params || {}), tabId: step.params?.tabId || currentTabId };

      try {
        check();
        const res = await boundedStep(() => executeTool(subTool, subArgs, {
          skipApproval: true,
          agentCtx,
          preloadedSettings: settings,
          skipTouch: true,
          deadlineAt, connected,
          ensureGroupOnce: subArgs.tabId !== verifiedGroupTabId || step.action === "open_tab" || step.action === "navigate",
        }), deadlineAt);
        if (res?.paused) return { ...res, ...await saveRemaining(i), tabId: currentTabId, completedSteps: summaries.filter(s => s.ok).length,
          failedStep: i + 1, totalSteps: steps.length, steps: summaries };
        if (res?.ok !== true) throw new Error(res?.error || "Unconfirmed step result.");
        if (res?.tabId) {
          currentTabId = res.tabId;
          verifiedGroupTabId = res.tabId;
        }
        if (res?.url) lastMeta.url = res.url;
        if (res?.title) lastMeta.title = res.title;

        const isPayloadStep = ["snapshot", "snapshot_diff", "read_page"].includes(step.action);
        if (isPayloadStep) {
          lastContentResult = res;
        }
        summaries.push({
          step: i + 1,
          action: step.action,
          ok: true,
          durationMs: Date.now() - stepStarted,
          ...(compactOutput ? {} : { result: res }),
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        summaries.push({ step: i + 1, action: step.action, ok: false, durationMs: Date.now() - stepStarted, error: msg });
        // A failed prerequisite may only be followed by independent observations.
        const writesRemain = steps.slice(i + 1).some(next =>
          !READ_ONLY_TOOLS.has("browser_" + next.action) || ["hover", "scroll"].includes(next.action));
        if (stopOnError || writesRemain || ["verify_action", "wait_until_stable"].includes(step.action) ||
            !connected() || Date.now() >= deadlineAt) {
          return {
            ok: false,
            tabId: currentTabId,
            completedSteps: summaries.filter(s => s.ok).length,
            totalSteps: steps.length,
            failedStep: i + 1,
            error: msg,
            steps: summaries,
            ...lastMeta,
          };
        }
      }
    }

    let closedTabOnDone = false;
    if (args.closeTabOnDone === true && summaries.every(s => s.ok) && currentTabId && connected() && Date.now() < deadlineAt) {
      const { managedIds } = await reconcileManagedTabs();
      if (managedIds.includes(currentTabId) && connected() && Date.now() < deadlineAt) {
        const removed = await safeRemoveTabs([currentTabId]);
        closedTabOnDone = removed.includes(currentTabId);
        await broadcastState();
      }
    }

    return {
      ok: summaries.every((s) => s.ok),
      tabId: currentTabId,
      ...(closedTabOnDone ? { closedTabOnDone: true } : {}),
      completedSteps: summaries.filter((s) => s.ok).length,
      totalSteps: steps.length,
      durationMs: Date.now() - workflowStartedAt,
      ...lastMeta,
      steps: summaries,
      ...(lastContentResult ? { finalOutput: lastContentResult.compactText || lastContentResult } : {}),
    };
  }

  if (tool === "browser_batch_read" || tool === "browser_batch_extract") {
    const urls = Array.isArray(args.urls) ? args.urls : [];
    for (const u of urls) {
      assertUrlPermitted(u, settings);
    }
    const maxChars = Math.min(Math.max(Number(args.maxCharsPerUrl) || 4000, 500), 15000);
    const concurrency = Math.min(Math.max(Math.floor(Number(args.concurrency) || 2), 1), 3);
    const selector = args.selector || "";
    const results = new Array(urls.length);
    const batchDeadline = Math.min(deadlineAt, Date.now() + 50_000);
    let cursor = 0;

    const worker = async () => {
      while (cursor < urls.length) {
        const idx = cursor;
        cursor += 1;
        const targetUrl = urls[idx];
        const { runtimeState: liveState } = await chrome.storage.session.get({ runtimeState: {} });
        if (liveState?.takeover?.active || !connected()) {
          results[idx] = { url: targetUrl, ok: false, paused: true, error: "Batch interrupted." };
          continue;
        }
        if (liveState?.killSwitchActive) {
          results[idx] = { url: targetUrl, ok: false, error: "Aborted by Kill Switch." };
          continue;
        }
        const remainingMs = batchDeadline - Date.now();
        if (remainingMs < 1500) {
          results[idx] = { ok: false, url: targetUrl, error: "Batch read time budget exhausted." };
          continue;
        }
        const started = Date.now();
        let createdTab = null;
        try {
          createdTab = await chrome.tabs.create({ url: targetUrl, active: false });
          const groupPromise = ensureAntigravityTabGroup(createdTab, settings, agentCtx);
          const waitBudget = Math.min(18_000, Math.max(1500, remainingMs - 500));
          const [loaded] = await Promise.all([
            waitForTabComplete(createdTab.id, waitBudget),
            groupPromise,
          ]);
          if (!loaded) {
            throw new Error("Tab closed before loading completed.");
          }
          assertTabAccessible(loaded, settings);
          const loadedAt = Date.now();
          const readySelector = args.readySelector || (tool === "browser_batch_extract" ? selector : "");
          if (readySelector) {
            const until = Math.min(batchDeadline, loadedAt + (args.readyTimeoutMs ?? 5000));
            let ready = false;
            while (Date.now() < until) {
              check();
              const live = await getRuntimeState();
              if (live.killSwitchActive || live.takeover?.active) throw new Error("Read interrupted.");
              assertTabAccessible(await chrome.tabs.get(createdTab.id), settings);
              const match = await runInTab(createdTab.id, injectedWaitForSlice, [{
                selector: readySelector, sliceMs: Math.min(1000, until - Date.now()),
              }]);
              if (match?.matched) { ready = true; break; }
            }
            if (!ready) throw new Error("Batch readiness selector timed out.");
          } else if (loaded.status !== "complete") throw new Error("Batch navigation timed out.");
          checkBudget(batchDeadline, connected);
          const beforeRead = await getRuntimeState();
          if (beforeRead.killSwitchActive || beforeRead.takeover?.active) throw new Error("Read interrupted.");
          assertTabAccessible(await chrome.tabs.get(createdTab.id), settings);
          const readyAt = Date.now();
          const extracted = tool === "browser_batch_extract"
            ? await readWithRetry(loaded, injectedExtract, { selector, fields: args.fields, maxRows: args.maxRows ?? 20 }, settings, () => checkBudget(batchDeadline, connected))
            : await readWithRetry(loaded, injectedReadPage, { selector, maxChars, offset: 0, reportErrors: true }, settings, () => checkBudget(batchDeadline, connected));
          results[idx] = {
            ok: true,
            timingMs: { navigation: loadedAt - started, readiness: readyAt - loadedAt, extraction: Date.now() - readyAt },
            url: extracted.url || targetUrl,
            title: extracted.title || "",
            returnedChars: extracted.returnedChars,
            truncated: extracted.truncated,
            ...(extracted.rows ? { rows: extracted.rows } : { text: extracted.text }),
          };
        } catch (err) {
          results[idx] = {
            ok: false,
            url: targetUrl,
            ...((await getRuntimeState()).takeover?.active ? { paused: true } : {}),
            error: err instanceof Error ? err.message : String(err),
          };
        } finally {
          if (createdTab?.id) {
            await chrome.tabs.remove(createdTab.id).catch(() => {});
          }
        }
      }
    };

    await Promise.all(Array.from({ length: Math.min(concurrency, urls.length) }, () => worker()));
    return {
      ok: results.every(page => page.ok),
      ...(results.some(page => page.paused) ? { paused: true } : {}),
      count: results.length,
      pages: results,
    };
  }

  if (tool === "browser_open_tab") {
    assertUrlPermitted(args.url, settings);

    const evictedTabIds = await enforceAiTabCapBeforeOpen(settings);
    const shouldActivate = settings.backgroundTabs ? false : args.active !== false;
    check();
    const newWindow = await chrome.windows.create({
      url: args.url,
      type: "normal",
      focused: shouldActivate,
    });
    if (!Number.isInteger(newWindow?.id)) throw new Error("Chrome did not return a window ID.");
    const created = newWindow.tabs?.[0] ?? (await chrome.tabs.query({ windowId: newWindow.id }))[0];
    if (!created?.id) throw new Error("Window was closed before its tab was available.");
    await chrome.storage.session.set({ [`aiWindowForTab:${created.id}`]: newWindow.id });
    const prevManaged = await getManagedAiTabIds();
    await saveManagedAiTabIds([...prevManaged, created.id]);
    await ensureAntigravityTabGroup(created, settings, agentCtx);
    void broadcastState({ settings });
    const finalTab = args.waitForLoad === false ? created : await waitForTabComplete(created.id, Math.min(20_000, deadlineAt - Date.now()));
    if (!finalTab) throw new Error("Tab was closed before loading completed.");
    if (args.waitForLoad !== false && (finalTab.status !== "complete" || finalTab.pendingUrl)) throw new Error("Tab load timed out.");
    void maybeShowHud(finalTab.id, settings, "已打开新标签页", "Opened tab", agentCtx);
    return {
      ok: true,
      tabId: finalTab.id,
      windowId: finalTab.windowId,
      active: shouldActivate,
      ...(evictedTabIds.length > 0 ? { evictedTabIds } : {}),
      title: finalTab.title || "",
      url: finalTab.url || args.url,
    };
  }

  if (tool === "browser_switch_tab") {
    const existing = await chrome.tabs.get(args.tabId);
    await assertTabInAgentGroup(existing, agentCtx);
    const domainErr = getDomainPolicyBlockReason(existing?.url || "", settings);
    if (domainErr) throw new Error(domainErr);

    check();
    const tab = await chrome.tabs.update(args.tabId, { active: true });
    if (tab?.windowId) {
      await chrome.windows.update(tab.windowId, { focused: true }).catch(() => {});
    }
    return { ok: true, tabId: tab.id, title: tab.title || "", url: tab.url || "" };
  }

  if (tool === "browser_close_tab") {
    const existing = await chrome.tabs.get(args.tabId);
    await assertTabInAgentGroup(existing, agentCtx);
    const domainErr = getDomainPolicyBlockReason(existing?.url || "", settings);
    if (domainErr) throw new Error(domainErr);

    check();
    await safeRemoveTabs([args.tabId]);
    await broadcastState();
    return { ok: true, closedTabId: args.tabId };
  }

  const tab = await resolveTargetTab(args.tabId, agentCtx);

  if (tool === "browser_navigate") {
    assertUrlPermitted(args.url, settings);

    await ensureAntigravityTabGroup(tab, settings, agentCtx);
    check();
    await chrome.tabs.update(tab.id, { url: args.url });
    const finalTab = args.waitForLoad === false ? await chrome.tabs.get(tab.id) : await waitForTabComplete(tab.id, Math.min(20_000, deadlineAt - Date.now()));
    if (!finalTab) throw new Error("Tab was closed during navigation.");
    if (args.waitForLoad !== false && (finalTab.status !== "complete" || finalTab.pendingUrl)) throw new Error("Navigation timed out.");
    void maybeShowHud(finalTab.id, settings, "正在导航页面", "Navigated page", agentCtx);
    return { ok: true, tabId: finalTab.id, title: finalTab.title || "", url: finalTab.url || args.url };
  }

  if (tool === "browser_go_back") {
    await ensureAntigravityTabGroup(tab, settings, agentCtx);
    check();
    await chrome.tabs.goBack(tab.id);
    const finalTab = await waitForTabComplete(tab.id, 10_000);
    if (!finalTab) throw new Error("Tab was closed while navigating back.");
    void maybeShowHud(finalTab.id, settings, "已返回上一页", "Navigated back", agentCtx);
    return { ok: true, tabId: finalTab.id, title: finalTab.title || "", url: finalTab.url || "" };
  }

  if (tool === "browser_go_forward") {
    await ensureAntigravityTabGroup(tab, settings, agentCtx);
    check();
    await chrome.tabs.goForward(tab.id);
    const finalTab = await waitForTabComplete(tab.id, 10_000);
    if (!finalTab) throw new Error("Tab was closed while navigating forward.");
    void maybeShowHud(finalTab.id, settings, "已前进下一页", "Navigated forward", agentCtx);
    return { ok: true, tabId: finalTab.id, title: finalTab.title || "", url: finalTab.url || "" };
  }

  if (tool === "browser_reload") {
    assertTabAccessible(tab, settings);
    await ensureAntigravityTabGroup(tab, settings, agentCtx);
    check();
    await chrome.tabs.reload(tab.id, { bypassCache: Boolean(args.bypassCache) });
    const finalTab = await waitForTabComplete(tab.id, 15_000);
    if (!finalTab) throw new Error("Tab was closed during reload.");
    void maybeShowHud(finalTab.id, settings, "已刷新页面", "Reloaded page", agentCtx);
    return { ok: true, tabId: finalTab.id, title: finalTab.title || "", url: finalTab.url || "" };
  }

  // All page-inspection and DOM-interaction tools enforce strict http(s) + denylist check
  assertTabAccessible(tab, settings);
  if (ensureGroupOnce || tab.groupId <= 0) {
    await ensureAntigravityTabGroup(tab, settings, agentCtx);
  }

  check();
  if (tool === "browser_screenshot") {
    const active = async () => (await chrome.tabs.query({ active: true, windowId: tab.windowId }))[0];
    const previous = await active();
    if (!previous) throw new Error("No active tab to capture.");
    const switching = previous.id !== tab.id;
    if (switching && !await chrome.permissions.contains({ origins: ["<all_urls>"] })) {
      throw new Error("Capture requires a Chrome capture grant. Activate the target and grant access first.");
    }
    const format = args.format === "jpeg" ? "jpeg" : "png";
    let dataUrl;
    const verify = async () => {
      const current = await active();
      if (current?.id !== tab.id || current.url !== tab.url || current.pendingUrl) {
        throw new Error("Capture target changed. Image discarded.");
      }
      assertTabAccessible(current, settings);
      check();
    };
    try {
      if (switching) {
        await chrome.tabs.update(tab.id, { active: true });
        await new Promise(r => setTimeout(r, 120));
      }
      await verify();
      dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, {
        format,
        ...(format === "jpeg" ? { quality: Math.min(Math.max(Number(args.quality) || 85, 10), 100) } : {}),
      });
      await verify();
    } finally {
      if (switching && (await active())?.id === tab.id) {
        await chrome.tabs.update(previous.id, { active: true }).catch(() => {});
      }
    }
    const base64 = dataUrl.replace(/^data:image\/[a-z]+;base64,/, "");
    void maybeShowHud(tab.id, settings, "已捕获页面截图", "Captured screenshot", agentCtx);
    return {
      ok: true,
      tabId: tab.id,
      title: tab.title || "",
      url: tab.url || "",
      mimeType: format === "jpeg" ? "image/jpeg" : "image/png",
      dataBase64: base64,
    };
  }

  if (tool === "browser_verify_action" || tool === "browser_wait_until_stable") {
    const stable = tool === "browser_wait_until_stable";
    const end = Math.min(deadlineAt, Date.now() + (args.timeoutMs ?? 5000));
    const quietMs = args.quietMs ?? 300;
    const started = Date.now();
    do {
      check();
      const live = await getRuntimeState();
      if (live.takeover?.active) return pausedResult(live.takeover);
      if (live.killSwitchActive) throw new Error("Wait interrupted.");
      assertTabAccessible(await chrome.tabs.get(tab.id), settings);
      const observed = await runInTab(tab.id, injectedObserve, [{
        ...args, stable, quietMs, sliceMs: Math.min(quietMs + 600, end - Date.now()),
      }]);
      if (observed.matched && Date.now() <= end) {
        return { ok: true, tabId: tab.id, verified: true, waitedMs: Date.now() - started };
      }
      await new Promise(resolve => setTimeout(resolve, Math.max(0, Math.min(100, end - Date.now()))));
    } while (Date.now() < end);
    throw new Error(stable ? "DOM stability timeout." : "Outcome not verified. Check the page before retrying.");
  }

  if (tool === "browser_snapshot" || tool === "browser_snapshot_diff") {
    void maybeShowHud(tab.id, settings, "正在分析页面交互元素", "Scanning page structure", agentCtx);
    const res = await readWithRetry(tab, injectedSnapshot, {
      ...args, diff: tool === "browser_snapshot_diff", owner: hub,
    }, settings, check);
    return { ok: true, tabId: tab.id, ...res };
  }

  if (tool === "browser_read_page") {
    void maybeShowHud(tab.id, settings, "正在读取页面正文", "Reading page text", agentCtx);
    const res = await readWithRetry(tab, injectedReadPage, { ...args, reportErrors: true }, settings, check);
    return { ok: true, tabId: tab.id, ...res };
  }

  if (tool === "browser_click") {
    const target = args.ref || args.selector;
    void maybeShowHud(tab.id, settings, `点击元素 ${target}`, `Click ${target}`, agentCtx);
    const res = await runInTab(tab.id, injectedClick, [args]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_type") {
    const target = args.ref || args.selector;
    void maybeShowHud(tab.id, settings, `正在输入内容 → ${target}`, `Type → ${target}`, agentCtx);
    const res = await runInTab(tab.id, injectedType, [args]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_fill_form") {
    const count = args.fields?.length || 0;
    void maybeShowHud(tab.id, settings, `正在填写表单（${count} 项）`, `Fill form (${count} fields)`, agentCtx);
    const res = await runInTab(tab.id, injectedFillForm, [{ ...args, deadlineAt: Number.isFinite(deadlineAt) ? deadlineAt : undefined }]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_select") {
    const target = args.ref || args.selector;
    void maybeShowHud(tab.id, settings, `选择下拉项 → ${target}`, `Select → ${target}`, agentCtx);
    const res = await runInTab(tab.id, injectedSelect, [args]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_press_key") {
    void maybeShowHud(tab.id, settings, `模拟按键 ${args.key}`, `Key ${args.key}`, agentCtx);
    const res = await runInTab(tab.id, injectedPressKey, [args]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_hover") {
    const target = args.ref || args.selector;
    void maybeShowHud(tab.id, settings, `悬停元素 ${target}`, `Hover ${target}`, agentCtx);
    const res = await runInTab(tab.id, injectedHover, [args]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_scroll") {
    void maybeShowHud(tab.id, settings, "滚动浏览页面", "Scroll page", agentCtx);
    const res = await runInTab(tab.id, injectedScroll, [args]);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_set_files") {
    const target = args.ref || args.selector;
    void maybeShowHud(tab.id, settings, `设置上传文件 → ${target}`, `Set files → ${target}`, agentCtx);
    const res = await setFilesViaDebugProtocol(tab, args, check, settings);
    return { ...res, tabId: tab.id };
  }

  if (tool === "browser_wait_for") {
    if (args.delayMs && !args.text && !args.textGone && !args.selector) {
      const ms = Math.min(Math.max(Number(args.delayMs) || 500, 100), 15_000);
      if (Date.now() + ms >= deadlineAt) throw new Error("Delay exceeds request deadline.");
      await new Promise((r) => setTimeout(r, ms));
      return { ok: true, tabId: tab.id, waitedMs: ms };
    }
    const timeoutMs = Math.min(Math.max(Number(args.timeoutMs) || 10_000, 500), 20_000);
    const deadline = Math.min(deadlineAt, Date.now() + timeoutMs);
    while (Date.now() < deadline) {
      check();
      const { runtimeState: liveState } = await chrome.storage.session.get({ runtimeState: {} });
      if (liveState?.takeover?.active) return pausedResult(liveState.takeover);
      if (liveState?.killSwitchActive) {
        throw new Error("Wait aborted because Kill Switch / Esc stop was triggered.");
      }
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const sliceMs = Math.min(1500, remainingMs);
      try {
        const check = await runInTab(tab.id, injectedWaitForSlice, [{ ...args, sliceMs }]);
        if (check?.matched) {
          return { ok: true, tabId: tab.id, ...check };
        }
      } catch {
        // Tab may be mid-navigation; verify tab still exists and is permitted before retrying
        const latestTab = await chrome.tabs.get(tab.id).catch(() => null);
        if (!latestTab) {
          throw new Error("Target tab was closed while waiting.");
        }
        assertTabAccessible(latestTab, settings);
        await new Promise((r) => setTimeout(r, Math.min(150, Math.max(20, deadline - Date.now()))));
      }
    }
    throw new Error(`Wait condition timed out after ${timeoutMs}ms.`);
  }

  throw new Error(`Unsupported tool: ${tool}`);
}

function stopHeartbeat(hubId = null) {
  if (hubId) {
    const entry = hubSockets.get(hubId);
    if (entry?.heartbeatTimer) {
      clearInterval(entry.heartbeatTimer);
      entry.heartbeatTimer = null;
    }
    return;
  }
  for (const id of hubSockets.keys()) {
    stopHeartbeat(id);
  }
}

const backoff = new Map();
const manuallyStopped = new Set();

function cancelReconnect(id) {
  clearTimeout(backoff.get(id)?.timer);
  backoff.delete(id);
}

function scheduleReconnect(id) {
  if (manuallyStopped.has(id) || hubSockets.has(id)) return;
  const attempt = (backoff.get(id)?.attempt || 0) + 1;
  cancelReconnect(id);
  const timer = setTimeout(async () => {
    const settings = await getSettings();
    if (backoff.get(id)?.timer !== timer) return;
    if (!settings.autoConnect || settings.hubs?.[id]?.enabled === false || hubSockets.has(id) || manuallyStopped.has(id)) {
      cancelReconnect(id);
      return;
    }
    await connectBridge(id, true).catch(() => cancelReconnect(id));
  }, Math.min(15000, 500 * 2 ** Math.min(attempt - 1, 5)));
  backoff.set(id, { timer, attempt });
}

function disconnectBridge(hubIdOrReason = "", maybeReason = "") {
  const isSpecificHub = hubIdOrReason && Object.prototype.hasOwnProperty.call(DEFAULT_HUBS, hubIdOrReason);
  if (isSpecificHub) {
    const hubId = hubIdOrReason;
    const reason = maybeReason || "User disconnected";
    if (reason !== "Reconnecting") {
      manuallyStopped.add(hubId);
      cancelReconnect(hubId);
      forgetPending({ hub: hubId });
    }
    stopHeartbeat(hubId);
    const entry = hubSockets.get(hubId);
    if (entry?.ws) {
      clearTimeout(entry.handshake);
      hubSockets.delete(hubId);
      try {
        entry.ws.close(1000, reason);
      } catch {}
    }
    return;
  }
  const reason = hubIdOrReason || "User disconnected";
  for (const id of Object.keys(DEFAULT_HUBS)) {
    disconnectBridge(id, reason);
  }
}

async function setHubRuntime(hubId, patch) {
  const cur = await getRuntimeState();
  const prevHubs = cur.hubs || {};
  const nextHubs = {
    ...prevHubs,
    [hubId]: { ...(prevHubs[hubId] || {}), ...patch },
  };
  const anyConnected = Object.values(nextHubs).some((h) => h.connected);
  const anyConnecting = Object.values(nextHubs).some((h) => h.connecting) && !anyConnected;
  return updateRuntimeState({
    hubs: nextHubs,
    connected: anyConnected,
    connecting: anyConnecting,
    ...(anyConnected ? { connectedAt: cur.connectedAt || new Date().toISOString() } : { connectedAt: null }),
  });
}

// A credential-free GET checks the existing bridge response. It is a liveness
// hint only. The WebSocket must still complete normal pairing.
async function bridgeAvailable(port) {
  try {
    const response = await fetch(`http://127.0.0.1:${port}/bridge`, {
      credentials: "omit", redirect: "error", cache: "no-store", signal: AbortSignal.timeout(1200),
    });
    if (response.status !== 404 || !response.headers.get("content-type")?.startsWith("application/json")) return false;
    return (await response.json()).error === "WebSocket upgrade required on /bridge.";
  } catch {
    return false;
  }
}

async function connectBridge(hubId = "antigravity", automatic = false) {
  if (!automatic) {
    manuallyStopped.delete(hubId);
    cancelReconnect(hubId);
  }
  const [settings, state] = await Promise.all([getSettings(), getRuntimeState()]);
  if (state.killSwitchActive) {
    throw new Error("Kill Switch is active. Release Kill Switch before connecting.");
  }
  if (!settings.token || settings.token.trim().length < 16) {
    throw new Error("Please enter the Pairing Token from your local MCP server first.");
  }
  const hubCfg = settings.hubs?.[hubId] || DEFAULT_HUBS[hubId] || DEFAULT_HUBS.antigravity;
  const port = Number(hubCfg.port) || 18765;
  if (!Number.isInteger(port) || port < 1024 || port > 65535) {
    throw new Error(`Port for ${hubCfg.label} must be between 1024 and 65535.`);
  }

  if (manuallyStopped.has(hubId) || (automatic && (!settings.autoConnect || hubCfg.enabled === false))) return;
  const existing = hubSockets.get(hubId);
  if (existing?.ws && [WebSocket.CONNECTING, WebSocket.OPEN].includes(existing.ws.readyState)) {
    return { ok: true, hubId, alreadyConnected: true };
  }

  if (automatic) {
    if (!await bridgeAvailable(port)) {
      if (backoff.has(hubId)) scheduleReconnect(hubId);
      return;
    }
    const latest = await getSettings();
    if (!latest.autoConnect || !latest.hubs[hubId].enabled || latest.hubs[hubId].port !== port ||
        latest.token !== settings.token || manuallyStopped.has(hubId) || hubSockets.has(hubId) ||
        (await getRuntimeState()).killSwitchActive) return;
  }
  disconnectBridge(hubId, "Reconnecting");
  await setHubRuntime(hubId, { connecting: true, lastError: "" });
  await updateRuntimeState({ lastError: "" });

  // STRICT SECURITY INVARIANT: Connect ONLY to 127.0.0.1 loopback, never pass token in URL
  const wsUrl = `ws://127.0.0.1:${port}/bridge`;
  if (manuallyStopped.has(hubId) || hubSockets.has(hubId)) return;
  const ws = new WebSocket(wsUrl);
  const entry = { ws, heartbeatTimer: null, authenticated: false };
  entry.handshake = setTimeout(() => {
    if (hubSockets.get(hubId) === entry && !entry.authenticated) ws.close(4001, "Handshake timed out");
  }, 5000);
  hubSockets.set(hubId, entry);

  const agentCtx = {
    hubId,
    label: hubCfg.label,
    groupTitle: hubCfg.groupTitle,
    groupColor: hubCfg.groupColor,
  };

  ws.addEventListener("open", () => {
    ws.send(
      JSON.stringify({
        type: "auth",
        token: settings.token.trim(),
        version: chrome.runtime.getManifest().version,
      })
    );
  });

  ws.addEventListener("message", async (event) => {
    let msg;
    try {
      msg = JSON.parse(String(event.data || ""));
    } catch {
      return;
    }

    if (hubSockets.get(hubId)?.ws !== ws) return;
    if (msg.type === "auth_ok") {
      if (entry.authenticated) return;
      clearTimeout(entry.handshake);
      entry.authenticated = true;
      cancelReconnect(hubId);
      await setHubRuntime(hubId, {
        connected: true,
        connecting: false,
        lastError: "",
        connectedAt: new Date().toISOString(),
      });
      if (hubSockets.get(hubId) !== entry) return;
      stopHeartbeat(hubId);
      entry.heartbeatTimer = setInterval(() => {
        if (hubSockets.get(hubId)?.ws === ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
        }
      }, 20_000);
      return;
    }

    if (msg.type === "auth_error") {
      await setHubRuntime(hubId, {
        connected: false,
        connecting: false,
        lastError: msg.error || "Invalid Pairing Token.",
      });
      await updateRuntimeState({ lastError: msg.error || "Invalid Pairing Token." });
      disconnectBridge(hubId, "Auth failed");
      return;
    }

    if (entry.authenticated && msg.type === "request" && msg.id != null) {
      const started = Date.now();
      try {
        const result = await executeTool(msg.tool, msg.args, {
          agentCtx, deadlineAt: msg.deadlineAt,
          connected: () => hubSockets.get(hubId)?.ws === ws && ws.readyState === WebSocket.OPEN,
        });
        if (hubSockets.get(hubId)?.ws === ws && ws.readyState === WebSocket.OPEN) {
          const payload = JSON.stringify({ type: "response", id: msg.id, ok: true, result });
          ws.send(payload);
          if (msg.tool !== "browser_performance_stats") {
            measure(hubId, msg.tool, started, result.ok === true, new TextEncoder().encode(payload).length, result.paused);
          }
        }
        if (msg.tool !== "browser_status") {
          const safeArgs = redactArgsForAudit(msg.tool, msg.args, result);
          await appendAuditLog({
            agent: agentCtx.label,
            tool: msg.tool,
            ok: result?.ok !== false,
            durationMs: Date.now() - started,
            args: safeArgs,
            tabId: result?.tabId ?? msg.args?.tabId ?? null,
            url: result?.url || "",
          });
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        measure(hubId, msg.tool, started, false, new TextEncoder().encode(errMsg).length);
        if (hubSockets.get(hubId)?.ws === ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "response", id: msg.id, ok: false, error: errMsg }));
        }
        const safeArgs = redactArgsForAudit(msg.tool, msg.args);
        await appendAuditLog({
          agent: agentCtx.label,
          tool: msg.tool,
          ok: false,
          durationMs: Date.now() - started,
          args: safeArgs,
          error: errMsg,
        });
      }
    }
  });

  ws.addEventListener("close", async (ev) => {
    clearTimeout(entry.handshake);
    if (hubSockets.get(hubId)?.ws === ws) {
      stopHeartbeat(hubId);
      hubSockets.delete(hubId);
      if (ev.code === 4003) { manuallyStopped.add(hubId); cancelReconnect(hubId); }
      else if ((entry.authenticated || backoff.has(hubId)) && (await getSettings()).autoConnect) scheduleReconnect(hubId);
      const cur = await getRuntimeState();
      if (hubSockets.has(hubId)) return;
      const prevErr = cur.hubs?.[hubId]?.lastError || "";
      await setHubRuntime(hubId, {
        connected: false,
        connecting: false,
        connectedAt: null,
        lastError: prevErr || (ev.code === 4003 ? "Pairing Token verification failed" : ev.reason || ""),
      });
    }
  });

  ws.addEventListener("error", async () => {
    if (hubSockets.get(hubId)?.ws === ws) {
      await setHubRuntime(hubId, {
        connected: false,
        connecting: false,
        lastError: `Cannot reach ${hubCfg.label} at 127.0.0.1:${port}.`,
      });
    }
  });

  return { ok: true, hubId };
}

// A fresh MV3 worker can start without onStartup (e.g. extension reload).
// Arm the alarm even if no agent is listening yet. Never probe arbitrary ports.
let discovery;
function discoverAgents() {
  if (discovery) return discovery;
  discovery = (async () => {
    const settings = await getSettings();
    if (!settings.autoConnect || !settings.token || settings.token.trim().length < 16) {
      for (const id of backoff.keys()) cancelReconnect(id);
      await chrome.alarms.clear(RECONNECT_ALARM);
      return;
    }
    if ((await getRuntimeState()).killSwitchActive) return;
    if (!await chrome.alarms.get?.(RECONNECT_ALARM)) {
      await chrome.alarms.create(RECONNECT_ALARM, { periodInMinutes: 0.5 });
    }
    const ports = new Set();
    for (const id of Object.keys(DEFAULT_HUBS)) {
      const config = settings.hubs[id];
      if (!config.enabled || manuallyStopped.has(id) || ports.has(config.port)) continue;
      ports.add(config.port);
      if (hubSockets.has(id) || backoff.has(id)) continue;
      await connectBridge(id, true).catch(() => {});
    }
  })().finally(() => { discovery = null; });
  return discovery;
}

async function connectAllHubs() {
  const settings = await getSettings();
  const ids = Object.keys(DEFAULT_HUBS).filter((id) => settings.hubs?.[id]?.enabled !== false);
  await Promise.all(ids.map((id) => connectBridge(id).catch(() => {})));
  return { ok: true };
}

async function rejectTakeoverWaiters(message) {
  const hadWaiters = takeoverWaiters.size > 0;
  for (const waiter of Array.from(takeoverWaiters)) {
    takeoverWaiters.delete(waiter);
    waiter.reject(new Error(message));
  }
  return hadWaiters;
}

async function triggerKillSwitch() {
  const prevTakeoverTabId = (await getRuntimeState()).takeover?.tabId ?? null;
  const hadPendingApprovals = pendingApprovals.size > 0;
  for (const [, waiter] of pendingApprovals) {
    await waiter.resolve(false);
  }
  const hadTakeoverWaiters = await rejectTakeoverWaiters(
    "Takeover aborted because Kill Switch was activated."
  );
  if (hadPendingApprovals || hadTakeoverWaiters) {
    await new Promise((r) => setTimeout(r, 10));
  }
  forgetPending();
  disconnectBridge("Kill Switch activated");
  await clearHudOnActiveTabs(prevTakeoverTabId);
  await chrome.alarms.clear(RECONNECT_ALARM);
  await saveSettings({ autoConnect: false });
  await updateRuntimeState({
    connected: false,
    connecting: false,
    killSwitchActive: true,
    pendingApproval: null,
    takeover: null,
    lastError: "Kill Switch active: local bridge disconnected and all AI actions blocked.",
  });
  await appendAuditLog({
    tool: "KILL_SWITCH",
    ok: true,
    args: { action: "disconnected_all" },
  });
}

// Synchronous top-level MV3 listeners
chrome.runtime.onInstalled.addListener(async () => {
  await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  const { settings } = await chrome.storage.local.get("settings");
  if (!settings) {
    await chrome.storage.local.set({ settings: DEFAULT_SETTINGS });
  }
  const merged = await getSettings();
  await syncIdleCleanupAlarm(merged.idleCloseMinutes);
  await discoverAgents();
  await chrome.alarms.create(AUDIT_PRUNE_ALARM, { periodInMinutes: 30 }).catch(() => {});
  await pruneStoredAuditLogs().catch(() => {});
});

chrome.runtime.onStartup.addListener(async () => {
  await chrome.alarms.create(AUDIT_PRUNE_ALARM, { periodInMinutes: 30 }).catch(() => {});
  await pruneStoredAuditLogs().catch(() => {});
  await syncIdleCleanupAlarm((await getSettings()).idleCloseMinutes);
  await discoverAgents();
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  forgetPending({ tabId });
  await chrome.storage.session.remove(`aiWindowForTab:${tabId}`);
  const prev = await getManagedAiTabIds();
  if (prev.includes(tabId)) {
    await saveManagedAiTabIds(prev.filter((id) => id !== tabId));
    await broadcastState();
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo?.url || changeInfo?.status === "loading") forgetPending({ tabId });
  if (changeInfo?.status !== "complete") return;
  const [settings, state] = await Promise.all([getSettings(), getRuntimeState()]);
  const takeover = state.takeover;
  if (!takeover?.active || state.killSwitchActive) return;
  if (takeover.tabId !== null && takeover.tabId !== tabId) return;
  if (!isAllowedHttpUrl(tab?.url)) return;
  await maybeShowTakeoverHud(tabId, settings, takeover);
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === AUDIT_PRUNE_ALARM) {
    const before = (await chrome.storage.local.get({ auditLogs: [] })).auditLogs.length;
    const after = (await pruneStoredAuditLogs()).length;
    if (after !== before) {
      await broadcastState();
    }
    return;
  }
  if (alarm.name === IDLE_TAB_CLEANUP_ALARM) {
    const [settings, { lastToolActivityAt = 0 }] = await Promise.all([
      getSettings(),
      chrome.storage.session.get({ lastToolActivityAt: 0 }),
    ]);
    if (!settings.idleCloseMinutes || settings.idleCloseMinutes <= 0) {
      await syncIdleCleanupAlarm(0);
      return;
    }
    const { managedIds } = await reconcileManagedTabs();
    if (managedIds.length === 0) return;
    if (lastToolActivityAt > 0 && Date.now() - lastToolActivityAt >= settings.idleCloseMinutes * 60_000) {
      await closeAllAiTabs({ includeGroupTabs: false, reason: "idle" });
    }
    return;
  }
  if (alarm.name === RECONNECT_ALARM) await discoverAgents();
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "sidepanel-keepalive") {
    port.onDisconnect.addListener(() => {});
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  (async () => {
    try {
      if (message?.type === "GET_STATE") {
        const [settings, runtimeState, aiTabStats] = await Promise.all([
          getSettings(),
          getRuntimeState(),
          getAiTabStats(),
        ]);
        const auditLogs = await pruneStoredAuditLogs(settings.auditRetentionHours);
        sendResponse({
          ok: true,
          settings: {
            ...publicSettingsView(settings),
            token: settings.token, // sent once on initial panel hydration
          },
          runtimeState: {
            ...runtimeState,
            aiTabCount: aiTabStats.closeableCount,
            managedAiTabCount: aiTabStats.managedCount,
          },
          performance: stats(), auditLogs: auditLogs.slice(0, 60),
          extensionId: chrome.runtime.id,
        });
        return;
      }

      if (message?.type === "SAVE_SETTINGS") {
        const next = await saveSettings(message.payload || {});
        if (message.payload?.autoConnect !== undefined || message.payload?.hubs || message.payload?.token) {
          await discoverAgents();
        }
        if (message.payload?.idleCloseMinutes !== undefined) {
          await syncIdleCleanupAlarm(next.idleCloseMinutes);
        }
        if (message.payload?.auditRetentionHours !== undefined) {
          await pruneStoredAuditLogs(next.auditRetentionHours);
          await broadcastState();
        }
        sendResponse({ ok: true, settings: publicSettingsView(next) });
        return;
      }

      if (message?.type === "CLOSE_AI_TABS") {
        const res = await closeAllAiTabs({ includeGroupTabs: true, reason: "manual" });
        sendResponse(res);
        return;
      }

      if (message?.type === "CONNECT" || message?.type === "CONNECT_HUB") {
        const hubId = message.hubId || message.payload?.hubId || "antigravity";
        if (!Object.hasOwn(DEFAULT_HUBS, hubId)) throw Error("Unknown hub.");
        {
          const patch = { ...message.payload };
          const cur = await getSettings();
          const config = cur.hubs[hubId];
          patch.hubs = {
            ...cur.hubs,
            [hubId]: { ...config, enabled: true, port: Number(patch.port || config.port) },
          };
          await saveSettings(patch);
        }
        await updateRuntimeState({ killSwitchActive: false });
        const res = await connectBridge(hubId);
        await discoverAgents();
        sendResponse(res);
        return;
      }

      if (message?.type === "CONNECT_ALL") {
        if (message.payload) {
          await saveSettings(message.payload);
        }
        await updateRuntimeState({ killSwitchActive: false });
        const res = await connectAllHubs();
        await discoverAgents();
        sendResponse(res);
        return;
      }

      if (message?.type === "DISCONNECT_HUB") {
        const hubId = message.hubId || "antigravity";
        const prevTakeover = (await getRuntimeState()).takeover;
        if (!Object.hasOwn(DEFAULT_HUBS, hubId)) throw Error("Unknown hub.");
        disconnectBridge(hubId, "Disconnected by user");
        const { hubs } = await getSettings();
        hubs[hubId].enabled = false;
        await saveSettings({ hubs });
        if (hubSockets.size === 0 && prevTakeover?.active) {
          await rejectTakeoverWaiters("Bridge disconnected by user.");
          await clearHudOnActiveTabs(prevTakeover.tabId ?? null);
          await updateRuntimeState({ takeover: null });
        }
        await setHubRuntime(hubId, { connected: false, connecting: false, lastError: "" });
        sendResponse({ ok: true, hubId });
        return;
      }

      if (message?.type === "DISCONNECT" || message?.type === "DISCONNECT_ALL") {
        const prevTakeoverTabId = (await getRuntimeState()).takeover?.tabId ?? null;
        await saveSettings({ autoConnect: false });
        await chrome.alarms.clear(RECONNECT_ALARM);
        await rejectTakeoverWaiters("Bridge disconnected by user.");
        disconnectBridge("Disconnected by user");
        await clearHudOnActiveTabs(prevTakeoverTabId);
        await updateRuntimeState({ connected: false, connecting: false, takeover: null, lastError: "", hubs: {} });
        sendResponse({ ok: true });
        return;
      }

      if (message?.type === "KILL_SWITCH" || message?.type === "HUD_ABORT") {
        await triggerKillSwitch();
        sendResponse({ ok: true });
        return;
      }

      if (message?.type === "HUD_TAKEOVER" || message?.type === "TAKEOVER_START") {
        const takeover = await enterTakeover({
          reason: message.reason || "Manual takeover · AI paused",
          tabId: sender?.tab?.id ?? message.tabId ?? null,
          tabUrl: sender?.tab?.url || "",
          requestedBy: "user",
          focusTab: false,
        });
        sendResponse({ ok: true, takeover });
        return;
      }

      if (message?.type === "HUD_TAKEOVER_DONE" || message?.type === "TAKEOVER_DONE") {
        const res = await releaseTakeover(message.type === "HUD_TAKEOVER_DONE" ? "hud" : "sidepanel");
        sendResponse(res);
        return;
      }

      if (message?.type === "RELEASE_KILL_SWITCH") {
        await updateRuntimeState({ killSwitchActive: false, lastError: "" });
        sendResponse({ ok: true });
        return;
      }

      if (message?.type === "RESOLVE_APPROVAL") {
        const waiter = pendingApprovals.get(message.approvalId);
        if (waiter) {
          await waiter.resolve(Boolean(message.approved));
        }
        sendResponse({ ok: true });
        return;
      }

      if (message?.type === "CLEAR_LOGS") {
        await chrome.storage.local.set({ auditLogs: [] });
        await broadcastState();
        sendResponse({ ok: true });
        return;
      }

      sendResponse({ ok: false, error: `Unknown message type: ${message?.type}` });
    } catch (err) {
      sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  })();
  return true;
});

// Register all listeners before the first asynchronous discovery pass.
void discoverAgents().catch(() => {});
