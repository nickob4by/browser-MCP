// Only aggregate numeric measurements survive a request. No browser content goes into metrics.
const samples = new Map();
export function measure(hub, tool, start, success, bytes, paused = false) {
  const list = samples.get(hub) || [];
  list.push({ tool, ms: Date.now() - start, success, bytes, paused });
  if (list.length > 200) list.shift();
  samples.set(hub, list);
}

export function stats(hub) {
  const list = hub ? samples.get(hub) || [] : [...samples.values()].flat();
  function summarize(rows) {
    const times = rows.map(r => r.ms).sort((a,b) => a-b);
    const percentile = fraction => times[Math.ceil(times.length * fraction) - 1] ?? 0;
    return {
      calls: rows.length, failures: rows.filter(r => !r.success && !r.paused).length,
      pauses: rows.filter(r => r.paused).length, medianMs: percentile(.5), p95Ms: percentile(.95),
      outputBytes: rows.reduce((n, r) => n + r.bytes, 0),
    };
  }
  return {
    ...summarize(list),
    tools: Object.fromEntries([...new Set(list.map(r => r.tool))].map(tool =>
      [tool, summarize(list.filter(r => r.tool === tool))])),
  };
}

// Paused workflows are held in memory only, bounded, one use, and never logged.
const pending = new Map();
export function checkpoint(hub, tab, args, index) {
  const steps = args.steps.slice(index);
  if (!tab?.id || !tab.url || tab.pendingUrl || steps.some(s => s.params?.tabId && s.params.tabId !== tab.id)) return {};
  const resumeToken = crypto.randomUUID();
  if (pending.size >= 12) discard(pending.keys().next().value);
  const ttl = 300_000;
  const timer = setTimeout(() => discard(resumeToken), ttl);
  timer.unref?.();
  pending.set(resumeToken, { hub, url: tab.url, tabId: tab.id, expires: Date.now() + ttl, timer,
    args: { ...args, tabId: tab.id, steps } });
  return { resumeToken, remainingActions: steps.map(s => s.action) };
}
function discard(token) {
  clearTimeout(pending.get(token)?.timer);
  pending.delete(token);
}
export function forgetPending({ hub, tabId } = {}) {
  for (const [token, item] of pending) {
    if ((!hub || hub === item.hub) && (!tabId || tabId === item.tabId)) discard(token);
  }
}
export async function consume(hub, token) {
  const item = pending.get(token);
  if (!item || item.hub !== hub || Date.now() >= item.expires) throw Error("Invalid or expired resume token.");
  discard(token);
  const tab = await chrome.tabs.get(item.tabId);
  if (tab.url !== item.url || tab.pendingUrl) throw Error("Resume target changed. Review the page again.");
  return item.args;
}
