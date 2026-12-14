/**
 * Tool definitions and strict server-side input validation.
 * Security invariant: ZERO arbitrary JavaScript eval, ZERO shell/filesystem access,
 * ONLY structured browser interaction primitives over http(s) pages.
 */

export const FORBIDDEN_PROTOCOLS = new Set([
  "javascript:",
  "data:",
  "vbscript:",
  "file:",
  "chrome:",
  "chrome-extension:",
  "chrome-search:",
  "chrome-untrusted:",
  "edge:",
  "about:",
  "view-source:",
  "blob:",
]);

/**
 * Validate that a URL is strictly http:// or https://.
 * Rejects javascript:, file:, chrome://, data:, etc.
 */
export function assertSafeHttpUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) {
    throw new Error("url must be a non-empty string.");
  }
  const trimmed = rawUrl.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL: "${trimmed}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Blocked disallowed URL protocol "${parsed.protocol}". Only http:// and https:// are permitted.`
    );
  }
  return parsed.toString();
}

const css = { type: "string", minLength: 1, maxLength: 512 };
const tabId = { type: "integer", minimum: 1 };
const timeoutMs = { type: "integer", minimum: 100, maximum: 20000 };
function browserTool(name, description, properties, required = [], readOnly = true) {
  return {
    name: "browser_" + name, description,
    inputSchema: { type: "object", properties, required, additionalProperties: false },
    annotations: { readOnlyHint: readOnly, destructiveHint: !readOnly, openWorldHint: true },
  };
}

export const TOOL_DEFINITIONS = [
  browserTool("verify_action", "Wait for one visible target, optionally checking text or checked state. For file inputs verify a filename. A mismatch stops the workflow.", {
    tabId, selector: css, text: { type: "string", minLength: 1 }, checked: { type: "boolean" }, filename: css, timeoutMs,
  }, ["selector"]),
  browserTool("wait_until_stable", "Wait for a unique DOM subtree to stop mutating and clear aria-busy.", {
    tabId, selector: css, quietMs: { type: "integer", minimum: 50, maximum: 3000 }, timeoutMs,
  }, ["selector"]),
  browserTool("snapshot_diff", "First call returns controls. Pass the last snapshotId as since with identical scope for changes and removals. Replace cached state on reset.", {
    tabId, selector: css, since: css, maxElements: { type: "integer", minimum: 10, maximum: 500 },
  }),
  browserTool("batch_extract", "Read up to six URLs in parallel. Select rows by CSS and map field names to relative selectors for text. Use :scope for the row.", {
    urls: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 6 },
    selector: css, fields: { type: "object", additionalProperties: css, minProperties: 1, maxProperties: 10 },
    maxRows: { type: "integer", minimum: 1, maximum: 50 }, concurrency: { type: "integer", minimum: 1, maximum: 3 },
    readySelector: css, readyTimeoutMs: { type: "integer", minimum: 100, maximum: 15000 },
  }, ["urls", "selector", "fields"]),
  browserTool("resume_workflow", "Consume a paused workflow token once within five minutes on the original tab. Review remaining steps before resuming.", {
    resumeToken: css,
  }, ["resumeToken"], false),
  browserTool("performance_stats", "Worker-session latency, error and output byte totals for recent requests to this hub. No page contents.", {}),
  {
    name: "browser_status",
    description:
      "Check Antigravity-Chrome extension connection status, active permission mode, domain policy mode (denylist/allowlist), AI tab cap & active count, kill-switch state, and active tab summary.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "browser_list_tabs",
    description:
      "List open browser tabs across windows (tabId, windowId, title, url, active, pinned, status).",
    inputSchema: {
      type: "object",
      properties: {
        currentWindowOnly: {
          type: "boolean",
          description: "If true, only list tabs in the currently focused browser window.",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "browser_open_tab",
    description:
      "Open a new normal Chrome window with a grouped tab and navigate to an http(s):// URL. Enforces the user's AI tab cap (default: 3; automatically closes the oldest AI-opened tab when exceeded) and respects background-tab mode. Prefer reusing an existing AI tab via browser_navigate for sequential lookups.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target http:// or https:// URL." },
        active: { type: "boolean", description: "Whether to focus the new window (default: true; overridden to false if user enabled background AI tabs)." },
        waitForLoad: { type: "boolean", description: "Wait until tab finishes loading (default: true)." },
      },
      required: ["url"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: "browser_switch_tab",
    description: "Activate and focus an existing Chrome tab by tabId.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Target Chrome tab ID from browser_list_tabs." },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "browser_close_tab",
    description: "Close a specific Chrome tab by tabId.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Tab ID to close." },
      },
      required: ["tabId"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "browser_navigate",
    description: "Navigate the active (or specified) tab to an http(s):// URL and wait for load.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target http:// or https:// URL." },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
        waitForLoad: { type: "boolean", description: "Wait until page load completes (default: true)." },
      },
      required: ["url"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  },
  {
    name: "browser_go_back",
    description: "Navigate back one entry in tab history.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: "browser_go_forward",
    description: "Navigate forward one entry in tab history.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: "browser_reload",
    description: "Reload the active (or specified) tab.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
        bypassCache: { type: "boolean", description: "Bypass browser cache (default: false)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: "browser_snapshot",
    description:
      "Capture a lightweight, structured interactive DOM & accessibility snapshot of the page. Assigns temporary element refs valid until the next snapshot to buttons, links, inputs, password fields, selects, and checkboxes. Pass 'selector' (e.g. 'main' or 'dialog[open]') and 'compact: true' to cut snapshot token usage by ~70% on complex pages.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
        selector: {
          type: "string",
          description: "Optional CSS selector to scope indexing to a container (e.g., 'main', 'form', 'dialog[open]') to save tokens.",
        },
        compact: {
          type: "boolean",
          description: "Return ultra-compact one-line-per-element text instead of verbose JSON with bounding boxes (recommended: true to save tokens).",
        },
        maxElements: {
          type: "integer",
          minimum: 10,
          maximum: 500,
          description: "Maximum interactive elements to return (default: 150).",
        },
        filterText: {
          type: "string",
          description: "Optional case-insensitive substring to filter elements by label/text/placeholder.",
        },
        includeViewportOnly: {
          type: "boolean",
          description: "Only include elements currently intersecting the viewport (default: false).",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "browser_read_page",
    description:
      "Extract clean readable page metadata, headings, and visible body text from the active (or specified) tab.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
        selector: {
          type: "string",
          description: "Optional CSS selector to scope extraction (defaults to document.body).",
        },
        conversation: {
          type: "object", additionalProperties: false,
          description: "With selector, require one visible chat and verify its header. History is limited to rendered messages.",
          required: ["header", "recipient", "outgoing"],
          properties: {
            header: { type: "string" }, recipient: { type: "string" },
            outgoing: { type: "string", description: "CSS selector for messages sent by the user." }
          }
        },
        maxChars: {
          type: "integer",
          minimum: 500,
          maximum: 50000,
          description: "Maximum text characters to return (default: 12000).",
        },
        offset: {
          type: "integer",
          minimum: 0,
          description: "Character offset for pagination (default: 0).",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "browser_click",
    description:
      "Click an interactive element identified by its snapshot ref (e.g., 'e12') or a CSS selector. Scrolls into view automatically and dispatches realistic pointer/mouse/click events.",
    inputSchema: {
      type: "object",
      properties: {
        ref: { type: "string", description: "Element ref from browser_snapshot (e.g., 'e5')." },
        selector: { type: "string", description: "Fallback CSS selector if ref is not provided." },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
        doubleClick: { type: "boolean", description: "Perform a double click (default: false)." },
        button: {
          type: "string",
          enum: ["left", "right"],
          description: "Mouse button (default: 'left').",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "browser_type",
    description:
      "Type or fill text into an input, textarea, password field, or contenteditable element by snapshot ref or CSS selector. Compatible with React/Vue/Angular controlled inputs. Password inputs are automatically masked in local audit logs.",
    inputSchema: {
      type: "object",
      properties: {
        ref: { type: "string", description: "Element ref from browser_snapshot (e.g., 'e3')." },
        selector: { type: "string", description: "Fallback CSS selector if ref is not provided." },
        text: { type: "string", description: "Text to input." },
        clearFirst: { type: "boolean", description: "Clear existing value before typing (default: true)." },
        pressEnter: { type: "boolean", description: "Press Enter / submit form after typing (default: false)." },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      required: ["text"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "browser_set_files",
    description:
      "Set local files on an <input type=\"file\"> element via Chrome DevTools Protocol (DOM.setFileInputFiles), firing native input/change events like a real picker selection. Use the file input ref from a snapshot, including hidden inputs, before clicking any file picker. Paths must be absolute; the browser process reads them from disk. Target by CSS selector (use 'index' when several inputs match, e.g. index 0 = first upload/CV, index 1 = second/photo) or by snapshot ref. Open shadow roots are supported.",
    inputSchema: {
      type: "object",
      properties: {
        ref: { type: "string", description: "Element ref from browser_snapshot (e.g., 'e5')." },
        selector: { type: "string", description: "CSS selector for the file input (e.g., 'input[type=\"file\"]')." },
        frameSelector: { type: "string", description: "Unique CSS selector for a same-origin upload iframe. Other origins require handoff." },
        index: {
          type: "integer",
          minimum: 0,
          description: "Required zero-based index for ambiguous file selectors.",
        },
        files: {
          type: "array",
          items: { type: "string" },
          minItems: 1,
          maxItems: 10,
          description: "Absolute local file paths to set on the input.",
        },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      required: ["files"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "browser_fill_form",
    description:
      "Batch-fill multiple form fields (text, email, password, checkbox, radio, select) in a single turn and optionally click a submit button. Ideal for automated login and multi-field forms.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
        fields: {
          type: "array",
          minItems: 1,
          maxItems: 30,
          items: {
            type: "object",
            properties: {
              ref: { type: "string", description: "Element ref from browser_snapshot." },
              selector: { type: "string", description: "Fallback CSS selector." },
              value: {
                oneOf: [{ type: "string" }, { type: "boolean" }],
                description: "String value for text/password/select inputs, or boolean for checkboxes/radios.",
              },
            },
            required: ["value"],
            additionalProperties: false,
          },
        },
        submitRef: { type: "string", description: "Optional submit button ref to click after filling." },
        submitSelector: { type: "string", description: "Optional submit button CSS selector to click after filling." },
        pressEnterOnLast: {
          type: "boolean",
          description: "Press Enter on the last filled field if no submit button is given (default: false).",
        },
      },
      required: ["fields"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "browser_select",
    description: "Select an option in a <select> dropdown element by option value or visible label.",
    inputSchema: {
      type: "object",
      properties: {
        ref: { type: "string", description: "Element ref from browser_snapshot." },
        selector: { type: "string", description: "Fallback CSS selector." },
        value: { type: "string", description: "Option value or visible text label to select." },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      required: ["value"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: "browser_press_key",
    description:
      "Dispatch a keyboard key event (e.g., Enter, Escape, Tab, ArrowDown, Backspace, Space) on the focused or targeted element.",
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string", description: "Key name (e.g., 'Enter', 'Escape', 'Tab', 'ArrowDown')." },
        ref: { type: "string", description: "Optional element ref to focus first." },
        selector: { type: "string", description: "Optional CSS selector to focus first." },
        ctrlKey: { type: "boolean" },
        shiftKey: { type: "boolean" },
        altKey: { type: "boolean" },
        metaKey: { type: "boolean" },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      required: ["key"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false },
  },
  {
    name: "browser_hover",
    description: "Hover the pointer over an element to reveal tooltips or dropdown menus.",
    inputSchema: {
      type: "object",
      properties: {
        ref: { type: "string", description: "Element ref from browser_snapshot." },
        selector: { type: "string", description: "Fallback CSS selector." },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "browser_scroll",
    description: "Scroll the page up/down/top/bottom, by pixel delta, or scroll a specific element into view.",
    inputSchema: {
      type: "object",
      properties: {
        direction: {
          type: "string",
          enum: ["down", "up", "top", "bottom"],
          description: "Direction to scroll (default: 'down').",
        },
        amount: {
          type: "integer",
          minimum: 50,
          maximum: 10000,
          description: "Pixel distance for up/down scrolling (default: 600).",
        },
        ref: { type: "string", description: "Optional element ref to scroll into view." },
        selector: { type: "string", description: "Optional CSS selector to scroll into view." },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "browser_wait_for",
    description:
      "Wait for text to appear/disappear, a CSS selector to exist, or a fixed delay (up to 15000ms).",
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Wait until this text appears on the page." },
        textGone: { type: "string", description: "Wait until this text disappears from the page." },
        scope: { type: "string", description: "Limit selector and text checks to this CSS container." },
        selector: { type: "string", description: "Wait until an element matching this CSS selector exists." },
        delayMs: { type: "integer", minimum: 100, maximum: 15000, description: "Fixed wait in ms." },
        timeoutMs: {
          type: "integer",
          minimum: 500,
          maximum: 20000,
          description: "Max wait timeout in ms (default: 10000).",
        },
        tabId: { type: "integer", description: "Optional tab ID (defaults to active tab)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "browser_screenshot",
    description:
      "Capture a PNG screenshot of the visible viewport of the active (or specified) tab and return it as an image.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional tab ID (will be activated briefly to capture)." },
        format: { type: "string", enum: ["png", "jpeg"], description: "Image format (default: 'png')." },
        quality: { type: "integer", minimum: 10, maximum: 100, description: "JPEG quality (default: 85)." },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "browser_run_workflow",
    description:
      "Execute a multi-step browser pipeline (up to 15 sequential actions: navigate, click, type, fill_form, select, press_key, scroll, wait_for, wait_until_stable, verify_action, snapshot, snapshot_diff, read_page) in ONE MCP round-trip. Dramatically reduces conversation turns, wall-clock latency, and token usage.",
    inputSchema: {
      type: "object",
      properties: {
        tabId: { type: "integer", description: "Optional target tab ID (defaults to active tab)." },
        stopOnError: {
          type: "boolean",
          description: "Default true. False permits remaining reads only. Verification failures always stop.",
        },
        compactOutput: {
          type: "boolean",
          description: "Return concise step summaries plus only the last snapshot/read payload to save tokens (default: true).",
        },
        closeTabOnDone: {
          type: "boolean",
          description: "Automatically close the workflow tab when finished (only closes tabs created by AI; never closes the user's own tabs).",
        },
        steps: {
          type: "array",
          minItems: 1,
          maxItems: 15,
          description: "Ordered list of browser actions to execute sequentially in one round-trip.",
          items: {
            type: "object",
            properties: {
              action: {
                type: "string",
                enum: [
                  "navigate",
                  "click",
                  "type",
                  "fill_form",
                  "set_files",
                  "select",
                  "press_key",
                  "scroll",
                  "wait_for",
                  "verify_action",
                  "wait_until_stable",
                  "snapshot_diff",
                  "snapshot",
                  "read_page",
                ],
                description: "Action name (maps to the corresponding browser_<action> tool).",
              },
              params: {
                type: "object",
                description: "Parameters matching the chosen browser_<action> tool schema.",
              },
            },
            required: ["action"],
            additionalProperties: false,
          },
        },
      },
      required: ["steps"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: true },
  },
  {
    name: "browser_batch_read",
    description:
      "Quietly open up to 6 http(s) URLs in background tabs, extract clean readable page text from each, and automatically close the temporary tabs. Saves multiple turns when gathering context across pages.",
    inputSchema: {
      type: "object",
      properties: {
        urls: {
          type: "array",
          minItems: 1,
          maxItems: 6,
          items: { type: "string" },
          description: "List of 1 to 6 http:// or https:// URLs to read.",
        },
        selector: {
          type: "string",
          description: "Optional CSS selector to scope text extraction on each page (e.g. 'main' or 'article').",
        },
        readySelector: { type: "string", description: "Require this selector before reading each page." },
        readyTimeoutMs: { type: "integer", minimum: 100, maximum: 15000 },
        maxCharsPerUrl: {
          type: "integer",
          minimum: 500,
          maximum: 15000,
          description: "Maximum text characters extracted per URL (default: 4000).",
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 3,
          description: "Maximum background tabs processed in parallel (default: 2).",
        },
      },
      required: ["urls"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
  },
  {
    name: "browser_request_takeover",
    description:
      "Pause automation and hand control of the browser to the user when human input is required (sign-in, 2FA, CAPTCHA, manual selection). Shows a persistent 'Your Turn · Done' prompt and waits for the user to click Done before resuming. If status is 'waiting_for_user', call again to keep waiting.",
    inputSchema: {
      type: "object",
      properties: {
        reason: {
          type: "string",
          maxLength: 300,
          description: "Short message telling the user what input is needed before clicking Done.",
        },
        tabId: {
          type: "integer",
          description: "Optional tab ID to focus for the user (defaults to active agent tab).",
        },
        focusTab: {
          type: "boolean",
          description: "Bring the target tab and window to focus so the user sees it immediately (default: true).",
        },
        waitTimeoutMs: {
          type: "integer",
          minimum: 5000,
          maximum: 55000,
          description: "Max ms to wait in this call before returning 'waiting_for_user' (default: 45000).",
        },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
];

const WORKFLOW_ACTIONS = new Set([
  "navigate",
  "click",
  "type",
  "fill_form",
  "set_files",
  "select",
  "press_key",
  "scroll",
  "wait_for",
  "verify_action",
  "wait_until_stable",
  "snapshot_diff",
  "snapshot",
  "read_page",
]);

const TOOL_MAP = new Map(TOOL_DEFINITIONS.map((t) => [t.name, t]));

export function validateToolCall(name, rawArgs) {
  if (!TOOL_MAP.has(name)) {
    throw new Error(`Unknown tool: "${name}"`);
  }
  const args = rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? { ...rawArgs } : {};

  if (args.tabId !== undefined) {
    if (!Number.isInteger(args.tabId) || args.tabId <= 0) {
      throw new Error("tabId must be a positive integer.");
    }
  }

  if (name === "browser_open_tab" || name === "browser_navigate") {
    args.url = assertSafeHttpUrl(args.url);
  }

  if (name === "browser_switch_tab" || name === "browser_close_tab") {
    if (!Number.isInteger(args.tabId) || args.tabId <= 0) {
      throw new Error(`${name} requires a valid positive integer tabId.`);
    }
  }

  if (name === "browser_click" || name === "browser_hover" || name === "browser_select") {
    if (!args.ref && !args.selector) {
      throw new Error(`${name} requires either 'ref' or 'selector'.`);
    }
  }

  if (name === "browser_type") {
    if (!args.ref && !args.selector) {
      throw new Error("browser_type requires either 'ref' or 'selector'.");
    }
    if (typeof args.text !== "string") {
      throw new Error("browser_type requires 'text' as a string.");
    }
    if (args.text.length > 50000) {
      throw new Error("browser_type text exceeds maximum length (50,000 chars).");
    }
  }

  if (name === "browser_fill_form") {
    if (!Array.isArray(args.fields) || args.fields.length === 0 || args.fields.length > 30) {
      throw new Error("browser_fill_form requires 'fields' array with 1 to 30 items.");
    }
    for (const f of args.fields) {
      if (!f || typeof f !== "object" || (!f.ref && !f.selector)) {
        throw new Error("Each field in browser_fill_form must specify 'ref' or 'selector'.");
      }
      if (typeof f.value !== "string" && typeof f.value !== "boolean") {
        throw new Error("Each field value must be a string or boolean.");
      }
    }
  }

  if (name === "browser_press_key") {
    if (typeof args.key !== "string" || !args.key.trim() || args.key.length > 32) {
      throw new Error("browser_press_key requires a valid key name.");
    }
  }

  if (name === "browser_read_page" && args.conversation !== undefined) {
    const c = args.conversation;
    if (![args.selector, c?.header, c?.recipient, c?.outgoing].every(v => typeof v === "string" && v.trim())) {
      throw new Error("Conversation requires selector, header, recipient and outgoing.");
    }
  }
  if (name === "browser_set_files") {
    if (args.frameSelector !== undefined && (!args.frameSelector?.trim?.() || args.ref || !args.selector)) {
      throw new Error("frameSelector requires a CSS file selector instead of a ref.");
    }
    if (!args.ref && !args.selector) {
      throw new Error("browser_set_files requires either 'ref' or 'selector'.");
    }
    if (!Array.isArray(args.files) || args.files.length === 0 || args.files.length > 10) {
      throw new Error("browser_set_files requires 'files' array with 1 to 10 absolute file paths.");
    }
    for (const f of args.files) {
      if (typeof f !== "string" || !f || !(/^(\/|\\\\|[A-Za-z]:[\\/])/.test(f))) {
        throw new Error(`browser_set_files file paths must be absolute: ${JSON.stringify(f)}`);
      }
    }
    if (args.index !== undefined && (!Number.isInteger(args.index) || args.index < 0)) {
      throw new Error("browser_set_files 'index' must be a non-negative integer.");
    }
  }

  if (name === "browser_run_workflow") {
    if (!Array.isArray(args.steps) || args.steps.length === 0 || args.steps.length > 15) {
      throw new Error("browser_run_workflow requires 'steps' array with 1 to 15 items.");
    }
    args.steps = args.steps.map((step, index) => {
      if (!step || typeof step !== "object" || typeof step.action !== "string") {
        throw new Error(`Workflow step #${index + 1} must be an object with a valid 'action'.`);
      }
      if (!WORKFLOW_ACTIONS.has(step.action)) {
        throw new Error(`Unsupported workflow action "${step.action}" at step #${index + 1}.`);
      }
      const validatedParams = validateToolCall(`browser_${step.action}`, step.params || {});
      return { action: step.action, params: validatedParams };
    });
  }

  if (["browser_verify_action", "browser_wait_until_stable", "browser_snapshot_diff",
       "browser_batch_extract", "browser_resume_workflow", "browser_performance_stats"].includes(name)) {
    const schema = TOOL_MAP.get(name).inputSchema;
    for (const key of schema.required) if (!Object.hasOwn(args, key)) throw new Error("Missing " + key);
    for (const [key, value] of Object.entries(args)) {
      if (!Object.hasOwn(schema.properties, key)) throw new Error("Unexpected parameter " + key);
      const rule = schema.properties[key];
      if ((rule.type === "string" && (typeof value !== "string" || !value.trim() || value.length > (rule.maxLength || 4000))) ||
          (rule.type === "integer" && (!Number.isInteger(value) || value < rule.minimum || value > rule.maximum)) ||
          (rule.type === "boolean" && typeof value !== "boolean")) throw new Error("Invalid " + key);
    }
    if (args.filename && (args.text || args.checked !== undefined)) throw new Error("Verify filename separately.");
    if (name === "browser_wait_until_stable" && (args.quietMs ?? 300) >= (args.timeoutMs ?? 5000)) throw new Error("quietMs must be shorter than timeoutMs.");
  }
  if (name === "browser_batch_extract") {
    const fields = args.fields;
    if (!fields || typeof fields !== "object" || Array.isArray(fields) ||
        !Object.keys(fields).length || Object.keys(fields).length > 10 ||
        Object.entries(fields).some(([k,v]) => !/^[a-zA-Z][a-zA-Z0-9_]{0,39}$/.test(k) ||
          typeof v !== "string" || !v.trim() || v.length > 512)) throw new Error("Invalid extraction fields.");
  }
  if (name === "browser_batch_read" || name === "browser_batch_extract") {
    if (args.readySelector !== undefined && (typeof args.readySelector !== "string" || !args.readySelector.trim())) throw new Error("Expected a readySelector.");
    if (args.readyTimeoutMs !== undefined && (!Number.isInteger(args.readyTimeoutMs) || args.readyTimeoutMs < 100 || args.readyTimeoutMs > 15000)) throw new Error("Invalid readyTimeoutMs.");
    if (!Array.isArray(args.urls) || args.urls.length === 0 || args.urls.length > 6) {
      throw new Error("browser_batch_read requires 'urls' array with 1 to 6 http(s) URLs.");
    }
    args.urls = args.urls.map((u) => assertSafeHttpUrl(u));
    if (args.maxCharsPerUrl !== undefined) {
      args.maxCharsPerUrl = Math.min(Math.max(Number(args.maxCharsPerUrl) || 4000, 500), 15000);
    }
    if (args.concurrency !== undefined) {
      args.concurrency = Math.min(Math.max(Math.floor(Number(args.concurrency) || 2), 1), 3);
    }
  }

  if (name === "browser_request_takeover") {
    if (args.reason !== undefined) {
      if (typeof args.reason !== "string") {
        throw new Error("browser_request_takeover 'reason' must be a string.");
      }
      const trimmed = args.reason.trim();
      if (trimmed.length > 300) {
        throw new Error("browser_request_takeover 'reason' must be 300 characters or fewer.");
      }
      args.reason = trimmed;
    }
    if (args.focusTab !== undefined && typeof args.focusTab !== "boolean") {
      throw new Error("browser_request_takeover 'focusTab' must be a boolean.");
    }
    if (args.waitTimeoutMs !== undefined) {
      if (!Number.isInteger(args.waitTimeoutMs) || args.waitTimeoutMs < 5000 || args.waitTimeoutMs > 55000) {
        throw new Error("browser_request_takeover 'waitTimeoutMs' must be an integer between 5000 and 55000.");
      }
    }
  }

  return args;
}
