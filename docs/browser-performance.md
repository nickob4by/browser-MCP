# Browser MCP performance and reliability

Measured 14 December 2026 on Windows. Baseline is the local working tree at db4a1c4 with five existing modified files. The benchmark used a copy taken before this change. No customer pages, accounts or live submissions were used.

## Paired measurements

Scoped compact snapshot of two controls, headless Chrome 160.0.8195.19. Five warmups and 30 timed calls per size, using the lower median and nearest-rank p95 in milliseconds. The unrelated nodes were spans in a sibling container.

| Outside elements | Before median | After median | Before p95 | After p95 |
|---:|---:|---:|---:|---:|
| 0 | 0.1 | <0.1 | 0.1 | 0.1 |
| 10,000 | 2.4 | 0.1 | 5.6 | 0.2 |
| 50,000 | 14.9 | 0.9 | 22.9 | 2.5 |

At 50,000 elements the median fell by 94%. The benchmark measures the injected snapshot function only. Browser scheduling, network, model turns and page load can dominate real tasks. The clock rounded one median to zero. Whole-document scans still traverse the page.

A separate local WebSocket test with mocked Chrome APIs measured one already-paused browser_wait_for request per revision. The bridge returned paused in 20,013.4 ms before and 0.44 ms after. This measures removal of a deliberate 20-second wait. The test kept takeover active until the response and timed only bridge.callExtension with a selector of #app, tab 10 and a condition timeout of 2000 ms. Explicit browser_request_takeover still waits for the user.

## Using the changes

- Restart the local MCP server and reload the unpacked extension together. Reconnect the client to refresh tool schemas. No persistent browser profile was altered during tests.
- Use browser_snapshot with selector and compact. Refs expire on the next snapshot. Use browser_fill_form with boolean values for choices. Mixed and unknown states are different. A custom control must visibly confirm its new state in the DOM.
- Use browser_wait_for with scope and text or selector, followed by one scoped read in browser_run_workflow. Each step returns durationMs. On pause wait via browser_request_takeover and resume only unfinished steps. Check step outcomes before resuming. A timeout stops further scheduling but cannot undo an action already dispatched to Chrome.
- browser_batch_read accepts readySelector and readyTimeoutMs (100 to 15000 ms). Per-page timingMs separates navigation, readiness and extraction. Inspect pages even on partial failure. Temporary tabs are closed in finally.
- For browser_read_page choose a unique selector for the open conversation and pass conversation with header, recipient and outgoing. The header and outgoing selectors are relative to that container. A mismatch fails the read. Zero rendered outgoing messages yields unknown. Review actual history before deciding to send. This optional check does not authorize sending or protect an independent later click.
- For browser_set_files choose the unique same-origin iframe via frameSelector and a CSS file selector inside it. Provide index explicitly if there are multiple matches. Cross-origin and isolated pickers require a user handoff. Check the destination filename after assignment. The smoke test uses a harmless temporary text file.
- The activeTab permission allows a temporary user gesture grant for capture. Activate the intended page and click the extension action if Chrome denies capture. Background switching requires broader existing capture access. The extension does not request permanent all-URLs access. Screenshot focus and permission branches were tested with mocks.

## Repeatable checks

Run from the project root. The browser checks use Python Playwright and Chrome or Chromium as development tools. The extension and server have no new runtime dependencies.

~~~powershell
node --test tests/security-and-protocol.test.mjs
python tests/browser-fixtures.py
# Set CHROMIUM_PATH to a full Chromium executable supporting unpacked extensions.
python tests/extension-smoke.py
# Optional baseline argument points to the previous dom-actions.js file.
python scripts/bench-browser.py path/to/previous/dom-actions.js
~~~

The smoke test uses a fresh Chromium profile, a temporary copy of the extension with its dispatcher exposed only in that copy and a loopback HTTP fixture. It checks reference renewal, same-origin iframe file targeting, delayed rendering, readiness timeout and cleanup. The Node suite covers late-action suppression, explicit pause and resume, permission denial, focus restoration, capture target changes, upload ambiguity and cross-origin refusal.


## Follow-up release ? verification and recovery

The server now advertises 30 tools. Reload the unpacked extension and restart the server and client connection to pick up the updated tool list. The Connect panel saves **Automatically connect to online agents** immediately. It defaults to on for fresh installs and preserves existing preferences. A lost socket retries after 500 ms, then backs off to 15 seconds with the existing watchdog as a fallback. Explicit disconnect, disabled hubs, authentication failures and the kill switch suppress automatic retries. No user settings are changed by installation.

### Workflow tools

- **browser_verify_action** waits for a unique visible selector with optional text or checked state. For a file input use filename instead. Verify a specific new outcome, such as a unique confirmation ID. An already visible message may satisfy a text check. This tool does not establish delivery to another person.
- **browser_wait_until_stable** observes DOM mutations within a unique selector. Default quiet time is 300 ms within a 5 second timeout. Pair it with an expected element or text when content may arrive late.
- **browser_snapshot_diff** returns an initial structured set of controls. Pass snapshotId as since with the same scope on the next call. Merge changes by ref, delete removed entries and apply order when returned. On reset replace the entire cache. Geometry is excluded. A normal snapshot or navigation invalidates the baseline. Only the last scoped generation is kept in the isolated world.
- **browser_batch_extract** accepts up to six URLs, three concurrent readers, a row selector and up to ten named fields mapping to relative CSS selectors. Each page returns up to 50 rows, with 300 characters per field. Missing fields are null. Check the page outcomes individually.
- **browser_resume_workflow** accepts the resumeToken from a paused workflow. Review remainingActions first. Tokens are single-use, hub-bound, held only in memory for up to five minutes, and invalidated on tab navigation or closure. Resume rechecks permissions. No checkpoint is issued for uncertain failed actions. Worker restarts lose checkpoints. Reinspect the page before retrying a failed write.
- **browser_performance_stats** returns median, p95, counts and response sizes for up to 200 recent requests per hub in the current worker. The Logs panel aggregates hubs. Numeric measurements exclude page contents. Sizes are approximate bridge bytes, not model tokens.

Use wait_until_stable, verify_action and snapshot_diff inside browser_run_workflow by dropping the browser_ prefix. An unsuccessful read blocks later writes even with stopOnError false. Only transient document or frame transport errors in extraction, snapshot and text reads qualify for two bounded retries. Missing selectors and ambiguous targets are errors.

### Verified locally

The loopback WebSocket restart test reconnected in 544 ms with a simulated Chrome client. Explicit disconnect remained disconnected. In an unpacked Chromium fixture, one changed button out of 100 produced 184 bytes of JSON versus 3,285 bytes for compact snapshot text (94.4% less for that update). This excludes the initial baseline and tool envelopes. Generated reference lengths vary per run. Both missing-selector workflows, including stopOnError false, stopped before a sentinel click. The suite also checks expired or reused tokens, dashboard rendering, batch cleanup and read-only retry behavior.


## Agent discovery

After initial pairing, discovery checks the configured local Antigravity, OpenCode and Codex hubs when the worker starts, including extension reloads and Chrome startup. It also checks approximately every 30 seconds while Chrome is awake, even when all hubs were offline initially. Agents are identified by the configured port. A running bridge can remain online even if its chat window is closed.

The availability check calls the loopback bridge without credentials or redirects. Each online agent must complete the existing WebSocket pairing handshake before it appears connected. A manually disconnected agent stays paused across reloads until Connect or Connect All Hubs is selected. Disconnect All and the kill switch turn off automatic connections.

Run `python tests/agent-discovery.py` with CHROMIUM_PATH set to a full Chromium executable. The test uses a temporary browser profile and temporary loopback hubs. It exercises reload, late startup, persistent disconnect and the kill switch.
