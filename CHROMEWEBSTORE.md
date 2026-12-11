# Chrome Web Store Listing — Antigravity-Chrome

> Last Updated: 2026-12-08

## Store Listing

**Extension Name** [REQUIRED]
Antigravity-Chrome · 反重力 Net.Coffee 优化版

**Short Description** [REQUIRED]
Connect local AI assistants to your active Chrome tabs with transparent visual alerts, domain denylists, audit logs, and a one-click kill switch.

**Detailed Description** [REQUIRED]
Antigravity-Chrome connects your local AI assistant directly to your active Chrome browser so it can read web pages, fill forms, navigate tabs, and capture screenshots—while keeping you in complete control.

Key features:
Navigate, list, switch, and close tabs cleanly from your local AI workflow
Inspect page layouts, readable text, and screenshots without launching separate throwaway browser windows
Fill multi-field forms and interactive web apps seamlessly in your current session
Instant red Kill Switch in the side panel to cut off AI control in a single click
Three safety modes: Full Control, Confirm Before Action (human approval), and Read-Only
Custom domain denylist to keep sensitive sites completely off-limits
Automatic on-page indicator whenever the AI interacts with a tab
Local, password-masked activity log that you can inspect, export, or clear anytime

How to use it:
1. Run the open-source local companion bridge on your computer and copy the generated pairing token.
2. Click the Antigravity-Chrome toolbar icon to open the side panel.
3. Paste your pairing token and click Connect.
4. Use the side panel at any time to switch safety modes, edit blocked domains, review activity logs, or trigger the Kill Switch.

Privacy and security:
Antigravity-Chrome only talks to your own computer on localhost (127.0.0.1). It collects zero analytics, sends zero data to external servers, never accesses browser settings or local files, and never stores plaintext passwords in logs.

Support and source code:
Full open-source code and documentation are available on GitHub.

**Category** [REQUIRED]
Developer Tools

**Single Purpose** [REQUIRED]
Connects a user-approved local AI assistant to active web pages in Chrome with real-time safety controls and activity logging.

**Primary Language** [REQUIRED]
Chinese (Simplified) / English

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `extension/icons/icon-128.png` |
| Screenshot 1 [REQUIRED] | 1280×800 or 640×400 | ⬜ Not created | Side panel connected with audit log and kill switch |
| Screenshot 2 [RECOMMENDED] | 1280×800 or 640×400 | ⬜ Not created | On-page HUD indicator during form interaction |
| Screenshot 3 [RECOMMENDED] | 1280×800 or 640×400 | ⬜ Not created | Human-in-the-loop approval prompt in Confirm mode |

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `tabs` | permissions | Required to list open tabs, navigate to user-requested HTTP(S) URLs, switch/close tabs, and capture visible tab screenshots. |
| `scripting` | permissions | Required to read structured interactive elements and perform user-requested clicks, form inputs, and scrolling on authorized HTTP(S) web pages. |
| `debugger` | permissions | Required to assign selected local files to a web page file input. The extension attaches to the target tab for this operation and detaches afterward. |
| `storage` | permissions | Required to persist user settings (local port, pairing token, safety mode, domain denylist) and local masked activity logs exclusively on the user's device. |
| `sidePanel` | permissions | Required to display the always-accessible safety control panel containing the Kill Switch, pairing controls, approval prompts, and real-time audit log. |
| `tabGroups` | permissions | Required to group AI-controlled tabs into a clearly labeled purple `Antigravity` tab group so users can visually distinguish automated tabs at a glance. |
| `alarms` | permissions | Required to maintain optional auto-reconnect health checks with the user's local loopback companion server. |
| `http://*/*`, `https://*/*` | host_permissions | Required so the user can instruct their local AI assistant to inspect and interact with any HTTP(S) web page they work on, while strictly excluding privileged browser and local file schemes. |

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** No

All page snapshots, screenshots, and interaction commands are exchanged exclusively over the local loopback interface (`127.0.0.1`) between Chrome and the user's own local AI client. The developer never receives, collects, stores, or transmits any user data off-device.

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
Host a static page (e.g., via GitHub Pages) stating that Antigravity-Chrome collects zero data, transmits zero telemetry, and communicates strictly over local `127.0.0.1`.

## Distribution

**Visibility**: Public
**Regions**: All regions

## Developer Info

**Publisher Name** [REQUIRED]
`<Fill in your GitHub handle / Publisher Name>`

**Contact Email** [REQUIRED]
`<Fill in your support email>`

**Support URL / Email** [RECOMMENDED]
`<Fill in your GitHub repository Issues URL>`

**Homepage URL** [RECOMMENDED]
`<Fill in your GitHub repository URL>`

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 1.0.0 | 2026-12-08 | Initial release with zero-dependency local MCP bridge, MV3 side panel, kill switch, domain denylist, and masked audit logs. | Draft |
