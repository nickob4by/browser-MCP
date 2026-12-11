# Browser MCP · Chrome Bridge

Browser MCP connects desktop Chrome to local AI clients through a Manifest V3 extension and a Node.js server with zero runtime dependencies. Antigravity, OpenCode, and Codex have separate local hubs and Chrome tab groups.

- **Take Over and Done** pause browser automation while you enter a login, complete 2FA, or handle another step manually. Click **Done · Resume AI** when you're ready to continue.
- **File inputs** support user-selected local files through `browser_set_files`. The extension briefly attaches Chrome's debugger for this operation.
- **Safety controls** include confirmation mode, domain rules, payment protection, activity logs, and **Stop AI**.

## Requirements

- Desktop Google Chrome or a Chromium browser with extension side panel support
- Node.js 20 or newer and Git

## Setup with an AI agent

Send this prompt to your AI client.

```text
Follow https://github.com/nickob4by/browser-MCP/blob/main/AI_SETUP.md to install and configure Browser MCP on this computer. Give me the full path to the extension folder and the pairing steps.
```

## Manual setup

### Linux

Run these commands in a terminal. Install Git and Node.js 20 or newer through your distribution or Node.js installation method first.

```bash
node --version
git clone https://github.com/nickob4by/browser-MCP.git "$HOME/browser-MCP"
cd "$HOME/browser-MCP"
npm test
node server/index.mjs --print-token
```

Use `/home/YOUR_USER/browser-MCP/extension` when loading the extension and `/home/YOUR_USER/browser-MCP/server/index.mjs` in your MCP client config. Use `pwd` inside the clone to get the actual path.

### Windows

Install Git for Windows and Node.js 20 or newer, then open a new **PowerShell** window. Run the server and browser on Windows so they share the same loopback address and local file paths.

```powershell
node --version
git clone https://github.com/nickob4by/browser-MCP.git "$env:USERPROFILE\browser-MCP"
Set-Location "$env:USERPROFILE\browser-MCP"
npm.cmd test
node .\server\index.mjs --print-token
```

Use `%USERPROFILE%\browser-MCP\extension` in the folder picker and an absolute path such as `C:/Users/YOUR_USER/browser-MCP/server/index.mjs` in your MCP client config. Run `Get-Location` inside the clone to get the actual path.

### Configure and pair

1. Add the stdio server to your client using the [MCP configuration examples](AI_SETUP.md#3-register-the-mcp-server). Set `CHROME_MCP_PORT` to the matching hub port.

   | Client | Default port |
   | --- | --- |
   | Antigravity or Claude | `18765` |
   | OpenCode | `18767` |
   | Codex | `18768` |
2. Restart the AI client so it starts the Node.js server.
3. Open `chrome://extensions/`, turn on **Developer mode**, then click **Load unpacked** and select the clone's `extension` folder.
4. Open the **Browser MCP** side panel and paste the printed pairing token. Under **Local Pairing Hubs**, click **Connect** next to your client. Claude uses the Antigravity row. Use **Connect All Hubs** if you've configured all three.
5. Check for **Connected** on the matching row, then ask your AI client to run `browser_status`.

## Update an existing installation

For a Git clone, run `git pull --ff-only` inside the Browser MCP folder. Click **Reload** on Browser MCP at `chrome://extensions/`, then restart your AI client and reconnect the matching hub.

## License

MIT. Forked from `AIFansX/Antigravity-Chrome`.
