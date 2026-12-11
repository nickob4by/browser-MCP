# Browser MCP · AI setup guide

## 1. Install in a permanent directory

Check that Git and Node.js 20 or newer are available. Use the [Linux](README.md#linux) or [Windows PowerShell](README.md#windows) commands to clone the repository and run its tests. If the repository already exists, reuse it. The server uses Node.js built-in modules, so there is no dependency installation step.

On Windows, configure the MCP client with Windows Node.js and use a path on the Windows filesystem. If the client can't find `node`, use the absolute path to the executable. Find it with `command -v node` on Linux or `(Get-Command node.exe).Source` in PowerShell.

## 2. Generate the pairing token

Run `node server/index.mjs --print-token` from the clone. The command prints the current token or generates one on first use. The server reads the token from the home directory of the account that starts it.

| Platform | Token file |
| --- | --- |
| Linux | `~/.antigravity-chrome/pairing-token` |
| Windows | `%USERPROFILE%\.antigravity-chrome\pairing-token` |

## 3. Register the MCP server

Merge the relevant entry into the client's existing MCP configuration. Replace `<REPO_PATH>` with the absolute path to the clone. Use forward slashes in JSON and TOML paths on Windows, for example `C:/Users/YOUR_USER/browser-MCP`. Use the same port in the client and in the Chrome side panel.

### Antigravity or Claude

Add this entry under `mcpServers` in the active config. The default is `~/.gemini/config/mcp_config.json` for Antigravity.

```json
{
  "mcpServers": {
    "browser-mcp": {
      "command": "node",
      "args": ["<REPO_PATH>/server/index.mjs"],
      "env": { "CHROME_MCP_PORT": "18765" }
    }
  }
}
```

### Codex

Add this entry to the active Codex config, typically `~/.codex/config.toml` on Linux or `%USERPROFILE%\.codex\config.toml` on Windows.

```toml
[mcp_servers.browser_mcp]
command = "node"
args = ["<REPO_PATH>/server/index.mjs"]

[mcp_servers.browser_mcp.env]
CHROME_MCP_PORT = "18768"
```

### OpenCode

Add this entry under `mcp` in `opencode.json`.

```json
{
  "mcp": {
    "browser-mcp": {
      "type": "local",
      "command": ["node", "<REPO_PATH>/server/index.mjs"],
      "environment": { "CHROME_MCP_PORT": "18767" }
    }
  }
}
```

## 4. Pair in Chrome

Give the user the full path to the clone's `extension` folder. Have them follow [Configure and pair](README.md#configure-and-pair) to load it, paste the token, and connect their client's hub. Verify the connection with `browser_status`.
