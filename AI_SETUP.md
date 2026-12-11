# Browser MCP · AI Auto-Setup Guide (`AI_SETUP.md`)

> **For AI Agents (Antigravity, Codex, OpenCode, Claude):**
> Follow these 5 steps to install and configure **Browser MCP** locally. Do **not** run `npm install` (zero external dependencies) and do **not** overwrite existing `mcpServers` entries.

---

## 1. Check Environment & Clone Repo
1. Verify `Node.js >= 20`:
   ```bash
   node -v
   ```
2. Clone to a permanent local folder (e.g. `D:\browser-MCP` on Windows or `~/browser-MCP` on macOS/Linux):
   ```bash
   git clone https://github.com/nickob4by/browser-MCP.git
   cd browser-MCP
   ```

## 2. Run Built-In Security & Protocol Tests
```bash
npm test
```
Confirm all tests pass (`fail 0`).

## 3. Generate the 256-bit Pairing Token
```bash
node server/index.mjs --print-token
```
The token is saved with `0600` permissions at `~/.antigravity-chrome/pairing-token`.

## 4. Register `browser-mcp` in Your MCP Config
Add `browser-mcp` to your client's MCP config (using forward slashes `/` in paths on Windows):

- **Antigravity (`~/.gemini/config/mcp_config.json`) / Claude:**
  ```json
  {
    "mcpServers": {
      "browser-mcp": {
        "command": "node",
        "args": ["<ABSOLUTE_PATH_TO_REPO>/server/index.mjs"],
        "env": { "CHROME_MCP_PORT": "18765" }
      }
    }
  }
  ```
- **Codex (`~/.codex/config.toml`):**
  ```toml
  [mcp_servers.browser_mcp]
  command = "node"
  args = ["<ABSOLUTE_PATH_TO_REPO>/server/index.mjs"]

  [mcp_servers.browser_mcp.env]
  CHROME_MCP_PORT = "18765"
  ```
- **OpenCode (`opencode.json`):**
  ```json
  {
    "mcp": {
      "browser-mcp": {
        "type": "local",
        "command": ["node", "<ABSOLUTE_PATH_TO_REPO>/server/index.mjs"],
        "environment": { "CHROME_MCP_PORT": "18765" }
      }
    }
  }
  ```

## 5. Give Final Chrome Steps to the User
Output:
1. The full path to the `extension` folder (`<ABSOLUTE_PATH_TO_REPO>/extension`).
2. The 64-character **Pairing Token**.

Tell the user to:
1. Open `chrome://extensions/`, enable **Developer mode**, click **Load unpacked**, and select the `extension` folder.
2. Reload/restart their AI client(s) so `browser-mcp` starts.
3. Open the **Browser MCP** Side Panel in Chrome, paste the **Pairing Token**, and click **Connect**.
