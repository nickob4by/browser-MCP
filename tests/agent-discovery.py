"""Exercise extension reload, discovery and manual stops against isolated loopback agents."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from playwright.sync_api import sync_playwright, expect as expect_ui

fixture = """
import { ExtensionBridge } from './server/ws-bridge.mjs';
import readline from 'node:readline';
const bridges = [0,1].map(()=>new ExtensionBridge({port:0,token:process.env.TEST_PAIR}));
const ports = await Promise.all(bridges.map(b=>b.start()));
await bridges[1].stop();
console.log(JSON.stringify(ports));
for await (const op of readline.createInterface({input:process.stdin})) {
  if (op === 'start') await bridges[1].start();
  if (op === 'stop') for (const b of bridges) await b.stop();
  console.log(JSON.stringify(bridges.map(b=>b.getStatus().connected)));
}
"""
token = secrets.token_hex(32)
proc = subprocess.Popen(["node", "--input-type=module", "-e", fixture], text=True,
                        env={**os.environ, "TEST_PAIR":token}, stdin=subprocess.PIPE, stdout=subprocess.PIPE)


def query(op="status"):
    proc.stdin.write(op + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())


def expect(connections, timeout=6):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if query() == connections:
            return round(time.monotonic() - start, 2)
        time.sleep(.1)
    raise AssertionError((connections, query()))


def reload_worker(ctx, worker):
    worker.evaluate("() => {setTimeout(()=>chrome.runtime.reload(),50)}")
    ctx.pages[0].wait_for_timeout(1400)
    return ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker",timeout=5000)


try:
    a, b = json.loads(proc.stdout.readline())
    ext = Path("extension").resolve()
    with tempfile.TemporaryDirectory() as profile, sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(profile, executable_path=os.environ["CHROMIUM_PATH"],
            headless=True, args=[f"--disable-extensions-except={ext}", f"--load-extension={ext}"])
        try:
            sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker",timeout=10000)
            # Chrome disables reloaded unpacked extensions unless developer mode is on.
            extensions = ctx.pages[0]
            extensions.goto("chrome://extensions/")
            developer = extensions.locator("#devMode")
            if developer.get_attribute("aria-pressed") != "true" and not developer.evaluate("e=>e.checked"):
                developer.click()
            extensions.wait_for_timeout(400)
            sw.evaluate("settings=>chrome.storage.local.set({settings})", {
                "token":token, "autoConnect":True, "hubs":{
                    "codex":{"port":a}, "antigravity":{"port":b}, "opencode":{"enabled":False}}})
            sw = reload_worker(ctx,sw)
            expect([True,False])
            print("PASS: reloaded and connected to the one online agent", flush=True)
            query("start")
            print("PASS: late agent detected in",expect([True,True],70),"seconds",flush=True)
            page = ctx.new_page()
            page.goto(sw.url.split("/background/")[0]+"/sidepanel/sidepanel.html")
            expect_ui(page.locator("#btn-hub-codex")).to_have_text("Disconnect")
            page.locator("#btn-hub-codex").click()
            expect([False,True])
            # A normal test tab does not receive SIDE_PANEL-only state broadcasts.
            page.reload()
            expect_ui(page.locator("#hub-status-codex")).to_have_text("Paused")
            page.close()
            sw = reload_worker(ctx,sw)
            expect([False,True])
            time.sleep(1)
            assert query()==[False,True]
            print("PASS: individual disconnect survives reload")
            page = ctx.new_page()
            page.goto(sw.url.split("/background/")[0]+"/sidepanel/sidepanel.html")
            page.evaluate("()=>chrome.runtime.sendMessage({type:'KILL_SWITCH'})")
            expect([False,False])
            page.close()
            sw = reload_worker(ctx,sw)
            time.sleep(1)
            assert query()==[False,False]
            print("PASS: kill switch prevents reconnect on reload")
        finally:
            ctx.close()
finally:
    proc.terminate()
    proc.wait()
