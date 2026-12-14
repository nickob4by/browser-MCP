"""Use a throwaway profile and local files. Set CHROMIUM_PATH to a full Chromium binary."""
import os
import json
import shutil
import tempfile
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright

with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
    root = Path(tmp)
    ext = root / "extension"
    shutil.copytree("extension", ext)
    # Expose the existing dispatcher only in the isolated test copy.
    with (ext / "background/service-worker.js").open("a", encoding="utf8") as f:
        f.write("\nglobalThis.testTool = executeTool;\n")
    www = root / "www"
    www.mkdir()
    (www / "index.html").write_text('<main><button>Go</button></main><iframe id="picker" src="/picker.html"></iframe>'
        '<script>setTimeout(()=>document.querySelector("main").appendChild(document.createElement("b")).textContent="Ready",220)</script>')
    (www / "picker.html").write_text('<input type="file"><input type="file" id="target">')
    upload = root / "example.txt"
    upload.write_text("fixture")
    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), partial(QuietHandler, directory=str(www)))
    threading.Thread(target=http.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{http.server_port}/"
    ctx = p.chromium.launch_persistent_context(str(root / "profile"), executable_path=os.environ["CHROMIUM_PATH"],
        headless=True, args=[f"--disable-extensions-except={ext}", f"--load-extension={ext}"])
    try:
        sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker", timeout=10000)
        page = ctx.pages[0]
        page.goto(url)
        sw.evaluate("() => chrome.runtime.getManifest().version")
        tab = sw.evaluate("async url => (await chrome.tabs.query({})).find(t=>t.url===url).id", url)

        def call(name, **args):
            return sw.evaluate("([tool,args])=>globalThis.testTool(tool,args)", ["browser_" + name, args])

        snap = call("snapshot", tabId=tab, selector="main")
        old = snap["elements"][0]["ref"]
        assert call("snapshot", tabId=tab, selector="main")["elements"][0]["ref"] != old
        res = call("set_files", tabId=tab, frameSelector="#picker", selector="#target", files=[str(upload)])
        assert res["ok"]
        assert page.frame_locator("#picker").locator("#target").evaluate("el=>el.files[0].name") == upload.name
        assert page.frame_locator("#picker").locator("input").first.evaluate("el=>el.files.length") == 0
        batch = call("batch_read", urls=[url], selector="main", readySelector="main b")
        assert batch["ok"] and "Ready" in batch["pages"][0]["text"], batch
        failed = call("batch_read", urls=[url], readySelector="main .missing", readyTimeoutMs=180)
        assert not failed["ok"] and "timed out" in failed["pages"][0]["error"], failed
        assert sw.evaluate("async url => (await chrome.tabs.query({})).filter(t=>t.url===url).length", url) == 1
        invalid = call("batch_read", urls=[url], selector="#missing")
        assert not invalid["ok"] and "Selector not found" in invalid["pages"][0]["error"], invalid
        page.evaluate("() => {window.sent=false;document.querySelector('button').onclick=()=>window.sent=true;}")
        invalid = call("run_workflow", tabId=tab, steps=[
            {"action":"read_page", "params":{"selector":"#missing"}},
            {"action":"click", "params":{"selector":"button"}}])
        assert not invalid["ok"] and invalid["failedStep"] == 1 and not page.evaluate("window.sent"), invalid
        guarded = call("run_workflow", tabId=tab, stopOnError=False, steps=[
            {"action":"read_page", "params":{"selector":"#missing"}},
            {"action":"click", "params":{"selector":"button"}}])
        assert not guarded["ok"] and len(guarded["steps"]) == 1 and not page.evaluate("window.sent")
        invalid = call("run_workflow", tabId=tab, stopOnError=False, steps=[
            {"action":"verify_action","params":{"selector":"main","text":"never","timeoutMs":150}},
            {"action":"click","params":{"selector":"button"}}])
        assert not invalid["ok"] and not page.evaluate("window.sent")
        assert call("verify_action", tabId=tab, selector="main", text="Ready")["verified"]
        assert call("wait_until_stable", tabId=tab, selector="main", quietMs=100)["verified"]
        batch_rows = call("batch_extract", urls=[url, url+"?two"], selector="main", readySelector="main b",
                          fields={"action":"button","status":"b"})
        assert batch_rows["ok"] and len(batch_rows["pages"]) == 2, batch_rows
        for item in batch_rows["pages"]:
            assert item["rows"] == [{"action":"Go","status":"Ready"}]
        page.evaluate("""() => {
          const root = document.querySelector("main");
          for(let i=1;i<100;i++)root.appendChild(document.createElement("button")).textContent="Action "+i;
        }""")
        full = call("snapshot", tabId=tab, selector="main", compact=True)
        first = call("snapshot_diff", tabId=tab, selector="main")
        assert first["reset"] and len(first["changes"]) == 100
        page.evaluate("document.querySelector('button').textContent='Changed'")
        diff = call("snapshot_diff", tabId=tab, selector="main", since=first["snapshotId"])
        assert not diff["reset"] and len(diff["changes"]) == 1, diff
        assert diff["changes"][0]["ref"] == first["changes"][0]["ref"]
        size = len(json.dumps(diff,separators=(",",":")).encode())
        print("Payload bytes for 100 controls, compact vs one change", len(full["compactText"].encode()), size)
        page.evaluate("document.querySelector('button').remove()")
        removed = call("snapshot_diff", tabId=tab, selector="main", since=diff["snapshotId"])
        assert removed["removed"] == [first["changes"][0]["ref"]]
        assert call("snapshot_diff", tabId=tab, selector="main", since=first["snapshotId"])["reset"]
        print("PASS: missing selector, fail-closed verification, scoped stability, parallel extraction and snapshot diffs")
        panel = ctx.new_page()
        panel.goto(sw.url.split("/background/")[0] + "/sidepanel/sidepanel.html")
        panel.wait_for_function("document.querySelector('#performance-summary')?.textContent.includes('calls')", timeout=4000)
        print("PASS: dashboard rendered")
        print("PASS: readiness timeout and temporary tab cleanup")
        print("PASS: unpacked extension, scoped references, iframe upload, batch readiness", batch["pages"][0]["timingMs"])
    finally:
        ctx.close()
        http.shutdown()
        http.server_close()
