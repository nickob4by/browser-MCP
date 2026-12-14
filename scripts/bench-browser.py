"""Run with Python Playwright and Chrome. Optional argument is a baseline dom-actions.js."""
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome")
    print("Chrome", browser.version, "milliseconds, 5 warmups + 30 samples")
    for source in sys.argv[1:] + ["extension/background/dom-actions.js"]:
        page = browser.new_page()
        page.add_script_tag(content=Path(source).read_text(encoding="utf8").replace("export ", ""))
        print(source)
        for size in (0, 10000, 50000):
            print(page.evaluate("""n => {
                document.body.innerHTML = '<aside>' + '<span>x</span>'.repeat(n) +
                    '</aside><main><div role="checkbox" aria-checked="true">A</div><button>B</button></main>';
                const options = {selector:"main", compact:true};
                document.body.offsetWidth;
                const samples = [];
                for(let i=0;i<35;i++){
                    const start = performance.now();
                    injectedSnapshot(options);
                    if(i>=5) samples.push(performance.now()-start);
                }
                samples.sort((a,b)=>a-b);
                return {outside:n, median:+samples[14].toFixed(3), p95:+samples[28].toFixed(3),
                    checked:injectedSnapshot({selector:"main"}).elements[0].checked ?? null};
            }""", size))
        page.close()
    browser.close()
