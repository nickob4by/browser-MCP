"""Offline Chrome tests for the page functions. Requires Playwright and Chrome."""
from pathlib import Path
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome")
    page = browser.new_page()
    page.set_content("""
      <aside><button>Outside</button></aside>
      <main>
        <input type="checkbox" checked>
        <div role="checkbox" aria-checked="mixed" onclick="this.setAttribute('aria-checked','true')">Mixed</div>
        <div role="switch" aria-checked="false">Switch</div>
        <div role="radio" aria-checked="true">Choice</div>
        <div role="checkbox">Unknown</div><section></section>
      </main>
      <article><h2>Recipient</h2><p class="sent">Hello</p></article>
      <footer>Ready</footer>""")
    page.add_script_tag(content=Path("extension/background/dom-actions.js").read_text(encoding="utf-8").replace("export ", ""))
    page.evaluate("""async () => {
      const check = (result, msg) => { if (!result) throw Error(msg); };
      const fails = async (fn, expected) => {
        try { await fn(); } catch(e) { if (e.message.includes(expected)) return; throw e; }
        throw Error("Expected " + expected);
      };
      const shadow = document.querySelector("section").attachShadow({mode:"open"});
      shadow.innerHTML = "<button>Shadow</button>";
      const opts = {selector:"main"};
      const first = injectedSnapshot(opts).elements;
      check(first.length === 6 && first[5].name === "Shadow", "shadow root");
      check(first[0].checked && first[1].checked === "mixed" && first[2].checked === false &&
        first[3].checked && first[4].checked === undefined, "choice states");
      const compact = injectedSnapshot({...opts,compact:true}).compactText;
      check(compact.includes("[mixed]") && compact.includes("[unchecked]"), "compact states");
      await fails(() => injectedClick({ref:first[0].ref}), "not found");
      const fill = (selector,value) => injectedFillForm({fields:[{selector,value}]});
      await fill("input", false);
      await fill("main div", true);
      await fails(() => fill("[role=switch]",true), "unverified");
      await fails(() => fill("[role=radio]",false), "Cannot safely");
      check(document.querySelector("main div").ariaChecked === "true", "checkbox changed");
      const conversation = {header:"h2",recipient:"Recipient",outgoing:".sent"};
      const read = () => injectedReadPage({selector:"article",conversation}).history;
      check(read().renderedOutgoing === 1, "prior contact");
      document.querySelector(".sent").remove();
      check(read().priorContact === "unknown", "missing is unknown");
      conversation.recipient = "Other";
      await fails(read,"mismatch");
      const wait = () => injectedWaitForSlice({scope:"article",text:"Ready",sliceMs:150});
      check(!(await wait()).matched,"unrelated text");
      setTimeout(()=>document.querySelector("article").append("Ready"),25);
      check((await wait()).matched,"delayed content");
    }""")
    print("PASS: scope, shadow DOM, stale references, form state, conversation checks and delayed content")
    browser.close()
