// content.js - finds the chat box, masks it in place or right before you send.
(function () {
  "use strict";
  var E = window.MaskPromptEngine;
  if (!E) return;

  var state = { settings: { entropy: false, autoMask: true, customText: "" }, vault: E.emptyVault(), custom: [] };
  var lastEditable = null;

  var ADAPTERS = [
    { host: /chatgpt\.com|chat\.openai\.com/, sel: "#prompt-textarea, textarea" },
    { host: /claude\.ai/, sel: 'div[contenteditable="true"], textarea' },
    { host: /gemini\.google\.com/, sel: 'rich-textarea .ql-editor, div[contenteditable="true"], textarea' },
    { host: /perplexity\.ai/, sel: 'textarea, div[contenteditable="true"]' },
    { host: /copilot\.microsoft\.com|bing\.com/, sel: 'textarea, div[contenteditable="true"]' },
    { host: /poe\.com/, sel: 'textarea, div[contenteditable="true"]' }
  ];

  function rebuildCustom() { state.custom = E.compileCustom(E.parseCustom(state.settings.customText)); }
  function opts() { return { entropy: state.settings.entropy, custom: state.custom }; }

  function loadState() {
    return chrome.storage.local.get(["vault", "settings"]).then(function (r) {
      if (r.vault) state.vault = r.vault;
      if (r.settings) state.settings = Object.assign(state.settings, r.settings);
      rebuildCustom();
    });
  }
  chrome.storage.onChanged.addListener(function (changes, area) {
    if (area !== "local") return;
    if (changes.vault) state.vault = changes.vault.newValue || E.emptyVault();
    if (changes.settings) { state.settings = Object.assign(state.settings, changes.settings.newValue || {}); rebuildCustom(); }
  });

  function isEditable(el) {
    if (!el) return false;
    var t = el.tagName;
    return t === "TEXTAREA" || t === "INPUT" || el.isContentEditable === true;
  }
  document.addEventListener("focusin", function (e) { if (isEditable(e.target)) lastEditable = e.target; }, true);

  function getComposer() {
    var a = ADAPTERS.find(function (x) { return x.host.test(location.host); });
    if (a) { var el = document.querySelector(a.sel); if (el) return el; }
    if (isEditable(document.activeElement)) return document.activeElement;
    return lastEditable;
  }
  function readText(el) { return (el.tagName === "TEXTAREA" || el.tagName === "INPUT") ? el.value : el.innerText; }
  function writeText(el, text) {
    el.focus();
    try {
      if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
        var proto = el.tagName === "TEXTAREA" ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype;
        var setter = Object.getOwnPropertyDescriptor(proto, "value").set;
        setter.call(el, text);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        return;
      }
      var sel = window.getSelection();
      var range = document.createRange();
      range.selectNodeContents(el);
      sel.removeAllRanges();
      sel.addRange(range);
      document.execCommand("insertText", false, text);
    } catch (err) {
      if ("value" in el) { el.value = text; el.dispatchEvent(new Event("input", { bubbles: true })); }
      else { el.textContent = text; }
    }
  }

  function doMask(el) {
    var text = readText(el);
    if (!text || !text.trim()) { return 0; }
    var out = E.maskText(text, state.vault, opts());
    state.vault = out.vault;
    chrome.storage.local.set({ vault: out.vault });
    writeText(el, out.masked);
    return out.found.length;
  }

  function maskCurrent() {
    var el = getComposer();
    if (!el) { toast("Click into the chat box first, then try again."); return; }
    var text = readText(el);
    if (!text || !text.trim()) { toast("Nothing to mask."); return; }
    var n = doMask(el);
    toast(n ? ("Masked " + n + " item(s).") : "Nothing sensitive found.");
  }

  chrome.runtime.onMessage.addListener(function (msg) { if (msg && msg.type === "maskComposer") maskCurrent(); });

  // Guard on send: if auto-mask is on and you press Enter with unmasked secrets,
  // stop the send, mask in place, and let you press Enter again to send safely.
  document.addEventListener("keydown", function (e) {
    if (!state.settings.autoMask) return;
    if (e.key !== "Enter" || e.shiftKey || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return;
    var el = e.target;
    if (!isEditable(el)) return;
    var text = readText(el);
    if (!text || !text.trim()) return;
    if (E.detect(text, opts()).length === 0) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    var n = doMask(el);
    toast("Masked " + n + " secret(s). Press Enter again to send.");
  }, true);

  function onKnownAiSite() {
    return ADAPTERS.some(function (a) { return a.host.test(location.host); });
  }

  function addButton() {
    // Only draw the floating button on known AI sites. Everywhere else the
    // extension stays invisible; the keyboard shortcut still works.
    if (!onKnownAiSite()) return;
    if (document.getElementById("mp-fab")) return;
    var b = document.createElement("button");
    b.id = "mp-fab";
    b.textContent = "Mask";
    b.title = "MaskPrompt: mask this input (Ctrl/Cmd+Shift+M)";
    b.setAttribute("aria-label", "Mask the current input with MaskPrompt");
    var s = b.style;
    s.position = "fixed"; s.right = "18px"; s.bottom = "18px"; s.zIndex = "2147483647";
    s.background = "#ff4b3e"; s.color = "#fff"; s.border = "none"; s.borderRadius = "10px";
    s.padding = "10px 14px"; s.font = "600 13px system-ui, sans-serif"; s.cursor = "pointer";
    s.boxShadow = "0 6px 20px rgba(0,0,0,.25)";
    b.addEventListener("focus", function () { s.outline = "2px solid #fff"; s.outlineOffset = "2px"; });
    b.addEventListener("blur", function () { s.outline = "none"; });
    b.addEventListener("click", maskCurrent);
    document.body.appendChild(b);
  }

  function toast(msg) {
    var t = document.getElementById("mp-toast");
    if (!t) {
      t = document.createElement("div");
      t.id = "mp-toast";
      t.setAttribute("role", "status");
      t.setAttribute("aria-live", "polite");
      var s = t.style;
      s.position = "fixed"; s.right = "18px"; s.bottom = "64px"; s.zIndex = "2147483647";
      s.background = "#111"; s.color = "#fff"; s.padding = "8px 12px"; s.borderRadius = "8px";
      s.font = "500 12px system-ui, sans-serif"; s.boxShadow = "0 6px 20px rgba(0,0,0,.3)";
      s.transition = "opacity .3s";
      document.body.appendChild(t);
    }
    t.textContent = msg;
    t.style.opacity = "1";
    clearTimeout(t._h);
    t._h = setTimeout(function () { t.style.opacity = "0"; }, 2100);
  }

  loadState().then(function () {
    if (document.body) addButton();
    else window.addEventListener("DOMContentLoaded", addButton);
  });
})();
