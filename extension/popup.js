// popup.js - vault stats, clipboard unmask, settings, custom patterns.
(function () {
  "use strict";
  var E = window.MaskPromptEngine;
  var $ = function (id) { return document.getElementById(id); };

  function getVault() { return chrome.storage.local.get("vault").then(function (r) { return r.vault || E.emptyVault(); }); }
  function getSettings() { return chrome.storage.local.get("settings").then(function (r) { return r.settings || { entropy: false, autoMask: true, customText: "" }; }); }
  function setSettings(patch) {
    return getSettings().then(function (s) {
      var next = Object.assign(s, patch);
      return chrome.storage.local.set({ settings: next });
    });
  }
  function status(m) { $("status").textContent = m; }

  function refresh() {
    getVault().then(function (v) { $("count").textContent = Object.keys(v.byToken || {}).length; });
    getSettings().then(function (s) {
      $("entropy").checked = !!s.entropy;
      $("autoMask").checked = s.autoMask !== false;
      $("custom").value = s.customText || "";
    });
  }

  $("unmask").addEventListener("click", function () {
    navigator.clipboard.readText().then(function (text) {
      return getVault().then(function (v) {
        return navigator.clipboard.writeText(E.unmaskText(text, v)).then(function () {
          status("Clipboard unmasked. Paste it anywhere.");
        });
      });
    }).catch(function () { status("Copy the AI reply first, then click again."); });
  });

  $("autoMask").addEventListener("change", function (e) {
    setSettings({ autoMask: e.target.checked }).then(function () {
      status(e.target.checked ? "Auto-mask on. Enter masks first." : "Auto-mask off.");
    });
  });
  $("entropy").addEventListener("change", function (e) {
    setSettings({ entropy: e.target.checked }).then(function () {
      status(e.target.checked ? "Entropy scanning on." : "Entropy scanning off.");
    });
  });
  $("saveCustom").addEventListener("click", function () {
    var text = $("custom").value;
    var bad = E.parseCustom(text).filter(function (p) { try { new RegExp(p.pattern); return false; } catch (e) { return true; } });
    if (bad.length) { status("One of your patterns is not valid regex."); return; }
    setSettings({ customText: text }).then(function () { status("Patterns saved."); });
  });

  $("export").addEventListener("click", function () {
    getVault().then(function (v) {
      var blob = new Blob([JSON.stringify(v, null, 2)], { type: "application/json" });
      var url = URL.createObjectURL(blob);
      var a = document.createElement("a");
      a.href = url; a.download = "maskprompt_vault.json"; a.click();
      URL.revokeObjectURL(url);
      status("Vault exported. Keep it safe, it holds real values.");
    });
  });
  $("import").addEventListener("click", function () { $("importFile").click(); });
  $("importFile").addEventListener("change", function (e) {
    var file = e.target.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var data = JSON.parse(reader.result);
        if (!data.byToken) throw new Error("bad format");
        chrome.storage.local.set({ vault: data }).then(function () { status("Vault imported."); refresh(); });
      } catch (err) { status("That file is not a MaskPrompt vault."); }
    };
    reader.readAsText(file);
  });
  $("clear").addEventListener("click", function () {
    if (!confirm("Clear the vault? Tags in old chats will no longer unmask.")) return;
    chrome.storage.local.set({ vault: E.emptyVault() }).then(function () { status("Vault cleared."); refresh(); });
  });

  refresh();
})();
