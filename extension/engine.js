// engine.js - MaskPrompt detection + tagging.
// Same logic and tag scheme as the Python CLI, so a vault exported from one
// works in the other. Runs in the content script and the popup.
(function (global) {
  "use strict";

  var TAG_RE = /<[A-Z0-9_]+_\d+>/g;
  var GENERIC_RE = /[A-Za-z0-9+/=_-]{24,}/g;

  // High-confidence, prefix-anchored patterns. Prefixes keep false positives low.
  var DETECTORS = [
    { name: "private_key", prefix: "PRIVATE_KEY", re: /-----BEGIN[A-Z ]*PRIVATE KEY-----[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----/g },
    { name: "jwt", prefix: "JWT", re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
    { name: "anthropic_key", prefix: "APIKEY", re: /sk-ant-(?:admin-)?[A-Za-z0-9_-]{20,}/g },
    { name: "openrouter_key", prefix: "APIKEY", re: /sk-or-v1-[A-Za-z0-9]{32,}/g },
    { name: "openai_key", prefix: "APIKEY", re: /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g },
    { name: "groq_key", prefix: "APIKEY", re: /gsk_[A-Za-z0-9]{40,}/g },
    { name: "google_api_key", prefix: "APIKEY", re: /AIza[A-Za-z0-9_-]{35}/g },
    { name: "google_oauth_secret", prefix: "APIKEY", re: /GOCSPX-[A-Za-z0-9_-]{20,}/g },
    { name: "google_oauth_token", prefix: "APIKEY", re: /ya29\.[A-Za-z0-9_-]{20,}/g },
    { name: "huggingface_key", prefix: "APIKEY", re: /hf_[A-Za-z0-9]{34,}/g },
    { name: "replicate_key", prefix: "APIKEY", re: /r8_[A-Za-z0-9]{37,}/g },
    { name: "xai_key", prefix: "APIKEY", re: /xai-[A-Za-z0-9]{40,}/g },
    { name: "perplexity_key", prefix: "APIKEY", re: /pplx-[A-Za-z0-9]{32,}/g },
    { name: "tavily_key", prefix: "APIKEY", re: /tvly-(?:dev-)?[A-Za-z0-9]{8,}/g },
    { name: "fireworks_key", prefix: "APIKEY", re: /fw_[A-Za-z0-9]{20,}/g },
    { name: "github_token", prefix: "APIKEY", re: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}/g },
    { name: "gitlab_token", prefix: "APIKEY", re: /glpat-[A-Za-z0-9_-]{20,}/g },
    { name: "npm_token", prefix: "APIKEY", re: /npm_[A-Za-z0-9]{36}/g },
    { name: "pypi_token", prefix: "APIKEY", re: /pypi-AgEI[A-Za-z0-9_-]{50,}/g },
    { name: "notion_token", prefix: "APIKEY", re: /(?:secret_|ntn_)[A-Za-z0-9]{40,}/g },
    { name: "linear_key", prefix: "APIKEY", re: /lin_api_[A-Za-z0-9]{40,}/g },
    { name: "figma_token", prefix: "APIKEY", re: /figd_[A-Za-z0-9_-]{20,}/g },
    { name: "supabase_token", prefix: "APIKEY", re: /sbp_[A-Za-z0-9]{40,}|sb_secret_[A-Za-z0-9]{20,}/g },
    { name: "databricks_token", prefix: "APIKEY", re: /dapi[0-9a-f]{32,}/g },
    { name: "digitalocean_token", prefix: "APIKEY", re: /dop_v1_[a-f0-9]{64}/g },
    { name: "doppler_token", prefix: "APIKEY", re: /dp\.(?:ct|pt|st|sa|scim|audit)\.[A-Za-z0-9]{40,44}/g },
    { name: "aws_access_key", prefix: "APIKEY", re: /(?:AKIA|ASIA)[A-Z0-9]{16}/g },
    { name: "stripe_key", prefix: "APIKEY", re: /(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g },
    { name: "shopify_token", prefix: "APIKEY", re: /shp(?:at|ca|pa|ss)_[A-Za-z0-9]{32}/g },
    { name: "square_token", prefix: "APIKEY", re: /(?:sq0atp-|sq0csp-|EAAA)[A-Za-z0-9_-]{22,}/g },
    { name: "sendgrid_key", prefix: "APIKEY", re: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g },
    { name: "twilio_key", prefix: "APIKEY", re: /SK[0-9a-fA-F]{32}/g },
    { name: "slack_token", prefix: "APIKEY", re: /xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{20,}/g },
    { name: "slack_webhook", prefix: "APIKEY", re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g },
    { name: "discord_webhook", prefix: "APIKEY", re: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+/g },
    { name: "newrelic_key", prefix: "APIKEY", re: /NRAK-[A-Z0-9]{27}/g },
    { name: "atlassian_token", prefix: "APIKEY", re: /ATATT[A-Za-z0-9_\-=]{20,}/g },
    { name: "telegram_bot", prefix: "APIKEY", re: /[0-9]{8,12}:AA[A-Za-z0-9_-]{32,34}/g },
    { name: "bearer", prefix: "SECRET", re: /bearer\s+([A-Za-z0-9._-]{16,})/gi, group: 1 },
    { name: "assignment_secret", prefix: "SECRET", re: /(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token)\s*[:=]\s*["']?([^\s"',;]{6,})/gi, group: 1 },
    { name: "email", prefix: "EMAIL", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
    { name: "credit_card", prefix: "CREDITCARD", re: /\b(?:\d[ -]?){13,19}\b/g, luhn: true },
    { name: "phone", prefix: "PHONE", re: /(?<![\w.])\+?\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3}[\s.-]?\d{2,4}(?![\w])/g }
  ];

  function luhnOk(s) {
    var d = (s.match(/\d/g) || []).map(Number);
    if (d.length < 13 || d.length > 19) return false;
    var sum = 0, par = d.length % 2;
    for (var i = 0; i < d.length; i++) {
      var n = d[i];
      if (i % 2 === par) { n *= 2; if (n > 9) n -= 9; }
      sum += n;
    }
    return sum % 10 === 0;
  }

  function shannon(s) {
    if (!s) return 0;
    var freq = {}, i;
    for (i = 0; i < s.length; i++) freq[s[i]] = (freq[s[i]] || 0) + 1;
    var n = s.length, ent = 0;
    for (var k in freq) { var p = freq[k] / n; ent -= p * Math.log2(p); }
    return ent;
  }

  // Turn user text ("PREFIX = regex" or just "regex" per line) into pattern objects.
  function parseCustom(text) {
    var out = [];
    (text || "").split(/\r?\n/).forEach(function (line) {
      line = line.trim();
      if (!line || line[0] === "#") return;
      var prefix = "CUSTOM", pat = line, eq = line.indexOf("=");
      if (eq > 0 && /^[A-Za-z0-9_]+$/.test(line.slice(0, eq).trim())) {
        prefix = line.slice(0, eq).trim().toUpperCase();
        pat = line.slice(eq + 1).trim();
      }
      out.push({ prefix: prefix, pattern: pat });
    });
    return out;
  }

  function compileCustom(list) {
    var out = [];
    (list || []).forEach(function (item) {
      try {
        var pat = typeof item === "string" ? item : item.pattern;
        var prefix = (item && item.prefix) ? item.prefix : "CUSTOM";
        out.push({ name: (item.name || prefix.toLowerCase()), prefix: prefix, re: new RegExp(pat, "g"), group: (item.group || 0) });
      } catch (e) { /* skip invalid regex */ }
    });
    return out;
  }

  function detect(text, opts) {
    opts = opts || {};
    var dets = (opts.custom || []).concat(DETECTORS);
    var claims = [], taken = [], m;
    TAG_RE.lastIndex = 0;
    while ((m = TAG_RE.exec(text)) !== null) taken.push([m.index, m.index + m[0].length]);
    function overlaps(s, e) {
      for (var i = 0; i < taken.length; i++) if (s < taken[i][1] && e > taken[i][0]) return true;
      return false;
    }
    dets.forEach(function (det) {
      det.re.lastIndex = 0;
      var mm;
      while ((mm = det.re.exec(text)) !== null) {
        var g = det.group || 0;
        var value = mm[g];
        if (!value) continue;
        var start = mm.index;
        if (g > 0) start = mm.index + mm[0].indexOf(value);
        var end = start + value.length;
        if (det.luhn && !luhnOk(value)) continue;
        if (overlaps(start, end)) continue;
        taken.push([start, end]);
        claims.push({ start: start, end: end, name: det.name, prefix: det.prefix, value: value });
      }
    });
    if (opts.entropy) {
      GENERIC_RE.lastIndex = 0;
      while ((m = GENERIC_RE.exec(text)) !== null) {
        var s = m.index, e = s + m[0].length;
        if (overlaps(s, e)) continue;
        if (m[0].length >= 24 && shannon(m[0]) >= 3.8) {
          taken.push([s, e]);
          claims.push({ start: s, end: e, name: "high_entropy", prefix: "SECRET", value: m[0] });
        }
      }
    }
    claims.sort(function (a, b) { return a.start - b.start; });
    return claims;
  }

  function emptyVault() { return { byValue: {}, byToken: {}, counters: {} }; }

  function maskText(text, vault, opts) {
    vault = vault || emptyVault();
    vault.byValue = vault.byValue || {};
    vault.byToken = vault.byToken || {};
    vault.counters = vault.counters || {};
    var claims = detect(text, opts);
    var out = "", cursor = 0, found = [];
    claims.forEach(function (c) {
      out += text.slice(cursor, c.start);
      var token = vault.byValue[c.value] && vault.byValue[c.value].token;
      if (!token) {
        vault.counters[c.prefix] = (vault.counters[c.prefix] || 0) + 1;
        token = "<" + c.prefix + "_" + vault.counters[c.prefix] + ">";
        vault.byValue[c.value] = { token: token, type: c.name };
        vault.byToken[token] = c.value;
      }
      out += token;
      cursor = c.end;
      found.push({ type: c.name, token: token });
    });
    out += text.slice(cursor);
    return { masked: out, vault: vault, found: found };
  }

  function unmaskText(text, vault) {
    var bt = (vault && vault.byToken) || vault || {};
    Object.keys(bt).sort(function (a, b) { return b.length - a.length; }).forEach(function (tok) {
      text = text.split(tok).join(bt[tok]);
    });
    return text;
  }

  global.MaskPromptEngine = {
    maskText: maskText, unmaskText: unmaskText, detect: detect,
    emptyVault: emptyVault, parseCustom: parseCustom, compileCustom: compileCustom
  };
})(typeof window !== "undefined" ? window : globalThis);
