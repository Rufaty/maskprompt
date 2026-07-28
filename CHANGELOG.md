# Changelog

All notable changes to MaskPrompt are recorded here. This project follows
[Semantic Versioning](https://semver.org).

## [0.2.1]

### Added
- Zero-dependency unit test suite (`test_maskprompt.py`, 21 tests) wired into CI.
- GNU-style double-dash aliases for every CLI flag (`--clip` works like `-clip`).
- `-fail-on-findings` for `-scan`: exit code 1 when secrets are found, for CI gates.
- `MASKPROMPT_TIMEOUT` for the proxy (default 120 s) plus PATCH/DELETE forwarding.
- `CODE_OF_CONDUCT.md` (the README already linked to it).

### Fixed
- `-staged` now handles filenames containing spaces (was splitting on whitespace).
- The extension's floating "Mask" button now appears only on known AI sites
  (ChatGPT, Claude, Gemini, Perplexity, Copilot, Poe) instead of every website.
  The keyboard shortcut still works everywhere.

### Changed
- Landing page and popup accessibility: skip link, visible keyboard focus,
  ARIA labels and live regions for the demo, honest non-link "Not for sale yet"
  state for the Team Relay tier.

## [0.2.0]

### Added
- Persistent local vault so the same secret always maps to the same tag across
  files, repos, and sessions, and so `-unmask` can reverse it.
- Repo scanner (`-scan`) that walks a directory, reports secrets by file and
  line, and can write a masked copy with `-write-masked`.
- Optional high-entropy detection (`-entropy`) for unknown secret shapes.
- Browser extension (Manifest V3) with in-page masking, auto-mask on Enter,
  clipboard unmask, custom patterns, and adapters for ChatGPT, Claude, Gemini,
  Perplexity, Copilot, and Poe plus a generic fallback.
- Coverage grew from about 8 providers to over 30, including Tavily, Groq,
  GitLab, Notion, Hugging Face, xAI, Perplexity, OpenRouter, Supabase,
  SendGrid, Twilio, and Telegram.

### Changed
- Existing tags in text are now preserved, so re-masking is idempotent and you
  can reference a tag directly.

## [0.1.0]

### Added
- Initial CLI: mask emails, cards, and a handful of provider keys, with a safe
  audit log and a single-file landing page.
