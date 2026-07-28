<div align="center">

<img src="assets/banner.svg" alt="MaskPrompt" width="100%" />

<h1>MaskPrompt</h1>

<b>Redact secrets before the model sees them.</b>

Mask emails, API keys, and passwords out of your prompts before they reach any AI, then get them back after.<br/>
Local, reversible, no account. Nothing leaves your machine.

<code>30+ key formats</code> &nbsp;&middot;&nbsp; <code>3 surfaces</code> &nbsp;&middot;&nbsp; <code>zero dependencies</code> &nbsp;&middot;&nbsp; <code>one local vault</code>

<br/>

[![License: MIT](https://img.shields.io/badge/license-MIT-ff4b3e)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-2b2b2b)](maskprompt.py)
[![Dependencies](https://img.shields.io/badge/dependencies-0-46a171)](maskprompt.py)
[![Works offline](https://img.shields.io/badge/works-offline-46a171)](#)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-ff4b3e)](CONTRIBUTING.md)

<b><a href="https://maskprompt.dev">Live demo &rarr;</a></b> &nbsp;&middot;&nbsp; <a href="#quick-start">Install in 30 seconds</a> &nbsp;&middot;&nbsp; <a href="https://github.com/Rufaty/maskprompt/issues/new?template=missed_secret.md">Report a missed key</a> &nbsp;&middot;&nbsp; <a href="mailto:zeolant@maskprompt.dev">Contact</a>

</div>

---

```text
   before   Deploy staging for zeolant@example.com with key sk-proj-a91f2b7cQdEf...
   ────────────────────────────────────────────────────────────────────────────
   after    Deploy staging for <EMAIL_1> with key <APIKEY_1>
   ────────────────────────────────────────────────────────────────────────────
   later    unmask the model's reply and <EMAIL_1> becomes zeolant@example.com again
```

<div align="center">

<img src="assets/demo.svg" alt="MaskPrompt masking a prompt" width="720" />

</div>

> [!WARNING]
> MaskPrompt reduces accidental leaks. It does not guarantee safety. Regex misses
> key shapes it has never seen and context like names or addresses. Read the
> masked text before you send it, and for repos, pair it with a scanner like gitleaks.

## Why this exists

Every time you paste a stack trace, a config, or a log into ChatGPT or Claude,
you might be shipping a live key to a third party. Server-side tools like
Microsoft Presidio and LLM Guard solve this for applications. MaskPrompt solves
it for the human at the keyboard, and for the agents on your machine, without
wiring anything into your app.

Masking naively can break the model: swap a value for a random placeholder and
the model can invent a realistic replacement to "fix" it. MaskPrompt keeps a
local vault so the same secret always becomes the same tag, and hands you a
reverse step, so the reply still lines up with reality.

## Three surfaces, one engine

| Surface | What it is | Status |
|:--|:--|:--|
| **Command line** | Mask text, files, stdin, or the clipboard | Ready |
| **Repo scanner** | Walk a project, report every secret by file and line | Ready |
| **Browser extension** | Mask the chat box on any AI site, no terminal | Beta |

All three share the same detection engine and tag scheme, so a vault exported
from one works in the others.

## Quick start

No dependencies. You need Python 3.9+ for the CLI.

```bash
# mask a string
python3 maskprompt.py -text "email a@b.com, key sk-proj-abc123def456ghi789"

# read the clipboard and write the masked version back to it
python3 maskprompt.py -clip

# scan a whole repo and report every secret by file and line
python3 maskprompt.py -scan ./my-repo -report findings.json

# after the model replies, restore the real values from your vault
python3 maskprompt.py -unmask -file answer.txt -vault maskprompt_vault.json
```

Browser extension: open `chrome://extensions`, turn on Developer mode, click
"Load unpacked", and choose the `extension` folder. Details in
[`extension/README.md`](extension/README.md).

## For coding agents (experimental proxy)

`proxy.py` is a local, OpenAI- and Anthropic-compatible endpoint. Point an
agent or SDK's base URL at it; it masks the request body on the way out and
unmasks the reply on the way back, using the same vault.

```bash
python3 proxy.py                              # forwards to OpenAI by default
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
# set MASKPROMPT_UPSTREAM for other providers
```

A coding agent that must run your real code still needs real values, so the
proxy fits chat-style agents better than ones executing your repo. Streaming
responses are buffered for now.

## Block secrets before they commit

Scan staged files and fail the commit if a secret shows up:

```bash
python3 maskprompt.py -staged
```

Install the git hook from the repo root:

```bash
cp hooks/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
```

Or use it through the [pre-commit](https://pre-commit.com) framework (this repo
ships a `.pre-commit-hooks.yaml`).

## Install from PyPI

Once published (`pyproject.toml` is ready):

```bash
pip install maskprompt
maskprompt -clip
```

## What it catches

Over 30 provider key formats, including OpenAI, Anthropic, OpenRouter, Groq,
Google, xAI, Perplexity, Tavily, Hugging Face, Replicate, Fireworks, GitHub,
GitLab, npm, PyPI, Notion, Linear, Figma, Supabase, Databricks, DigitalOcean,
Doppler, AWS, Stripe, Shopify, Square, SendGrid, Twilio, Slack, New Relic,
Atlassian, and Telegram. Plus emails, credit cards (Luhn-checked), JWTs, private
key blocks, bearer tokens, `password=` assignments, and phone numbers.

Add `-entropy` for unknown high-entropy secrets, and add your own patterns in a
config file (CLI) or the popup (extension). Patterns are prefix-anchored to keep
false positives low.

## The vault

Masking reads and writes `maskprompt_vault.json`. It maps each secret to a
stable tag both ways, so tags stay consistent across files, repos, and sessions,
and so `-unmask` can reverse them. Use `-no-vault` for a one-shot run.

The vault holds real values, so it is written with `600` permissions and is in
`.gitignore`. Never commit it. The audit log (`maskprompt_audit.json`) stores
only type, tag, preview, and a SHA-256 hash, so it is safe to keep.

## Flags

Every flag works with one dash or two (`-clip` and `--clip` are the same).

| Flag | Does |
|:--|:--|
| `-text` / `-file` / `-stdin` / `-clip` | Choose the input |
| `-scan DIR` | Scan a whole directory or repo |
| `-write-masked DIR` | Scan mode: write masked copies here |
| `-report PATH` | Scan mode: write findings as JSON |
| `-fail-on-findings` | Scan mode: exit 1 if anything is found (for CI) |
| `-vault PATH` | Reversible tag store (default `maskprompt_vault.json`) |
| `-unmask` | Restore real values from the vault |
| `-entropy` | Also flag high-entropy strings |
| `-config PATH` | Custom patterns, allowlist, disables |
| `-no-vault` / `-no-audit` / `-quiet` | Turn things off |

## Tests

The suite is zero-dependency, like the tool:

```bash
python3 -m unittest test_maskprompt -v
```

## Deploy the website (GitHub Pages)

The production static site lives in [`website/`](website/), separate from the
CLI source. [`.github/workflows/pages.yml`](.github/workflows/pages.yml)
deploys only that directory whenever it changes on `main`.

After the first push, open **Settings → Pages** and choose **GitHub Actions** as
the publishing source. Before adding a custom domain, verify it in your GitHub
account settings. Then add `maskprompt.dev` in **Settings → Pages → Custom
domain**, configure the DNS records, and turn on **Enforce HTTPS** after the
certificate is issued. The [`website/README.md`](website/README.md) has the DNS
values and step-by-step instructions.

## Roadmap

- True token streaming through the proxy (buffered today).
- A hosted "Team Relay" for shared policies and a central audit trail, the
  "coming soon" tier on the site.
- Publishing to PyPI and the Chrome Web Store (packaging is ready; see
  `pyproject.toml` and `extension/STORE.md`).

## Contributing

The best first PR is a key format that slipped through. See
[CONTRIBUTING.md](CONTRIBUTING.md). Be kind ([code of conduct](CODE_OF_CONDUCT.md)),
and never put a real secret in an issue or PR.

## Support

For questions or general support, email [zeolant@maskprompt.dev](mailto:zeolant@maskprompt.dev).
For bugs and feature requests, please use [GitHub Issues](https://github.com/Rufaty/maskprompt/issues).

## License

MIT. See [LICENSE](LICENSE).

<div align="center"><sub>Built by a developer who pasted a key once and learned.</sub></div>
