#!/usr/bin/env python3
"""
MaskPrompt - redact PII and secrets from text before it reaches an LLM.

A single-file, zero-dependency command line tool. It scans text (or a whole
repo) for emails, credit cards, provider API keys, private keys, JWTs, and
password-like assignments, then swaps each hit for a stable tag such as
<APIKEY_1>.

What is new in 0.2:
  * A persistent local vault. The same secret always gets the same tag, in a
    chat today and a repo tomorrow, so the model stays coherent and you can
    reverse it any time.
  * Existing tags are preserved. If you type <APIKEY_1> yourself, it is left
    alone, and unmask still restores it.
  * A repo scanner (-scan) that walks a directory, reports every secret by
    file and line, and can write a safe masked copy to share.
  * Optional high-entropy detection (-entropy) to catch unknown secret shapes.

Safety notes:
  * The audit log never stores a raw secret, only type, tag, preview, hash.
  * The vault DOES hold real values so it can reverse. It is written with 0600
    permissions and is in .gitignore. Keep it local, never commit it.
  * This reduces accidental leaks. It does not guarantee safety. Regex misses
    names, addresses, and secret shapes it has never seen. Review before you
    send, and pair it with a scanner like gitleaks for repos.

License: MIT
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from math import log2

__version__ = "0.2.1"

TAG_RE = re.compile(r"<[A-Z0-9_]+_\d+>")
GENERIC_RE = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------

def luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if len(nums) < 13 or len(nums) > 19:
        return False
    total, parity = 0, len(nums) % 2
    for i, n in enumerate(nums):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((v / n) * log2(v / n) for v in freq.values())


# ---------------------------------------------------------------------------
# Detectors  (name, tag_prefix, compiled_regex, group, validator)
# Order matters: specific, high-confidence patterns first.
# ---------------------------------------------------------------------------

DETECTORS = [
    ("private_key", "PRIVATE_KEY", re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----", re.DOTALL), 0, None),
    ("jwt", "JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 0, None),
    # AI providers
    ("anthropic_key", "APIKEY", re.compile(r"sk-ant-(?:admin-)?[A-Za-z0-9_-]{20,}"), 0, None),
    ("openrouter_key", "APIKEY", re.compile(r"sk-or-v1-[A-Za-z0-9]{32,}"), 0, None),
    ("openai_key", "APIKEY", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}"), 0, None),
    ("groq_key", "APIKEY", re.compile(r"gsk_[A-Za-z0-9]{40,}"), 0, None),
    ("google_api_key", "APIKEY", re.compile(r"AIza[A-Za-z0-9_-]{35}"), 0, None),
    ("google_oauth_secret", "APIKEY", re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}"), 0, None),
    ("google_oauth_token", "APIKEY", re.compile(r"ya29\.[A-Za-z0-9_-]{20,}"), 0, None),
    ("huggingface_key", "APIKEY", re.compile(r"hf_[A-Za-z0-9]{34,}"), 0, None),
    ("replicate_key", "APIKEY", re.compile(r"r8_[A-Za-z0-9]{37,}"), 0, None),
    ("xai_key", "APIKEY", re.compile(r"xai-[A-Za-z0-9]{40,}"), 0, None),
    ("perplexity_key", "APIKEY", re.compile(r"pplx-[A-Za-z0-9]{32,}"), 0, None),
    ("tavily_key", "APIKEY", re.compile(r"tvly-(?:dev-)?[A-Za-z0-9]{8,}"), 0, None),
    ("fireworks_key", "APIKEY", re.compile(r"fw_[A-Za-z0-9]{20,}"), 0, None),
    # Dev platforms
    ("github_token", "APIKEY", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}"), 0, None),
    ("gitlab_token", "APIKEY", re.compile(r"glpat-[A-Za-z0-9_-]{20,}"), 0, None),
    ("npm_token", "APIKEY", re.compile(r"npm_[A-Za-z0-9]{36}"), 0, None),
    ("pypi_token", "APIKEY", re.compile(r"pypi-AgEI[A-Za-z0-9_-]{50,}"), 0, None),
    ("notion_token", "APIKEY", re.compile(r"(?:secret_|ntn_)[A-Za-z0-9]{40,}"), 0, None),
    ("linear_key", "APIKEY", re.compile(r"lin_api_[A-Za-z0-9]{40,}"), 0, None),
    ("figma_token", "APIKEY", re.compile(r"figd_[A-Za-z0-9_-]{20,}"), 0, None),
    ("supabase_token", "APIKEY", re.compile(r"sbp_[A-Za-z0-9]{40,}|sb_secret_[A-Za-z0-9]{20,}"), 0, None),
    ("databricks_token", "APIKEY", re.compile(r"dapi[0-9a-f]{32,}"), 0, None),
    ("digitalocean_token", "APIKEY", re.compile(r"dop_v1_[a-f0-9]{64}"), 0, None),
    ("doppler_token", "APIKEY", re.compile(r"dp\.(?:ct|pt|st|sa|scim|audit)\.[A-Za-z0-9]{40,44}"), 0, None),
    # Cloud / SaaS
    ("aws_access_key", "APIKEY", re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}"), 0, None),
    ("stripe_key", "APIKEY", re.compile(r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"), 0, None),
    ("shopify_token", "APIKEY", re.compile(r"shp(?:at|ca|pa|ss)_[A-Za-z0-9]{32}"), 0, None),
    ("square_token", "APIKEY", re.compile(r"(?:sq0atp-|sq0csp-|EAAA)[A-Za-z0-9_-]{22,}"), 0, None),
    ("sendgrid_key", "APIKEY", re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"), 0, None),
    ("twilio_key", "APIKEY", re.compile(r"SK[0-9a-fA-F]{32}"), 0, None),
    ("slack_token", "APIKEY", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[0-9]-[A-Za-z0-9-]{20,}"), 0, None),
    ("slack_webhook", "APIKEY", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"), 0, None),
    ("discord_webhook", "APIKEY", re.compile(r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+"), 0, None),
    ("newrelic_key", "APIKEY", re.compile(r"NRAK-[A-Z0-9]{27}"), 0, None),
    ("atlassian_token", "APIKEY", re.compile(r"ATATT[A-Za-z0-9_\-=]{20,}"), 0, None),
    ("telegram_bot", "APIKEY", re.compile(r"[0-9]{8,12}:AA[A-Za-z0-9_-]{32,34}"), 0, None),
    # Generic secrets + PII
    ("bearer", "SECRET", re.compile(r"(?i)bearer\s+([A-Za-z0-9._-]{16,})"), 1, None),
    ("assignment_secret", "SECRET", re.compile(r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth[_-]?token)\s*[:=]\s*[\"']?([^\s\"',;]{6,})"), 1, None),
    ("email", "EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), 0, None),
    ("credit_card", "CREDITCARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), 0, luhn_ok),
    ("phone", "PHONE", re.compile(r"(?<![\w.])\+?\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3}[\s.-]?\d{2,4}(?![\w])"), 0, None),
]


def _load_config(path: str | None) -> dict:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _build_detectors(config: dict):
    disabled = set(config.get("disable", []))
    detectors = [d for d in DETECTORS if d[0] not in disabled]
    for c in config.get("custom", []):
        detectors.insert(0, (c["name"], c.get("prefix", c["name"].upper()), re.compile(c["pattern"]), 0, None))
    return detectors


# ---------------------------------------------------------------------------
# Vault  (persistent, reversible token store)
# ---------------------------------------------------------------------------

def new_vault() -> dict:
    return {"version": 1, "by_value": {}, "by_token": {}, "counters": {}}


def load_vault(path: str | None) -> dict:
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if "by_token" not in data:  # migrate an old flat {token: value} map
            v = new_vault()
            for tok, val in data.items():
                v["by_token"][tok] = val
                v["by_value"][val] = {"token": tok, "type": "unknown"}
            return v
        for k in ("by_value", "by_token", "counters"):
            data.setdefault(k, {})
        return data
    return new_vault()


def save_vault(path: str, vault: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(vault, fh, indent=2)
        fh.write("\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Core detection + masking
# ---------------------------------------------------------------------------

def detect(text: str, config: dict, use_entropy: bool = False):
    detectors = _build_detectors(config)
    allow = set(config.get("allowlist", []))
    claims = []
    taken = [m.span() for m in TAG_RE.finditer(text)]  # preserve tags already present

    def overlaps(s, e):
        return any(s < ce and e > cs for cs, ce in taken)

    for name, prefix, pattern, group, validator in detectors:
        for m in pattern.finditer(text):
            s, e = m.span(group)
            value = m.group(group)
            if not value or value in allow:
                continue
            if validator and not validator(value):
                continue
            if overlaps(s, e):
                continue
            taken.append((s, e))
            claims.append((s, e, name, prefix, value))

    if use_entropy:
        for m in GENERIC_RE.finditer(text):
            s, e = m.span()
            value = m.group(0)
            if overlaps(s, e):
                continue
            if len(value) >= 24 and shannon(value) >= 3.8:
                taken.append((s, e))
                claims.append((s, e, "high_entropy", "SECRET", value))

    claims.sort(key=lambda c: c[0])
    return claims


def apply_mask(text: str, claims, vault: dict):
    bv, bt, ctr = vault["by_value"], vault["by_token"], vault["counters"]
    out, cursor, found = [], 0, []
    for s, e, name, prefix, value in claims:
        out.append(text[cursor:s])
        if value in bv:
            token = bv[value]["token"]
            is_new = False
        else:
            ctr[prefix] = ctr.get(prefix, 0) + 1
            token = f"<{prefix}_{ctr[prefix]}>"
            bv[value] = {"token": token, "type": name}
            bt[token] = value
            is_new = True
        out.append(token)
        cursor = e
        found.append({
            "type": name,
            "token": token,
            "preview": _preview(value),
            "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
            "new": is_new,
        })
    out.append(text[cursor:])
    return "".join(out), found


def mask(text: str, config: dict, vault: dict, use_entropy: bool = False):
    return apply_mask(text, detect(text, config, use_entropy), vault)


def unmask(text: str, vault: dict) -> str:
    bt = vault.get("by_token", vault)
    for token in sorted(bt, key=len, reverse=True):
        text = text.replace(token, bt[token])
    return text


def _preview(value: str) -> str:
    value = value.replace("\n", " ")
    if len(value) <= 8:
        return (value[0] + "***") if value else ""
    return f"{value[:3]}...{value[-3:]}"


# ---------------------------------------------------------------------------
# Repo scanner
# ---------------------------------------------------------------------------

IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "env", "dist", "build",
               "__pycache__", ".next", ".nuxt", ".idea", ".vscode", ".mypy_cache",
               ".pytest_cache", "target", ".terraform", "vendor", ".cache"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf",
            ".zip", ".gz", ".tar", ".7z", ".rar", ".mp4", ".mp3", ".mov", ".wav",
            ".woff", ".woff2", ".ttf", ".otf", ".eot", ".exe", ".dll", ".so",
            ".dylib", ".class", ".jar", ".bin", ".lock", ".pyc"}
MAX_BYTES = 1_000_000


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(4096)
    except OSError:
        return True


def _write_copy(root: str, fp: str, content: str, outdir: str) -> None:
    dest = os.path.join(outdir, os.path.relpath(fp, root))
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(content)


def scan_repo(root: str, config: dict, vault: dict, use_entropy: bool, write_masked: str | None):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            if os.path.splitext(fn)[1].lower() in SKIP_EXT:
                continue
            try:
                if os.path.getsize(fp) > MAX_BYTES:
                    continue
            except OSError:
                continue
            if _is_binary(fp):
                continue
            try:
                with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            claims = detect(text, config, use_entropy)
            if not claims:
                if write_masked:
                    _write_copy(root, fp, text, write_masked)
                continue
            masked, found = apply_mask(text, claims, vault)
            rel = os.path.relpath(fp, root)
            for (s, _e, name, _pfx, _val), meta in zip(claims, found):
                findings.append({
                    "file": rel,
                    "line": text.count("\n", 0, s) + 1,
                    "type": name,
                    "token": meta["token"],
                    "preview": meta["preview"],
                })
            if write_masked:
                _write_copy(root, fp, masked, write_masked)
    return findings


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

def write_audit(path: str, source: str, findings: list) -> None:
    summary: dict[str, int] = {}
    for f in findings:
        summary[f["type"]] = summary.get(f["type"], 0) + 1
    payload = {
        "tool": "maskprompt",
        "version": __version__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "summary": summary,
        "total": len(findings),
        "findings": findings,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")


# ---------------------------------------------------------------------------
# Clipboard (optional, best effort, no hard dependency)
# ---------------------------------------------------------------------------

def _clip_read() -> str:
    import subprocess, shutil
    for cmd in (["pbpaste"], ["xclip", "-selection", "clipboard", "-o"], ["wl-paste"]):
        if shutil.which(cmd[0]):
            return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    raise RuntimeError("No clipboard reader found (tried pbpaste, xclip, wl-paste).")


def _clip_write(text: str) -> None:
    import subprocess, shutil
    for cmd in (["pbcopy"], ["xclip", "-selection", "clipboard"], ["wl-copy"]):
        if shutil.which(cmd[0]):
            subprocess.run(cmd, input=text, text=True, check=True)
            return
    raise RuntimeError("No clipboard writer found (tried pbcopy, xclip, wl-copy).")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="maskprompt",
        description="Redact PII and secrets from text before it reaches an LLM.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    src = p.add_mutually_exclusive_group()
    src.add_argument("-text", "--text", help="mask this literal string")
    src.add_argument("-file", "--file", help="mask the contents of this file")
    src.add_argument("-stdin", "--stdin", action="store_true", help="read input from stdin")
    src.add_argument("-clip", "--clip", action="store_true", help="read clipboard, write result back to clipboard")
    src.add_argument("-scan", "--scan", metavar="DIR", help="scan a whole directory or repo")
    src.add_argument("-staged", "--staged", action="store_true", help="scan git staged files and block on findings (for a pre-commit hook)")

    p.add_argument("-out", "--out", help="write output here (default: stdout)")
    p.add_argument("-write-masked", "--write-masked", dest="write_masked", metavar="DIR", help="scan mode: write masked copies of every file here")
    p.add_argument("-report", "--report", help="scan mode: write findings as JSON here")
    p.add_argument("-fail-on-findings", "--fail-on-findings", dest="fail_on_findings", action="store_true", help="scan mode: exit with code 1 if anything is found (for CI)")
    p.add_argument("-config", "--config", help="path to a JSON config file")
    p.add_argument("-vault", "--vault", default="maskprompt_vault.json", help="reversible tag store (default: maskprompt_vault.json)")
    p.add_argument("-map", "--map", help="alias for -vault, kept for compatibility")
    p.add_argument("-no-vault", "--no-vault", dest="no_vault", action="store_true", help="do not read or write a vault (tags will not be reversible)")
    p.add_argument("-audit", "--audit", default="maskprompt_audit.json", help="audit log path (default: maskprompt_audit.json)")
    p.add_argument("-no-audit", "--no-audit", dest="no_audit", action="store_true", help="do not write an audit log")
    p.add_argument("-entropy", "--entropy", action="store_true", help="also flag high-entropy strings (catches unknown secret shapes)")
    p.add_argument("-unmask", "--unmask", action="store_true", help="reverse mode: restore values using the vault")
    p.add_argument("-quiet", "--quiet", action="store_true", help="suppress the summary on stderr")
    p.add_argument("-version", "--version", action="version", version=f"maskprompt {__version__}")
    return p


def read_input(args) -> tuple[str, str]:
    if args.text is not None:
        return args.text, "text"
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            return fh.read(), args.file
    if args.clip:
        return _clip_read(), "clipboard"
    if args.stdin or not sys.stdin.isatty():
        return sys.stdin.read(), "stdin"
    raise SystemExit("No input. Use -text, -file, -stdin, -clip, or -scan. See -h.")


def _emit(text: str, args, source: str) -> None:
    if getattr(args, "clip", False):
        _clip_write(text)
        return
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _print_mask_summary(found: list) -> None:
    counts: dict[str, int] = {}
    for f in found:
        counts[f["type"]] = counts.get(f["type"], 0) + 1
    summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "nothing"
    print(f"maskprompt: masked {len(found)} item(s) [{summary}]", file=sys.stderr)


def _print_scan_summary(findings: list, args) -> None:
    for f in findings:
        print(f"{f['file']}:{f['line']}: {f['type']} -> {f['token']} ({f['preview']})")
    counts: dict[str, int] = {}
    files = set()
    for f in findings:
        counts[f["type"]] = counts.get(f["type"], 0) + 1
        files.add(f["file"])
    if not args.quiet:
        summary = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "nothing"
        print(f"maskprompt: {len(findings)} finding(s) across {len(files)} file(s) [{summary}]", file=sys.stderr)


def _run_staged(config: dict, args) -> int:
    import subprocess
    try:
        res = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            capture_output=True, text=True, check=True,
        )
    except Exception:
        print("maskprompt: not a git repository (or git not found).", file=sys.stderr)
        return 0
    findings = []
    for fp in res.stdout.splitlines():
        fp = fp.strip()
        if not fp:
            continue
        if not os.path.isfile(fp) or os.path.splitext(fp)[1].lower() in SKIP_EXT or _is_binary(fp):
            continue
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        for s, _e, name, _pfx, value in detect(text, config, args.entropy):
            findings.append((fp, text.count("\n", 0, s) + 1, name, _preview(value)))
    if findings:
        for fp, line, name, preview in findings:
            print(f"{fp}:{line}: {name} ({preview})", file=sys.stderr)
        print(f"maskprompt: {len(findings)} potential secret(s) in staged files. Commit blocked.", file=sys.stderr)
        print("Remove them, or override with: git commit --no-verify", file=sys.stderr)
        return 1
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    config = _load_config(args.config)
    vault_path = None if args.no_vault else (args.map or args.vault)

    if getattr(args, "staged", False):
        return _run_staged(config, args)

    if args.scan:
        vault = load_vault(vault_path) if vault_path else new_vault()
        findings = scan_repo(args.scan, config, vault, args.entropy, args.write_masked)
        if vault_path:
            save_vault(vault_path, vault)
        if args.report:
            with open(args.report, "w", encoding="utf-8") as fh:
                json.dump({"tool": "maskprompt", "version": __version__, "root": args.scan,
                           "total": len(findings), "findings": findings}, fh, indent=2)
                fh.write("\n")
        _print_scan_summary(findings, args)
        if findings and getattr(args, "fail_on_findings", False):
            return 1
        return 0

    if args.unmask:
        text, source = read_input(args)
        vault = load_vault(args.map or args.vault)
        _emit(unmask(text, vault), args, source)
        return 0

    text, source = read_input(args)
    vault = load_vault(vault_path) if vault_path else new_vault()
    masked, found = mask(text, config, vault, args.entropy)
    if vault_path:
        save_vault(vault_path, vault)
    if not args.no_audit:
        write_audit(args.audit, source, found)
    _emit(masked, args, source)
    if not args.quiet:
        _print_mask_summary(found)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
