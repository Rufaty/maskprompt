#!/usr/bin/env python3
"""
MaskPrompt local proxy - mask prompts on the way out to an LLM, unmask on the
way back. OpenAI- and Anthropic-compatible, so coding agents and SDKs can route
through it by pointing their base URL at this address.

Zero dependencies (standard library only). It shares the same detection engine
and vault as maskprompt.py, so tags stay consistent with the CLI and extension.

    python3 proxy.py
    export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
    # or for Anthropic-style tools:
    export ANTHROPIC_BASE_URL=http://127.0.0.1:8787

Environment:
    MASKPROMPT_UPSTREAM   real API base (default https://api.openai.com)
    MASKPROMPT_PORT       listen port (default 8787)
    MASKPROMPT_VAULT      vault path (default maskprompt_vault.json)

Honest limits:
    * A coding agent that must run your real code still needs real values, so the
      proxy suits chat-style agents better than ones executing your repo.
    * Streaming responses are buffered, then unmasked, then returned. Fine for
      most tools; true token streaming is on the roadmap.
    * Your real provider API key travels in the Authorization header, which is
      forwarded untouched to the real provider (its intended recipient). Only the
      request body is masked.

License: MIT
"""

from __future__ import annotations

import os
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import maskprompt as mp

UPSTREAM = os.environ.get("MASKPROMPT_UPSTREAM", "https://api.openai.com").rstrip("/")
PORT = int(os.environ.get("MASKPROMPT_PORT", "8787"))
VAULT_PATH = os.environ.get("MASKPROMPT_VAULT", "maskprompt_vault.json")
TIMEOUT = float(os.environ.get("MASKPROMPT_TIMEOUT", "120"))

# Headers we must not forward verbatim.
HOP = {
    "host", "content-length", "connection", "keep-alive", "proxy-authenticate",
    "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade",
    "accept-encoding",
}


class Handler(BaseHTTPRequestHandler):
    def _proxy(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        text = raw.decode("utf-8", "replace") if raw else ""

        vault = mp.load_vault(VAULT_PATH)
        body = raw
        if text:
            masked, _found = mp.mask(text, {}, vault)
            mp.save_vault(VAULT_PATH, vault)
            body = masked.encode("utf-8")

        url = UPSTREAM + self.path
        req = urllib.request.Request(url, data=body if text else None, method=self.command)
        for key, value in self.headers.items():
            if key.lower() in HOP:
                continue
            req.add_header(key, value)

        try:
            resp = urllib.request.urlopen(req, timeout=TIMEOUT)
            data, status, headers = resp.read(), resp.status, resp.headers
        except urllib.error.HTTPError as e:
            data, status, headers = e.read(), e.code, e.headers
        except Exception as e:  # upstream unreachable
            self.send_error(502, f"maskprompt proxy: upstream error: {e}")
            return

        restored = mp.unmask(data.decode("utf-8", "replace"), vault).encode("utf-8")
        self.send_response(status)
        for key, value in headers.items():
            if key.lower() in HOP or key.lower() == "content-length":
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(restored)))
        self.end_headers()
        self.wfile.write(restored)

    do_POST = _proxy
    do_GET = _proxy
    do_PUT = _proxy
    do_PATCH = _proxy
    do_DELETE = _proxy

    def log_message(self, *args):
        pass  # quiet by default


def main():
    print(f"MaskPrompt proxy: http://127.0.0.1:{PORT}  ->  {UPSTREAM}", file=sys.stderr)
    print("Point your agent's base URL here. Prompts are masked outbound, replies unmasked locally.", file=sys.stderr)
    print("Stop with Ctrl+C.", file=sys.stderr)
    try:
        ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.", file=sys.stderr)


if __name__ == "__main__":
    main()
