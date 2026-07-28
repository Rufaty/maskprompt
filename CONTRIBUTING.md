# Contributing to MaskPrompt

Thanks for helping keep secrets out of chatbots. The most useful contributions
are small and specific.

## The best first contribution: a missed key format

If MaskPrompt let a real key through, that is a bug worth fixing. Open a
"Missed secret" issue, or send a pull request that adds one detector.

A detector lives in three places that must stay in sync:

1. `maskprompt.py`, in the `DETECTORS` list (Python tuple).
2. `extension/engine.js`, in the `DETECTORS` array (JavaScript).
3. `index.html`, in the inline `DETECTORS` array (the live demo).

Use the exact same regex and tag prefix in all three. Anchor on a distinctive
prefix (like `tvly-` or `glpat-`) so false positives stay near zero. Never put a
real secret in the issue, the PR, or a test. Use an obviously fake sample.

Example (Python):

```python
("acme_key", "APIKEY", re.compile(r"acme_[A-Za-z0-9]{32}"), 0, None),
```

## Running and testing

No dependencies. You need Python 3.9+ and, for the extension, Node to lint.

```bash
python3 maskprompt.py -text "key sk-proj-abcdef0123456789abcd mail a@b.com"
python3 -m py_compile maskprompt.py          # syntax check
node --check extension/engine.js             # extension syntax check
```

Add a fake sample of your new key to your PR description so a reviewer can paste
it in and see it masked.

## Pull request checklist

- One change per PR. A single detector, a single fix.
- The three engines stay in sync.
- No real secrets anywhere in the diff.
- CI is green (it runs a syntax check and a smoke test).

## Style

Keep it dependency-free and readable. Plain code beats clever code here, because
people trust a security tool they can read in one sitting.

By contributing, you agree your work is licensed under the MIT License.
