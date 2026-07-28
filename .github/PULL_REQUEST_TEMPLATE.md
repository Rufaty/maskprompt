## What this changes

<!-- One or two sentences. -->

## Type

- [ ] New detector (a key format that was slipping through)
- [ ] Bug fix
- [ ] Docs
- [ ] Other

## If this adds or changes a detector

- [ ] Updated `maskprompt.py` (`DETECTORS`)
- [ ] Updated `extension/engine.js` (`DETECTORS`)
- [ ] Updated `index.html` (inline `DETECTORS`)
- [ ] Same regex and tag prefix in all three
- [ ] Included a FAKE sample key in this PR description

## Checklist

- [ ] No real secrets anywhere in the diff
- [ ] `python3 -m py_compile maskprompt.py` passes
- [ ] `node --check extension/engine.js` passes
