# MaskPrompt browser extension

Mask emails, API keys, and passwords out of any AI chat box before you send,
then unmask the reply. It runs entirely in your browser. Nothing is uploaded.

This is the no-terminal way to use MaskPrompt. It shares the exact detection
logic and tag scheme with the Python CLI, and a vault exported from one imports
into the other.

## Install (unpacked, for now)

Until it is on the Chrome Web Store and Firefox Add-ons, load it manually:

1. Open `chrome://extensions` (or `edge://extensions`, or `brave://extensions`).
2. Turn on Developer mode, top right.
3. Click "Load unpacked" and choose this `extension` folder.
4. Pin MaskPrompt so the red icon is visible.

Firefox: open `about:debugging`, click "This Firefox", then "Load Temporary
Add-on", and pick `manifest.json`.

## Use

- Easiest: leave auto-mask on (it is on by default). Type your prompt and press
  Enter. If there are unmasked secrets, MaskPrompt stops the send, masks them,
  and you press Enter again to send safely.
- Or mask on demand: press `Ctrl/Cmd + Shift + M`, or click the red "Mask"
  button in the corner. Secrets turn into tags like `<APIKEY_1>`.
- Add your own patterns in the popup (one regex per line, optional
  `PREFIX = regex`). Toggle auto-mask and entropy scanning there too.
- When the reply comes back and refers to a tag, copy the reply, open the
  popup, and click "Unmask clipboard". Paste the restored text anywhere.

The same secret always gets the same tag, so the model stays coherent, and if
you type a tag yourself it is left alone.

## Supported sites

Adapters ship for ChatGPT, Claude, Gemini, Perplexity, Copilot, and Poe. Every
other site gets a generic fallback that masks whatever text box you are in.
Adding a site is a two-line change in `content.js`, in the `ADAPTERS` list.

## Files

- `manifest.json`, Manifest V3 config.
- `engine.js`, detection and tagging, shared with the CLI.
- `content.js`, finds the chat box, masks in place, draws the button.
- `background.js`, routes the keyboard shortcut.
- `popup.html` / `popup.js`, vault stats, clipboard unmask, import/export.

## Honest limits

This reduces accidental leaks. It does not guarantee safety. Regex misses
names, addresses, and secret shapes it has not seen. Read the masked text
before you send. The `<all_urls>` permission is broad so the generic fallback
works everywhere; a store build should narrow it to the sites you actually use.
