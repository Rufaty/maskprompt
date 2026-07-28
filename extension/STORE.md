# Chrome Web Store listing

Copy for the submission form. Add the required screenshots before uploading.

## Name
MaskPrompt - redact secrets before AI

## Summary (132 characters max)
Mask emails, API keys, and passwords out of any AI chat box before you send. Local, reversible, no account.

## Category
Developer Tools

## Single purpose (Chrome requires one)
Detect and mask sensitive data (API keys, emails, passwords) in text fields on
AI websites before the user sends it, then restore it locally afterward.

## Permission justifications
- **storage**: save your local vault (the tag-to-value map) and your settings on
  your own device.
- **clipboardRead / clipboardWrite**: unmask a reply you copy, and write the
  masked or restored text back to the clipboard.
- **activeTab**: mask the text box on the page you are actively using.
- **host_permissions `<all_urls>`**: the generic fallback masks the focused text
  box on any AI site. A store build can narrow this to a chosen site list to
  reduce the permission scope; see `manifest.json`.

## Data use / privacy (required disclosure)
MaskPrompt collects nothing and transmits nothing. All detection, the vault, and
settings live in your browser's local storage. No analytics, no servers, no
accounts. In the form, declare "does not collect user data" and provide this
privacy policy URL: https://maskprompt.dev/privacy.html.

## Assets to prepare before submitting
- 128x128 icon: included at `icons/icon128.png`.
- One or more 1280x800 (or 640x400) screenshots of the extension masking a real
  chat box.
- A small promo tile is optional but helps.

## Before you upload
- Bump the `version` in `manifest.json` for each release.
- Consider narrowing `host_permissions` to the sites you officially support;
  broad `<all_urls>` triggers extra review.
