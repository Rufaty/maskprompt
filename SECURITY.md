# Security policy

## What MaskPrompt is, and is not

MaskPrompt reduces the chance that you paste a secret into an AI by mistake. It
is a helpful guardrail, not a guarantee. It matches known key shapes with regex,
so it can miss:

- Key formats it has never seen
- Secrets with no distinctive prefix (for example, plain 32-character hex)
- Names, addresses, and other context-dependent personal data

Always read the masked text before you send it, and for repositories, pair it
with a dedicated scanner such as gitleaks.

## Reporting a vulnerability

If you find a way MaskPrompt leaks data it should have caught, or a flaw in how
it stores the vault, please report it privately first. Use GitHub's "Report a
vulnerability" (Security advisories) rather than a public issue.

Please do not include real secrets in any report. A fake sample that reproduces
the shape of the problem is enough.

## Handling secrets safely

- The vault (`maskprompt_vault.json`) holds real values so it can reverse tags.
  It is written with `600` permissions and is in `.gitignore`. Never commit it.
- The audit log stores only type, tag, preview, and a SHA-256 hash. It is safe
  to keep, but still review before sharing.
