# Security

## Do not post real data

Never paste real secrets or personal data into an issue, pull request or
discussion, not even "just to show what was missed". Build a fake value with
the same shape (same prefix and length, random characters), or describe the
format in words.

## Reporting a missed secret type or a bypass

- A token format SafeShare does not detect, or a way to make the leak check
  say `CLEAN` while a value survives: open an issue with a **fake** example.
- If the report itself would expose something sensitive, use GitHub's private
  vulnerability reporting on this repository (Security tab, "Report a
  vulnerability").

## If you leaked a secret

Masking a copy does not undo a leak. Revoke and rotate it first:
[rotation guide](skills/safe-share/references/rotation-guide.md).
