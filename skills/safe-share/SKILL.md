---
name: safe-share
description: Privacy check before sharing. Use this skill whenever the user is about to share, paste, post, send or upload text that may contain personal data or secrets, such as logs, error messages, stack traces, config or .env files, terminal output, chat exports, emails, support tickets, GitHub issues, forum questions or text from a screenshot. Also use it when the user asks to redact, anonymize, mask, sanitize or scrub data, asks "is this safe to share?", or pastes content that visibly contains API keys, tokens, passwords, emails, phone numbers, IBANs, card numbers or ID numbers, even if they did not ask for a privacy check. Finds personal data and secrets offline, masks them with consistent placeholders that keep the text readable, and leak-checks the result before anything is shared.
license: MIT
compatibility: Runs offline with Python 3.8+ (standard library only). No API keys, network access or paid services needed. Without code execution, follow the manual checklist in references/manual-review.md.
metadata:
  version: "1.0.0"
  author: bigboycagan
  homepage: https://github.com/bigboycagan/safe-share
---

# SafeShare

SafeShare checks text before it leaves the user's hands. It finds personal
data and secrets, masks only the sensitive parts so the text still makes
sense to the recipient, and runs a leak check on the result.

## The Shield Rules (apply to every task)

1. **Never echo a secret.** Do not repeat a full key, password, card number
   or ID back to the user, not even to say "I found this". Refer to findings
   by line, type and the partial preview the tool prints.
2. **Mask, verify, then share.** Hand over only the masked copy, and only
   after the leak check says `CLEAN` (or every `REVIEW` item is explained).
3. **Shared is compromised.** If a real secret was already posted, sent or
   committed, masking does not undo that: tell the user to revoke and rotate
   it now, and say where (see `references/rotation-guide.md`).
4. **A scanner is not a guarantee.** Patterns miss names in prose, street
   addresses, customer and company names, health or legal details and
   anything that is sensitive only because of context. Always do the human
   review step below and say what you checked.
5. **Keep the meaning.** Mask the value, not the line: `password=[PASSWORD_1]`,
   `/home/[USER_1]/app.py`. Error messages, stack frames, status codes and
   ordinary numbers stay, so the recipient can still help.
6. **The user decides.** If they want something shared (their public work
   email, a demo IP), allow it with `--allow`. Do not argue; note it once.

## Pick the workflow

| User wants | Workflow |
|---|---|
| "Is this safe to share?", "check this log" | A. Check |
| A cleaned copy to paste into an issue, chat, email or AI tool | B. Mask for sharing |
| To share a screenshot | C. Screenshot |
| To send data to a third party and restore the reply afterwards | D. Round trip |
| A guard for commits, CI or a script | E. Gate |

## Running the tool

One entry point, standard library only, no network:

```bash
python3 scripts/shield.py <command> [args]     # run from this skill's directory
```

Commands: `scan`, `mask`, `verify`, `unmask`, `detectors`, `version`. Write
the user's text to a temporary file (for example `original.txt`) and pass the
path. Avoid putting long or secret text on the command line. Every command
has `--help`; full reference: `references/cli-reference.md`.

If you cannot run code, follow `references/manual-review.md` by hand and say
plainly that the check was manual, without the checksum validation the tool
does.

## A. Check

1. Save the text and run `python3 scripts/shield.py scan original.txt`.
2. Report the overall risk and the findings grouped by severity
   (critical, high, medium, low), using the tool's line numbers and previews.
   Mark `possible` items (names, random-looking strings) as possible.
3. Do the **human review** (below) and add anything the scanner missed.
4. Recommend the next step: mask (workflow B), or "safe to share" only when
   the scan is clean **and** your review found nothing.

## B. Mask for sharing

1. Scan first (workflow A) so the user sees what will change.
2. Do the **human review** and collect extra values to mask: names, street
   addresses, company or customer names, project codenames.
3. Mask, passing those values as terms:
   ```bash
   python3 scripts/shield.py mask original.txt --out safe.txt \
       --term "Jane Doe=NAME" --term "12 Elm Street=ADDRESS"
   ```
   The same value always gets the same placeholder (`[EMAIL_1]` everywhere),
   so the text stays readable. Styles: `label` (default), `partial` (card or
   IBAN last 4, email first letter plus domain; secrets are always fully
   masked) and `redact` (type only, no numbering).
4. Read the leak check printed by `mask`:
   - `LEAK`: something sensitive survived. Fix it (add a `--term`, or tell
     the user what cannot be masked) and re-run. Never hand over a LEAK copy.
   - `REVIEW`: low or possible items remain; explain each or mask it.
   - `CLEAN`: proceed.
5. Deliver: the masked text in a code block, a one-line summary ("Masked 9
   items: 2 API keys, 1 password, 3 emails, ..."), anything the user must do
   (rotate a key), and what a scanner cannot promise.

## C. Screenshot

You can read an image but these scripts cannot edit pixels.

1. Transcribe all visible text from the screenshot into `original.txt`,
   including small print: browser tabs, URL bar, notifications, sidebars,
   file paths, terminal prompts (`user@host`), window titles, chat names.
2. Run workflow A on it, plus a visual pass for things that are not text:
   faces, profile pictures, QR codes, barcodes, signatures, license plates,
   maps, ID cards, open tabs.
3. Tell the user exactly what to cover before sharing (region and reason,
   for example "top right: your email in the account menu"), and suggest
   cropping to the part that matters. Offer the masked text version
   (workflow B) as a safer alternative to the image.
4. Do not claim the image is safe: say what you checked and that blurring
   is weaker than covering with a solid box.

## D. Round trip (mask, send, restore)

For sending data to a vendor or another AI and restoring the answer locally:

```bash
python3 scripts/shield.py mask data.txt --out safe.txt --map map.json
# ... user shares safe.txt and gets a reply that uses the placeholders ...
python3 scripts/shield.py unmask reply.txt --map map.json --out reply.restored.txt
```

`map.json` contains the original values: it must stay on the user's machine
and never be shared or committed. Say so every time you create one.
Placeholders that the reply invents are reported as unknown and left as-is.

## E. Gate

`python3 scripts/shield.py scan FILES --fail-on high` exits 1 when anything
high or critical is found. Use it in a pre-commit hook or CI step. Example
configs: `references/cli-reference.md`.

## Human review (always, after the tool)

Read the text yourself for what patterns cannot see. Check for:

- People: names in prose, signatures, greetings, @handles, ages, photos.
- Places: street addresses, postcodes with house numbers, GPS coordinates,
  travel plans, workplace plus role combinations that identify someone.
- Organizations: customer, client or employer names, internal project
  codenames, ticket systems, internal URLs, repository names, hostnames.
- Special categories: health, legal, financial hardship, religion, politics,
  sexuality, children's data. Treat as sensitive even without a pattern.
- Secrets without a known shape: passphrases in prose, recovery codes,
  one-time codes, Wi-Fi passwords, door codes, security answers.

Add findings with `--term "value=LABEL"` so masking stays consistent and the
leak check covers them. Details and examples: `references/manual-review.md`.

## Output style

- Lead with the verdict: safe / mask first / do not share (rotate keys).
- Use the tool's previews, never the full values (Shield Rule 1).
- Keep the masked text in one code block, ready to copy.
- Keep the summary short: counts by type, the leak check verdict, the
  actions the user must take, and one line on what a scanner cannot promise.

## References (read only when needed)

- `references/detectors.md`: every detector, what it validates, known gaps.
- `references/manual-review.md`: the human review checklist, also the
  fallback when code cannot run.
- `references/rotation-guide.md`: what to do when a secret already leaked.
- `references/cli-reference.md`: every command, option and exit code, plus
  pre-commit and CI examples.
