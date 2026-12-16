# CLI reference

```
python3 scripts/shield.py <command> [options]
```

Standard library only (Python 3.8+), offline. Use `-` as a file to read
stdin. Output never contains full sensitive values except the masked text
itself and the optional map file.

## scan

```
shield.py scan FILE [FILE ...] [--text TEXT] [--json] [--limit N]
               [--fail-on SEVERITY] [filters]
```

Prints the overall risk, then one line per finding: line number, severity,
detector and a partial preview such as `sk-p…OP (34 chars)`.

- `--fail-on low|medium|high|critical`: exit 1 if any finding is at least
  that severe (for hooks and CI).
- `--limit N`: findings printed per file (default 50, 0 = all).
- `--json`: machine-readable output; findings have no `value` field.

## mask

```
shield.py mask FILE [--out SAFE] [--style label|partial|redact]
               [--map MAP.json] [--json] [filters]
```

Writes the masked text to `--out` (or stdout, with the report on stderr),
then runs the leak check. Exit 1 if the check says LEAK.

- `label` (default): `[EMAIL_1]`, consistent per value (case and
  formatting differences in emails, phones, cards and IBANs are merged).
  Numbering continues after placeholders already in the text.
- `partial`: `[CARD …1111]`, `[IBAN TR…1326]`, `a•••@gmail.com`,
  `[PHONE …67]`, `[NAME A. Y.]`. Secrets are never partial.
- `redact`: `[REDACTED_EMAIL]`; no numbering, nothing to correlate.
- `--map MAP.json`: saves placeholder → original (label style only), file
  mode 600. It contains the secrets: keep it local.
- `--json`: summary, findings (without values), leak check; includes
  `masked_text` when no `--out` is given.

## verify

```
shield.py verify ORIGINAL MASKED [--allow V] [--allow-domain D] [--skip ID]
                 [--term V] [--strict] [--json]
```

Leak check for any masked copy, including one edited by hand:

1. residual scan of the masked copy;
2. every sensitive value of the original must be gone (also with spaces and
   dashes removed, for cards, IBANs, phones and IDs);
3. no 10-character fragment of a secret may survive.

Verdicts: `CLEAN`, `REVIEW` (low or possible items), `LEAK` (exit 1).
`--strict` also exits 1 on REVIEW.

## unmask

```
shield.py unmask REPLY --map MAP.json [--out FILE]
```

Replaces known placeholders with the originals. Unknown placeholders are
left as they are and listed. When one placeholder covered several spellings
(`Jane@X.com`, `jane@x.com`), the first spelling is restored.

## detectors, version

`shield.py detectors [--json]` lists every detector with category, severity
and description. `shield.py version` prints the version.

## Filters (scan and mask)

| Option | Effect |
|---|---|
| `--allow VALUE` | Do not flag this value (exact, or contained in a finding; repeatable) |
| `--allow-domain DOMAIN` | Emails at this domain or its subdomains are fine (repeatable or comma list) |
| `--only ID` | Only these detector ids or categories (`secret`, `contact`, ...) |
| `--skip ID` | Skip these detector ids or categories |
| `--min-severity S` | Ignore findings below S |
| `--term VALUE[=LABEL]` | Also mask this value everywhere (`"Acme Corp=COMPANY"`) |

Categories: `secret`, `possible_secret`, `financial`, `government_id`,
`contact`, `identity`, `network`, `custom`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (scan findings alone do not fail unless `--fail-on`) |
| 1 | Gate hit: `scan --fail-on`, `verify` LEAK (or REVIEW with `--strict`), `mask` LEAK |
| 2 | Usage error or missing file |

## Pre-commit hook example

`.git/hooks/pre-commit` (make it executable):

```sh
#!/bin/sh
files=$(git diff --cached --name-only --diff-filter=ACM)
[ -z "$files" ] && exit 0
python3 path/to/safe-share/scripts/shield.py scan $files --fail-on high --limit 20
```

## GitHub Actions example

```yaml
- name: SafeShare gate
  run: python3 skills/safe-share/scripts/shield.py scan $(git ls-files '*.md' '*.txt' '*.log' '*.env*') --fail-on high
```

This is a lightweight gate. For full repository secret scanning, history
scanning and verified credentials, also use a dedicated scanner such as
gitleaks or GitHub secret scanning.
