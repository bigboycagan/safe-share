<p align="center">
  <img src="assets/logo.svg" width="120" alt="SafeShare logo">
</p>

<h1 align="center">SafeShare</h1>

<p align="center"><b>A privacy check before you share.</b><br>
A Claude skill that finds personal data and secrets in logs, configs, emails and
screenshot text, masks them with readable placeholders, and leak-checks the result.</p>

<p align="center">
  <a href="https://github.com/bigboycagan/safe-share/actions/workflows/ci.yml"><img src="https://github.com/bigboycagan/safe-share/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-blue.svg" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
  <img src="https://img.shields.io/badge/works-offline-informational.svg" alt="Works offline">
  <img src="https://img.shields.io/badge/Agent%20Skill-Claude-d97757.svg" alt="Claude Agent Skill">
</p>

---

You are about to paste an error log into a GitHub issue, forward a customer
email, or send a screenshot to a group chat. Somewhere in it there is a
database password, an API key, a phone number or an IBAN. SafeShare catches
it first.

```text
DATABASE_URL=postgres://shop_admin:Kx7!pQ2vL9zR@db.prod.internal:5432/shop
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
SENTRY_DSN_OWNER=mehmet.kaya@acmeshop.com.tr
```

becomes

```text
DATABASE_URL=postgres://shop_admin:[PASSWORD_1]@[HOST_1]:5432/shop
AWS_ACCESS_KEY_ID=[AWS_KEY_1]
SENTRY_DSN_OWNER=[EMAIL_1]
Leak check: CLEAN
```

Only the sensitive part is masked, so the recipient can still read and help.
(All examples in this repository use fake data.)

## Contents

- [Features](#features)
- [How it is different](#how-it-is-different)
- [Install](#install)
- [Usage](#usage)
- [What it detects](#what-it-detects)
- [Command line](#command-line)
- [Testing](#testing)
- [Limitations](#limitations)
- [Contributing](#contributing) · [License](#license)

## Features

- **Scan** text with 35 built-in detectors: API keys and tokens from 15
  providers, private keys, passwords in configs, URLs and commands, payment
  cards, IBANs, national ID numbers, emails, phones, names, dates of birth,
  IPs, internal hostnames and usernames in file paths.
- **Validated, not just matched.** Card numbers pass Luhn and issuer checks,
  IBANs pass the country length and mod-97 checksum, Turkish TC Kimlik numbers
  pass both check digits. Fewer false alarms, fewer misses.
- **Readable masking.** The same value always gets the same placeholder
  (`[EMAIL_1]` everywhere, even as `Jane@X.com` and `jane@x.com`), so the text
  still makes sense. Three styles: `label`, `partial` (card last 4, email
  domain; secrets never partial) and `redact`.
- **Leak check.** After masking, SafeShare re-scans the copy, checks that no
  original value survived (also with spaces or dashes removed) and that no
  10-character fragment of a secret is left. Hand-edited copies can be checked
  too. Verdict: `CLEAN`, `REVIEW` or `LEAK`.
- **Never echoes secrets.** Reports show partial previews such as
  `sk-p…OP (34 chars)`; JSON output has no raw values.
- **Human review layer.** Claude reads the text for what patterns miss (names
  in prose, addresses, company names) and adds them with `--term`, so they are
  masked consistently and covered by the leak check.
- **Screenshot workflow.** Claude transcribes every visible line, scans it,
  and tells you exactly what to cover before you share the image.
- **Round trip.** Mask before sending data to another tool or AI, then
  `unmask` the reply locally with a map file that never leaves your machine.
- **Gate mode.** `scan --fail-on high` exits 1 for pre-commit hooks and CI.
- **Turkish-aware.** TC Kimlik, TR IBAN and phone formats, `şifre:`, `parola=`,
  `Ad Soyad:`, `Doğum tarihi:` alongside international formats.
- **Lightweight and private.** Python 3.8+ standard library only, no network,
  no API key, nothing to install beyond the skill folder.

## How it is different

| | Repo secret scanners (gitleaks, trufflehog) | PII libraries (Presidio, scrubadub) | LLM redaction gateways | **SafeShare** |
|---|---|---|---|---|
| Any destination: issue, email, chat, AI | partly | with your own code | API traffic only | **yes** |
| Secrets and personal data | secrets | personal data | both | **both** |
| Readable copy with consistent placeholders | no | yes | yes | **yes** |
| Leak check of the final copy | no | no | no | **yes** |
| Setup | binary | models and dependencies | running service | **none (stdlib)** |
| Names in free text | no | yes (NLP) | yes (NLP) | Claude review + `--term` |

SafeShare is the check you run before you paste. Keep a repository secret
scanner in CI for full history scanning. Details and sources:
[docs/RESEARCH.md](docs/RESEARCH.md).

## Install

### Claude Code (plugin marketplace)

```text
/plugin marketplace add bigboycagan/safe-share
/plugin install safe-share@safe-share
```

### Claude app (claude.ai, desktop, mobile)

1. Download [`dist/safe-share.zip`](dist/safe-share.zip).
2. In Claude, open **Settings → Capabilities → Skills** (code execution must
   be enabled) and upload the zip.

### Manually (Claude Code)

Copy the `skills/safe-share` folder to `~/.claude/skills/safe-share` (personal)
or `.claude/skills/safe-share` inside a project.

### Claude API (Agent Skills)

Upload the `skills/safe-share` folder as a custom skill with the Skills API and
attach it to requests that use the code execution tool. See Anthropic's Agent
Skills documentation for the current endpoints.

## Usage

Just talk to Claude. The skill triggers on requests like these:

- "Is this log safe to post in a GitHub issue?" *(paste the log)*
- "Mask the personal data in this customer email before I forward it."
- "Remove the API keys and passwords from this config."
- "I want to share this screenshot in our team chat. What should I hide?"
- "Anonymize this before I send it to ChatGPT, and help me put the names back
  in the answer."
- "Kişisel verileri maskele, sonra paylaşacağım."

What Claude does:

1. **Scan** and report the risk with line numbers and partial previews.
2. **Review** the text for names, addresses and context the patterns cannot see.
3. **Mask** with consistent placeholders and run the **leak check**.
4. **Deliver** the masked copy, a short summary, and any action you must take,
   for example "this AWS key was already posted: rotate it now".

Six complete, real runs (error log, Turkish customer email, config file,
screenshot, round trip, a hand-masked copy caught by the leak check):
[examples/README.md](examples/README.md).

## What it detects

| Category | Detectors | Default severity |
|---|---|---|
| Secrets | Anthropic, OpenAI, AWS, GitHub, GitLab, Slack (+webhooks), Discord webhooks, Stripe, Google, npm, PyPI, SendGrid, Hugging Face, Telegram, Twilio keys, JWTs, private key blocks, passwords in URLs, `Authorization` headers, bearer tokens, `password=` / `api_key:` / `--password` / `?token=` values | critical / high |
| Financial | Payment cards (Luhn + issuer), IBAN (70+ countries, mod-97) | critical / high |
| Government IDs | TC Kimlik No (check digits), US SSN (valid ranges) | high |
| Contact | Email, phone (international, TR, US, context words) | medium |
| Identity | Names after labels (possible), date of birth, usernames in home paths | medium / low |
| Network | Public IPv4/IPv6 (medium), private IPs, MAC addresses, internal hostnames (low) | medium / low |
| Possible secrets | Random-looking strings (entropy, with exclusions for hashes, UUIDs, paths, identifiers) | medium |
| Custom | Anything you add with `--term "value=LABEL"` | medium |

It also knows what **not** to flag: `max_tokens`, `password_policy`,
`${DB_PASSWORD}`, `<your-key>`, `self.password`, commit hashes, UUIDs,
versions like `1.2.3.4`, dates, times, `example.com` addresses and more. A
corpus of such lines is part of the test suite and must produce zero findings.
Full list: [references/detectors.md](skills/safe-share/references/detectors.md).

## Command line

The skill's script also works on its own (Python 3.8+, no install):

```bash
cd skills/safe-share
python3 scripts/shield.py scan error.log                      # what is in it?
python3 scripts/shield.py mask error.log --out safe.log       # masked copy + leak check
python3 scripts/shield.py mask email.txt --style partial --term "Jane Doe=NAME"
python3 scripts/shield.py verify error.log my-hand-edit.log   # check a manual edit
python3 scripts/shield.py mask data.txt --out safe.txt --map map.json
python3 scripts/shield.py unmask reply.txt --map map.json     # restore placeholders
python3 scripts/shield.py scan $(git diff --cached --name-only) --fail-on high
python3 scripts/shield.py detectors
```

Every command has `--help` and `--json`. Options, exit codes and pre-commit /
GitHub Actions examples:
[references/cli-reference.md](skills/safe-share/references/cli-reference.md).

## Repository layout

```text
skills/safe-share/          the skill (this is what gets installed)
  SKILL.md                  instructions Claude follows
  scripts/                  shield.py and detectors (stdlib only)
  references/               detectors, manual review, rotation guide, CLI
examples/                   six real runs, generated by tools/render_examples.py
tests/                      unit, CLI, corpus and packaging tests
evals/evals.json            model-in-the-loop test prompts
dist/safe-share.zip         upload-ready skill for the Claude app
docs/                       limitations and competitor research
```

## Testing

```bash
python3 -m unittest discover -s tests
```

81 tests cover the validators, every detector (positive and negative cases),
masking styles and placeholder consistency, the leak check, the CLI and exit
codes, a false-positive corpus, the skill format (frontmatter rules,
referenced files, stdlib-only imports), the upload zip and the examples. CI
runs them on Linux (Python 3.8 to 3.13), macOS and Windows. Fake secrets in
tests are assembled at runtime, so the repository holds no real-looking
provider tokens.

[evals/evals.json](evals/evals.json) has prompts for checking the skill
end-to-end with a model (for example with Anthropic's skill-creator).

## Limitations

SafeShare lowers the risk of a leak; it cannot prove a text is safe.

- Pattern-based: names and addresses in free text, and context-dependent
  data (a diagnosis, a salary, a customer name), need the human review step.
- Secrets without a known shape (a password in a sentence) can be missed.
- Phone formats are international, Turkish and US; other local formats
  without a `+` or a phone word are skipped on purpose.
- It does not edit images; for screenshots it tells you what to cover.
- Placeholders reveal the type and count of what was removed.
- Masking a copy does not undo a leak: rotate any secret that was already
  shared ([rotation guide](skills/safe-share/references/rotation-guide.md)).

Full list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Please **never paste real secrets or personal data** into an issue: run it
through SafeShare first, or build a fake example. See [SECURITY.md](SECURITY.md)
for reporting a missed secret type or a bypass.

## License

[MIT](LICENSE) © 2026 bigboycagan
