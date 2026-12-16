# Research: what exists and where SafeShare fits

Checked in December 2026 on GitHub. Star counts are approximate at that time.
SafeShare does not reuse code, rule files or pattern lists from any of these
projects; detectors were written from the public format specifications
(ISO 13616 for IBAN, the Luhn algorithm, the published TC Kimlik check-digit
rule, SSA SSN rules, provider documentation for token prefixes).

## Repository secret scanners

| Project | What it is | License |
|---|---|---|
| gitleaks/gitleaks (~32k stars) | Go CLI that scans git repos, history and files for secrets with a large rule set | MIT |
| trufflesecurity/trufflehog (~30k stars) | Finds secrets and verifies them live against provider APIs | AGPL-3.0 |
| Yelp/detect-secrets (~4.7k stars) | Baseline-based secret detection for codebases, pre-commit focused | Apache-2.0 |

Strong for repositories and CI. They target secrets, not personal data
(emails, phones, IBANs, ID numbers), they do not produce a readable masked
copy to share, and they are installed tools rather than something you use
mid-conversation.

## PII detection and anonymization libraries

| Project | What it is | License |
|---|---|---|
| Microsoft Presidio | Python framework for PII detection and anonymization, NLP (spaCy/transformers) plus patterns | MIT |
| LeapBeyond/scrubadub (~440 stars) | Python library to remove PII from text | Apache-2.0 |
| OpenPipe/pii-redaction (~120 stars) | Local ML model for PII detection and redaction | see repo |

Better than patterns at names and addresses (they use language models), but
they are libraries with heavy dependencies (models, spaCy), need setup and
integration code, and have no built-in leak check of the final copy.

## LLM gateways and proxies with PII redaction

ThinkWatchProject/ThinkWatch (~770 stars), taichuy/1flowbase (~290),
crp4222/PrivAiTe (~80), plus several smaller gateways.

These sit between an app and an LLM API and redact traffic automatically.
PrivAiTe also restores placeholders in the reply, as SafeShare's `unmask`
does. They protect API traffic only, need a running service, and do not help
with a GitHub issue, an email, a forum post or a screenshot.

## Claude skills

A search for Claude skills that redact or mask personal data before sharing
found none at the time of writing (the closest match was an unrelated French
writing skill).

## Gap SafeShare fills

| Need | Scanners | PII libraries | Gateways | SafeShare |
|---|---|---|---|---|
| Works for any destination (issue, email, chat, AI) | partly | yes, with code | no, API only | yes |
| Secrets **and** personal data | secrets | PII | both | both |
| Readable masked copy with consistent placeholders | no | yes | yes | yes |
| Leak check of the final copy (residual, echo, fragment) | no | no | no | yes |
| Validated IDs (Luhn, IBAN mod-97, TC Kimlik) | n/a | partly | varies | yes |
| Turkish formats (TC Kimlik, TR IBAN and phones, `şifre:`) | no | no | varies | yes |
| Zero install: stdlib Python, offline | no (binary) | no (models) | no (service) | yes |
| Human-review layer for names and addresses | no | model-based | model-based | Claude review + `--term` |
| Screenshot workflow | no | no | no | guided (transcribe, scan, what to cover) |

SafeShare is not a replacement for a repository secret scanner or an
NER-based anonymizer in a data pipeline. It is the check you run before you
paste.
