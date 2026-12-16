# Changelog

## 1.0.0 (2026-12-16)

First release.

- `shield.py` with `scan`, `mask`, `verify`, `unmask`, `detectors`, `version`.
- 35 built-in detectors: provider tokens, private keys, passwords in configs,
  URLs and commands, payment cards (Luhn), IBAN (mod-97), TC Kimlik, US SSN,
  emails, phones, names, dates of birth, IPs, MAC addresses, internal hosts,
  home-folder usernames, high-entropy strings; plus custom `--term` values.
- Masking styles `label`, `partial`, `redact`; consistent placeholders.
- Leak check: residual scan, value echo (separator-insensitive), secret
  fragments.
- Round trip with `--map` and `unmask`.
- Skill workflows: check, mask for sharing, screenshot, round trip, gate.
- 81 tests, CI on Linux (Python 3.8 to 3.13), macOS and Windows.
