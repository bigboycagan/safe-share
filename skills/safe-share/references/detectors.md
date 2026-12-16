# Detectors

Run `python3 scripts/shield.py detectors` for the live list. Each detector is
a pattern plus a validator. Findings cover only the sensitive part of a
match, so masking keeps keys, labels and structure.

## Severity

| Severity | Meaning | Examples |
|---|---|---|
| critical | Direct access to money or systems | API keys, private keys, passwords in URLs, card numbers |
| high | Strong identifier or credential | passwords in config, IBAN, national IDs, JWTs |
| medium | Personal data | email, phone, public IP, names, date of birth |
| low | Internal detail, low risk alone | private IPs, internal hostnames, home-folder usernames, MAC addresses |

`confidence: possible` marks heuristic findings (names, random-looking
strings). Check them; do not present them as certain.

## Secrets

| Detector | What it finds | Validation |
|---|---|---|
| `private_key` | PEM, OpenSSH, PGP private key blocks | BEGIN/END pair; truncated blocks too |
| provider tokens | Anthropic, OpenAI, AWS key IDs, GitHub, GitLab, Slack (tokens and webhooks), Discord webhooks, Stripe, Google, npm, PyPI, SendGrid, Hugging Face, Telegram, Twilio, JWT | Exact prefix and length shape |
| `url_credentials` | `scheme://user:PASSWORD@host` | Placeholders (`${VAR}`, `passwd`) ignored; only the password is masked |
| `auth_header` | `Authorization: Bearer/Basic/Token ...` | Value at least 8 characters |
| `bearer_token` | `Bearer <token>` in prose | Value at least 16 characters |
| `secret_assignment` | `password=`, `DB_PASS:`, `"apiKey": "..."`, `--password X`, `?api_key=`, `?sig=`, `şifre:`, `şifresi:`, `parola=`, `Cookie:` / `Set-Cookie:` values | See below |
| `high_entropy` | Random-looking strings of 24+ characters | Entropy threshold; hashes, UUIDs, paths, identifiers, alphabets and base64 blobs excluded |

`secret_assignment` rules, chosen to keep false positives low in code:

- Keys: password/passwd/pwd/pass, secret, token, api key, access key,
  private key, client secret, credentials, auth key, session id/key/token,
  cookie, signature, şifre, sifre, parola. Any prefix (`DB_`, `github`) or
  suffix (`_hash`) is allowed.
- Not secrets: keys ending in a descriptor such as `_type`, `_name`, `_url`,
  `_count`, `_limit`, `_length`, `_policy`, `_page`, `_number` (for example
  `max_tokens`, `token_count`, `password_policy`, `SIGNATURE_TYPE`).
- Values ignored: placeholders (`<your-key>`, `${VAR}`, `$VAR`, `{{ x }}`,
  `****`, `[REDACTED]`), code references
  (`self.password`, `get_password()`, `os.environ[...]`), type names
  (`string`, `None`), values shorter than 3 characters, and prose after
  weak keys (`token: we need`, `TokenGoblin: save tokens`).
- Password-type keys (`password`, `pwd`, `şifre`, `api_key`, `secret_key` ...)
  are treated as secrets even when the value is a plain word
  (`password: sunshine`).

## Financial and government IDs

| Detector | Validation |
|---|---|
| `credit_card` | 13 to 19 digits, Luhn checksum, issuer prefix (Visa, Mastercard, Amex, Diners, Discover, JCB, UnionPay, Troy), one separator style |
| `iban` | Country code, official length for 70+ countries, ISO 7064 mod-97 checksum. Trailing words are trimmed (`TR33 ... 26 FOR rent`) |
| `tr_national_id` | TC Kimlik No: 11 digits, no leading zero, both check digits |
| `us_ssn` | `NNN-NN-NNNN`, excluding 000, 666, 9xx areas, 00 group, 0000 serial |

## Contact and identity

| Detector | Notes |
|---|---|
| `email` | Ignores `example.com/.org/.net`, `.test`, `.invalid`, `localhost`, `git@host:` SSH remotes and `icon@2x.png`. `--allow-domain` adds safe domains |
| `phone` | Accepts a number with a `+` country code, a phone context word (phone, tel, telefon, cep, GSM, mobile, fax, WhatsApp), Turkish mobile shape, US `(415) 555-0132` shape, or a grouped number starting with 0. Rejects dates, times, decimals, versions, byte dumps and column-aligned numbers |
| `person_name` | Capitalized words after a label: `Name:`, `Full name:`, `Customer:`, `Patient:`, `Ad Soyad:`, `İsim:`, `Müşteri:`, `My name is`, `Benim adım`, `Dear`, `Sayın`, `Hi`, `Merhaba`. Possible only |
| `date_of_birth` | A date after `DOB`, `date of birth`, `born`, `doğum tarihi` |
| `home_username` | The user folder in `/home/NAME`, `/Users/NAME`, `C:\Users\NAME`; generic names (user, runner, ubuntu, admin ...) ignored |

## Network

| Detector | Notes |
|---|---|
| `ip_address` | IPv4 and IPv6, validated with Python's `ipaddress`. Private, link-local ranges are low; public are medium. Ignored: loopback, unspecified, multicast, documentation ranges (192.0.2.0/24 ...), netmasks, versions (`version 1.2.3.4`), OIDs and section numbers, slices like `x[2::3]` |
| `mac_address` | Six hex pairs with `:` or `-` |
| `internal_host` | Names ending in `.internal`, `.intranet`, `.corp`, `.lan`, `.local`, `.localdomain`, `.home.arpa`. Code attribute access (`threading.local`, `self.internal`) ignored |

## Custom terms

`--term "VALUE[=LABEL]"` masks any value everywhere, case-insensitively, with
whole-word boundaries. The leak check treats a surviving term as a LEAK.
Use it for what the human review finds: names, addresses, company names.

## Known gaps

- Names and addresses without a label: no pattern can find them reliably
  without a language model. The human review covers this.
- Secrets with no known shape and no secret-looking key (a password in a
  sentence) can be missed, unless they look random.
- Hex-only secrets (some API keys are 32 hex chars) are found only after a
  secret-looking key, to avoid flagging every commit hash.
- Phone formats from every country are not covered; numbers without a `+`,
  context word or common grouping are skipped on purpose.
- Images, PDFs and binary files are not scanned; extract the text first.
