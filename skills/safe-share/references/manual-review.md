# Manual review checklist

Use this after every scan (the scanner cannot read context), and as the full
procedure when code cannot run. When used without the tool, say so: the
checksum validation (cards, IBANs, ID numbers) was not done.

## 1. Secrets (rotate if already shared)

- [ ] API keys and tokens: `sk-`, `sk-ant-`, `AKIA`, `ghp_`, `github_pat_`,
      `glpat-`, `xox`, `AIza`, `npm_`, `hf_`, `eyJ...` (JWT), long random strings.
- [ ] Passwords: after `password`, `pwd`, `pass`, `secret`, `şifre`, `parola`;
      in URLs (`://user:password@host`); in commands (`--password`, `-p...`).
- [ ] Private keys: `-----BEGIN ... PRIVATE KEY-----`.
- [ ] Cookies, session IDs, `Authorization:` headers, signed URLs
      (`X-Amz-Signature=`, `sig=`, `token=` in a query string).
- [ ] Recovery codes, one-time codes, Wi-Fi passwords, door or alarm codes,
      security-question answers.

## 2. Direct identifiers

- [ ] Names (prose, signatures, greetings, `From:` lines, @handles).
- [ ] Email addresses and phone numbers.
- [ ] National ID, passport, driver's license, tax and social security numbers.
- [ ] Bank accounts, IBANs, card numbers (even partial ones beyond last 4).
- [ ] Street addresses, postcodes with house numbers, GPS coordinates.
- [ ] Dates of birth, ages together with other details.
- [ ] Photos of faces, ID documents, signatures, license plates.

## 3. Indirect and organizational data

- [ ] Customer, client or employer names; internal project codenames.
- [ ] Internal URLs, hostnames, IPs, repository names, ticket links.
- [ ] Usernames in file paths (`/home/NAME`, `C:\Users\NAME`) and prompts
      (`NAME@laptop:~$`).
- [ ] Combinations that identify a person: role plus company plus city.

## 4. Special categories (sensitive even without a pattern)

- [ ] Health, disability, medication, diagnosis.
- [ ] Legal matters, criminal records, immigration status.
- [ ] Financial hardship, salary, debts.
- [ ] Religion, political views, sexual orientation, union membership.
- [ ] Anything about children.

## 5. Screenshots: also look at

- [ ] Browser tabs, bookmarks bar, URL bar, account menu (email, avatar).
- [ ] Notifications, chat previews, calendar popups.
- [ ] Terminal prompts, window titles, file trees.
- [ ] QR codes and barcodes (they often encode URLs with tokens).
- [ ] Reflections, documents on a desk, second monitors.

Advise covering with a solid box rather than blurring or pixelating: light
blur on short text can sometimes be reversed.

## How to act on findings

- Pass each extra value to the tool with `--term "value=LABEL"` (labels:
  NAME, ADDRESS, COMPANY, CUSTOMER, PROJECT, ACCOUNT ...) so the same value
  gets the same placeholder everywhere and the leak check covers it.
- Without the tool, replace each value by hand with a consistent
  placeholder (`[NAME_1]`, `[EMAIL_1]`), then re-read the whole text once
  more, top to bottom, looking only for the original values.
