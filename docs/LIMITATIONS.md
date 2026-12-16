# Limitations

SafeShare reduces the chance of leaking personal data and secrets. It cannot
guarantee that a text is safe. Read this before relying on it.

## Detection

- **Pattern-based.** Detectors are regular expressions with validators, not
  a language model. They find data that has a recognisable shape.
- **Names and addresses** are found only after a label (`Name:`, `Ad Soyad:`,
  `Dear`, `From:`) and are marked `possible`. A name in the middle of a
  sentence, or a street address, needs the human review step (Claude reads
  the text and adds them with `--term`).
- **Context-dependent data** (a diagnosis, a salary, a customer's name in a
  ticket, an internal project codename) has no pattern. Only review catches it.
- **Secrets without a shape** (a password written in a sentence, a recovery
  code, a hex key without a secret-looking key name) can be missed. Random
  looking strings are flagged as `possible`, but short or dictionary-like
  secrets are not.
- **Phones**: international (`+`), Turkish and US formats, or numbers after a
  phone word, are covered. Other local formats without those signals are
  skipped on purpose to avoid flagging order numbers.
- **Provider tokens** are matched by public prefixes and lengths. Formats
  change; a new token type may not be recognised until a detector is added.
- **False positives** are possible (a test card number, a sample IBAN, a
  public IP). Masking them is harmless; use `--allow` to keep them.
- Only **text** is scanned. Images, PDFs and binaries need their text
  extracted first (Claude can transcribe a screenshot).

## Masking

- Placeholders reveal the **type and count** of what was removed (three
  emails, one card). Use `--style redact` if even that matters.
- `--style partial` deliberately keeps a small hint (card last 4, email
  domain). Do not use it where any hint is too much.
- Masking keeps structure, so **combinations** may still identify someone
  (job title + small company + city). Review for this.
- Variant spellings share one placeholder; `unmask` restores the first
  spelling seen.

## Leak check

- It checks the masked copy against what the scanner found in the original.
  Something the scanner never detected cannot be verified as removed, which
  is why `--term` values are included in the check.
- `CLEAN` means "no known issue", not "proven safe".

## Screenshots

- The scripts cannot edit images. SafeShare guides what to cover. Prefer a
  solid box over blur; light blur on short text can sometimes be reversed.
- Text that Claude cannot read clearly (tiny, low contrast) may be missed in
  the transcription.

## Already shared

- Masking a copy does not undo a leak. A secret that was posted, sent or
  committed must be revoked and rotated (`references/rotation-guide.md`).

## Operational

- The `--map` file contains the original values. Keep it local, delete it
  when done, never commit or share it.
- The tool prints only partial previews, but the masked text and the
  original stay wherever you saved them. Delete temporary files that held
  sensitive text.
- Runs locally with no network access; it does not report anything anywhere.
