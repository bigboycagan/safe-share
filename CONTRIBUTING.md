# Contributing

Thanks for helping SafeShare catch more leaks with fewer false alarms.

## Ground rules

- **No real secrets or personal data** anywhere: issues, tests, examples.
  Tests build provider-shaped fake tokens at runtime (`tests/helpers.py`),
  so the repository never contains strings that look like live credentials.
- **Standard library only.** The skill must run anywhere Python 3.8+ runs,
  offline, with nothing to install.
- **Every detector needs negatives.** A new pattern comes with tests for what
  it must *not* flag. Lines that must stay clean go into
  `tests/fixtures/benign.txt`.
- **Never print raw values.** Reports and JSON show previews only.

## Development

```bash
python3 -m unittest discover -s tests       # all tests
python3 tools/render_examples.py            # regenerate examples/README.md
python3 tools/build_zip.py                  # rebuild dist/safe-share.zip
```

The tests fail if the examples or the zip are out of date, so run both tools
after changing the skill.

## Adding a detector

1. Add the pattern and validator in `skills/safe-share/scripts/ss_detect.py`,
   a row in `CATALOGUE` and a `PRIORITY`.
2. Document it in `skills/safe-share/references/detectors.md`.
3. Add positive and negative tests in `tests/test_detect.py`.
4. Run the full suite and the two tools above.

## Style

Plain, short sentences in docs. Keep `SKILL.md` under 500 lines; move detail
into `references/`.
