#!/usr/bin/env python3
"""Regenerate the example outputs and examples/README.md from real runs.

Every output shown in the examples is produced by this script, so the docs
cannot drift from what the tool really does (tests/test_examples_current.py
fails if they do). All data in the examples is fake.

Usage: python3 tools/render_examples.py [--check]
"""

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIELD = "skills/safe-share/scripts/shield.py"

EXAMPLES = [
    {
        "dir": "01-error-log",
        "title": "Error log with a database password and an AWS key",
        "intro": "A Python traceback plus an environment dump, about to be pasted into a GitHub issue.",
        "steps": [
            ("scan", ["scan", "examples/01-error-log/original.txt"], None),
            ("mask", ["mask", "examples/01-error-log/original.txt", "--out", "examples/01-error-log/masked.txt"],
             "examples/01-error-log/masked.txt"),
        ],
        "outro": "The stack trace, error message, port, flags and request id survive, so the issue is "
                 "still debuggable. The AWS key and database password must also be rotated if this log "
                 "was ever shared unmasked.",
    },
    {
        "dir": "02-customer-email",
        "title": "Turkish customer email: TC Kimlik, IBAN, card, phone, address",
        "intro": "A refund request to forward to a vendor. The street address has no fixed pattern, so the "
                 "human review step adds it (and the signature name) with `--term`.",
        "steps": [
            ("scan", ["scan", "examples/02-customer-email/original.txt"], None),
            ("mask", ["mask", "examples/02-customer-email/original.txt", "--style", "partial",
                      "--term", "Ayşe Yıldırım=NAME",
                      "--term", "Bağdat Caddesi No: 214 D: 7=ADDRESS",
                      "--out", "examples/02-customer-email/masked.txt"],
             "examples/02-customer-email/masked.txt"),
        ],
        "outro": "`partial` keeps the card and IBAN last 4 and the email domain so the recipient can match "
                 "records; the national ID is always fully masked.",
    },
    {
        "dir": "03-config-file",
        "title": "Config file: real secrets masked, placeholders and settings kept",
        "intro": "`${SMTP_PASSWORD}`, `<put-your-token-here>`, `max_tokens` and `password_policy` are not "
                 "secrets and stay untouched.",
        "steps": [
            ("mask", ["mask", "examples/03-config-file/original.yaml",
                      "--out", "examples/03-config-file/masked.yaml"],
             "examples/03-config-file/masked.yaml"),
        ],
        "outro": "",
    },
    {
        "dir": "04-screenshot-text",
        "title": "Screenshot of a team chat (transcribed by Claude)",
        "intro": "SafeShare cannot edit pixels. Claude transcribes every visible line (window title, account "
                 "menu, browser tab), the scan finds the patterns, and the review adds the names.",
        "steps": [
            ("mask", ["mask", "examples/04-screenshot-text/original.txt",
                      "--term", "Deniz Arslan=NAME", "--term", "Can Öztürk=NAME",
                      "--out", "examples/04-screenshot-text/masked.txt"],
             "examples/04-screenshot-text/masked.txt"),
        ],
        "outro": "For the image itself Claude lists what to cover: the account menu (name and email), the "
                 "password and bearer token lines, the phone number, the VPN IP and the internal Grafana "
                 "tab. The admin password and the token must be rotated: they were posted in a chat.",
    },
    {
        "dir": "05-round-trip",
        "title": "Round trip: mask, send to another tool, restore the reply",
        "intro": "Mask with a map, share only the masked text, then restore the reply locally. "
                 "`reply.txt` stands for the answer the other tool sent back.",
        "steps": [
            ("mask", ["mask", "examples/05-round-trip/original.txt", "--map", "{tmp}/map.json",
                      "--out", "examples/05-round-trip/masked.txt"],
             "examples/05-round-trip/masked.txt"),
            ("unmask", ["unmask", "examples/05-round-trip/reply.txt", "--map", "{tmp}/map.json",
                        "--out", "examples/05-round-trip/reply.restored.txt"],
             "examples/05-round-trip/reply.restored.txt"),
        ],
        "outro": "The map file holds the original values. It stays on your machine; never share or commit it "
                 "(this example writes it to a temporary folder).",
    },
    {
        "dir": "06-leak-caught",
        "title": "Leak check catches a hand-masked copy",
        "intro": "Someone \"masked\" a config by hand: they cut the Redis password short and starred half "
                 "an email. The leak check compares the copy with the original.",
        "steps": [
            ("verify", ["verify", "examples/06-leak-caught/original.txt",
                        "examples/06-leak-caught/hand-masked.txt"], None),
            ("mask", ["mask", "examples/06-leak-caught/original.txt",
                      "--out", "examples/06-leak-caught/masked.txt"],
             "examples/06-leak-caught/masked.txt"),
        ],
        "outro": "A 10-character piece of the password survived the manual edit, which is enough to "
                 "count as a leak. The starred email passes because the full address is gone (whether "
                 "a partial email is acceptable is the user's call). The tool's own mask passes the "
                 "same check.",
    },
]

DISPLAY_TMP = "/tmp/safeshare"


def run(args, tmp):
    real = [a.replace("{tmp}", tmp) for a in args]
    proc = subprocess.run([sys.executable, SHIELD] + real, cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, universal_newlines=True, encoding="utf-8")
    out = proc.stdout.replace("\r\n", "\n").replace(tmp, DISPLAY_TMP)
    shown = " ".join(_quote(a.replace("{tmp}", DISPLAY_TMP)) for a in args)
    return proc.returncode, "python3 " + SHIELD + " " + shown, out


def _quote(arg):
    if any(ch in arg for ch in " :!$&") or not arg:
        return '"' + arg + '"'
    return arg


def render():
    """Run every example; return (readme_text, {path: content})."""
    files = {}
    tmp = tempfile.mkdtemp(prefix="safeshare-")
    try:
        parts = [
            "# Examples",
            "",
            "Generated by `tools/render_examples.py` from real runs; do not edit by hand.",
            "All names, numbers, keys and addresses here are fake.",
            "",
        ]
        for ex in EXAMPLES:
            parts += ["## {}: {}".format(ex["dir"], ex["title"]), "", ex["intro"], ""]
            original = sorted(f for f in os.listdir(os.path.join(ROOT, "examples", ex["dir"]))
                              if f.startswith("original"))[0]
            with open(os.path.join(ROOT, "examples", ex["dir"], original), encoding="utf-8") as fh:
                parts += ["Input (`{}`):".format(original), "", "```text", fh.read().rstrip("\n"), "```", ""]
            for _name, args, out_file in ex["steps"]:
                code, shown, out = run(args, tmp)
                parts += ["```console", "$ " + shown, out.rstrip("\n"), "```", ""]
                if code:
                    parts += ["Exit code: {}".format(code), ""]
                if out_file:
                    path = os.path.join(ROOT, out_file)
                    with open(path, encoding="utf-8") as fh:
                        content = fh.read().replace("\r\n", "\n")
                    files[out_file] = content
                    parts += ["`{}`:".format(os.path.basename(out_file)), "", "```text",
                              content.rstrip("\n"), "```", ""]
            if ex["outro"]:
                parts += [ex["outro"], ""]
        return "\n".join(parts).rstrip("\n") + "\n", files
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    check = "--check" in sys.argv
    readme_path = os.path.join(ROOT, "examples", "README.md")
    if check:
        with open(readme_path, encoding="utf-8") as fh:
            before = fh.read().replace("\r\n", "\n")
    readme, _files = render()
    if check:
        if before != readme:
            sys.stderr.write("examples/README.md is out of date: run tools/render_examples.py\n")
            return 1
        print("examples are current")
        return 0
    with open(readme_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(readme)
    print("wrote examples/README.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
