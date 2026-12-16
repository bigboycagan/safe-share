"""Shared helpers for SafeShare (standard library only, Python 3.8+)."""

import json
import math
import sys

VERSION = "1.0.0"

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}


def read_text(path):
    """Read a UTF-8 text file ("-" means stdin). Newlines are normalized to \\n."""
    if path == "-":
        data = sys.stdin.read()
    else:
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            data = fh.read()
    return data.replace("\r\n", "\n").replace("\r", "\n")


def write_text(path, text):
    if path == "-":
        sys.stdout.write(text)
        return
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def emit_json(obj):
    sys.stdout.write(json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def line_col(text, index):
    """1-based line and column of a character offset."""
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    return line, index - last_nl


def shannon_entropy(value):
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    total = float(len(value))
    return -sum((c / total) * math.log(c / total, 2) for c in counts.values())


def preview(value):
    """A safe, partial view of a sensitive value. Never returns the full value
    for anything longer than 3 characters."""
    value = value.replace("\n", " ")
    n = len(value)
    if n <= 3:
        return "•" * n + " ({} chars)".format(n)
    if n <= 8:
        return value[0] + "•" * (n - 1) + " ({} chars)".format(n)
    if n <= 16:
        return value[:2] + "…" + value[-2:] + " ({} chars)".format(n)
    return value[:4] + "…" + value[-2:] + " ({} chars)".format(n)


def severity_at_least(severity, minimum):
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[minimum]
