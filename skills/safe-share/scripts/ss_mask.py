"""SafeShare masking: replace findings with consistent placeholders.

Styles
------
label    (default) ``[EMAIL_1]``, ``[PASSWORD_2]``. The same value always gets
         the same placeholder, so the text stays readable ("[EMAIL_1] replied
         to [EMAIL_2]") and a response can be restored later with ``unmask``.
partial  Keep a small, low-risk hint: card/IBAN last 4, email first letter
         plus domain, name initials. Secrets are never partially kept.
redact   ``[REDACTED_EMAIL]``: type only, no numbering, no way to correlate.
"""

import re

PLACEHOLDER_RE = re.compile(r"\[([A-Z][A-Z0-9_]*)_(\d+)\]")
STYLES = ("label", "partial", "redact")

# Categories for which a partial hint is acceptable. Secrets never are.
PARTIAL_SAFE = {"CARD", "IBAN", "EMAIL", "PHONE", "NAME"}


def _normalize(finding):
    """Key used so that different spellings of one value share a placeholder."""
    label = finding["label"]
    value = finding["value"]
    if label == "PHONE":
        # +90 532 123 45 67 and 0532 123 45 67 are the same number.
        return label, re.sub(r"\D", "", value)[-10:]
    if label in ("CARD", "IBAN", "TCKN", "SSN"):
        return label, re.sub(r"[^0-9A-Za-z]", "", value).upper()
    if label == "EMAIL" or finding["detector"] == "custom_term":
        return label, value.lower()
    return label, value


def _partial(finding):
    label = finding["label"]
    value = finding["value"]
    compact = re.sub(r"[^0-9A-Za-z]", "", value)
    if label == "CARD":
        return "[CARD …{}]".format(compact[-4:])
    if label == "IBAN":
        return "[IBAN {}…{}]".format(compact[:2], compact[-4:])
    if label == "PHONE":
        return "[PHONE …{}]".format(compact[-2:])
    if label == "EMAIL":
        local, _, domain = value.rpartition("@")
        return "{}•••@{}".format(local[:1], domain)
    if label == "NAME":
        return "[NAME {}]".format(" ".join(w[0] + "." for w in value.split()))
    return None


def mask(text, findings, style="label"):
    """Return (masked_text, mapping) where mapping is placeholder -> original.

    Numbering continues after placeholders already present in the text, so
    masking an already-masked document never creates a collision.
    """
    if style not in STYLES:
        raise ValueError("unknown style: {}".format(style))
    counters = {}
    for m in PLACEHOLDER_RE.finditer(text):
        counters[m.group(1)] = max(counters.get(m.group(1), 0), int(m.group(2)))

    assigned = {}
    mapping = {}
    replacements = []
    for f in sorted(findings, key=lambda x: x["start"]):
        label = f["label"]
        if style == "redact":
            token = "[REDACTED_{}]".format(label)
        else:
            token = _partial(f) if (style == "partial" and label in PARTIAL_SAFE) else None
            if token is None:
                key = _normalize(f)
                if key not in assigned:
                    counters[label] = counters.get(label, 0) + 1
                    assigned[key] = "[{}_{}]".format(label, counters[label])
                    mapping[assigned[key]] = f["value"]
                token = assigned[key]
        replacements.append((f["start"], f["end"], token))

    pieces = []
    cursor = 0
    for start, end, token in replacements:
        if start < cursor:
            continue  # overlaps are resolved by the scanner; be defensive
        pieces.append(text[cursor:start])
        pieces.append(token)
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces), mapping


def unmask(text, mapping):
    """Restore placeholders from a mapping. Returns (text, restored, unknown)."""
    restored = []
    unknown = []

    def repl(m):
        token = m.group(0)
        if token in mapping:
            restored.append(token)
            return mapping[token]
        unknown.append(token)
        return token

    return PLACEHOLDER_RE.sub(repl, text), restored, unknown
