"""SafeShare leak check: prove (as far as a scanner can) that a masked copy is
safe to share.

Three independent checks:

1. **Residual scan**: run every detector on the masked text.
2. **Value echo**: every sensitive value found in the original must not
   appear in the masked copy, verbatim or with separators removed
   (``4111 1111 ...`` vs ``41111111...``).
3. **Fragment echo**: for secrets, no 10+ character piece of the original
   value may survive (a half-deleted API key is still a leak).

Verdicts: CLEAN (no issues), REVIEW (only low/medium, possible items),
LEAK (a high/critical item or any echoed secret). LEAK exits with code 1.
"""

import re

from ss_common import SEVERITY_RANK, preview
from ss_detect import scan

SECRET_CATEGORIES = {"secret", "possible_secret"}
FRAGMENT = 10


def _compact(s):
    return re.sub(r"[\s\-.()]", "", s)


def verify(original, masked, allow=None, allow_domains=None, skip=None, terms=None):
    allow = [a for a in (allow or []) if a]
    issues = []

    residual = scan(masked, allow=allow, allow_domains=allow_domains, skip=skip, terms=terms)
    for f in residual:
        level = "leak" if SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK["high"] else "review"
        if f["confidence"] == "possible" and level == "leak":
            level = "review"
        if f["detector"] == "custom_term":
            level = "leak"  # the user explicitly asked for this value to go
        issues.append({
            "level": level,
            "kind": "residual",
            "detector": f["detector"],
            "severity": f["severity"],
            "line": f["line"],
            "preview": f["preview"],
            "message": "Still detectable in the masked copy: {}".format(f["note"]),
        })

    found = scan(original, allow=allow, allow_domains=allow_domains, skip=skip, terms=terms)
    masked_compact = _compact(masked)
    seen = set()
    for f in found:
        value = f["value"]
        if value in seen or len(value) < 4 or f["detector"] == "custom_term":
            continue
        seen.add(value)
        echoed = value in masked
        if not echoed and f["label"] in ("CARD", "IBAN", "PHONE", "TCKN", "SSN"):
            echoed = len(_compact(value)) >= 8 and _compact(value) in masked_compact
        if echoed:
            serious = SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK["medium"]
            issues.append({
                "level": "leak" if serious else "review",
                "kind": "echo",
                "detector": f["detector"],
                "severity": f["severity"],
                "line": f["line"],
                "preview": f["preview"],
                "message": "Original value still present in the masked copy",
            })
            continue
        if f["category"] in SECRET_CATEGORIES and len(value) >= FRAGMENT + 4:
            for i in range(0, len(value) - FRAGMENT + 1):
                if value[i:i + FRAGMENT] in masked:
                    issues.append({
                        "level": "leak" if f["category"] == "secret" else "review",
                        "kind": "fragment",
                        "detector": f["detector"],
                        "severity": f["severity"],
                        "line": f["line"],
                        "preview": f["preview"],
                        "message": "A {}-character fragment of this secret survived".format(FRAGMENT),
                    })
                    break

    # De-duplicate (a residual and an echo for the same item read as noise).
    unique = []
    keys = set()
    for issue in issues:
        key = (issue["detector"], issue["preview"], issue["kind"] == "fragment")
        if key in keys:
            continue
        keys.add(key)
        unique.append(issue)

    if any(i["level"] == "leak" for i in unique):
        verdict = "LEAK"
    elif unique:
        verdict = "REVIEW"
    else:
        verdict = "CLEAN"
    return {
        "verdict": verdict,
        "original_findings": len(found),
        "issues": unique,
    }
