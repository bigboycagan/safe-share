#!/usr/bin/env python3
"""Build dist/safe-share.zip for upload in the Claude app (Settings > Capabilities > Skills).

Deterministic: sorted entries, fixed timestamps, LF line endings, no caches.
"""

import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "safe-share")
OUT = os.path.join(ROOT, "dist", "safe-share.zip")
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def collect():
    items = []
    for root, dirs, files in os.walk(SKILL):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            if name.endswith(".pyc") or name == ".DS_Store":
                continue
            full = os.path.join(root, name)
            arc = "safe-share/" + os.path.relpath(full, SKILL).replace(os.sep, "/")
            items.append((arc, full))
    return sorted(items)


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    items = collect()
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for arc, full in items:
            data = open(full, "rb").read().replace(b"\r\n", b"\n")
            info = zipfile.ZipInfo(arc, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if arc.endswith("shield.py") else 0o644) << 16
            zf.writestr(info, data)
    print("wrote {} ({} files)".format(os.path.relpath(OUT, ROOT), len(items)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
