#!/usr/bin/env python3
"""SafeShare: check text for personal data and secrets before you share it.

Usage:
  python3 shield.py scan FILE [FILE ...]        find sensitive data (values never printed)
  python3 shield.py mask FILE --out SAFE.txt    write a masked copy, then leak-check it
  python3 shield.py verify ORIGINAL MASKED      leak check of a masked copy
  python3 shield.py unmask REPLY --map MAP      restore placeholders in a reply (local only)
  python3 shield.py detectors                   list every detector
  python3 shield.py version

Use "-" as FILE to read stdin, or --text "..." for a short string.
Standard library only; works offline. Exit codes: 0 ok, 1 risk gate hit
(scan --fail-on, verify LEAK, mask LEAK), 2 usage error.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ss_common import SEVERITIES, VERSION, emit_json, read_text, severity_at_least, write_text  # noqa: E402
from ss_detect import list_detectors, overall_risk, public_finding, scan, summarize  # noqa: E402
from ss_mask import STYLES, mask, unmask  # noqa: E402
from ss_verify import verify  # noqa: E402

class UsageError(Exception):
    pass


ADVICE = {
    "critical": "Do NOT share as-is. Mask it, and rotate any real secret that was already shared.",
    "high": "Do not share as-is. Mask the findings first.",
    "medium": "Personal data found. Mask it unless every recipient may see it.",
    "low": "Only low-risk items (internal IPs, hostnames, usernames). Mask if sharing publicly.",
    "none": "No sensitive data detected by the scanner. Still skim it yourself: names, addresses and context-dependent secrets can slip past any pattern scanner.",
}


def _csv(values):
    out = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _filters(args):
    return {
        "allow": args.allow or [],
        "allow_domains": _csv(args.allow_domain),
        "only": set(_csv(args.only)) or None,
        "skip": set(_csv(args.skip)) or None,
        "min_severity": args.min_severity,
        "terms": args.term or [],
    }


def _inputs(args):
    if getattr(args, "text", None) is not None:
        return [("<text>", args.text)]
    if not args.files:
        raise UsageError("give a FILE, '-' for stdin, or --text")
    return [(p, read_text(p)) for p in args.files]


def _format_findings(findings, limit):
    lines = []
    shown = findings[:limit] if limit else findings
    for f in shown:
        conf = "" if f["confidence"] == "high" else " ({})".format(f["confidence"])
        lines.append("  L{:<4} {:<8} {:<20} {}{}".format(
            f["line"], f["severity"], f["detector"], f["preview"], conf))
    if limit and len(findings) > limit:
        lines.append("  ... {} more (use --limit 0 to show all)".format(len(findings) - limit))
    return lines


def _counts_text(findings):
    counts = summarize(findings)
    parts = ["{} {}".format(counts[s], s) for s in reversed(SEVERITIES) if counts.get(s)]
    return ", ".join(parts) if parts else "0 findings"


def cmd_scan(args):
    flt = _filters(args)
    results = []
    gate_hit = False
    for name, text in _inputs(args):
        findings = scan(text, **flt)
        risk = overall_risk(findings)
        if args.fail_on and findings and severity_at_least(risk, args.fail_on):
            gate_hit = True
        results.append((name, findings, risk))
    if args.json:
        emit_json({
            "tool": "safe-share", "version": VERSION, "command": "scan",
            "files": [{
                "file": name, "risk": risk, "counts": summarize(findings),
                "findings": [public_finding(f) for f in findings],
            } for name, findings, risk in results],
        })
    else:
        for name, findings, risk in results:
            print("SafeShare scan: {}".format(name))
            print("Risk: {}  ({})".format(risk.upper(), _counts_text(findings)))
            lines = _format_findings(findings, args.limit)
            if lines:
                print("  Line  Severity Detector             Preview (never the full value)")
                print("\n".join(lines))
            print("Advice: {}".format(ADVICE[risk]))
            print()
    return 1 if gate_hit else 0


def _print_verify(result, limit=20):
    print("Leak check: {}  ({} sensitive items in the original)".format(
        result["verdict"], result["original_findings"]))
    for issue in result["issues"][:limit or None]:
        print("  [{}] L{} {} {}: {}".format(
            issue["level"].upper(), issue["line"], issue["detector"], issue["preview"], issue["message"]))
    if limit and len(result["issues"]) > limit:
        print("  ... {} more".format(len(result["issues"]) - limit))


def cmd_mask(args):
    flt = _filters(args)
    inputs = _inputs(args)
    if len(inputs) != 1:
        raise UsageError("mask takes exactly one input")
    name, text = inputs[0]
    findings = scan(text, **flt)
    masked, mapping = mask(text, findings, style=args.style)
    check = verify(text, masked, allow=flt["allow"], allow_domains=flt["allow_domains"],
                   skip=flt["skip"], terms=flt["terms"])
    if args.min_severity != "low" or flt["only"]:
        # Items below the threshold were intentionally kept: do not fail on them.
        check["issues"] = [i for i in check["issues"]
                           if severity_at_least(i["severity"], args.min_severity)
                           and (not flt["only"] or i["detector"] in flt["only"])]
        check["verdict"] = ("LEAK" if any(i["level"] == "leak" for i in check["issues"])
                            else "REVIEW" if check["issues"] else "CLEAN")

    if args.map:
        if args.style != "label":
            raise UsageError("--map needs --style label (placeholders must be unique)")
        import json
        fd = os.open(args.map, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"warning": "Contains the ORIGINAL sensitive values. Keep it local; never share it.",
                       "placeholders": mapping}, fh, indent=2, ensure_ascii=False)

    if args.out:
        write_text(args.out, masked)

    summary = {
        "tool": "safe-share", "version": VERSION, "command": "mask", "file": name,
        "style": args.style, "masked_items": len(findings),
        "counts": summarize(findings),
        "placeholders": sorted(mapping.keys()),
        "findings": [public_finding(f) for f in findings],
        "leak_check": check, "out": args.out, "map": args.map,
    }
    if args.json:
        if not args.out:
            summary["masked_text"] = masked
        emit_json(summary)
    else:
        report_stream = sys.stdout if args.out else sys.stderr
        if not args.out:
            sys.stdout.write(masked)
            if not masked.endswith("\n"):
                sys.stdout.write("\n")
        lines = [
            "SafeShare mask: {} -> {}".format(name, args.out or "stdout"),
            "Masked {} item(s) ({}), style: {}".format(len(findings), _counts_text(findings), args.style),
        ]
        if args.map:
            lines.append("Map written to {} (contains the originals: keep it local, never share it)".format(args.map))
        report_stream.write("\n".join(lines) + "\n")
        old = sys.stdout
        sys.stdout = report_stream
        try:
            _print_verify(check)
        finally:
            sys.stdout = old
    return 1 if check["verdict"] == "LEAK" else 0


def cmd_verify(args):
    original = read_text(args.original)
    masked = read_text(args.masked)
    result = verify(original, masked, allow=args.allow or [], allow_domains=_csv(args.allow_domain),
                    skip=set(_csv(args.skip)) or None, terms=args.term or [])
    if args.json:
        result.update({"tool": "safe-share", "version": VERSION, "command": "verify"})
        emit_json(result)
    else:
        _print_verify(result, args.limit)
    if result["verdict"] == "LEAK" or (args.strict and result["verdict"] == "REVIEW"):
        return 1
    return 0


def cmd_unmask(args):
    import json
    with open(args.map, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    mapping = data.get("placeholders", data)
    text = read_text(args.file)
    restored_text, restored, unknown = unmask(text, mapping)
    if args.out:
        write_text(args.out, restored_text)
    else:
        sys.stdout.write(restored_text)
    stream = sys.stdout if args.out else sys.stderr
    stream.write("Restored {} placeholder(s){}\n".format(
        len(restored), "; unknown: " + ", ".join(sorted(set(unknown))) if unknown else ""))
    return 0


def cmd_detectors(args):
    rows = list_detectors()
    if args.json:
        emit_json({"tool": "safe-share", "version": VERSION, "detectors": rows})
        return 0
    for r in rows:
        print("{:<20} {:<16} {:<9} {}".format(r["id"], r["category"], r["severity"], r["description"]))
    return 0


def _add_filters(p):
    p.add_argument("--allow", action="append", metavar="VALUE",
                   help="value the user approved for sharing (repeatable)")
    p.add_argument("--allow-domain", action="append", metavar="DOMAIN",
                   help="email domain that may be shared, e.g. support.acme.com (repeatable or comma list)")
    p.add_argument("--only", action="append", metavar="ID", help="only these detectors or categories")
    p.add_argument("--skip", action="append", metavar="ID", help="skip these detectors or categories")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="ignore findings below this severity (default: low)")
    p.add_argument("--term", action="append", metavar="VALUE[=LABEL]",
                   help="extra value to mask everywhere, e.g. \"Acme Corp=COMPANY\" (repeatable)")


def build_parser():
    parser = argparse.ArgumentParser(prog="shield.py", description="SafeShare: privacy check before you share.")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("scan", help="find personal data and secrets")
    p.add_argument("files", nargs="*")
    p.add_argument("--text")
    p.add_argument("--json", action="store_true")
    p.add_argument("--limit", type=int, default=50, help="max findings printed per file (0 = all)")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if any finding is at least this severe")
    _add_filters(p)
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("mask", help="write a masked copy and leak-check it")
    p.add_argument("files", nargs="*")
    p.add_argument("--text")
    p.add_argument("--out", help="write the masked text here (default: stdout)")
    p.add_argument("--style", choices=STYLES, default="label")
    p.add_argument("--map", help="write placeholder->original map (local use with unmask)")
    p.add_argument("--json", action="store_true")
    _add_filters(p)
    p.set_defaults(func=cmd_mask)

    p = sub.add_parser("verify", help="leak check: original vs masked copy")
    p.add_argument("original")
    p.add_argument("masked")
    p.add_argument("--allow", action="append", metavar="VALUE")
    p.add_argument("--allow-domain", action="append", metavar="DOMAIN")
    p.add_argument("--skip", action="append", metavar="ID")
    p.add_argument("--term", action="append", metavar="VALUE[=LABEL]")
    p.add_argument("--strict", action="store_true", help="exit 1 on REVIEW too")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("unmask", help="restore placeholders using a map file")
    p.add_argument("file")
    p.add_argument("--map", required=True)
    p.add_argument("--out")
    p.set_defaults(func=cmd_unmask)

    p = sub.add_parser("detectors", help="list detectors")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_detectors)

    p = sub.add_parser("version", help="print the version")
    p.set_defaults(func=lambda a: (print("safe-share " + VERSION), 0)[1])
    return parser


def _utf8_streams():
    """Previews use characters such as \u2026 and \u2022: make sure a legacy
    console encoding (Windows cp1252) cannot crash the report."""
    for stream in (sys.stdout, sys.stderr):
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc != "utf8" and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def main(argv=None):
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return args.func(args)
    except (FileNotFoundError, UsageError) as exc:
        sys.stderr.write("error: {}\n".format(exc))
        return 2


if __name__ == "__main__":
    sys.exit(main())
