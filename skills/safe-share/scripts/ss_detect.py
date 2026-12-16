"""SafeShare detectors: find personal data and secrets in text.

Every detector is a regular expression plus an optional validator (checksum,
context or shape check). Findings carry the exact character span of the
*sensitive part only*, so masking keeps surrounding structure readable:
``password=hunter22`` becomes ``password=[PASSWORD_1]``.

Standard library only.
"""

import ipaddress
import re

from ss_common import SEVERITY_RANK, line_col, preview, severity_at_least, shannon_entropy

# ---------------------------------------------------------------------------
# Validators
# ---------------------------------------------------------------------------


def luhn_ok(digits):
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Official IBAN lengths (subset covering SEPA, Turkey, Middle East and more).
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "CH": 21, "CR": 22, "CY": 28, "CZ": 24,
    "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
    "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27,
    "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23, "IS": 26,
    "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21, "LT": 20,
    "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27,
    "MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29,
    "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19,
    "SK": 24, "SM": 27, "TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20,
}


def iban_ok(compact):
    if len(compact) < 15 or len(compact) > 34:
        return False
    expected = IBAN_LENGTHS.get(compact[:2])
    if expected is not None and len(compact) != expected:
        return False
    rearranged = compact[4:] + compact[:4]
    number = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(number) % 97 == 1


def tckn_ok(digits):
    """Turkish national ID (TC Kimlik No) checksum."""
    if len(digits) != 11 or digits[0] == "0" or not digits.isdigit():
        return False
    d = [int(c) for c in digits]
    d10 = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    d11 = sum(d[:10]) % 10
    return d[9] == d10 and d[10] == d11


def ssn_ok(value):
    area, group, serial = value.split("-")
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


# Values that are obviously placeholders, references or types, not secrets.
PLACEHOLDER_VALUES = {
    "", "null", "none", "nil", "undefined", "true", "false", "yes", "no",
    "string", "str", "int", "bool", "boolean", "number", "bytes", "any",
    "required", "optional", "secret", "password", "token",
    "redacted", "hidden", "masked", "removed", "example", "placeholder",
    "your_password", "your-password", "yourpassword", "your_token",
    "your-token", "your_api_key", "your-api-key", "xxx", "xxxx", "dummy",
    "passwd", "pass", "pwd", "pw", "user", "username", "secret_value",
}
PLACEHOLDER_RE = re.compile(
    r"""^(?:
        <[^>]*>                      # <your-key>
      | \$\{[^}]*\}                  # ${DB_PASSWORD}
      | \$[A-Za-z_][A-Za-z0-9_]*     # $DB_PASSWORD
      | \{\{.*\}\}                   # {{ secret }}
      | %\([^)]*\)s                  # %(pwd)s
      | %[sd]                        # %s
      | (?=.*(?:%[sdr]|\{\w*\}))(?:%[sdr]|\{\w*\}|[:/@\ ._\-])+   # '%s:%s', '{0}:{1}' 
      | (?:process\.env|os\.environ|os\.getenv|env)\b.*  # code references
      | [*xX\u2022#.]{3,}           # ***** or xxxx
      | \[[A-Z][A-Z0-9_]*\]          # [REDACTED]
      | \[[A-Z][A-Z0-9_]*_\d+\]      # [PASSWORD_1] (already masked)
      | \.\.\.
    )$""",
    re.VERBOSE,
)


PROSE_WORDS = {
    "option", "options", "flag", "flags", "argument", "arguments", "parameter", "parameters",
    "and", "or", "is", "are", "to", "for", "with", "field", "value", "prompt", "the", "a", "an",
}


def is_placeholder(value):
    v = value.strip().strip("\"'`")
    if v.lower() in PLACEHOLDER_VALUES or v.rstrip(".,;:").lower() in PLACEHOLDER_VALUES:
        return True
    return bool(PLACEHOLDER_RE.match(v))


# ---------------------------------------------------------------------------
# Regular expressions
# ---------------------------------------------------------------------------

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----"
    r"(?:[\s\S]*?-----END \1-----|(?:\n[A-Za-z0-9+/=:\- ]*)+)"
)

# Provider-specific tokens: (detector id, label, regex, severity)
PROVIDER_TOKENS = [
    ("anthropic_api_key", "ANTHROPIC_KEY", r"sk-ant-[A-Za-z0-9_\-]{20,}", "critical"),
    ("openai_api_key", "OPENAI_KEY",
     r"sk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_\-]{20,}", "critical"),
    ("aws_access_key_id", "AWS_KEY", r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}", "critical"),
    ("github_token", "GITHUB_TOKEN",
     r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})", "critical"),
    ("gitlab_token", "GITLAB_TOKEN", r"glpat-[A-Za-z0-9_\-]{20,}", "critical"),
    ("slack_token", "SLACK_TOKEN", r"xox[abposr]-[A-Za-z0-9\-]{10,}", "critical"),
    ("slack_webhook", "SLACK_WEBHOOK",
     r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]{20,}", "critical"),
    ("discord_webhook", "DISCORD_WEBHOOK",
     r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{20,}",
     "critical"),
    ("stripe_key", "STRIPE_KEY", r"(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})", "critical"),
    ("google_api_key", "GOOGLE_KEY", r"AIza[0-9A-Za-z_\-]{35}", "critical"),
    ("npm_token", "NPM_TOKEN", r"npm_[A-Za-z0-9]{36}", "critical"),
    ("pypi_token", "PYPI_TOKEN", r"pypi-[A-Za-z0-9_\-]{50,}", "critical"),
    ("sendgrid_key", "SENDGRID_KEY", r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}", "critical"),
    ("huggingface_token", "HF_TOKEN", r"hf_[A-Za-z0-9]{30,}", "critical"),
    ("telegram_bot_token", "TELEGRAM_TOKEN", r"\d{8,10}:AA[A-Za-z0-9_\-]{30,}", "critical"),
    ("twilio_key", "TWILIO_KEY", r"SK[0-9a-f]{32}", "high"),
    ("jwt", "JWT",
     r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", "high"),
]
PROVIDER_RES = [
    (pid, label, re.compile(r"(?<![A-Za-z0-9_\-])(" + rx + r")(?![A-Za-z0-9_\-])"), sev)
    for pid, label, rx, sev in PROVIDER_TOKENS
]

URL_CREDENTIALS_RE = re.compile(
    r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s@/]+)@[^\s/]"
)

AUTH_HEADER_RE = re.compile(
    r"(?i)\b(?:authorization|proxy-authorization)\s*[:=]\s*[\"']?"
    r"(?:bearer|basic|token|digest|apikey)\s+([A-Za-z0-9._~+/=\-]{8,})"
)
BEARER_RE = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{16,}=*)")

# Keys whose value is a secret. Case-insensitive keyword with optional
# snake/kebab/dot/camelCase prefix and suffix: DB_PASSWORD, apiKey, githubToken.
SECRET_KEYWORDS = (
    r"(?i:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|apikey|"
    r"access[_\-]?key|private[_\-]?key|client[_\-]?secret|credentials?|"
    r"auth[_\-]?key|session[_\-]?(?:id|key|token)|cookie|signature|"
    r"\u015fifre(?:si|niz|n|m)?|sifre(?:si|niz|n|m)?|parola(?:s\u0131|n\u0131z|n|m)?)"
)
SECRET_KEY_NAME = (
    r"(?:[A-Za-z0-9]+[_.\-]|[a-z][a-z0-9]*(?=[A-Z]))*" + SECRET_KEYWORDS +
    r"(?:[_.\-][A-Za-z0-9_.\-]*|[A-Z][A-Za-z0-9]*)?"
)
SECRET_VALUE = r"(?:\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|`([^`\n]{1,300})`|([^\s\"'`,;<>()\[\]{}]{2,300}))"
SECRET_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([\"']?)(" + SECRET_KEY_NAME + r")\1[ \t]*(?::=|=>|=|:)[ \t]*" + SECRET_VALUE
)
COOKIE_HEADER_RE = re.compile(r"(?im)^[ \t<>]*(set-cookie|cookie)[ \t]*:[ \t]*([^\n]+)$")
COOKIE_PAIR_RE = re.compile(r"(?:^|;)[ \t]*([A-Za-z0-9_.\-]+)=([^;\s]+)")
COOKIE_ATTRIBUTES = {"path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "priority"}
URL_QUERY_SECRET_RE = re.compile(
    r"[?&](?i:sig|signature|x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|"
    r"access_token|refresh_token|id_token|token|api_key|apikey|key|secret|password|pwd|auth|code|session)"
    r"=([^&#\s\"'<>]{6,})"
)
SECRET_FLAG_RE = re.compile(
    r"(?<![\w\-])--?(" + SECRET_KEY_NAME + r")(?:=|[ \t]+)" + SECRET_VALUE
)
SECRET_KEYWORDS_RE = re.compile(SECRET_KEYWORDS)
STRONG_KEY_RE = re.compile(
    r"(?i)pass(?:word|wd|phrase)?$|pass(?:word|wd)[_.\-]|^pwd|pwd$|\u015fifre|sifre|parola|api[_\-]?key|"
    r"access[_\-]?key|private[_\-]?key|client[_\-]?secret|secret[_\-]?key"
)
NON_SECRET_COMPONENTS = {
    "type", "types", "name", "names", "id", "ids", "url", "uri", "urls", "endpoint", "path", "file",
    "count", "counts", "limit", "limits", "length", "len", "page", "number", "num", "index", "idx",
    "kind", "class", "policy", "prefix", "header", "field", "label", "hint", "format", "mode",
    "style", "version", "ttl", "expiry", "expires", "expire", "timeout", "enabled", "required",
    "algorithm", "alg", "method", "scheme", "query", "location", "dir", "size", "max", "min",
    "taken", "used", "usage", "regex", "pattern", "rules", "rule", "help", "description", "env",
    "var", "variable", "placeholder", "input", "prompt", "reset", "confirm", "confirmation",
}
# Keys that look secret-ish but are not: token counts, password policies...
NON_SECRET_KEY_RE = re.compile(
    r"(?i)(?:max|min)[_\-]?tokens?|tokens?[_\-]?(?:count|limit|usage|type|url|endpoint|uri|file|path|name|expir\w*|ttl)|"
    r"password[_\-]?(?:policy|length|min|max|hint|reset|field|label|strength|rules?)|"
    r"(?:secret|key)[_\-]?(?:name|id|ref|path|file|arn|version)|input[_\-]?tokens|output[_\-]?tokens|"
    r"cookie[_\-]?(?:name|domain|path|policy|consent)|^passed$|^passes$|^passing$"
)

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24})(?![A-Za-z0-9\-])"
)
SAFE_EMAIL_DOMAIN_RE = re.compile(
    r"(?i)(?:^|\.)(?:example\.(?:com|org|net)|example|test|invalid|localhost)$"
)

CARD_RE = re.compile(r"(?<![\w\-.])((?:\d[ \-]?){12,18}\d)(?![\d\-]|\.\d)")
IBAN_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,32})")
TCKN_RE = re.compile(r"(?<![\w.,\-])([1-9]\d{10})(?![\w\-]|[.,]\d)")
SSN_RE = re.compile(r"(?<![\d\-])(\d{3}-\d{2}-\d{4})(?![\d\-])")

PHONE_RE = re.compile(
    r"(?<![\w+/.:\-])(\+?\(?\d[\d \-.()]{7,20}\d)(?![\w/]|[.:\-]\d)"
)
PHONE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:phone|tel|telefon|mobile|mobil|cell|cep|gsm|fax|faks|whatsapp|call me|beni ara|"
    r"contact|ileti\u015fim|numaras\u0131|numaram|phone number|tel no|telefon no)\W{0,12}$"
)
DATE_LIKE_RE = re.compile(
    r"^(?:\d{4}[\-./]\d{1,2}[\-./]\d{1,2}|\d{1,2}[\-./]\d{1,2}[\-./]\d{2,4})(?:\D|$)"
)

IPV4_RE = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w]|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{1,4}:){1,7}:?(?:[0-9A-Fa-f]{1,4})?(?::[0-9A-Fa-f]{1,4}){0,6})(?![\w:])")
MAC_RE = re.compile(r"(?<![\w:\-])((?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2})(?![\w:\-])")
NUMBERING_CONTEXT_RE = re.compile(
    r"(?i)(?:objectidentifier\(|\boid\b|section|\bsec\.|\u00a7|chapter|figure|table|step|madde|b\u00f6l\u00fcm)[\s\"':=(]*$"
)
VERSION_CONTEXT_RE = re.compile(r"(?i)(?:\bv|\bver\.?|\brelease|\bbuild|s\u00fcr\u00fcm|version\w*)[_\"'\s:=]*$")

HOME_PATH_RE = re.compile(
    r"(?:(?<![\w])/home/|(?<![\w])/Users/|(?i:\b[A-Z]:\\{1,2}Users\\{1,2})|(?i:\b[A-Z]:/Users/))"
    r"([A-Za-z0-9._\-\u00c0-\u024f]+)"
)
GENERIC_USERNAMES = {
    "user", "username", "runner", "ubuntu", "shared", "public", "default",
    "admin", "me", "you", "your-name", "yourname", "<user>", "name", "guest",
    "all users", "default user", "vagrant", "docker", "node", "app", "jovyan",
    "foo", "bar", "baz", "example", "test", "someone", "john", "jane", "jdoe", "johndoe",
}

INTERNAL_HOST_RE = re.compile(
    r"(?<![\w.\-])((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:internal|intranet|intra|corp|lan|local|localdomain|home\.arpa))(?![\w\-]|\.\w)"
)

NAME_WORD = r"[A-Z\u00c7\u011e\u0130\u00d6\u015e\u00dc][a-z\u00e7\u011f\u0131\u00f6\u015f\u00fc\u00e0-\u00ff'\-]+"
NAME_LABEL_RE = re.compile(
    r"(?m)(?:^|(?<=[\s,;(]))(?:(?i:full[ _]name|first[ _]name|last[ _]name|surname|customer(?:[ _]name)?|"
    r"patient(?:[ _]name)?|employee(?:[ _]name)?|contact[ _]name|account[ _]holder|cardholder|"
    r"recipient|ad[ _]soyad|ad\u0131[ _]soyad\u0131|isim|m\u00fc\u015fteri(?:[ _]ad\u0131)?|"
    r"hasta(?:[ _]ad\u0131)?|al\u0131c\u0131)[ \t]*[:=][ \t]*|(?i:my name is|benim ad\u0131m|ad\u0131m)[ \t]+)"
    r"(" + NAME_WORD + r"(?:[ \t]+" + NAME_WORD + r"){0,3})"
)
NAME_CAPITAL_LABEL_RE = re.compile(
    r"(?m)^[ \t]*(?:Name|Dear|Sayın|Sevgili|Hi|Hello|Merhaba)[ \t]*[:,]?[ \t]+"
    r"(" + NAME_WORD + r"(?:[ \t]+" + NAME_WORD + r"){1,3})"
)
NAME_HEADER_RE = re.compile(
    r"(?m)^[ \t]*(?:From|To|Cc|Bcc|Reply-To|Kimden|Kime|Gönderen|Alıcı)[ \t]*:[ \t]*"
    r"(" + NAME_WORD + r"(?:[ \t]+" + NAME_WORD + r"){1,3})(?=[ \t]*(?:<|\(|,|$))"
)
NAME_STOPWORDS = {
    "Team", "Support", "All", "Everyone", "There", "Sir", "Madam", "Customer",
    "User", "Admin", "World", "Claude", "Friends", "Hocam", "Ekip",
    "None", "True", "False", "Null", "Optional", "String", "Any", "Unknown", "Required",
}

DOB_RE = re.compile(
    r"(?i)\b(?:dob|d\.o\.b\.?|date of birth|birth ?date|birthday|born(?: on)?|"
    r"do\u011fum tarihi|d\.? ?tarihi)\s*[:=\-]?\s*"
    r"(\d{1,4}[./\-]\d{1,2}[./\-]\d{1,4}|\d{1,2}\s+[A-Za-z\u00c0-\u024f]+\s+\d{4})"
)

HIGH_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9+/_\-=.])([A-Za-z0-9+/_\-]{24,}={0,2})(?![A-Za-z0-9+/_\-=])")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# Placeholders that SafeShare (or a human) already used: never re-detect them.
EXISTING_MASK_RE = re.compile(r"\[[A-Z][A-Z0-9_]*_\d+\]|\[REDACTED(?:_[A-Z0-9_]+)?\]|\u2588{3,}")

# ---------------------------------------------------------------------------
# Detector catalogue (used by `list` and the docs)
# ---------------------------------------------------------------------------

PROVIDER_NAMES = {
    "anthropic_api_key": "Anthropic API key (sk-ant-...)",
    "openai_api_key": "OpenAI API key (sk-..., sk-proj-...)",
    "aws_access_key_id": "AWS access key ID (AKIA..., ASIA...)",
    "github_token": "GitHub token (ghp_, gho_, ghs_, github_pat_...)",
    "gitlab_token": "GitLab personal access token (glpat-...)",
    "slack_token": "Slack token (xoxb-, xoxp-...)",
    "slack_webhook": "Slack incoming webhook URL",
    "discord_webhook": "Discord webhook URL",
    "stripe_key": "Stripe secret, restricted or webhook key (sk_live_, rk_test_, whsec_...)",
    "google_api_key": "Google API key (AIza...)",
    "npm_token": "npm access token (npm_...)",
    "pypi_token": "PyPI API token (pypi-...)",
    "sendgrid_key": "SendGrid API key (SG....)",
    "huggingface_token": "Hugging Face token (hf_...)",
    "telegram_bot_token": "Telegram bot token (digits:AA...)",
    "twilio_key": "Twilio API key SID (SK + 32 hex)",
    "jwt": "JSON Web Token (eyJ...eyJ...signature)",
}

CATALOGUE = [
    # id, category, severity, label, description
    ("private_key", "secret", "critical", "PRIVATE_KEY", "PEM/OpenSSH/PGP private key block"),
] + [(pid, "secret", sev, label, PROVIDER_NAMES[pid]) for pid, label, _rx, sev in PROVIDER_TOKENS] + [
    ("url_credentials", "secret", "critical", "PASSWORD", "Password inside a URL (scheme://user:PASS@host)"),
    ("auth_header", "secret", "critical", "TOKEN", "Authorization header credential"),
    ("bearer_token", "secret", "high", "TOKEN", "Bearer token in text"),
    ("secret_assignment", "secret", "high", "SECRET",
     "Value assigned to a secret-looking key (password=, api_key:, DB_PASS=, \u015fifre:)"),
    ("credit_card", "financial", "critical", "CARD", "Payment card number (Luhn + issuer prefix checked)"),
    ("iban", "financial", "high", "IBAN", "IBAN (country length + mod-97 checksum checked)"),
    ("tr_national_id", "government_id", "high", "TCKN", "Turkish national ID / TC Kimlik No (checksum checked)"),
    ("us_ssn", "government_id", "high", "SSN", "US Social Security number (NNN-NN-NNNN, invalid ranges excluded)"),
    ("email", "contact", "medium", "EMAIL", "Email address (example.com/.test domains ignored)"),
    ("phone", "contact", "medium", "PHONE", "Phone number (international, TR and US formats; dates excluded)"),
    ("person_name", "identity", "medium", "NAME", "Person name after a label (Name:, Ad Soyad:, Dear ...); possible"),
    ("date_of_birth", "identity", "medium", "DOB", "Date of birth after a label"),
    ("ip_address", "network", "medium", "IP", "Public IPv4/IPv6 address (private ranges: low)"),
    ("mac_address", "network", "low", "MAC", "MAC address"),
    ("internal_host", "network", "low", "HOST", "Internal hostname (.internal, .corp, .lan, .local ...)"),
    ("home_username", "identity", "low", "USER", "Username inside a home directory path"),
    ("high_entropy", "possible_secret", "medium", "SECRET", "Random-looking string that may be a secret; possible"),
    ("custom_term", "custom", "medium", "TERM",
     "A value the user (or Claude's review) asked to mask with --term, e.g. a name, address or codename"),
]
CATALOGUE_BY_ID = {row[0]: row for row in CATALOGUE}


def list_detectors():
    return [
        {"id": r[0], "category": r[1], "severity": r[2], "label": r[3], "description": r[4]}
        for r in CATALOGUE
    ]


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

# Lower number = more specific = wins overlaps.
PRIORITY = {
    "private_key": 0, "url_credentials": 5, "auth_header": 6, "credit_card": 8,
    "iban": 9, "us_ssn": 10, "tr_national_id": 11, "bearer_token": 12,
    "secret_assignment": 14, "email": 15, "date_of_birth": 16, "phone": 17,
    "mac_address": 18, "ip_address": 19, "home_username": 20, "person_name": 21,
    "internal_host": 22, "high_entropy": 30, "custom_term": 1,
}
for _pid, _label, _rx, _sev in PROVIDER_TOKENS:
    PRIORITY[_pid] = 2


def _add(out, detector, start, end, value, severity=None, confidence="high", label=None, note=None):
    row = CATALOGUE_BY_ID[detector]
    out.append({
        "detector": detector,
        "category": row[1],
        "severity": severity or row[2],
        "label": label or row[3],
        "confidence": confidence,
        "start": start,
        "end": end,
        "value": value,
        "note": note or row[4],
    })


def _value_group(m, first_value_group):
    for i in range(first_value_group, first_value_group + 4):
        if m.group(i) is not None:
            return i
    return None


def _detect_private_keys(text, out):
    for m in PRIVATE_KEY_RE.finditer(text):
        _add(out, "private_key", m.start(), m.end(), m.group(0))


def _detect_provider_tokens(text, out):
    for pid, label, rx, sev in PROVIDER_RES:
        for m in rx.finditer(text):
            value = m.group(1)
            if pid == "openai_api_key" and (
                    all(re.fullmatch(r"[a-z]+", p) for p in value[3:].split("-") if p)
                    or not re.search(r"[A-Z0-9]", value[3:])):
                continue  # sk-some-long-kebab-identifier, not a key
            if pid == "twilio_key" and not re.search(r"[a-f]", value):
                continue
            _add(out, pid, m.start(1), m.end(1), value, severity=sev, label=label)


def _detect_url_credentials(text, out):
    for m in URL_CREDENTIALS_RE.finditer(text):
        value = m.group(1)
        if is_placeholder(value):
            continue
        _add(out, "url_credentials", m.start(1), m.end(1), value)


def _detect_auth(text, out):
    for m in AUTH_HEADER_RE.finditer(text):
        if not is_placeholder(m.group(1)):
            _add(out, "auth_header", m.start(1), m.end(1), m.group(1))
    for m in BEARER_RE.finditer(text):
        if not is_placeholder(m.group(1)):
            _add(out, "bearer_token", m.start(1), m.end(1), m.group(1))


def _secret_label(key):
    k = key.lower()
    if "pass" in k or "pwd" in k or "\u015fifre" in k or "sifre" in k or "parola" in k:
        return "PASSWORD"
    if "token" in k or "cookie" in k or "session" in k:
        return "TOKEN"
    if "key" in k:
        return "API_KEY"
    return "SECRET"


def _key_components(key):
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key)
    return [c.lower() for c in re.split(r"[\s_.\-]+", spaced) if c]


def _non_secret_suffix(key):
    """True for keys like SIGNATURE_TYPE, token_number, request_token_page."""
    comps = _key_components(key)
    for i, comp in enumerate(comps):
        if SECRET_KEYWORDS_RE.fullmatch(comp) or comp in ("api", "key"):
            rest = comps[i + 1:]
            if any(r in NON_SECRET_COMPONENTS for r in rest):
                return True
    return False


def _detect_secret_assignments(text, out):
    for rx, key_group, first_value in ((SECRET_ASSIGN_RE, 2, 3), (SECRET_FLAG_RE, 1, 2)):
        for m in rx.finditer(text):
            key = m.group(key_group)
            if NON_SECRET_KEY_RE.search(key) or _non_secret_suffix(key):
                continue
            if key.lower() in ("cookie", "set-cookie"):
                continue  # handled pair by pair in _detect_cookies
            g = _value_group(m, first_value)
            if g is None:
                continue
            value = m.group(g)
            vstart, vend = m.start(g), m.end(g)
            if g == first_value + 3 and text[max(0, m.start(key_group) - 1):m.start(key_group)] in ("?", "&"):
                # URL query parameter: the value ends at the next & or #.
                cut = re.search(r"[&#]", value)
                if cut:
                    value = value[:cut.start()]
                    vend = vstart + len(value)
            if is_placeholder(value) or value.lower() in PROSE_WORDS:
                continue
            if key.lower() == "pass" and re.match(r"pass[ \t]+", text[m.start(key_group):m.end(key_group) + 2], re.I):
                continue  # "Pass :meth:`peek` ..." (English verb, not a key)
            if re.fullmatch(r"[A-Za-z_]+", value) and SECRET_KEYWORDS_RE.search(value):
                continue  # CHALLENGE_PASSWORD: "challengePassword"
            if g == first_value + 3 and re.fullmatch(r"[a-z]+(?:_[a-z0-9]+)+", value):
                continue  # index_url_user_password = index_info (a variable)
            if (g == first_value + 3 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value)
                    and re.match(r"[ \t]*=(?!=)", text[m.end(key_group):m.end(key_group) + 4])
                    and re.search(r",[ \t]*$", text[max(0, m.start(key_group) - 3):m.start(key_group)])):
                continue  # username, password = split (tuple unpacking)
            if len(value.strip()) < 3 or not re.search(r"[A-Za-z0-9]", value):
                continue
            # Prose guard: "TokenGoblin: save tokens", "session: we need".
            # Weak keywords followed by a plain lowercase word are usually
            # prose; password-type keys are always treated as secrets.
            strong = STRONG_KEY_RE.search(key) is not None
            const_key = re.fullmatch(r"[A-Z0-9_.\-]+", key) is not None
            if not strong and not const_key and re.fullmatch(r"[a-z]+", value):
                continue
            unquoted = g == first_value + 3
            after = text[m.end(g):m.end(g) + 40].split("\n", 1)[0]
            if re.search(r"\s", value):
                kw = SECRET_KEYWORDS_RE.search(key)
                kw_pattern = re.sub(r"[_\-]", "[ _\\-]?", kw.group(0)) if kw else re.escape(key)
                if re.search(r"(?i)\b(?:" + kw_pattern + r")\b", value) or re.search(r"[()]|\.\.\.|\u2026", value):
                    continue  # 'pass': 'The "pass" statement', "api_key": "Google API key (AIza...)"
            if re.search(r"\{\w*\}", value):
                continue  # "[REDACTED_{}]".format(...), templates
            if not strong and (re.search(r"\s", value) or SECRET_KEYWORDS_RE.search(value)):
                continue  # 'token': 'token#module-token', signature: "(*, a='spam')"
            if not strong and (re.fullmatch(r"[A-Z0-9_\-]{1,15}", value)
                               or (value.isalpha() and len(value) < 12)):
                continue  # SIGNATURE_RSA = "RSA-SHA1", default_token='Bearer'
            if not strong and unquoted and not re.fullmatch(r"[A-Za-z0-9._~+/=\-]{8,}", value):
                continue  # "token = 1*tchar": grammar, not a token
            if unquoted and value.isalpha() and re.match(r"[ \t]+[a-z]{2,}", after):
                continue  # "password: The password for the account" (prose)
            if unquoted and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", value):
                is_attr = "." in value
                code_next = after[:1] in (",", "(", ")", "[")
                echoes_key = SECRET_KEYWORDS_RE.search(value) is not None and not re.search(r"\d", value)
                if is_attr or code_next or echoes_key:
                    continue  # password = self.password / get_password() / user, password
            if value.lower().startswith(("http://", "https://")) and "@" not in value:
                continue  # token_url=https://... is a location, not a secret
            _add(out, "secret_assignment", vstart, vend, value,
                 label=_secret_label(key), note="Value of secret-looking key '{}'".format(key))


def _detect_cookies(text, out):
    for m in COOKIE_HEADER_RE.finditer(text):
        header, body = m.group(1).lower(), m.group(2)
        base = m.start(2)
        bare = re.match(r"[ \t]*([A-Za-z0-9._~+/\-]{16,}={0,2})[ \t]*$", body)
        if bare and "=" not in bare.group(1).rstrip("="):
            _add(out, "secret_assignment", base + bare.start(1), base + bare.end(1), bare.group(1),
                 label="COOKIE", note="Cookie value")
            continue
        for i, pair in enumerate(COOKIE_PAIR_RE.finditer(body)):
            if header == "set-cookie" and i > 0:
                break  # only the first pair is the cookie; the rest are attributes
            name, value = pair.group(1), pair.group(2)
            if name.lower() in COOKIE_ATTRIBUTES or len(value) < 8 or is_placeholder(value):
                continue
            _add(out, "secret_assignment", base + pair.start(2), base + pair.end(2), value,
                 label="COOKIE", note="Cookie value '{}'".format(name))


def _detect_url_query_secrets(text, out):
    for m in URL_QUERY_SECRET_RE.finditer(text):
        value = m.group(1)
        if is_placeholder(value) or re.fullmatch(r"\d{1,6}", value):
            continue
        _add(out, "secret_assignment", m.start(1), m.end(1), value, label="TOKEN",
             note="Secret-looking URL query parameter")


def _detect_cards(text, out):
    for m in CARD_RE.finditer(text):
        raw = m.group(1)
        digits = re.sub(r"\D", "", raw)
        if not 13 <= len(digits) <= 19:
            continue
        if len(set(digits)) < 2 or not luhn_ok(digits):
            continue
        if not re.match(r"^(?:4|5[1-5]|2[2-7]|3[47]|3[0689]|6[0245]|35|62|8[1-9]|9792)", digits):
            continue
        # A mix of separator styles is probably not a card ("12 34-56 ...").
        seps = set(re.findall(r"[ \-]", raw))
        if len(seps) > 1:
            continue
        _add(out, "credit_card", m.start(1), m.end(1), raw)


def _detect_ibans(text, out):
    for m in IBAN_RE.finditer(text):
        raw = m.group(1)
        country = raw[:2]
        expected = IBAN_LENGTHS.get(country)
        lengths = [expected] if expected else list(range(min(34, len(raw.replace(" ", ""))), 14, -1))
        for length in lengths:
            # Walk the raw text until `length` alphanumerics are consumed.
            count = 0
            end = None
            for i, ch in enumerate(raw):
                if ch != " ":
                    count += 1
                    if count == length:
                        end = i + 1
                        break
            if end is None:
                continue
            candidate = raw[:end]
            compact = candidate.replace(" ", "")
            if iban_ok(compact):
                _add(out, "iban", m.start(1), m.start(1) + end, candidate)
                break


def _detect_national_ids(text, out):
    for m in TCKN_RE.finditer(text):
        if tckn_ok(m.group(1)):
            _add(out, "tr_national_id", m.start(1), m.end(1), m.group(1))
    for m in SSN_RE.finditer(text):
        if ssn_ok(m.group(1)):
            _add(out, "us_ssn", m.start(1), m.end(1), m.group(1))


def _detect_emails(text, out, allow_domains):
    for m in EMAIL_RE.finditer(text):
        value = m.group(1).rstrip(".")
        local, _, domain = value.rpartition("@")
        domain_l = domain.lower()
        if SAFE_EMAIL_DOMAIN_RE.search(domain_l):
            continue
        if any(domain_l == d or domain_l.endswith("." + d) for d in allow_domains):
            continue
        if local.lower() == "git":  # git@github.com:org/repo.git (SSH remote)
            continue
        if re.search(r"\.(?:png|jpe?g|gif|svg|webp)$", domain_l):  # icon@2x.png
            continue
        _add(out, "email", m.start(1), m.start(1) + len(value), value)


def _detect_phones(text, out):
    for m in PHONE_RE.finditer(text):
        raw = m.group(1).rstrip(" -.(")
        # Trim an unbalanced trailing ')' or leading '('.
        if raw.count("(") < raw.count(")"):
            raw = raw.rstrip(")")
        start = m.start(1)
        if raw.startswith("(") and raw.count("(") > raw.count(")"):
            raw = raw[1:]
            start += 1
        digits = re.sub(r"\D", "", raw)
        if not 10 <= len(digits) <= 15:
            continue
        if DATE_LIKE_RE.match(raw) or re.search(r"\d{1,2}:\d{2}", raw):
            continue
        if re.search(r"\d{4}-\d{1,2}-\d{1,2}", raw) or "  " in raw or "\t" in raw:
            continue  # a date inside, or column-aligned numbers
        if re.fullmatch(r"\d+\.\d+", raw):
            continue  # 0.5772156649: a decimal number
        dump_groups = [g for g in re.split(r"[ \-.]+", raw) if g]
        if len(dump_groups) >= 5 and all(len(g) <= 2 for g in dump_groups):
            continue  # hex/byte dump: 00 01 02 03 04
        if re.fullmatch(r"\d+(?:\.\d+){2,}", raw):  # 1.2.3.4 style versions / IPs
            continue
        before = text[max(0, start - 30):start]
        has_plus = raw.startswith("+")
        has_parens = "(" in raw
        groups = re.split(r"[ \-.()]+", raw.strip("+() "))
        separated = len([g for g in groups if g]) >= 3
        tr_mobile = re.fullmatch(r"(?:\+?90|0)?5\d{9}", digits) is not None
        us_format = re.fullmatch(r"\(?\d{3}\)?[ \-.]\d{3}[ \-.]\d{4}", raw) is not None
        context = PHONE_CONTEXT_RE.search(before) is not None
        if len(set(digits)) < 3:
            continue
        if not (has_plus or context or tr_mobile or us_format or (has_parens and separated)
                or (separated and raw.startswith("0"))):
            continue
        if not (has_plus or separated or context or tr_mobile):
            continue
        confidence = "high" if (has_plus or context or tr_mobile or us_format) else "medium"
        _add(out, "phone", start, start + len(raw), raw, confidence=confidence)


def _detect_network(text, out):
    for m in IPV4_RE.finditer(text):
        value = m.group(1)
        try:
            ip = ipaddress.IPv4Address(value)
        except ValueError:
            continue
        before = text[max(0, m.start(1) - 24):m.start(1)]
        if VERSION_CONTEXT_RE.search(before) or NUMBERING_CONTEXT_RE.search(before):
            continue
        octets = value.split(".")
        if int(octets[0]) < 10 and all(len(o) <= 2 for o in octets):
            continue  # 2.5.4.3, 1.2.0.1: OIDs, section and version numbers
        if all(o in NETMASK_OCTETS for o in octets) and octets[0] == "255":
            continue  # netmask
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) == "255.255.255.255":
            continue
        if _is_documentation_ip(ip):
            continue
        if ip.is_private or ip.is_link_local:
            _add(out, "ip_address", m.start(1), m.end(1), value, severity="low",
                 note="Private/internal IPv4 address")
        else:
            _add(out, "ip_address", m.start(1), m.end(1), value, note="Public IPv4 address")
    for m in IPV6_RE.finditer(text):
        value = m.group(1)
        if value.count(":") < 2 or text[m.start(1) - 1:m.start(1)] == "[":
            continue
        groups = [g for g in value.split(":") if g]
        if len(groups) < 3 or not any(len(g) >= 3 or re.search(r"[A-Fa-f]", g) for g in groups):
            continue  # path[2::3] slices, 1:2:3 ratios
        try:
            ip = ipaddress.IPv6Address(value)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_unspecified or str(ip).startswith("2001:db8"):
            continue
        if not re.search(r"[A-Fa-f]", value) and "::" not in value:
            continue
        sev = "low" if (ip.is_private or ip.is_link_local) else "medium"
        _add(out, "ip_address", m.start(1), m.end(1), value, severity=sev, label="IP",
             note="IPv6 address")
    for m in MAC_RE.finditer(text):
        value = m.group(1)
        if value.replace(":", "").replace("-", "").strip("0") == "":
            continue
        _add(out, "mac_address", m.start(1), m.end(1), value)
    for m in INTERNAL_HOST_RE.finditer(text):
        value = m.group(1)
        if value.lower() in ("localhost.localdomain",):
            continue
        first = value.split(".")[0]
        tld = value.rsplit(".", 1)[-1].lower()
        if first.lower() in CODE_OBJECT_NAMES or text[m.end(1):m.end(1) + 1] in ("(", "=", "["):
            continue
        if tld == "local" and not re.search(r"[\-\d]", value[:-6]) and value.count(".") < 2:
            continue  # threading.local, options.local (code), not an mDNS host
        _add(out, "internal_host", m.start(1), m.end(1), value)


NETMASK_OCTETS = {"0", "128", "192", "224", "240", "248", "252", "254", "255"}


def _is_documentation_ip(ip):
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if ip in ipaddress.IPv4Network(net):
            return True
    return False


CODE_OBJECT_NAMES = {
    "self", "this", "cls", "options", "opts", "args", "config", "cfg", "settings", "parsed",
    "ctx", "context", "os", "sys", "threading", "request", "req", "res", "response", "obj",
    "module", "app", "env", "params", "props", "state", "data", "item", "node", "kwargs",
}


def _detect_home_paths(text, out):
    for m in HOME_PATH_RE.finditer(text):
        name = m.group(1)
        if name.lower() in GENERIC_USERNAMES or name.startswith(("$", "%", "<", "{", "~")):
            continue
        _add(out, "home_username", m.start(1), m.end(1), name)


def _detect_names(text, out):
    for rx in (NAME_LABEL_RE, NAME_CAPITAL_LABEL_RE, NAME_HEADER_RE):
        for m in rx.finditer(text):
            orig = m.group(1)
            words = [(w.group(0), w.end()) for w in re.finditer(r"\S+", orig)]
            while words and words[-1][0] in NAME_STOPWORDS:
                words.pop()
            if not words or words[0][0] in NAME_STOPWORDS:
                continue
            start = m.start(1)
            end = start + words[-1][1]
            value = text[start:end]
            nxt = text[end:end + 1]
            if (nxt in ("(", "[", "_") or nxt.isalnum() or text[end:end + 2] == " ("
                    or re.match(r"\.[A-Za-z_]", text[end:end + 2])):
                continue  # Employee = NamedTuple(...), SURNAME = ObjectIdentifier(...)
            _add(out, "person_name", start, end, value, confidence="possible")


def _detect_dob(text, out):
    for m in DOB_RE.finditer(text):
        _add(out, "date_of_birth", m.start(1), m.end(1), m.group(1))


def _camel_identifier(core):
    """ExplodedDeb822SourceEntry, getUserById2: dictionary-like segments."""
    letters = sum(1 for ch in core if ch.isalpha())
    if not letters:
        return False
    wordy = sum(len(w) for w in re.findall(r"[A-Z][a-z]{2,}|(?<![A-Za-z])[a-z]{3,}", core))
    return wordy / float(letters) >= 0.7


BLOB_LINE_SHORT_RE = re.compile(r"^[ \t\"'b]*[A-Za-z0-9+/]{16,}={0,2}[\"',]*[ \t]*\\?$")
BLOB_LINE_RE = re.compile(r"^[ \t\"'b]*[A-Za-z0-9+/]{40,}={0,2}[\"',]*[ \t]*\\?$")


def _in_blob(text, start, end):
    """Part of a multi-line base64 data blob (embedded fonts, images)."""
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    le = len(text) if le == -1 else le
    if not BLOB_LINE_SHORT_RE.match(text[ls:le]):
        return False
    prev_end = ls - 1
    prev_start = text.rfind("\n", 0, max(prev_end, 0)) + 1
    nxt_end = text.find("\n", le + 1)
    nxt_end = len(text) if nxt_end == -1 else nxt_end
    neighbours = []
    if ls > 0:
        neighbours.append(text[prev_start:prev_end])
    if le < len(text):
        neighbours.append(text[le + 1:nxt_end])
    return any(BLOB_LINE_RE.match(n) for n in neighbours)


def _detect_high_entropy(text, out):
    for m in HIGH_ENTROPY_RE.finditer(text):
        value = m.group(1)
        core = value.rstrip("=")
        if UUID_RE.match(core) or HEX_RE.match(core):
            continue  # ids, hashes, commit SHAs: not secrets on their own
        if core.count("/") >= 2 or core.startswith("/"):
            continue  # file paths and URL paths
        has_lower = re.search(r"[a-z]", core) is not None
        has_upper = re.search(r"[A-Z]", core) is not None
        digits = len(re.findall(r"\d", core))
        if digits < 2 or not has_lower:
            continue
        if not has_upper and len(core) < 40:
            continue
        # Identifier-like strings (words-joined-by-dashes, path/like/names)
        # are not random even when long.
        parts = [p for p in re.split(r"[_\-/]+", core) if p]
        if len(parts) >= 3 and all(re.fullmatch(r"[A-Za-z]*\d{0,4}|\d+[A-Za-z]*", p) for p in parts):
            continue
        if re.search(r"ABCDEFG|abcdefg|0123456|QWERTY|qwerty", core):
            continue  # alphabets and keyboard runs
        if _camel_identifier(core):
            continue
        if _in_blob(text, m.start(1), m.end(1)):
            continue
        entropy = shannon_entropy(core)
        threshold = 3.9 if len(core) < 40 else 4.2
        if entropy < threshold:
            continue
        _add(out, "high_entropy", m.start(1), m.end(1), value, confidence="possible",
             note="Random-looking string (entropy {:.2f} bits/char); may be a secret".format(entropy))


def _resolve_overlaps(findings):
    findings.sort(key=lambda f: (PRIORITY.get(f["detector"], 50), -(f["end"] - f["start"]), f["start"]))
    kept = []
    taken = []
    for f in findings:
        if any(f["start"] < e and s < f["end"] for s, e in taken):
            continue
        kept.append(f)
        taken.append((f["start"], f["end"]))
    kept.sort(key=lambda f: (f["start"], f["end"]))
    return kept


LABEL_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,30}$")


def parse_terms(raw_terms):
    """'Acme Corp=COMPANY' -> ('Acme Corp', 'COMPANY'); 'Bob Stone' -> ('Bob Stone', 'TERM')."""
    terms = []
    for raw in raw_terms or []:
        if isinstance(raw, tuple):
            terms.append(raw)
            continue
        value, label = raw, "TERM"
        if "=" in raw:
            left, right = raw.rsplit("=", 1)
            if LABEL_RE.match(right.strip()):
                value, label = left, right.strip()
        value = value.strip()
        if value:
            terms.append((value, label))
    return terms


def _detect_terms(text, out, terms):
    for value, label in terms:
        pattern = re.escape(value)
        if re.match(r"\w", value):
            pattern = r"(?<!\w)" + pattern
        if re.search(r"\w$", value):
            pattern = pattern + r"(?!\w)"
        for m in re.finditer(pattern, text, re.IGNORECASE):
            _add(out, "custom_term", m.start(), m.end(), m.group(0), label=label,
                 note="Custom term to mask ({})".format(label))


def scan(text, allow=None, allow_domains=None, only=None, skip=None, min_severity="low", terms=None):
    """Return a list of findings (dicts) sorted by position.

    allow: values the user approved for sharing (exact or contained match).
    terms: extra values to always mask, as "value" or "value=LABEL".
    allow_domains: email domains that are fine to share (company support desk).
    only/skip: detector ids or categories to include/exclude.
    """
    allow = [a for a in (allow or []) if a]
    allow_domains = [d.lower().lstrip("@") for d in (allow_domains or [])]
    out = []
    _detect_terms(text, out, parse_terms(terms))
    _detect_private_keys(text, out)
    _detect_provider_tokens(text, out)
    _detect_url_credentials(text, out)
    _detect_auth(text, out)
    _detect_secret_assignments(text, out)
    _detect_url_query_secrets(text, out)
    _detect_cookies(text, out)
    _detect_cards(text, out)
    _detect_ibans(text, out)
    _detect_national_ids(text, out)
    _detect_emails(text, out, allow_domains)
    _detect_dob(text, out)
    _detect_phones(text, out)
    _detect_network(text, out)
    _detect_home_paths(text, out)
    _detect_names(text, out)
    _detect_high_entropy(text, out)

    masked_spans = [(m.start(), m.end()) for m in EXISTING_MASK_RE.finditer(text)]
    out = [f for f in out if not any(f["start"] < e and s < f["end"] for s, e in masked_spans)]
    out = _resolve_overlaps(out)

    result = []
    for f in out:
        if only and f["detector"] not in only and f["category"] not in only:
            continue
        if skip and (f["detector"] in skip or f["category"] in skip):
            continue
        if not severity_at_least(f["severity"], min_severity):
            continue
        if any(a == f["value"] or (len(a) >= 3 and a in f["value"]) for a in allow):
            continue
        f["line"], f["col"] = line_col(text, f["start"])
        f["preview"] = preview(f["value"])
        result.append(f)
    return result


def overall_risk(findings):
    if not findings:
        return "none"
    return max((f["severity"] for f in findings), key=lambda s: SEVERITY_RANK[s])


def summarize(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def public_finding(f):
    """A finding without the raw value (safe to print or log)."""
    return {k: v for k, v in f.items() if k != "value"}
