"""Test helpers.

Fake secrets are assembled at runtime from pieces, so the repository never
contains a string that looks like a real provider token (and GitHub push
protection or secret scanners never see one). None of these values are real.
"""

import os
import random
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "safe-share")
SCRIPTS = os.path.join(SKILL, "scripts")
SHIELD = os.path.join(SCRIPTS, "shield.py")
FIXTURES = os.path.join(ROOT, "tests", "fixtures")

if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def rand(n, seed, alphabet=_ALNUM):
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(n))


def fake_tokens():
    """Provider-shaped FAKE tokens, built at runtime."""
    return {
        "anthropic_api_key": "sk-" + "ant-" + "api03-" + rand(40, 1),
        "openai_api_key": "sk-" + "proj-" + rand(40, 2),
        "aws_access_key_id": "AK" + "IA" + rand(16, 3, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
        "github_token": "gh" + "p_" + rand(36, 4),
        "gitlab_token": "gl" + "pat-" + rand(20, 5),
        "slack_token": "xo" + "xb-" + rand(12, 6, "0123456789") + "-" + rand(24, 7),
        "stripe_key": "sk" + "_live_" + rand(24, 8),
        "google_api_key": "AI" + "za" + rand(35, 9),
        "npm_token": "np" + "m_" + rand(36, 10),
        "huggingface_token": "h" + "f_" + rand(34, 11),
        "sendgrid_key": "S" + "G." + rand(22, 12) + "." + rand(43, 13),
        "jwt": "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0" + "." + rand(43, 14),
    }


def fake_private_key():
    body = "\n".join(rand(64, 20 + i, _ALNUM + "+/") for i in range(4))
    kind = "RSA " + "PRIVATE KEY"
    return "-----BEGIN " + kind + "-----\n" + body + "\n-----END " + kind + "-----"


def run_cli(*args, stdin=None):
    proc = subprocess.run(
        [sys.executable, SHIELD] + list(args),
        input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        universal_newlines=True, encoding="utf-8",
    )
    out = proc.stdout.replace("\r\n", "\n")
    err = proc.stderr.replace("\r\n", "\n")
    return proc.returncode, out, err


def detectors_of(findings):
    return [f["detector"] for f in findings]


def values_of(findings):
    return [f["value"] for f in findings]
