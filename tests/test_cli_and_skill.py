import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

from helpers import FIXTURES, ROOT, SCRIPTS, SKILL, fake_tokens, run_cli

from ss_detect import list_detectors, scan


def frontmatter(path):
    text = open(path, encoding="utf-8").read()
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, "no frontmatter"
    fields = {}
    current = None
    for line in m.group(1).splitlines():
        if re.match(r"^\S[^:]*:", line):
            key, _, value = line.partition(":")
            current = key.strip()
            fields[current] = value.strip()
        elif current:
            fields[current] += "\n" + line
    return fields, text[m.end():]


class SkillFormatTests(unittest.TestCase):
    def setUp(self):
        self.fields, self.body = frontmatter(os.path.join(SKILL, "SKILL.md"))

    def test_frontmatter_keys(self):
        allowed = {"name", "description", "license", "allowed-tools", "metadata", "compatibility"}
        self.assertTrue(set(self.fields) <= allowed, set(self.fields) - allowed)
        self.assertEqual(self.fields["name"], "safe-share")
        self.assertRegex(self.fields["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")

    def test_description_rules(self):
        desc = self.fields["description"]
        self.assertLessEqual(len(desc), 1024)
        self.assertNotIn("<", desc)
        self.assertNotIn(">", desc)
        self.assertLessEqual(len(self.fields["compatibility"]), 500)

    def test_body_size(self):
        self.assertLess(len(self.body.splitlines()), 500)

    def test_referenced_files_exist(self):
        for ref in set(re.findall(r"`((?:references|scripts)/[\w./\-]+)`", self.body)):
            with self.subTest(ref=ref):
                self.assertTrue(os.path.exists(os.path.join(SKILL, ref)), ref)

    def test_scripts_are_stdlib_only(self):
        stdlib_ok = {"argparse", "ipaddress", "json", "math", "os", "re", "sys", "random",
                     "subprocess", "tempfile", "shutil"}
        local = {f[:-3] for f in os.listdir(SCRIPTS) if f.endswith(".py")}
        for name in os.listdir(SCRIPTS):
            if not name.endswith(".py"):
                continue
            tree = ast.parse(open(os.path.join(SCRIPTS, name), encoding="utf-8").read())
            for node in ast.walk(tree):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    mods = [(node.module or "").split(".")[0]]
                for mod in mods:
                    with self.subTest(script=name, module=mod):
                        self.assertIn(mod, stdlib_ok | local)

    def test_marketplace(self):
        data = json.load(open(os.path.join(ROOT, ".claude-plugin", "marketplace.json"), encoding="utf-8"))
        plugin = data["plugins"][0]
        self.assertEqual(plugin["name"], "safe-share")
        self.assertIn("./skills/safe-share", plugin["skills"])

    def test_dist_zip_in_sync(self):
        path = os.path.join(ROOT, "dist", "safe-share.zip")
        self.assertTrue(os.path.exists(path), "run tools/build_zip.py")
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
            for root, _dirs, files in os.walk(SKILL):
                for f in files:
                    if f.endswith(".pyc") or "__pycache__" in root:
                        continue
                    full = os.path.join(root, f)
                    arc = "safe-share/" + os.path.relpath(full, SKILL).replace(os.sep, "/")
                    with self.subTest(file=arc):
                        self.assertIn(arc, names)
                        on_disk = open(full, "rb").read().replace(b"\r\n", b"\n")
                        self.assertEqual(zf.read(arc), on_disk, "zip is stale: run tools/build_zip.py")

    def test_detector_catalogue_complete(self):
        ids = {d["id"] for d in list_detectors()}
        doc = open(os.path.join(SKILL, "references", "detectors.md"), encoding="utf-8").read()
        self.assertIn("--term", doc)
        for detector in ids - {"custom_term"}:
            if detector in fake_tokens() or detector in ("pypi_token", "telegram_bot_token", "twilio_key",
                                                         "slack_webhook", "discord_webhook"):
                continue  # provider tokens are documented as a group
            with self.subTest(detector=detector):
                self.assertIn("`{}`".format(detector), doc)


class CorpusTests(unittest.TestCase):
    def test_benign_corpus_has_no_findings(self):
        text = open(os.path.join(FIXTURES, "benign.txt"), encoding="utf-8").read()
        findings = scan(text)
        lines = ["L{} {} {}".format(f["line"], f["detector"], f["preview"]) for f in findings]
        self.assertEqual(lines, [])

    def test_skill_files_scan_clean(self):
        # The skill's own docs and code must not trip the scanner at high severity.
        for root, _dirs, files in os.walk(SKILL):
            for f in files:
                if not f.endswith((".md", ".py")):
                    continue
                text = open(os.path.join(root, f), encoding="utf-8").read()
                # Documented examples ("password: sunshine") are allowed on purpose.
                found = scan(text, min_severity="high", allow=["sunshine", "hunter22"])
                with self.subTest(file=f):
                    self.assertEqual([(x["line"], x["detector"]) for x in found], [])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.token = fake_tokens()["github_token"]
        self.original = os.path.join(self.tmp, "original.txt")
        with open(self.original, "w", encoding="utf-8") as fh:
            fh.write("deploy with GITHUB_TOKEN={}\nmail jane.doe@acme-corp.io\n".format(self.token))

    def test_scan_text_and_exit_codes(self):
        code, out, _ = run_cli("scan", self.original)
        self.assertEqual(code, 0)
        self.assertIn("Risk: CRITICAL", out)
        self.assertNotIn(self.token, out)
        code, _, _ = run_cli("scan", self.original, "--fail-on", "high")
        self.assertEqual(code, 1)
        code, _, _ = run_cli("scan", "--text", "nothing to see", "--fail-on", "low")
        self.assertEqual(code, 0)

    def test_scan_json_never_contains_values(self):
        code, out, _ = run_cli("scan", self.original, "--json")
        data = json.loads(out)
        self.assertEqual(data["files"][0]["risk"], "critical")
        self.assertNotIn(self.token, out)
        self.assertNotIn("jane.doe@acme-corp.io", out)
        self.assertNotIn("value", data["files"][0]["findings"][0])

    def test_scan_stdin(self):
        code, out, _ = run_cli("scan", "-", stdin="call +90 532 123 45 67\n")
        self.assertIn("phone", out)

    def test_mask_out_map_unmask(self):
        safe = os.path.join(self.tmp, "safe.txt")
        mp = os.path.join(self.tmp, "map.json")
        code, out, _ = run_cli("mask", self.original, "--out", safe, "--map", mp)
        self.assertEqual(code, 0, out)
        self.assertIn("Leak check: CLEAN", out)
        masked = open(safe, encoding="utf-8").read()
        self.assertNotIn(self.token, masked)
        self.assertIn("GITHUB_TOKEN=[GITHUB_TOKEN_1]", masked)
        if os.name == "posix":
            self.assertEqual(os.stat(mp).st_mode & 0o777, 0o600)
        reply = os.path.join(self.tmp, "reply.txt")
        with open(reply, "w", encoding="utf-8") as fh:
            fh.write("Write to [EMAIL_1] and [NAME_7].")
        code, out, err = run_cli("unmask", reply, "--map", mp)
        self.assertEqual(code, 0)
        self.assertIn("jane.doe@acme-corp.io", out)
        self.assertIn("unknown: [NAME_7]", err)

    def test_mask_stdout_and_json(self):
        code, out, err = run_cli("mask", self.original)
        self.assertIn("[EMAIL_1]", out)
        self.assertIn("Leak check: CLEAN", err)
        code, out, _ = run_cli("mask", self.original, "--json")
        data = json.loads(out)
        self.assertEqual(data["leak_check"]["verdict"], "CLEAN")
        self.assertIn("[GITHUB_TOKEN_1]", data["masked_text"])
        self.assertNotIn("value", data["findings"][0])

    def test_mask_with_min_severity_keeps_low_items_without_failing(self):
        code, out, err = run_cli("mask", "--text", "key " + fake_tokens()["npm_token"] + " on 10.0.0.5",
                                 "--min-severity", "high")
        self.assertEqual(code, 0)
        self.assertIn("10.0.0.5", out)
        self.assertIn("[NPM_TOKEN_1]", out)

    def test_verify_cli(self):
        code, out, _ = run_cli("verify", self.original, self.original)
        self.assertEqual(code, 1)
        self.assertIn("Leak check: LEAK", out)
        self.assertNotIn(self.token, out)
        low = os.path.join(self.tmp, "low.txt")
        with open(low, "w", encoding="utf-8") as fh:
            fh.write("server 10.0.0.12\n")
        self.assertEqual(run_cli("verify", low, low)[0], 0)
        self.assertEqual(run_cli("verify", low, low, "--strict")[0], 1)

    def test_term_option(self):
        code, out, _ = run_cli("mask", "--text", "Acme Corp and acme corp", "--term", "Acme Corp=COMPANY")
        self.assertIn("[COMPANY_1] and [COMPANY_1]", out)

    def test_usage_errors(self):
        self.assertEqual(run_cli("scan")[0], 2)
        self.assertEqual(run_cli("scan", os.path.join(self.tmp, "missing.txt"))[0], 2)
        self.assertEqual(run_cli("mask", "--text", "x", "--style", "redact", "--map", "m.json")[0], 2)
        self.assertEqual(run_cli()[0], 2)

    def test_detectors_and_version(self):
        code, out, _ = run_cli("detectors", "--json")
        self.assertGreater(len(json.loads(out)["detectors"]), 30)
        code, out, _ = run_cli("version")
        self.assertRegex(out.strip(), r"^safe-share \d+\.\d+\.\d+$")


class ExamplesTests(unittest.TestCase):
    def test_examples_are_current(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "render_examples.py"), "--check"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_example_outputs_pass_leak_check(self):
        from ss_verify import verify
        pairs = [
            ("01-error-log/original.txt", "01-error-log/masked.txt", []),
            ("03-config-file/original.yaml", "03-config-file/masked.yaml", []),
            ("06-leak-caught/original.txt", "06-leak-caught/masked.txt", []),
        ]
        for original, masked, terms in pairs:
            o = open(os.path.join(ROOT, "examples", original), encoding="utf-8").read()
            m = open(os.path.join(ROOT, "examples", masked), encoding="utf-8").read()
            with self.subTest(example=original):
                self.assertEqual(verify(o, m, terms=terms)["verdict"], "CLEAN")


if __name__ == "__main__":
    unittest.main()
