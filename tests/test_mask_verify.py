import unittest

from helpers import fake_private_key, fake_tokens

from ss_detect import scan
from ss_mask import mask, unmask
from ss_verify import verify


def build_sample():
    t = fake_tokens()
    return "\n".join([
        "Hi, I'm writing about ticket 4471. My name is Ahmet Yılmaz.",
        "Reach me at ahmet.yilmaz@gmail.com or +90 532 123 45 67.",
        "Second mail: AHMET.YILMAZ@gmail.com, phone 0532 123 45 67 again.",
        "DATABASE_URL=postgres://admin:S3cr3tPassw0rd@db.prod.internal:5432/app",
        "OPENAI_API_KEY=" + t["openai_api_key"],
        "Card 4111 1111 1111 1111, IBAN TR33 0006 1005 1978 6457 8413 26",
        "Traceback: File \"/home/ahmet/app/main.py\", line 12",
        fake_private_key(),
        "Server 34.120.55.7 replied 502.",
    ])


class MaskTests(unittest.TestCase):
    def setUp(self):
        self.text = build_sample()
        self.findings = scan(self.text)

    def test_label_style_is_consistent(self):
        masked, mapping = mask(self.text, self.findings)
        # Same email in different case and same phone in different format
        # share one placeholder.
        self.assertEqual(masked.count("[EMAIL_1]"), 2)
        self.assertNotIn("[EMAIL_2]", masked)
        self.assertEqual(masked.count("[PHONE_1]"), 2)
        self.assertIn("postgres://admin:[PASSWORD_1]@[HOST_1]:5432/app", masked)
        self.assertIn("OPENAI_API_KEY=[OPENAI_KEY_1]", masked)
        self.assertIn('/home/[USER_1]/app/main.py', masked)
        self.assertIn("ticket 4471", masked)  # ordinary numbers survive
        self.assertIn("[PRIVATE_KEY_1]", masked)
        self.assertEqual(mapping["[EMAIL_1]"], "ahmet.yilmaz@gmail.com")

    def test_masked_text_scans_clean(self):
        masked, _ = mask(self.text, self.findings)
        self.assertEqual(scan(masked), [])

    def test_partial_style_never_keeps_secret_fragments(self):
        masked, _ = mask(self.text, self.findings, style="partial")
        self.assertIn("[CARD …1111]", masked)
        self.assertIn("[IBAN TR…1326]", masked)
        self.assertIn("a•••@gmail.com", masked)
        self.assertIn("[PASSWORD_1]", masked)  # secrets stay fully masked
        self.assertEqual(verify(self.text, masked)["verdict"], "CLEAN")

    def test_redact_style(self):
        masked, mapping = mask(self.text, self.findings, style="redact")
        self.assertIn("[REDACTED_EMAIL]", masked)
        self.assertIn("[REDACTED_PASSWORD]", masked)
        self.assertEqual(mapping, {})
        self.assertEqual(scan(masked), [])

    def test_numbering_continues_after_existing_placeholders(self):
        text = "old [EMAIL_1] new jane@acme.io"
        masked, mapping = mask(text, scan(text))
        self.assertEqual(masked, "old [EMAIL_1] new [EMAIL_2]")
        self.assertEqual(list(mapping), ["[EMAIL_2]"])

    def test_unmask_round_trip(self):
        # Variant spellings share a placeholder, so unmask restores the first
        # spelling; a text without variants round-trips exactly.
        text = "\n".join(line for line in self.text.split("\n") if "Second mail" not in line)
        masked, mapping = mask(text, scan(text))
        restored, done, unknown = unmask(masked, mapping)
        self.assertEqual(restored, text)
        self.assertEqual(unknown, [])
        masked, mapping = mask(self.text, self.findings)
        reply = "I emailed [EMAIL_1] about [CARD_1] and [NAME_9]."
        restored, done, unknown = unmask(reply, mapping)
        self.assertIn("ahmet.yilmaz@gmail.com", restored)
        self.assertEqual(unknown, ["[NAME_9]"])

    def test_bad_style(self):
        with self.assertRaises(ValueError):
            mask("x", [], style="blur")


class VerifyTests(unittest.TestCase):
    def setUp(self):
        self.text = build_sample()

    def test_clean_after_mask(self):
        masked, _ = mask(self.text, scan(self.text))
        result = verify(self.text, masked)
        self.assertEqual(result["verdict"], "CLEAN", result["issues"])
        self.assertGreater(result["original_findings"], 10)

    def test_leak_when_a_secret_is_left(self):
        masked, _ = mask(self.text, scan(self.text))
        token = fake_tokens()["openai_api_key"]
        leaked = masked.replace("[OPENAI_KEY_1]", token)
        result = verify(self.text, leaked)
        self.assertEqual(result["verdict"], "LEAK")
        self.assertTrue(any(i["detector"] == "openai_api_key" for i in result["issues"]))

    def test_leak_when_card_digits_survive_reformatted(self):
        masked, _ = mask(self.text, scan(self.text))
        leaked = masked.replace("[CARD_1]", "4111-1111-1111-1111")
        self.assertEqual(verify(self.text, leaked)["verdict"], "LEAK")

    def test_fragment_of_secret_is_a_leak(self):
        original = "password: Xk29fjQm77LpZr41"
        manual = "password: Xk29fjQm77Lp..."  # someone "masked" it by hand
        result = verify(original, manual)
        self.assertEqual(result["verdict"], "LEAK")
        self.assertIn("fragment", {i["kind"] for i in result["issues"]})

    def test_low_items_left_are_review_not_leak(self):
        original = "server 10.0.0.12"
        result = verify(original, original)
        self.assertEqual(result["verdict"], "REVIEW")

    def test_allow_list_respected(self):
        original = "contact jane@acme.io"
        self.assertEqual(verify(original, original, allow=["jane@acme.io"])["verdict"], "CLEAN")

    def test_issues_never_contain_raw_values(self):
        token = fake_tokens()["stripe_key"]
        result = verify("key " + token, "key " + token)
        self.assertEqual(result["verdict"], "LEAK")
        self.assertNotIn(token, repr(result))


if __name__ == "__main__":
    unittest.main()
