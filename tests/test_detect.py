import unittest

from helpers import detectors_of, fake_private_key, fake_tokens, values_of

from ss_detect import iban_ok, luhn_ok, scan, ssn_ok, tckn_ok


def only(text, detector):
    return [f for f in scan(text) if f["detector"] == detector]


class ValidatorTests(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(luhn_ok("4111111111111111"))
        self.assertTrue(luhn_ok("5500005555555559"))
        self.assertFalse(luhn_ok("4111111111111112"))

    def test_iban(self):
        self.assertTrue(iban_ok("GB82WEST12345698765432"))
        self.assertTrue(iban_ok("DE89370400440532013000"))
        self.assertTrue(iban_ok("TR330006100519786457841326"))
        self.assertFalse(iban_ok("TR330006100519786457841327"))  # checksum
        self.assertFalse(iban_ok("TR3300061005197864578413"))  # wrong length for TR

    def test_tckn(self):
        self.assertTrue(tckn_ok("10000000146"))
        self.assertFalse(tckn_ok("10000000147"))
        self.assertFalse(tckn_ok("01234567890"))  # cannot start with 0

    def test_ssn(self):
        self.assertTrue(ssn_ok("123-45-6789"))
        self.assertFalse(ssn_ok("000-12-3456"))
        self.assertFalse(ssn_ok("666-12-3456"))
        self.assertFalse(ssn_ok("912-12-3456"))
        self.assertFalse(ssn_ok("123-00-6789"))


class SecretTests(unittest.TestCase):
    def test_every_provider_token(self):
        for detector, token in fake_tokens().items():
            with self.subTest(detector=detector):
                text = "config: value is {} end".format(token)
                found = scan(text)
                self.assertEqual(detectors_of(found), [detector], found)
                self.assertEqual(found[0]["value"], token)

    def test_provider_token_inside_assignment_keeps_specific_label(self):
        token = fake_tokens()["github_token"]
        found = scan("GITHUB_TOKEN={}".format(token))
        self.assertEqual(detectors_of(found), ["github_token"])
        self.assertEqual(found[0]["label"], "GITHUB_TOKEN")

    def test_private_key_block(self):
        key = fake_private_key()
        found = scan("before\n" + key + "\nafter")
        self.assertEqual(detectors_of(found), ["private_key"])
        self.assertEqual(found[0]["value"], key)

    def test_truncated_private_key(self):
        key = fake_private_key().rsplit("\n", 1)[0]  # END line missing
        found = scan(key)
        self.assertEqual(detectors_of(found), ["private_key"])

    def test_url_credentials_mask_only_password(self):
        found = scan("DATABASE_URL=postgres://admin:S3cr3tPassw0rd@db.example.com:5432/app")
        self.assertEqual(detectors_of(found), ["url_credentials"])
        self.assertEqual(found[0]["value"], "S3cr3tPassw0rd")

    def test_url_credentials_placeholder_ignored(self):
        self.assertEqual(scan("scheme://[user:passwd@]proxy.server:port"), [])
        self.assertEqual(scan("postgres://user:${DB_PASSWORD}@db:5432/x"), [])

    def test_authorization_headers(self):
        found = scan("Authorization: Basic dXNlcjpodW50ZXIyMjIy")
        self.assertEqual(values_of(found), ["dXNlcjpodW50ZXIyMjIy"])
        found = scan("curl -H 'Authorization: Bearer abcDEF123456ghiJKL789'")
        self.assertEqual(values_of(found), ["abcDEF123456ghiJKL789"])

    def test_secret_assignment_formats(self):
        cases = {
            "DB_PASSWORD=hunter22": "hunter22",
            "password: sunshine": "sunshine",
            '"password": "correct horse battery"': "correct horse battery",
            "api_key = 'AbC123xyz789'": "AbC123xyz789",
            "apiKey: Zq81mmPLx0aa": "Zq81mmPLx0aa",
            "--password hunter22 --user bob": "hunter22",
            "mysql --password=S3cret! -u root": "S3cret!",
            "\u015fifre: Gizli123": "Gizli123",
            "parola = abc123def": "abc123def",
            "SECRET_KEY = 'django-insecure-abc123'": "django-insecure-abc123",
            "pwd: Tr0ub4dor&3": "Tr0ub4dor&3",
            "token=abcDEF123456789xyz": "abcDEF123456789xyz",
            "password: password123": "password123",
            "Merhaba, \u015fifrem: Deneme2026! ve": "Deneme2026!",
            "Hi, password: Xk29fjQm7": "Xk29fjQm7",
            "pass: hunter22x": "hunter22x",
        }
        for text, value in cases.items():
            with self.subTest(text=text):
                found = only(text, "secret_assignment")
                self.assertEqual(values_of(found), [value], scan(text))

    def test_cookie_headers(self):
        found = scan("> Cookie: sessionid=p1GJkp0o1Jq73zJ9DUSJ; csrftoken=rd4UGE28xAc6ikZA1l9w")
        self.assertEqual(values_of(found), ["p1GJkp0o1Jq73zJ9DUSJ", "rd4UGE28xAc6ikZA1l9w"])
        self.assertEqual({f["label"] for f in found}, {"COOKIE"})
        found = scan("< Set-Cookie: session=AbC123xyz789qqq; Path=/; HttpOnly")
        self.assertEqual(values_of(found), ["AbC123xyz789qqq"])
        self.assertEqual(values_of(scan("cookie: abcdefgh12345678XYZ")), ["abcdefgh12345678XYZ"])
        self.assertEqual(scan("Cookie: rocky=road"), [])  # too short to be a session

    def test_turkish_password_suffixes(self):
        for text, value in [("Wi-Fi \u015fifresi: Kedi2024!ev", "Kedi2024!ev"),
                            ("Parolan\u0131z: Gizli.2026", "Gizli.2026"),
                            ("\u015fifrem = AyVa.88", "AyVa.88")]:
            with self.subTest(text=text):
                self.assertEqual(values_of(scan(text)), [value])
        self.assertEqual(scan("\u015fifremi unuttum"), [])

    def test_password_label(self):
        found = scan("DB_PASSWORD=hunter22")
        self.assertEqual(found[0]["label"], "PASSWORD")
        found = scan("api_key = 'AbC123xyz789'")
        self.assertEqual(found[0]["label"], "API_KEY")

    def test_url_query_secret_stops_at_ampersand(self):
        found = scan("https://api.acme.io/v1?api_key=AbC123xyz789&format=json#top")
        self.assertEqual(values_of(found), ["AbC123xyz789"])

    def test_secret_assignment_negatives(self):
        negatives = [
            "max_tokens: 4096",
            "token_count = 12",
            "password_policy: strong",
            "password = get_password()",
            "password=args.password",
            "self.user, self.password = user, password",
            "password: ${DB_PASSWORD}",
            "PASSWORD=<your-password>",
            "api_key: process.env.API_KEY",
            "password: ********",
            "password: [PASSWORD_1]",
            "   - password:     The password for the authentication.",
            "TokenGoblin: save tokens without losing meaning",
            "# token          = 1*tchar",
            'SIGNATURE_TYPE_QUERY = "QUERY"',
            "default_token='Bearer'",
            "'token': 'token#module-token'",
            '{"PASS": "\u2705", "FAIL": "\u274c"}',
            "The --username and --password options can't be used here",
            "password: string",
            "secret_name: prod-db",
        ]
        for text in negatives:
            with self.subTest(text=text):
                self.assertEqual(scan(text), [], scan(text))


class PersonalDataTests(unittest.TestCase):
    def test_email(self):
        self.assertEqual(values_of(scan("mail ahmet.yilmaz@gmail.com today")), ["ahmet.yilmaz@gmail.com"])
        self.assertEqual(values_of(scan("<Jane.Doe+work@acme-corp.co.uk>")), ["Jane.Doe+work@acme-corp.co.uk"])

    def test_email_negatives(self):
        for text in ["user@example.com", "a@b.test", "git@github.com:org/repo.git", "icon@2x.png"]:
            with self.subTest(text=text):
                self.assertEqual(scan(text), [])

    def test_email_allow_domain(self):
        self.assertEqual(scan("help@support.acme.com", allow_domains=["acme.com"]), [])

    def test_phones(self):
        cases = [
            "+90 532 123 45 67",
            "0532 765 43 21",
            "05327654321",
            "(415) 555-0132",
            "415-555-0132",
            "+44 20 7946 0958",
            "+1-202-555-0175",
        ]
        for phone in cases:
            with self.subTest(phone=phone):
                found = only("call: " + phone + " thanks", "phone")
                self.assertEqual(values_of(found), [phone])

    def test_phone_with_context_only(self):
        self.assertEqual(values_of(only("Tel: 3125550199", "phone")), ["3125550199"])
        self.assertEqual(only("order 3125550199 shipped", "phone"), [])

    def test_phone_negatives(self):
        negatives = [
            "Order #2024-11-05 shipped at 12:30:45.",
            "gamma = 0.5772156649",
            "#  0x00 03 ff 05 00 01 02 03 04",
            'removed = "Pillow 11 (2024-10-15)"',
            "'01  012 0123    01234'",
            "33471-90901, Hewlet-Packard, June 1989.",
            "version 10.2.33.4415",
            "timestamp 1700000000123",
        ]
        for text in negatives:
            with self.subTest(text=text):
                self.assertEqual(only(text, "phone"), [], scan(text))

    def test_cards(self):
        for card in ["4111 1111 1111 1111", "4111-1111-1111-1111", "5500005555555559", "378282246310005"]:
            with self.subTest(card=card):
                self.assertEqual(values_of(only("card " + card + ".", "credit_card")), [card])

    def test_card_negatives(self):
        for text in ["4111 1111 1111 1112", "1234 5678 9012 3456", "4111 1111-1111 1111", "0x4111111111111111"]:
            with self.subTest(text=text):
                self.assertEqual(only(text, "credit_card"), [])

    def test_iban_in_sentence(self):
        found = scan("pay to TR33 0006 1005 1978 6457 8413 26 FOR rent")
        self.assertEqual(values_of(found), ["TR33 0006 1005 1978 6457 8413 26"])
        self.assertEqual(values_of(scan("IBAN:DE89370400440532013000.")), ["DE89370400440532013000"])

    def test_iban_bad_checksum_ignored(self):
        self.assertEqual(scan("TR33 0006 1005 1978 6457 8413 27"), [])

    def test_national_ids(self):
        self.assertEqual(detectors_of(scan("TC Kimlik: 10000000146")), ["tr_national_id"])
        self.assertEqual(scan("TC Kimlik: 10000000147"), [])
        self.assertEqual(detectors_of(scan("SSN 123-45-6789")), ["us_ssn"])
        self.assertEqual(only("0x19200000192c", "tr_national_id"), [])

    def test_names(self):
        cases = {
            "My name is Ahmet Y\u0131lmaz.": "Ahmet Y\u0131lmaz",
            "Ad Soyad: Mehmet Demir": "Mehmet Demir",
            "Customer: Jane Doe": "Jane Doe",
            "Name: John Smith": "John Smith",
            "Say\u0131n Ay\u015fe Kaya,": "Ay\u015fe Kaya",
            "Dear Maria Lopez,": "Maria Lopez",
        }
        for text, name in cases.items():
            with self.subTest(text=text):
                found = only(text, "person_name")
                self.assertEqual(values_of(found), [name])
                self.assertEqual(found[0]["confidence"], "possible")

    def test_name_negatives(self):
        for text in ["- name: Run Tests", "last_name = None", "customer passwords or tokens",
                     "Employee = NamedTuple('Employee', [])", "Dear Team,", "Hi All"]:
            with self.subTest(text=text):
                self.assertEqual(only(text, "person_name"), [])

    def test_date_of_birth(self):
        self.assertEqual(values_of(scan("Date of birth: 14.03.1990")), ["14.03.1990"])
        self.assertEqual(values_of(scan("Do\u011fum tarihi: 1990-03-14")), ["1990-03-14"])


class NetworkTests(unittest.TestCase):
    def test_ipv4(self):
        found = scan("server 34.120.55.7 and internal 10.0.0.12")
        self.assertEqual(values_of(found), ["34.120.55.7", "10.0.0.12"])
        self.assertEqual([f["severity"] for f in found], ["medium", "low"])

    def test_ipv4_negatives(self):
        negatives = [
            "version 1.2.3.4", '__version__ = "0.5.1.2"', "build 2.0.0.1",
            'COMMON_NAME = ObjectIdentifier("2.5.4.3")', "see section 4.10.22.7",
            "netmask 255.255.255.0", "127.0.0.1", "0.0.0.0", "docs use 192.0.2.10",
            "1.2.840.113549",
        ]
        for text in negatives:
            with self.subTest(text=text):
                self.assertEqual(only(text, "ip_address"), [], scan(text))

    def test_ipv6(self):
        self.assertEqual(values_of(scan("from 2a03:2880:f12f:83:face:b00c:0:25de")),
                         ["2a03:2880:f12f:83:face:b00c:0:25de"])
        for text in ["::1", "path[-2::-1]", "x[2::3]", "12:30:45", "2001:db8::1"]:
            with self.subTest(text=text):
                self.assertEqual(only(text, "ip_address"), [])

    def test_mac(self):
        self.assertEqual(values_of(scan("mac 00:1A:2B:3C:4D:5E")), ["00:1A:2B:3C:4D:5E"])

    def test_home_paths(self):
        self.assertEqual(values_of(scan('File "/home/ahmet/app/main.py"')), ["ahmet"])
        self.assertEqual(values_of(scan("/Users/jane.doe/Desktop")), ["jane.doe"])
        self.assertEqual(values_of(scan("C:\\Users\\mehmet\\AppData")), ["mehmet"])
        self.assertEqual(scan("/home/user/project and /home/runner/work"), [])

    def test_internal_hosts(self):
        self.assertEqual(values_of(scan("connect db.prod.internal:5432")), ["db.prod.internal"])
        self.assertEqual(values_of(scan("Ahmets-MacBook-Pro.local")), ["Ahmets-MacBook-Pro.local"])
        for text in ["threading.local", "if parsed.local is None", "self.internal = 1"]:
            with self.subTest(text=text):
                self.assertEqual(scan(text), [])


class EntropyTests(unittest.TestCase):
    def test_random_string_flagged(self):
        found = scan("Random: Zx9Qw7Er5Ty3Ui1Op8As6Df4Gh2Jk0Lz")
        self.assertEqual(detectors_of(found), ["high_entropy"])
        self.assertEqual(found[0]["confidence"], "possible")

    def test_non_secrets_not_flagged(self):
        negatives = [
            "commit 3f786850e387550fdab836ed7e6dc881de23001b",
            "uuid 123e4567-e89b-12d3-a456-426614174000",
            "examples/03-noisy-bug-report/original.md",
            "ExplodedDeb822SourceEntry(entry)",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ]
        for text in negatives:
            with self.subTest(text=text):
                self.assertEqual(scan(text), [], scan(text))

    def test_base64_blob_lines_not_flagged(self):
        line = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0"
        blob = "\n".join([line] * 4)
        self.assertEqual(only(blob, "high_entropy"), [])


class ScanOptionTests(unittest.TestCase):
    TEXT = "mail jane@acme.io, key AKIA" + "ABCDEFGHIJKLMNOP and 10.0.0.1"

    def test_min_severity(self):
        self.assertEqual(detectors_of(scan(self.TEXT, min_severity="critical")), ["aws_access_key_id"])

    def test_only_and_skip(self):
        self.assertEqual(detectors_of(scan(self.TEXT, only={"contact"})), ["email"])
        self.assertNotIn("email", detectors_of(scan(self.TEXT, skip={"email"})))

    def test_allow(self):
        self.assertNotIn("email", detectors_of(scan(self.TEXT, allow=["jane@acme.io"])))

    def test_already_masked_text_is_quiet(self):
        text = "mail [EMAIL_1], password: [PASSWORD_1], token [REDACTED_TOKEN], ip [IP_2]"
        self.assertEqual(scan(text), [])

    def test_findings_have_positions_and_previews(self):
        found = scan("line one\nmail jane@acme.io")
        self.assertEqual((found[0]["line"], found[0]["col"]), (2, 6))
        self.assertNotIn("jane@acme.io", found[0]["preview"])


if __name__ == "__main__":
    unittest.main()
