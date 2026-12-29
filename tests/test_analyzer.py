import hashlib
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main  # noqa: E402
from analyzer import analyze, format_duration  # noqa: E402
from breach import breach_count  # noqa: E402
from generator import GROUPS, generate_password  # noqa: E402


def kinds(password, **kwargs):
    return {m.kind for m in analyze(password, **kwargs).matches}


class AnalyzerTests(unittest.TestCase):
    def test_predictable_passwords_are_weak(self):
        for password in ("password", "Password1!", "P@ssw0rd123", "Qwerty123!", "aaaaaaaaaaaa",
                         "abcdefgh1234", "drowssap", "1qaz2wsx3edc", "abcabcabcabc", "Summer2024!"):
            with self.subTest(password):
                self.assertIn(analyze(password).strength, ("Very weak", "Weak"))

    def test_good_passwords_are_strong(self):
        for password in ("xK_9-vR~q2[Lm", "velvet-tractor-oyster-lantern-mosaic"):
            with self.subTest(password):
                self.assertIn(analyze(password).strength, ("Strong", "Very strong"))

    def test_pattern_kinds(self):
        self.assertIn("sequence", kinds("Zq!efghijk"))
        self.assertIn("repeat", kinds("Zq!kkkkkkk"))
        self.assertIn("date", kinds("Zq!14/08/1997"))
        self.assertIn("date", kinds("Zq!1997-08-14"))
        self.assertIn("keyboard", kinds("Zq!sdfghjk"))

    def test_personal_info(self):
        self.assertIn("personal", kinds("Zyxandria77", personal_info=["Zyxandria Smith"]))
        self.assertLess(analyze("Zyxandria77", ["Zyxandria"]).bits, analyze("Zyxandria77").bits)

    def test_edge_cases(self):
        self.assertEqual(analyze("").strength, "Very weak")
        self.assertEqual(analyze("x9$K").strength, "Very weak")
        self.assertGreater(analyze("пароль密碼🔑İß").bits, 0)
        self.assertEqual(analyze("a" * 5000).strength, "Very weak")

    def test_durations(self):
        self.assertEqual(format_duration(0.2), "less than a second")
        self.assertEqual(format_duration(60), "1 minute")
        self.assertEqual(format_duration(1e30), "over a billion years")


class GeneratorTests(unittest.TestCase):
    def test_generated_passwords(self):
        for _ in range(50):
            password = generate_password(16)
            self.assertEqual(len(password), 16)
            self.assertTrue(all(any(c in g for c in password) for g in GROUPS))
        with self.assertRaises(ValueError):
            generate_password(4)


class BreachTests(unittest.TestCase):
    def lookup(self, body):
        with patch("breach.urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.read.return_value = body.encode()
            count = breach_count("password")
        return count, urlopen.call_args.args[0].full_url

    def test_only_hash_prefix_is_sent(self):
        digest = hashlib.sha1(b"password").hexdigest().upper()
        count, url = self.lookup(f"{'0' * 35}:3\r\n{digest[5:]}:42")
        self.assertEqual(count, 42)
        self.assertTrue(url.endswith("/range/" + digest[:5]))

    def test_not_found(self):
        self.assertEqual(self.lookup(f"{'0' * 35}:3")[0], 0)


class CommandLineTests(unittest.TestCase):
    def run_main(self, password, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdin", io.StringIO(password + "\n")), patch("sys.stdout", out), patch("sys.stderr", err):
            code = main.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_password_is_not_echoed(self):
        code, out, _ = self.run_main("Zyxandria1997!")
        self.assertEqual(code, 0)
        self.assertNotIn("Zyxandria", out)
        self.assertNotIn("\\n", out)

    def test_breached_password_is_very_weak(self):
        with patch("main.breach_count", return_value=7):
            _, out, _ = self.run_main("xK_9-vR~q2[Lm", "--check-breach")
        self.assertIn("Very weak", out)

    def test_offline_breach_check_does_not_crash(self):
        with patch("main.breach_count", side_effect=OSError("offline")):
            code, out, err = self.run_main("xK_9-vR~q2[Lm", "--check-breach")
        self.assertEqual(code, 0)
        self.assertIn("skipped", err)
        self.assertNotIn("not found", out)


if __name__ == "__main__":
    unittest.main()
