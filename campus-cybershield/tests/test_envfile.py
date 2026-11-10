import os
import tempfile
import unittest

from cybershield import load_settings
from cybershield.envfile import load_env_file, parse_env_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class EnvFile(unittest.TestCase):
    def test_parsing(self):
        text = '# comment\n\nA=1\nexport B = two words \nC="quoted value"\nD=\'single\'\nE=\nnot a line\n F=with=equals\n'
        self.assertEqual(parse_env_text(text), {"A": "1", "B": "two words", "C": "quoted value", "D": "single", "E": "", "F": "with=equals"})

    def test_does_not_override_real_environment(self):
        path = os.path.join(tempfile.mkdtemp(), ".env")
        with open(path, "w") as fh:
            fh.write("KEEP=from_file\nNEW=from_file\n")
        environ = {"KEEP": "from_environment"}
        self.assertEqual(load_env_file(path, environ), ["NEW"])
        self.assertEqual(environ, {"KEEP": "from_environment", "NEW": "from_file"})

    def test_missing_file_is_fine(self):
        self.assertEqual(load_env_file("/nonexistent/.env", {}), [])

    def test_env_example_loads_and_yields_a_valid_development_configuration(self):
        environ = {}
        loaded = load_env_file(os.path.join(ROOT, ".env.example"), environ)
        self.assertIn("SMTP_HOST", loaded)
        s = load_settings(environ)  # every value in the shipped example must be accepted as-is
        self.assertEqual((s.smtp_host, s.smtp_port, s.smtp_use_tls, s.smtp_use_ssl), ("smtp.gmail.com", 587, True, False))
        self.assertEqual(s.mail_backend, "smtp")
        self.assertFalse(s.smtp_configured)  # username/password/from still blank: reported, not faked
        self.assertTrue(os.path.isabs(s.database_path))

    def test_quoted_gmail_app_password_with_spaces_works(self):
        environ = {}
        path = os.path.join(tempfile.mkdtemp(), ".env")
        with open(path, "w") as fh:
            fh.write('SMTP_HOST=smtp.gmail.com\nSMTP_USERNAME=a@gmail.com\nSMTP_FROM_EMAIL=a@gmail.com\nSMTP_PASSWORD="abcd efgh ijkl mnop"\n')
        load_env_file(path, environ)
        s = load_settings(environ)
        self.assertTrue(s.smtp_configured)
        self.assertEqual(s.smtp_password, "abcdefghijklmnop")


if __name__ == "__main__":
    unittest.main()
