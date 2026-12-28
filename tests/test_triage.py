import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
import make_samples
import triage

EXPECTED = {
    "html_smuggling.eml": ["HTML_Smuggling_Blob_Download"],
    "credential_form.eml": ["HTML_Password_Form_External_Post"],
    "svg_redirect.eml": ["SVG_Script_Redirect"],
    "device_code_lure.eml": ["Device_Code_Phishing_Lure"],
    "clean_newsletter.eml": [],
    "clean_logo.eml": [],
    "clean_room_setup.eml": [],
}


class TriageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        make_samples.main()

    def run_on(self, name):
        return triage.triage(ROOT / "samples" / name)

    def test_failed_auth_and_reply_to_mismatch_are_flagged(self):
        flags = " ".join(self.run_on("credential_form.eml")["header_flags"])
        self.assertIn("SPF result: fail", flags)
        self.assertIn("account-check.example", flags)

    def test_clean_email_has_no_header_flags(self):
        self.assertEqual(self.run_on("clean_newsletter.eml")["header_flags"], [])

    def test_urls_are_defanged(self):
        self.assertIn("hxxps://microsoft[.]com/devicelogin", self.run_on("device_code_lure.eml")["urls"])

    def test_attachment_is_hashed(self):
        attachment = self.run_on("html_smuggling.eml")["attachments"][0]
        self.assertEqual(attachment["name"], "form.html")
        self.assertEqual(len(attachment["sha256"]), 64)

    @unittest.skipIf(triage.yara is None, "yara-python is not installed")
    def test_yara_rules(self):
        for name, expected in EXPECTED.items():
            with self.subTest(sample=name):
                self.assertEqual(self.run_on(name)["yara_matches"], expected)


if __name__ == "__main__":
    unittest.main()
