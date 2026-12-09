"""Run with: python -m unittest discover -s tests -v"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzers import analyze_email


class TestEmailSentry(unittest.TestCase):
    def test_suspicious_multipart_message(self):
        payload = (ROOT / "samples/suspicious_invoice.eml").read_bytes()
        report = analyze_email(payload, source="suspicious_invoice.eml")
        ids = {finding["id"] for finding in report["findings"]}
        self.assertEqual(report["level"], "high")
        self.assertEqual(report["score"], 100)
        self.assertIn("SENDER_REPLY_DOMAIN", ids)
        self.assertIn("URL_IP_ADDRESS", ids)
        self.assertIn("URL_LABEL_MISMATCH", ids)
        self.assertIn("DANGEROUS_FILE_EXTENSION", ids)
        self.assertIn("DOUBLE_EXTENSION", ids)
        self.assertIn("PAYMENT_CHANGE", ids)
        self.assertEqual(len(report["links"]), 1)
        self.assertEqual(report["attachments"][0]["filename"], "statement.pdf.exe")
        self.assertEqual(report["authentication_claims"][0]["method"], "SPF")
        self.assertFalse(report["authentication_claims"][0]["verified"])

    def test_normal_message_not_reported_as_safe(self):
        report = analyze_email((ROOT / "samples/simple_newsletter.eml").read_bytes())
        self.assertEqual(report["level"], "low")
        self.assertEqual(report["score"], 0)
        self.assertTrue(report["limitations"])
        self.assertIn("not establish", report["recommendations"][-1])

    def test_header_only(self):
        report = analyze_email(b"From: Me <me@example.com>\nReply-To: nope@another.test\nSubject: Hello\n")
        self.assertTrue(report["header_only"])
        self.assertIn("SENDER_REPLY_DOMAIN", {x["id"] for x in report["findings"]})

    def test_plain_body(self):
        report = analyze_email(b"URGENT: wire transfer to our new bank account")
        self.assertIn("PAYMENT_CHANGE", {x["id"] for x in report["findings"]})

    def test_html_script_is_not_executed_or_followed(self):
        raw = b'From: a@b.test\nContent-Type: text/html\n\n<a href="javascript:alert(1)">Click</a>'
        report = analyze_email(raw)
        self.assertIn("NON_WEB_LINK", {x["id"] for x in report["findings"]})
        self.assertEqual(report["links"], [])

    def test_url_shortener(self):
        report = analyze_email(b"From: a@b.test\n\nSee https://bit.ly/example")
        self.assertIn("URL_SHORTENER", {x["id"] for x in report["findings"]})

    def test_reject_oversize_and_blank(self):
        with self.assertRaises(ValueError):
            analyze_email(b" ")
        with self.assertRaises(ValueError):
            analyze_email(b"x" * (2 * 1024 * 1024 + 1))

    def test_authentication_pass_not_verified(self):
        report = analyze_email(b"From: me@example.com\nAuthentication-Results: foo; spf=pass; dkim=pass\n\nHi")
        self.assertEqual(len(report["authentication_claims"]), 2)
        self.assertFalse(any(x["verified"] for x in report["authentication_claims"]))
        self.assertEqual(report["score"], 0)

    def test_email_address_in_display_name(self):
        report = analyze_email(b'From: "support@trusted.example" <attacker@other.example>\n\nHi')
        self.assertIn("DISPLAY_NAME_EMAIL", {x["id"] for x in report["findings"]})


class TestDomainAccuracy(unittest.TestCase):
    """Same-company subdomains are not alarms; look-alikes and shared hosts still are."""

    @staticmethod
    def ids(raw: bytes) -> set:
        return {x["id"] for x in analyze_email(raw)["findings"]}

    def test_organizational_domain(self):
        from analyzers.domains import organizational_domain as org
        self.assertEqual(org("cio94250.elicit.com"), "elicit.com")
        self.assertEqual(org("mail.shop.example.co.uk"), "example.co.uk")
        self.assertEqual(org("bank-login.vercel.app"), "bank-login.vercel.app")
        self.assertEqual(org("paypal.com.evil.example"), "evil.example")
        self.assertEqual(org("192.0.2.40"), "192.0.2.40")

    def test_return_path_subdomain_not_flagged(self):
        raw = (b"From: Shahid from Elicit <shahid.ahmad@elicit.com>\n"
               b"Return-Path: <bounce@cio94250.elicit.com>\nSubject: Still want Elicit emails?\n\nHi")
        self.assertEqual(analyze_email(raw)["score"], 0)

    def test_return_path_email_service_not_flagged(self):
        raw = b"From: news@shop.example\nReturn-Path: <0100abc@amazonses.com>\n\nHi"
        self.assertNotIn("RETURN_PATH_DOMAIN", self.ids(raw))

    def test_return_path_unrelated_domain_still_flagged(self):
        raw = b"From: billing@vendor.example\nReturn-Path: <x@unrelated.test>\n\nHi"
        self.assertIn("RETURN_PATH_DOMAIN", self.ids(raw))

    def test_reply_to_subdomain_not_flagged(self):
        raw = b"From: team@example.com\nReply-To: help@support.example.com\n\nHi"
        self.assertNotIn("SENDER_REPLY_DOMAIN", self.ids(raw))

    def test_tracking_link_same_company_not_mismatch(self):
        raw = (b"From: news@elicit.com\nContent-Type: text/html\n\n"
               b'<a href="https://click.elicit.com/t/abc">https://elicit.com</a>')
        self.assertNotIn("URL_LABEL_MISMATCH", self.ids(raw))

    def test_lookalike_link_still_mismatch(self):
        raw = (b"From: a@b.test\nContent-Type: text/html\n\n"
               b'<a href="https://paypal.com.account-check.example/login">https://paypal.com</a>')
        self.assertIn("URL_LABEL_MISMATCH", self.ids(raw))

    def test_shared_hosting_subdomains_differ(self):
        raw = (b"From: a@b.test\nContent-Type: text/html\n\n"
               b'<a href="https://bank-login.vercel.app/">https://my-bank.vercel.app</a>')
        self.assertIn("URL_LABEL_MISMATCH", self.ids(raw))


GMAIL_PASS = ("Authentication-Results: mx.google.com;\n dkim=pass header.i=@bank.example;\n"
              " dmarc=pass (p=REJECT) header.from=bank.example\n")
NOTICE = ("From: Bank <noreply@bank.example>\nSubject: Your phone number has been updated\n"
          "Content-Type: text/html; charset=utf-8\n\n"
          "<p>If you made this change, there’s nothing you need to do.</p>"
          "<p>If you didn’t make this change, secure your account immediately: open the app and reset your password.</p>")


class TestContextAndSenderCheck(unittest.TestCase):
    """Wording is judged by its sentence; Gmail's own DMARC result confirms the sender."""

    def analyze(self, text: str) -> dict:
        return analyze_email(text.encode("utf-8"))

    def test_security_notice_from_gmail_verified_sender_scores_zero(self):
        report = self.analyze(GMAIL_PASS + NOTICE)
        self.assertTrue(report["sender_check"]["verified"])
        self.assertEqual(report["score"], 0)

    def test_security_notice_without_verification_is_low(self):
        report = self.analyze(NOTICE)
        self.assertIsNone(report["sender_check"])
        self.assertEqual(report["level"], "low")
        self.assertTrue(report["findings"])  # still shown, at reduced weight
        self.assertTrue(all("security-advice context" in f["evidence"] for f in report["findings"]))

    def test_phishing_copying_notice_wording_still_flagged(self):
        report = self.analyze("From: Bank <alerts@bank-secure.example>\nSubject: Account locked\n\n"
                              "If this wasn't you, click the link below to verify your account within 24 hours "
                              "or your account will be suspended.")
        finding = next(f for f in report["findings"] if f["id"] == "CREDENTIAL_REQUEST")
        self.assertEqual(finding["weight"], 18)

    def test_never_ask_advice_is_not_a_full_request(self):
        report = self.analyze("From: a@shop.example\n\nWe will never ask you to confirm your password by email.")
        finding = next(f for f in report["findings"] if f["id"] == "CREDENTIAL_REQUEST")
        self.assertLess(finding["weight"], 18)

    def test_payment_change_keeps_weight_from_verified_sender(self):
        report = self.analyze(GMAIL_PASS + "From: CFO <cfo@bank.example>\n\nPlease use our new bank account for today's wire transfer.")
        self.assertIn("PAYMENT_CHANGE", {f["id"]: f["weight"] for f in report["findings"]})
        self.assertEqual({f["id"]: f["weight"] for f in report["findings"]}["PAYMENT_CHANGE"], 24)

    def test_gmail_dmarc_fail_is_high(self):
        report = self.analyze(GMAIL_PASS.replace("dmarc=pass", "dmarc=fail") + "From: Bank <noreply@bank.example>\n\nHello")
        self.assertIn("GMAIL_DMARC_FAIL", {f["id"] for f in report["findings"]})
        self.assertFalse(report["sender_check"]["verified"])

    def test_only_gmail_header_is_trusted(self):
        report = self.analyze(GMAIL_PASS.replace("mx.google.com", "mx.attacker.example") + NOTICE)
        self.assertIsNone(report["sender_check"])

    def test_gmail_result_for_other_domain_ignored(self):
        report = self.analyze(GMAIL_PASS + NOTICE.replace("noreply@bank.example", "noreply@other.example"))
        self.assertIsNone(report["sender_check"])

    def test_html_tags_not_scanned_as_words(self):
        report = self.analyze("From: a@b.example\nContent-Type: text/html\n\n"
                              '<div class="urgent-banner" data-x="act now">Monthly newsletter</div>')
        self.assertEqual(report["score"], 0)


if __name__ == "__main__":
    unittest.main()
