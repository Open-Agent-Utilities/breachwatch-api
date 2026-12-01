import hashlib
import unittest

from _shared_mirror import mail_transport


POLICY = "version: STSv1\nmode: enforce\nmax_age: 86400\nmx: *.example.net"


class MailTransportInputTests(unittest.TestCase):
    def test_dns_only_does_not_prepare_mx_or_serving(self):
        result = mail_transport.request_values({"domain": "faß.de"})
        self.assertEqual(result.domain, "xn--fa-hia.de")
        self.assertEqual(result.pointer_name, "_mta-sts.xn--fa-hia.de.")
        self.assertEqual(result.reporting_name, "_smtp._tls.xn--fa-hia.de.")
        self.assertIsNone(result.policy)
        self.assertIsNone(result.policy_sha256)
        self.assertIsNone(result.proof_name)

    def test_policy_and_serving_use_the_same_reviewed_text_digest(self):
        text = POLICY.replace("\n", "\r\n")
        body = {"domain": "Example.COM.", "policy": text}
        review = mail_transport.request_values(body)
        serving = mail_transport.request_values({**body, "include_serving": True})
        self.assertEqual(review.policy["mode"], "enforce")
        self.assertEqual(review.policy, serving.policy)
        self.assertEqual(review.policy_sha256, hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(serving.policy_sha256, review.policy_sha256)
        self.assertIsNone(review.proof_name)
        self.assertEqual(serving.proof_name, "_open-agents-mta-sts.example.com.")

    def test_invalid_policy_is_reviewed_without_rejecting_dns_inputs(self):
        result = mail_transport.request_values({"domain": "example.com", "policy": "version: STSv0",
                                                "include_serving": True})
        self.assertEqual(result.domain, "example.com")
        self.assertEqual(result.policy, {"status": "invalid", "issue": {"code": "unsupported_version", "line": 1}})

    def test_invalid_options_and_policy_body(self):
        for body in ({}, {"domain": "https://example.com"}, {"domain": "example.com", "include_serving": True},
                     {"domain": "example.com", "include_serving": 1, "policy": POLICY},
                     {"domain": "example.com", "include_serving": "true", "policy": POLICY},
                     {"domain": "example.com", "include_serving": None, "policy": POLICY},
                     {"domain": "example.com", "policy": None},
                     {"domain": "example.com", "policy": "é" * 32769},
                     {"domain": "example.com", "expected_policy_sha256": "1" * 64}):
            with self.subTest(fields=list(body)), self.assertRaises(ValueError):
                mail_transport.request_values(body)
