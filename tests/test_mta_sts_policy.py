import hashlib
import unittest
from unittest.mock import patch

from _shared_mirror import dns_propagation as dns, mta_sts_policy as sts


NAME = "example.com."
POLICY = "version: STSv1\nmode: enforce\nmax_age: 86400\nmx: *.mail.example.net\nmx: fallback.example.org"


def mx(value, owner=NAME):
    return dns.Record(owner, 60, "MX", value)


def sample(*answers, status="noerror", authority=()):
    reply = dns.Reply(status, False, answers, authority)
    with patch.object(dns, "query", return_value=reply) as query:
        result = sts.observe_mx("example.com")
    query.assert_called_once_with(dns.RESOLVERS[0][1], NAME, "MX")
    return result


class MtaStsPolicyTests(unittest.TestCase):
    def test_receipt_input_hash_and_domain_validation(self):
        body = {"domain": "faß.de", "policy": POLICY}
        domain, policy, sha = sts.request_values(body)
        self.assertEqual(domain, "xn--fa-hia.de")
        self.assertEqual(policy, POLICY)
        self.assertEqual(sha, hashlib.sha256(POLICY.encode()).hexdigest())
        self.assertEqual(sts.receipt(domain, sha, sts.parse(POLICY), sample())["policy_sha256"], sha)
        for invalid in ({"domain": "domain.invalid", "policy": POLICY},
                        {"domain": "https://example.com", "policy": POLICY},
                        {"domain": "example.com", "policy": ""},
                        {"domain": "example.com", "policy": "\ud800"},
                        {"domain": "example.com", "policy": "é" * 32769},
                        {**body, "extra": False}):
            with self.subTest(case=list(invalid)), self.assertRaises(ValueError):
                sts.request_values(invalid)
        sts.request_values({"domain": "example.com", "policy": "é" * 32768})

    def test_parse_first_singleton_crlf_extensions_and_punycode(self):
        text = ("mode:\tenforce  \r\nversion: STSv1\r\nmax_age: 31557600\r\n"
                "mx: *.MAIL.Example.NET\r\nmx: XN--FA-HIA.DE\r\nmx: xn--fa-hia.de\r\n"
                "mode: none\r\nmax_age: ignored\r\nversion: STSv9\r\nfuture: Übung test\r\n")
        policy = sts.parse(text)
        self.assertEqual(policy["mode"], "enforce")
        self.assertEqual(policy["max_age_seconds"], 31557600)
        self.assertEqual(policy["mx_patterns"], ["*.mail.example.net", "xn--fa-hia.de"])
        self.assertEqual(policy["ignored_duplicate_fields"], ["max_age", "mode", "version"])
        self.assertEqual(sts.parse(POLICY.replace("86400", "0000000000"))["max_age_seconds"], 0)

    def test_invalid_fields(self):
        for old, new, code, line in (
            ("version: STSv1", "version: STSv2", "unsupported_version", 1),
            ("mode: enforce", "mode: ENFORCE", "invalid_mode", 2),
            ("max_age: 86400", "max_age: -1", "invalid_max_age", 3),
            ("max_age: 86400", "max_age: 31557601", "invalid_max_age", 3),
            ("max_age: 86400", "max_age: 00000000001", "invalid_max_age", 3),
            ("mx: *.mail.example.net", "mx:*.*.example.net", "invalid_mx_pattern", 4),
            ("mx: *.mail.example.net", "mx:faß.de", "invalid_mx_pattern", 4),
            ("mx: *.mail.example.net", "mx:mail.example.net.", "invalid_mx_pattern", 4),
            ("mx: *.mail.example.net", "mx:*.a_b.net", "invalid_mx_pattern", 4),
            ("mx: *.mail.example.net", "mx: ", "invalid_field_value", 4),
            ("mx: *.mail.example.net", " bad: x", "invalid_field", 4),
            ("mx: *.mail.example.net", "future: x\rY", "invalid_field_value", 4),
            ("mx: *.mail.example.net", "", "invalid_field", 4),
            ("mx: *.mail.example.net", "mx: a\t.b.net", "invalid_field_value", 4),
        ):
            with self.subTest(new=new), self.assertRaises(sts.PolicyError) as problem:
                sts.parse(POLICY.replace(old, new))
            self.assertEqual(problem.exception.issue, {"code": code, "line": line})

    def test_missing_fields_and_none_mode(self):
        for line in ("version: STSv1", "mode: enforce", "max_age: 86400"):
            field = line.partition(":")[0]
            with self.subTest(field=field), self.assertRaises(sts.PolicyError) as problem:
                sts.parse(POLICY.replace(line + "\n", ""))
            self.assertEqual(problem.exception.issue, {"code": "missing_" + field, "line": None})
        with self.assertRaises(sts.PolicyError) as problem:
            sts.parse("version: STSv1\nmode: testing\nmax_age: 0")
        self.assertEqual(problem.exception.issue["code"], "missing_mx")
        policy = sts.parse("version: STSv1\nmode: none\nmax_age: 0")
        self.assertEqual(sts.coverage(policy, None)["status"], "not_applicable")
        self.assertEqual(sts.coverage({"status": "invalid"}, None)["status"], "not_checked")

    def test_exact_and_one_leftmost_label_matching(self):
        policy = sts.parse(POLICY)
        passing = [mx("10 ONE.MAIL.EXAMPLE.NET."), mx("20 fallback.example.org.")]
        all_matched = sts.coverage(policy, sample(*passing))
        self.assertEqual(all_matched["status"], "all_matched")
        self.assertEqual(all_matched["matched_count"], 2)
        self.assertEqual([item["matched_pattern"] for item in all_matched["records"]],
                         ["*.mail.example.net", "fallback.example.org"])
        failing = [mx("5 mail.example.net."), mx("30 a.b.mail.example.net."),
                   mx("40 a.evilmail.example.net."), mx("50 fallback.example.org.evil.net.")]
        self.assertEqual(sts.coverage(policy, sample(*passing, *failing))["status"], "some_unmatched")
        unmatched = sts.coverage(policy, sample(*failing))
        self.assertEqual(unmatched["status"], "none_matched")
        self.assertTrue(all(item["matched_pattern"] is None for item in unmatched["records"]))

    def test_dns_negative_unknown_and_null_mx(self):
        policy = sts.parse(POLICY)
        soa = (dns.Record(NAME, 60, "SOA", ""),)
        for value, expected in ((sample(authority=soa), "no_explicit_mx"),
                                (sample(status="nxdomain", authority=soa), "mx_name_not_found"),
                                (sample(mx("0 .")), "null_mx"),
                                (sample(), "unknown"), (sample(status="servfail", authority=soa), "unknown")):
            with self.subTest(expected=expected, sample=value):
                result = sts.coverage(policy, value)
                self.assertEqual(result["status"], expected)
                self.assertIsNone(result["matched_count"])
                self.assertEqual(result["records"], [])
        self.assertEqual(sample(mx("0 ."), mx("10 mail.example.com."))["reason"], "invalid_null_mx")
        self.assertEqual(sample(mx("5 ."))["reason"], "invalid_null_mx")
        self.assertEqual(sample(mx("65536 host.example.com."))["reason"], "invalid_mx_records")

    def test_cname_coverage_and_partial_answer(self):
        target = "alias.example.org."
        alias = dns.Record(NAME, 60, "CNAME", target)
        policy = sts.parse(POLICY)
        match = sts.coverage(policy, sample(alias, mx("10 one.mail.example.net.", owner=target)))
        self.assertEqual(match["status"], "all_matched")
        self.assertEqual(match["effective_name"], target)
        self.assertEqual(sts.coverage(policy, sample(alias, mx("10 one.mail.example.net.")))["status"], "unknown")
