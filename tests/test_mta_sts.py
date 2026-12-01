import unittest
from unittest.mock import patch

from _shared_mirror import dns_propagation as dns, mta_sts


NAME = "_mta-sts.example.com."
DELEGATE = "_mta-sts.mail.example.net."


def txt(data, owner=NAME):
    return dns.Record(owner, 300, "TXT", data)


def discover(*answers, status="noerror", authority=()):
    return mta_sts._discovery(dns.Reply(status, False, answers, authority), NAME)


class MtaStsTests(unittest.TestCase):
    def test_fragmented_txt_and_extensions(self):
        result = discover(txt('"unrelated"'), txt('"v=STSv1; ext=okay; id=00" "aZ9; "'))
        self.assertEqual(result, ("published", None, "00aZ9", NAME, 300))
        self.assertEqual(discover(txt('"v=STSv1\t; id=A"'))[2], "A")
        self.assertEqual(discover(txt(f'"v=STSv1; id={"b" * 32}"'))[2], "b" * 32)

    def test_unrelated_versions_and_owners(self):
        result = discover(txt('"v=STSv10; id=other"'), txt('"v=stsv1; id=lower"'),
                          txt('"v=STSv1"'), txt('"v=STSv1; id=elsewhere"', owner=DELEGATE))
        self.assertEqual(result[:3], ("not_published", "no_stsv1_record", None))

    def test_malformed_stsv1(self):
        for field in ("", "ID=Ab1", "id=a_b", "id=two words", "id=a; id=b",
                      "id=a; v=STSv1", "id=a;;", "id=a; x=a=b", "id=a; x=bad\\255",
                      "id=" + "a" * 33):
            with self.subTest(field=field):
                result = discover(txt(f'"v=STSv1; {field}"'))
                self.assertEqual(result[:3], ("invalid", "malformed_stsv1_record", None))

    def test_multiple_candidates_are_invalid(self):
        result = discover(txt('"v=STSv1; id=Ab1"'), txt('"v=STSv1; id=another"'))
        self.assertEqual(result[:3], ("invalid", "multiple_stsv1_records", None))

    def test_negative_dns_evidence(self):
        soa = (dns.Record("example.com.", 60, "SOA", "primary.example.com. hostmaster.example.com. 1 2 3 4 5"),)
        for status in ("noerror", "nxdomain"):
            self.assertEqual(discover(status=status, authority=soa)[:3],
                             ("not_published", "no_txt_record", None))
            self.assertEqual(discover(status=status)[0], "unknown")
        self.assertEqual(discover(status="servfail", authority=soa)[0], "unknown")
        self.assertEqual(discover(status="timeout")[0], "unknown")
        self.assertEqual(discover(txt("unquoted"))[:3], ("unknown", "unreadable_txt", None))

    def test_delegation(self):
        alias = dns.Record(NAME, 60, "CNAME", DELEGATE)
        self.assertEqual(discover(alias, txt('"v=STSv1; id=A"', DELEGATE)),
                         ("published", None, "A", DELEGATE, 300))
        self.assertEqual(discover(alias)[0], "unknown")
        self.assertEqual(discover(alias, dns.Record(DELEGATE, 60, "CNAME", NAME))[0], "unknown")
        self.assertEqual(discover(alias, txt('"v=STSv1; id=A"'))[0], "unknown")
        unrelated_soa = (dns.Record("example.com.", 60, "SOA", ""),)
        self.assertEqual(discover(alias, status="nxdomain", authority=unrelated_soa)[0], "unknown")

    def test_input_and_single_recursive_lookup(self):
        self.assertEqual(mta_sts.request_values({"domain": "Example.COM."}), ("example.com", NAME))
        for body in ({}, {"domain": None}, {"domain": "https://example.com"}, {"domain": "_mta-sts.example.com"},
                     {"domain": "127.0.0.1"}, {"domain": "example.com", "id": "abc"},
                     {"domain": ".".join(["a" * 63] * 3 + ["b" * 62])}):
            with self.subTest(body=body), self.assertRaises(ValueError):
                mta_sts.request_values(body)
        with patch.object(dns, "query", return_value=dns.Reply("noerror", False,
                                                               (txt('"v=STSv1; id=001"'),), ())) as query:
            result = mta_sts.observe("example.com", NAME)
        query.assert_called_once_with(dns.RESOLVERS[0][1], NAME, "TXT")
        self.assertEqual(result["policy_id"], "001")
        self.assertEqual(result["scope"], "dns_pointer")
        self.assertEqual(result["resolver"], "cloudflare")
        self.assertTrue(result["observed_utc"].endswith("+00:00"))
