import unittest
from unittest.mock import patch

from _shared_mirror import dns_propagation as dns, mta_sts, tls_rpt


NAME = "_smtp._tls.example.com."
ALIAS = "_smtp._tls.example.net."


def txt(data, owner=NAME):
    return dns.Record(owner, 300, "TXT", data)


def observation(*answers, status="noerror", authority=()):
    reply = dns.Reply(status, False, answers, authority)
    with patch.object(dns, "query", return_value=reply) as query:
        report = tls_rpt.observe("example.com", NAME)
    query.assert_called_once_with(dns.RESOLVERS[0][1], NAME, "TXT")
    return report


class TlsReportingTests(unittest.TestCase):
    def test_fragmented_lists_repeated_fields_and_extensions(self):
        report = observation(
            txt('"unrelated"'),
            txt('"v=TLSRPTv1; x=useful; rua=mailto:a@" "example.com , " '
                '"HTTPS://report.example.net/ingest?q=a%2Cb%3Bc%21d&k=v; " '
                '"rua=mailto:?to=b@example.org;"'),
        )
        self.assertEqual(report["status"], "published")
        self.assertEqual(report["reason"], None)
        self.assertEqual(report["destinations"], [
            {"scheme": "mailto", "uri": "mailto:a@example.com"},
            {"scheme": "https", "uri": "HTTPS://report.example.net/ingest?q=a%2Cb%3Bc%21d&k=v"},
            {"scheme": "mailto", "uri": "mailto:?to=b@example.org"},
        ])
        self.assertEqual(report["txt_ttl_seconds"], 300)
        self.assertEqual(report["scope"], "dns_reporting_destinations")
        self.assertEqual(report["effective_name"], NAME)
        self.assertTrue(report["observed_utc"].endswith("+00:00"))

    def test_supported_uri_forms_and_unsupported_count(self):
        report = observation(txt('"v=TLSRPTv1;rua=mailto:%22a%2Cb%22@example.com,'
                                 'https://[2001:db8::1]:443/report,ftp://example.com/report"'))
        self.assertEqual(report["status"], "published")
        self.assertEqual([item["scheme"] for item in report["destinations"]], ["mailto", "https"])
        self.assertEqual(report["unsupported_destination_count"], 1)
        report = observation(txt('"v=TLSRPTv1; rua=ftp://example.org/report"'))
        self.assertEqual(report["status"], "invalid")
        self.assertEqual(report["reason"], "no_supported_destinations")
        self.assertEqual(report["destinations"], [])
        self.assertEqual(report["unsupported_destination_count"], 1)

    def test_mailto_recipient_lists_preserve_escaped_and_quoted_commas(self):
        uris = ["mailto:a@example.com%2Cb@example.org",
                "mailto:?to=%22a%2Cb%22@example.com%2cother@example.org",
                "mailto:%22a%5C%22%2Cb%22@example.net%2Cother@example.org"]
        report = observation(txt(f'"v=TLSRPTv1;rua={",".join(uris)}"'))
        self.assertEqual(report["status"], "published")
        self.assertEqual([destination["uri"] for destination in report["destinations"]], uris)
        report = observation(txt('"v=TLSRPTv1;rua=mailto:a@example.com%2C"'))
        self.assertEqual(report["reason"], "malformed_tlsrptv1_record")

    def test_invalid_rua_and_record(self):
        for field in ("missing=rua", "rua=", "rua=relative/path", "rua=mailto:missing-domain",
                      "rua=mailto:?subject=x", "rua=mailto:a@example.com?bad", "rua=mailto:a%0A@example.com",
                      "rua=https:///no-host", "rua=https://user@example.com", "rua=https://example.com:bad",
                      "rua=https://[::1]junk/", "rua=https://example.com:65536",
                      "rua=https://example.com/bad%encoding", "rua=https://example.com/a!",
                      "rua=https://example.com/foo,", "rua=https://example.com/x; v=TLSRPTv1",
                      "rua=mailto:a@example.com,https://example.com:%20"):
            with self.subTest(field=field):
                report = observation(txt(f'"v=TLSRPTv1;{field}"'))
                self.assertEqual(report["status"], "invalid")
                self.assertEqual(report["reason"], "malformed_tlsrptv1_record")
                self.assertEqual(report["destinations"], [])

    def test_record_selection(self):
        expected = 'v=TLSRPTv1;rua=mailto:a@example.com'
        report = observation(txt(f'"{expected}"'), txt('"v=TLSRPTv1;rua=https://example.com"'))
        self.assertEqual(report["reason"], "multiple_tlsrptv1_records")
        report = observation(txt('"v=TLSRPTv2;rua=mailto:a@example.com"'), txt(f'"{expected}"', ALIAS))
        self.assertEqual(report["reason"], "no_tlsrptv1_record")
        self.assertEqual(report["status"], "not_published")
        self.assertEqual(observation(txt('"v=TLSRPTv1\t;rua=mailto:a@example.com"'))["status"], "published")

    def test_unknown_and_conclusive_absence(self):
        soa = (dns.Record("example.com.", 60, "SOA", ""),)
        for status in ("nxdomain", "noerror"):
            self.assertEqual(observation(status=status, authority=soa)["reason"], "no_txt_record")
            self.assertEqual(observation(status=status)["status"], "unknown")
        self.assertEqual(observation(status="servfail", authority=soa)["status"], "unknown")
        self.assertEqual(observation(txt("unquoted"))["reason"], "unreadable_txt")
        with patch.object(tls_rpt.mail_routing, "idna", None):
            report = observation(txt('"v=TLSRPTv1;rua=mailto:name@example.com"'))
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["reason"], "uri_validation_unavailable")

    def test_delegation_and_domain_input(self):
        alias = dns.Record(NAME, 60, "CNAME", ALIAS)
        report = observation(alias, txt('"v=TLSRPTv1;rua=https://example.net/report"', ALIAS))
        self.assertEqual(report["effective_name"], ALIAS)
        self.assertEqual(report["status"], "published")
        self.assertEqual(observation(alias)["status"], "unknown")
        self.assertEqual(observation(alias, dns.Record(ALIAS, 60, "CNAME", NAME))["status"], "unknown")
        self.assertEqual(tls_rpt.request_values({"domain": "Example.COM."}), ("example.com", NAME))
        self.assertEqual(tls_rpt.request_values({"domain": "faß.de"}),
                         ("xn--fa-hia.de", "_smtp._tls.xn--fa-hia.de."))
        self.assertEqual(mta_sts.request_values({"domain": "faß.de"}),
                         ("xn--fa-hia.de", "_mta-sts.xn--fa-hia.de."))
        for body in ({}, {"domain": None}, {"domain": "https://example.com"}, {"domain": NAME},
                     {"domain": "example.com", "other": "ignored"},
                     {"domain": ".".join(["a" * 63] * 3 + ["b" * 62])}):
            with self.subTest(body=body), self.assertRaises(ValueError):
                tls_rpt.request_values(body)
