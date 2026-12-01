"""DMARC comparison coverage, exact-zone and untrusted XML regression cases."""
from datetime import datetime, timezone
import json
from unittest import TestCase
from unittest.mock import patch

from _shared_mirror import dmarc_cutover as dmarc


ZONE = "example.com."
DAY = 86400
CUTOVER = 1_779_840_000
AUTH = {"status": "verified", "method": "dns_txt"}


def report(name, begin, end, rows, *, domain="example.com", receiver="Mailbox Lab",
           contact="reports@receiver.example", namespace=False, error=""):
    parts = []
    for count, spf, dkim, author in rows:
        parts.append(f"""<record><row><source_ip>192.0.2.77</source_ip><count>{count}</count>
          <policy_evaluated><disposition>none</disposition><dkim>{dkim}</dkim><spf>{spf}</spf></policy_evaluated>
        </row><identifiers><header_from>{author}</header_from></identifiers>
        <auth_results><spf><domain>unaligned.example</domain><result>pass</result></spf></auth_results>
        </record>""")
    ns = ' xmlns="urn:ietf:params:xml:ns:dmarc-2.0"' if namespace else ""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
      <feedback{ns}><report_metadata><org_name>{receiver}</org_name><email>{contact}</email><report_id>{name}</report_id>
      <date_range><begin>{begin}</begin><end>{end}</end></date_range>{error}</report_metadata>
      <policy_published><domain>{domain}</domain><adkim>r</adkim><aspf>r</aspf><p>none</p></policy_published>
      {''.join(parts)}</feedback>"""


ROWS = [(100, "pass", "fail", ZONE)]
BASELINE = report("private-id-before", CUTOVER - DAY, CUTOVER - 1, ROWS)
AFTER = report("private-id-after", CUTOVER, CUTOVER + DAY - 1, ROWS, namespace=True)


class DmarcCutoverTests(TestCase):
    def compare(self, before=BASELINE, after=AFTER, *, auth=AUTH, cutover=CUTOVER):
        return dmarc.compare(ZONE, cutover, (before, after), auth)

    def test_exact_author_and_weighted_policy_alignment(self):
        before = report("before", CUTOVER - DAY, CUTOVER - 1, [
            (30, "pass", "fail", ZONE), (20, "fail", "pass", ZONE),
            (20, "pass", "pass", ZONE), (30, "fail", "fail", ZONE),
            (500, "pass", "pass", "delegated.example.com"),
        ])
        after = report("after", CUTOVER, CUTOVER + DAY - 1, [
            (20, "pass", "fail", ZONE), (50, "fail", "pass", ZONE),
            (30, "pass", "pass", ZONE), (20, "fail", "fail", ZONE),
        ], namespace=True)
        result = self.compare(before, after)
        self.assertEqual(result["status"], "comparable")
        self.assertEqual(result["before"]["excluded_messages"], 500)
        self.assertEqual(result["before"]["in_scope_messages"], 100)
        self.assertEqual(result["before"]["alignment"]["dmarc"]["aligned_messages"], 70)
        self.assertEqual(result["after"]["alignment"]["dmarc"]["aligned_messages"], 100)
        self.assertEqual(result["changes"]["spf"], {"direction": "decreased", "delta_percentage_points": -8.333333})
        self.assertEqual(result["changes"]["dkim"], {"direction": "increased", "delta_percentage_points": 26.666667})
        self.assertEqual(result["changes"]["dmarc"], {"direction": "increased", "delta_percentage_points": 13.333333})
        serialized = json.dumps(result)
        for hidden in ("receiver.example", "Mailbox Lab", "192.0.2.77", "delegated.example", "auth_results"):
            self.assertNotIn(hidden, serialized)

    def test_no_delta_for_missing_reports_or_too_few_in_scope_messages(self):
        thin = report("thin", CUTOVER, CUTOVER + DAY - 1,
                      [(99, "pass", "pass", ZONE), (1000, "pass", "pass", "sub.example.com")])
        outcome = self.compare(None, thin)
        self.assertEqual(outcome["status"], "inconclusive")
        self.assertEqual(outcome["reasons"], ["before_report_missing", "after_insufficient_messages"])
        self.assertIsNone(outcome["changes"])
        self.assertEqual(outcome["after"]["excluded_messages"], 1000)
        self.assertIsNone(outcome["before"])

    def test_pair_requires_matching_receivers_and_distinct_reports(self):
        cases = [
            (report("other", CUTOVER, CUTOVER + DAY - 1, ROWS, contact="other@receiver.example"),
             "receiver_mismatch"),
            (report("private-id-before", CUTOVER, CUTOVER + DAY - 1, ROWS), "duplicate_report"),
            (report("error", CUTOVER, CUTOVER + DAY - 1, ROWS, error="<error>receiver detail</error>"),
             "after_receiver_reported_error"),
            (report("child", CUTOVER, CUTOVER + DAY - 1, ROWS, domain="child.example.com"),
             "after_policy_zone_mismatch"),
        ]
        for after, wanted in cases:
            with self.subTest(wanted=wanted):
                outcome = self.compare(after=after)
                self.assertEqual(outcome["status"], "inconclusive")
                self.assertIn(wanted, outcome["reasons"])
                self.assertIsNone(outcome["changes"])
                self.assertNotIn("receiver detail", json.dumps(outcome))

    def test_common_endpoint_conventions_gap_and_overlapping_windows(self):
        exclusive_before = report("exclusive-before", CUTOVER - DAY, CUTOVER, ROWS)
        exclusive_after = report("exclusive-after", CUTOVER, CUTOVER + DAY, ROWS)
        self.assertEqual(self.compare(exclusive_before, exclusive_after)["status"], "comparable")
        next_full = report("after", CUTOVER + DAY, CUTOVER + 2 * DAY - 1, ROWS)
        self.assertEqual(self.compare(after=next_full, cutover=CUTOVER + DAY // 2)["status"], "comparable")
        cases = [
            (report("overlap", CUTOVER - 100, CUTOVER + DAY - 101, ROWS), "windows_overlap"),
            (report("short", CUTOVER, CUTOVER + 3599, ROWS), "window_duration_mismatch"),
            (report("far", CUTOVER + 3 * DAY, CUTOVER + 4 * DAY - 1, ROWS), "window_gap_too_large"),
        ]
        for after, reason in cases:
            with self.subTest(reason=reason):
                result = self.compare(after=after)
                self.assertIn(reason, result["reasons"])
                self.assertIsNone(result["changes"])
        self.assertIn("windows_do_not_bracket_cutover", self.compare(cutover=CUTOVER + 1)["reasons"])
        with patch.object(dmarc, "utc_now", return_value=datetime.fromtimestamp(CUTOVER, timezone.utc).isoformat()):
            self.assertIn("report_window_not_complete", self.compare()["reasons"])

    def test_malformed_and_oversized_xml_never_emit_a_delta(self):
        bad_docs = [
            (BASELINE.replace("<count>100</count>", "<count>-1</count>"), "invalid_report"),
            (BASELINE.replace("<count>100</count>", "<count>100</count><count>120</count>"), "invalid_report"),
            (BASELINE.replace("<spf>pass</spf>", "<spf>neutral</spf>"), "invalid_report"),
            (BASELINE.replace("example.com.", "not a domain"), "invalid_report"),
            (BASELINE.replace("<feedback>", '<feedback xmlns="urn:other">'), "unsupported_report_format"),
            ("<feedback>" + "<item>" * 33 + "</item>" * 33 + "</feedback>", "report_limit_exceeded"),
            ("<feedback>" + "é" * 70000 + "</feedback>", "report_limit_exceeded"),
            ('<!DOCTYPE feedback [<!ENTITY fixture "sample">]><feedback/>', "forbidden_xml"),
            ("<feedback>\x00</feedback>", "invalid_report"),
        ]
        for xml, reason in bad_docs:
            with self.subTest(reason=reason):
                result = self.compare(before=xml)
                self.assertIn("before_" + reason, result["reasons"])
                self.assertIsNone(result["before"])
                self.assertIsNone(result["changes"])

    def test_unverified_zone_is_never_parsed(self):
        with patch.object(dmarc, "_parse") as parser:
            outcome = self.compare(auth={"status": "required", "challenge": {"record": ZONE}})
            self.assertEqual(outcome["status"], "authorization_required")
            self.assertIsNone(outcome["before"])
            outcome = self.compare(auth={"status": "unknown", "reason": "ownership_dns_unavailable"})
            self.assertEqual(outcome["reasons"], ["zone_proof_unavailable"])
            self.assertEqual(outcome["status"], "inconclusive")
            parser.assert_not_called()

    def test_request_has_exact_zone_and_utc_timestamp(self):
        stamp = datetime.fromtimestamp(CUTOVER, timezone.utc).isoformat().replace("+00:00", "Z")
        request = {"zone": "Example.COM", "cutover_utc": stamp}
        self.assertEqual(dmarc.request_values(request), (ZONE, CUTOVER, (None, None)))
        for change in ({"zone": "_dmarc.example.com"}, {"cutover_utc": "2026-01-01"},
                       {"cutover_utc": stamp[:-1] + "+01:00"}, {"after_xml": []},
                       {"before_xml": "x" * (dmarc.MAX_XML_BYTES + 1)}, {"receiver": "untrusted"}):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                dmarc.request_values({**request, **change})
