import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from _shared_mirror import dns_cutover as cutover
from _shared_mirror.dns_propagation import Record, Reply


ZONE = "example.com."
PLAN = {"zone": ZONE, "rules": [
    {"name": "_change.example.com", "type": "TXT", "expected": "v2"},
    {"name": "_control.example.com", "type": "TXT", "expected": "stable"},
    {"name": "_retired.example.com", "type": "TXT", "expected": None},
]}
AUTH = ("ns1.example.net.", "ns2.example.net.")
RECURSIVE = ("cloudflare", "google")
NS_COVERAGE = {"nameserver_count": 2, "discovery_status": "noerror", "unusable_nameservers": []}


def txt(name, value, *, ttl=60, authoritative=True):
    return Reply("noerror", authoritative, answers=(Record(name, ttl, "TXT", f'"{value}"'),))


def negative(zone=ZONE, *, status="nxdomain", authoritative=True, ttl=90):
    return Reply(status, authoritative, authority=(Record(
        zone, ttl, "SOA", "ns1.example.net. admin.example.net. 1 3600 600 86400 60",
    ),))


class DnsCutoverTests(unittest.TestCase):
    def setUp(self):
        self.plan, _ = cutover.request_values(cutover.zone_value(PLAN), PLAN)

    def test_exact_pilot_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "authorization.json"
            self.assertFalse(cutover.pilot_allows(config, "a" * 64, ZONE))
            config.write_text(json.dumps({"zone": ZONE, "key_hash": "a" * 64}))
            self.assertTrue(cutover.pilot_allows(config, "a" * 64, ZONE))
            self.assertFalse(cutover.pilot_allows(config, "b" * 64, ZONE))
            self.assertFalse(cutover.pilot_allows(config, "a" * 64, "other.org."))
            config.write_text(config.read_text() + " " * 1024)
            self.assertFalse(cutover.pilot_allows(config, "a" * 64, ZONE))
            config.write_text("{bad")
            self.assertFalse(cutover.pilot_allows(config, "a" * 64, ZONE))

    def test_reject_outside_zone_duplicate_and_malformed_rules(self):
        first, *rest = PLAN["rules"]
        for rules in ([{**first, "name": "_change.notexample.com"}, *rest],
                      [first, {**first, "name": "_CHANGE.EXAMPLE.COM."}, rest[-1]],
                      [first, *rest, {"name": "example.com", "type": "NS", "expected": None}], [first]):
            with self.assertRaises(ValueError):
                cutover.request_values(ZONE, {**PLAN, "rules": rules})

    def test_canonical_records_for_all_supported_types(self):
        cases = [
            ("TXT", "v2", '"v" "2"'),
            ("MX", {"priority": 10, "exchange": "MAIL.EXAMPLE.NET"}, "10 mail.example.net."),
            ("CNAME", "Target.Example.net", "target.example.net."),
            ("A", "192.0.2.1", "192.0.2.1"),
            ("AAAA", "2001:0DB8::1", "2001:db8:0:0::1"),
        ]
        for kind, expected, wire in cases:
            name, kind, expected = cutover.dns.request_values({"name": "_test.example.com", "type": kind, "expected": expected})
            view = cutover._view(AUTH[0], ZONE, name, kind, expected,
                                 Reply("noerror", True, (Record(name, 67, kind, wire),)),
                                 authoritative=True, delegated=False)
            self.assertEqual(view["status"], "matches")
            self.assertEqual(view["records"][0]["ttl_seconds"], 67)

    def test_absence_uses_valid_enclosing_negative_evidence(self):
        name = "_retired.example.com."
        def view(reply):
            return cutover._view(AUTH[0], ZONE, name, "TXT", None, reply, authoritative=True, delegated=False)
        self.assertEqual(view(negative())["status"], "matches")
        self.assertEqual(view(negative())["negative_ttl_seconds"], 60)
        self.assertEqual(view(negative(status="noerror"))["dns_status"], "nodata")
        self.assertEqual(view(negative("sub.example.com."))["status"], "unknown")
        self.assertEqual(view(negative(authoritative=False))["status"], "unknown")
        self.assertEqual(view(Reply("refused", True))["status"], "unknown")
        self.assertEqual(view(Reply("deadline_exceeded"))["status"], "unknown")
        self.assertEqual(view(txt(name, "existing"))["status"], "differs")
        alias = Reply("nxdomain", True, (Record(name, 60, "CNAME", "missing.example.com."),),
                      negative().authority)
        self.assertEqual(view(alias)["dns_status"], "alias")
        alias = Reply("noerror", True, (Record(ZONE, 60, "DNAME", "alias.example.net."),),
                      negative().authority)
        self.assertEqual(view(alias)["status"], "unknown")
        large = txt(name, "x" * 2000)
        self.assertEqual(view(large)["dns_status"], "rrset_limit")

    def snapshot(self, state="after", ttl=60, omitted_authority=False):
        replies = {}
        for name, kind, _ in self.plan:
            sources = [("recursive", source) for source in RECURSIVE]
            if not omitted_authority:
                sources += [("authoritative", source) for source in AUTH]
            for group, source in sources:
                auth = group == "authoritative"
                if name.startswith("_retired") and state != "before":
                    reply = negative(authoritative=auth, ttl=ttl)
                else:
                    value = "v1" if state == "before" or (state == "lag" and source == "google") else "v2"
                    if name.startswith("_control"):
                        value = "stable"
                    elif name.startswith("_retired"):
                        value = "retire-me"
                    reply = txt(name, value, authoritative=auth, ttl=ttl)
                replies[name, kind, group, source] = reply
        return replies

    def observe(self, sample):
        with patch.object(cutover, "_sample", return_value=(NS_COVERAGE, sample)):
            return cutover.observe(ZONE, self.plan)

    def test_delegation_defers_even_if_recursive_has_positive_evidence(self):
        replies = self.snapshot()
        name = self.plan[0][0]
        child = "sub.example.com."
        referral = Reply("noerror", authority=(Record(child, 60, "NS", "ns1.example.net."),))
        self.assertTrue(cutover._referral(referral, ZONE, "target.sub.example.com."))
        replies[name, "TXT", "authoritative", AUTH[0]] = Reply(
            "noerror", authority=(Record(name, 60, "NS", "ns1.example.net."),))
        changed = self.observe(replies)["rules"][0]
        for group in ("authoritative", "recursive"):
            self.assertEqual(changed[group]["status"], "unknown")
            self.assertTrue(all(v["dns_status"] == "child_delegation" for v in changed[group]["views"]))

    def test_authority_disagreement_and_resolver_lag(self):
        sample = self.snapshot("lag")
        first = self.observe(sample)["rules"][0]
        self.assertEqual(first["authoritative"]["status"], "matches")
        self.assertEqual(first["recursive"]["status"], "disagreement")
        self.assertTrue(first["lagging_recursive_sample"])
        name = first["name"]
        sample[name, "TXT", "authoritative", AUTH[0]] = txt(name, "unexpected")
        sample[name, "TXT", "authoritative", AUTH[1]] = txt(name, "different")
        first = self.observe(sample)["rules"][0]
        self.assertEqual(first["authoritative"]["status"], "disagreement")
        self.assertFalse(first["lagging_recursive_sample"])

    def test_diff_round_trip_distinguishes_changed_control_and_deleted(self):
        before = self.observe(self.snapshot("before"))
        after = self.observe(self.snapshot())
        plan, previous = cutover.request_values(ZONE, {**PLAN, "previous_receipt": before})
        self.assertEqual(plan, self.plan)
        report = cutover.with_comparison(after, previous)["comparison"]
        self.assertEqual(report["trust"], "caller_supplied_unverified")
        self.assertEqual([rule["state"] for rule in report["rules"]], ["changed", "unchanged", "changed"])
        self.assertEqual(report["rules"][2]["views"][0]["after"]["dns_status"], "nxdomain")
        again = cutover.with_comparison(self.observe(self.snapshot(ttl=45)), previous)["comparison"]
        self.assertEqual(again, report)
        # A previous response can itself have carried a comparison.
        cutover.request_values(ZONE, {**PLAN, "previous_receipt": cutover.with_comparison(after, previous)})
        self.assertNotIn("comparison", after)

    def test_missing_comparable_sources_is_not_unchanged(self):
        sample = self.observe(self.snapshot(omitted_authority=True))
        _, previous = cutover.request_values(ZONE, {**PLAN, "previous_receipt": sample})
        report = cutover.with_comparison(sample, previous)["comparison"]
        self.assertTrue(all(rule["state"] == "not_comparable" for rule in report["rules"]))

    def test_reject_mismatched_and_malformed_baselines(self):
        receipt = self.observe(self.snapshot())
        for wrong in ({**receipt, "zone": "other.org."}, {**receipt, "rules": []},
                      {**receipt, "plan": [{**PLAN["rules"][0], "expected": "old"}, *PLAN["rules"][1:]]},
                      {**receipt, "observed_utc": "yesterday"}):
            with self.assertRaises(ValueError):
                cutover.request_values(ZONE, {**PLAN, "previous_receipt": wrong})
        receipt["rules"][0]["authoritative"]["views"][0]["records"][0]["value"] = "\ud800"
        with self.assertRaises(ValueError):
            cutover.request_values(ZONE, {**PLAN, "previous_receipt": receipt})


if __name__ == "__main__":
    unittest.main()
