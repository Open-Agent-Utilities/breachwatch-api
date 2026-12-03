"""Fixed DNS observations and DMARC aggregate reports for the cutover walkthrough."""

from . import dmarc_cutover, dns_cutover, dns_propagation as dns


DESCRIPTION = "Try DNS and DMARC cutovers with fixed examples. No DNS changes or uploaded reports are needed."
SCENARIOS = ("dns_match", "dns_mismatch", "dmarc_comparable", "dmarc_inconclusive")
SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["scenario"],
    "properties": {"scenario": {"type": "string", "enum": list(SCENARIOS)}},
}

ZONE = "example.com."
DAY = 86400
CUTOVER = 1704153600  # 2 January 2024 at 00:00 UTC
OBSERVED = "2024-01-03T00:00:00+00:00"


def request_values(body):
    if set(body) != {"scenario"} or body["scenario"] not in SCENARIOS:
        raise ValueError("Send one of dns_match, dns_mismatch, dmarc_comparable or dmarc_inconclusive as scenario.")
    return body["scenario"]


def _dns_example(mismatch):
    dmarc_owner = "_dmarc." + ZONE
    desired = "v=DMARC1; p=reject"
    spf = "v=spf1 -all"
    mx = "mail." + ZONE
    plan, _ = dns_cutover.request_values(ZONE, {"rules": [
        {"name": dmarc_owner, "type": "TXT", "expected": desired},
        {"name": ZONE, "type": "TXT", "expected": spf},
        {"name": ZONE, "type": "MX", "expected": {"priority": 10, "exchange": mx}},
    ]})
    records = (
        dns.Record(dmarc_owner, 300, "TXT", '"v=DMARC1; p=quarantine"' if mismatch else f'"{desired}"'),
        dns.Record(ZONE, 300, "TXT", f'"{spf}"'),
        dns.Record(ZONE, 300, "MX", f"10 {mx}"),
    )
    samples = {
        (record.owner, record.kind, group, f"fixture-{group}-{number}"):
        dns.Reply("noerror", authoritative=group == "authoritative", answers=(record,))
        for record in records for group in ("authoritative", "recursive") for number in (1, 2)
    }
    coverage = {"nameserver_count": 2, "discovery_status": "noerror", "unusable_nameservers": []}
    receipt = dns_cutover.receipt_from_samples(ZONE, plan, coverage, samples, observed=OBSERVED)
    rules = [
        {**planned, "authoritative": checked["authoritative"]["status"], "recursive": checked["recursive"]["status"],
         "observed": [record["value"] for record in checked["authoritative"]["views"][0]["records"]]}
        for planned, checked in zip(receipt["plan"], receipt["rules"], strict=True)
    ]
    statuses = {rule[group] for rule in rules for group in ("authoritative", "recursive")}
    status = "match" if statuses == {"matches"} else "mismatch" if "differs" in statuses else "inconclusive"
    return {"status": status, "rules": rules}


def _report(name, start, aligned, total):
    rows = "".join(
        f"<record><row><count>{count}</count>"
        f"<policy_evaluated><spf>{spf}</spf><dkim>fail</dkim></policy_evaluated></row>"
        f"<identifiers><header_from>{ZONE}</header_from></identifiers></record>"
        for count, spf in ((aligned, "pass"), (total - aligned, "fail"))
    )
    return (
        "<feedback><report_metadata><org_name>Fixture receiver</org_name>"
        f"<email>receiver@example.com</email><report_id>{name}</report_id>"
        f"<date_range><begin>{start}</begin><end>{start + DAY}</end></date_range></report_metadata>"
        f"<policy_published><domain>{ZONE}</domain></policy_published>{rows}</feedback>"
    )


def run(scenario):
    receipt = {"scenario": scenario, "provenance": "synthetic_fixture", "fixture_zone": ZONE,
               "fixture_observed_utc": OBSERVED}
    if scenario in ("dns_match", "dns_mismatch"):
        return {**receipt, **_dns_example(scenario == "dns_mismatch")}

    thin = scenario == "dmarc_inconclusive"
    documents = (_report("before", CUTOVER - DAY, 85, 120),
                 _report("after", CUTOVER, 14 if thin else 110, 16 if thin else 120))
    comparison, _ = dmarc_cutover._compare_reports(ZONE, CUTOVER, documents, OBSERVED)
    return {**receipt, "fixture_cutover_utc": dmarc_cutover._iso(CUTOVER), **comparison}
