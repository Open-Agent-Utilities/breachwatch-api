"""Bounded comparisons of aggregate DMARC reports from one declared receiver."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from xml.etree import ElementTree as ET

from . import dns_cutover
from .public_utility import utc_now


DESCRIPTION = ("Compare one before and one after DMARC aggregate XML report for an exact, "
               "caller-verified DNS zone. Returns coverage and alignment changes or typed inconclusive reasons.")
MAX_XML_BYTES = 128 * 1024
MAX_BODY_BYTES = 384 * 1024
MIN_MESSAGES = 100
MAX_WINDOW_SECONDS = 7 * 86400
NAMESPACE = "{urn:ietf:params:xml:ns:dmarc-2.0}"
METRICS = ("spf", "dkim", "dmarc")
UTC_SECONDS = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|\+00:00)")
NUMBER = re.compile(r"[0-9]{1,10}")
REPORT_SCHEMA = {
    "anyOf": [{"type": "string", "maxLength": MAX_XML_BYTES}, {"type": "null"}],
    "description": "Uncompressed DMARC aggregate XML. Omit or set null if unavailable.",
}
SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["zone", "cutover_utc"],
    "properties": {
        "zone": {"type": "string", "maxLength": 254, "description": "Exact DNS cutover zone."},
        "cutover_utc": {"type": "string", "maxLength": 25, "pattern": "^" + UTC_SECONDS.pattern + "$",
                        "description": "UTC cutover timestamp to the second."},
        "before_xml": REPORT_SCHEMA,
        "after_xml": REPORT_SCHEMA,
    },
}


class ReportProblem(ValueError):
    pass


class BoundedTree(ET.TreeBuilder):
    def __init__(self):
        super().__init__()
        self.depth = 0
        self.nodes = 0

    def start(self, tag, attributes):
        self.depth += 1
        self.nodes += 1
        if self.depth > 32 or self.nodes > 12000:
            raise ReportProblem("report_limit_exceeded")
        return super().start(tag, attributes)

    def end(self, tag):
        self.depth -= 1
        return super().end(tag)

    def doctype(self, _name, _public_id, _system_id):
        raise ReportProblem("forbidden_xml")


@dataclass(frozen=True)
class Report:
    receiver: tuple[str, str]
    report_id: str
    begin: int
    end: int
    messages: int
    excluded: int
    aligned: tuple[int, int, int]
    declared_error: bool


def request_values(body):
    if set(body) - SCHEMA["properties"].keys() or not {"zone", "cutover_utc"} <= body.keys():
        raise ValueError("Send zone and cutover_utc, with before_xml and after_xml when available.")
    zone = dns_cutover.zone_value({"zone": body["zone"]})
    time_value = body["cutover_utc"]
    if not isinstance(time_value, str) or not UTC_SECONDS.fullmatch(time_value):
        raise ValueError("Use a UTC cutover timestamp to the second.")
    try:
        cutover = datetime.fromisoformat(time_value.replace("Z", "+00:00"))
        seconds = int(cutover.timestamp())
    except (ValueError, OverflowError):
        raise ValueError("Use a valid UTC cutover timestamp.") from None
    if not 0 <= seconds <= 9_999_999_999:
        raise ValueError("The cutover timestamp is out of range.")
    reports = (body.get("before_xml"), body.get("after_xml"))
    if any(xml is not None and (not isinstance(xml, str) or len(xml) > MAX_XML_BYTES) for xml in reports):
        raise ValueError("Supply each report as plain XML text of up to 128 KiB, or null.")
    return zone, seconds, reports


def _one(parent, name):
    matches = parent.findall(name)
    if len(matches) != 1:
        raise ReportProblem("invalid_report")
    return matches[0]


def _text(parent, name, limit):
    field = _one(parent, name)
    value = (field.text or "").strip()
    if len(field) or not 1 <= len(value) <= limit:
        raise ReportProblem("invalid_report")
    return value


def _number(parent, name):
    text = _text(parent, name, 10)
    if not NUMBER.fullmatch(text):
        raise ReportProblem("invalid_report")
    return int(text)


def _domain(parent, name):
    try:
        return dns_cutover.zone_value({"zone": _text(parent, name, 254)})
    except ValueError:
        raise ReportProblem("invalid_report") from None


def _parse(xml, zone):
    try:
        data = xml.encode("utf-8")
    except UnicodeEncodeError:
        raise ReportProblem("invalid_report") from None
    if len(data) > MAX_XML_BYTES:
        raise ReportProblem("report_limit_exceeded")
    # UTF-8 is the sole input representation. The parser rejects DTDs before
    # their declarations are processed. NUL is never valid XML character data.
    if b"\0" in data:
        raise ReportProblem("invalid_report")
    try:
        root = ET.fromstring(data, parser=ET.XMLParser(encoding="utf-8", target=BoundedTree()))
    except (ET.ParseError, LookupError):
        raise ReportProblem("invalid_report") from None
    if root.tag not in ("feedback", NAMESPACE + "feedback"):
        raise ReportProblem("unsupported_report_format")
    ns = NAMESPACE if root.tag.startswith("{") else ""
    policy = _one(root, ns + "policy_published")
    if _domain(policy, ns + "domain") != zone:
        raise ReportProblem("policy_zone_mismatch")

    metadata = _one(root, ns + "report_metadata")
    reporter = (_text(metadata, ns + "org_name", 256).casefold(), _text(metadata, ns + "email", 254).casefold())
    report_id = _text(metadata, ns + "report_id", 256)
    dates = _one(metadata, ns + "date_range")
    begin, end = _number(dates, ns + "begin"), _number(dates, ns + "end")
    if not 0 < end - begin <= MAX_WINDOW_SECONDS:
        raise ReportProblem("invalid_report_window")

    messages = excluded = spf_aligned = dkim_aligned = dmarc_aligned = 0
    records = root.findall(ns + "record")
    if not records:
        raise ReportProblem("invalid_report")
    for record in records:
        row = _one(record, ns + "row")
        count = _number(row, ns + "count")
        identifiers = _one(record, ns + "identifiers")
        author = _domain(identifiers, ns + "header_from")
        evaluated = _one(row, ns + "policy_evaluated")
        spf, dkim = (_text(evaluated, ns + label, 4) for label in ("spf", "dkim"))
        if spf not in ("pass", "fail") or dkim not in ("pass", "fail"):
            raise ReportProblem("invalid_report")
        if author != zone:
            excluded += count
            continue
        messages += count
        spf_aligned += count if spf == "pass" else 0
        dkim_aligned += count if dkim == "pass" else 0
        dmarc_aligned += count if spf == "pass" or dkim == "pass" else 0
    return Report(reporter, report_id, begin, end, messages, excluded,
                  (spf_aligned, dkim_aligned, dmarc_aligned), bool(metadata.findall(ns + "error")))


def _iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat(timespec="seconds")


def _rate(aligned, total):
    return round(aligned * 100 / total, 6) if total else None


def _coverage(report):
    if report is None:
        return None
    return {
        "begin_utc": _iso(report.begin), "end_utc": _iso(report.end),
        "in_scope_messages": report.messages, "excluded_messages": report.excluded,
        "alignment": {metric: {"aligned_messages": count, "rate_percent": _rate(count, report.messages)}
                      for metric, count in zip(METRICS, report.aligned)},
    }


def _pair_reasons(before, after, cutover, now):
    reasons = []
    if before.receiver != after.receiver:
        reasons.append("receiver_mismatch")
    elif before.report_id == after.report_id:
        reasons.append("duplicate_report")
    # Receivers commonly report a UTC boundary or its last included second.
    # Normalize the latter for minute-aligned windows, preserving raw dates in the receipt.
    before_end = before.end + (before.begin % 60 == 0 and before.end % 60 == 59)
    after_end = after.end + (after.begin % 60 == 0 and after.end % 60 == 59)
    if before_end > after.begin:
        reasons.append("windows_overlap")
    if not before.begin < cutover <= after.begin or before_end > cutover:
        reasons.append("windows_do_not_bracket_cutover")
    duration = before_end - before.begin
    if duration != after_end - after.begin:
        reasons.append("window_duration_mismatch")
    if after.begin - before_end > duration:
        reasons.append("window_gap_too_large")
    if max(before_end, after_end) > now:
        reasons.append("report_window_not_complete")
    return reasons


def _changes(before, after):
    changes = {}
    for metric, first, second in zip(METRICS, before.aligned, after.aligned):
        difference = second * before.messages - first * after.messages
        direction = "increased" if difference > 0 else "decreased" if difference < 0 else "unchanged"
        delta = difference * 100 / (before.messages * after.messages)
        changes[metric] = {"direction": direction, "delta_percentage_points": round(delta, 6)}
    return changes


def compare(zone, cutover, documents, authorization):
    result, _ = compare_with_receivers(zone, cutover, documents, authorization)
    return result


def _empty_comparison():
    return {"coverage": "single_declared_receiver", "minimum_messages_per_window": MIN_MESSAGES,
            "same_declared_receiver": None, "before": None, "after": None, "changes": None,
            "reasons": [], "status": "inconclusive"}


def compare_with_receivers(zone, cutover, documents, authorization):
    observed = utc_now()
    receipt = {"receipt_version": 1, "zone": zone, "cutover_utc": _iso(cutover), "observed_utc": observed,
               "authorization": authorization, "provenance": "caller_supplied"}
    if authorization["status"] != "verified":
        result = {**receipt, **_empty_comparison()}
        if authorization["status"] == "unknown":
            result["reasons"] = ["zone_proof_unavailable"]
        else:
            result["status"] = "authorization_required"
            result["reasons"] = ["zone_not_verified"]
        return result, frozenset()

    result, receivers = _compare_reports(zone, cutover, documents, observed)
    return {**receipt, **result}, receivers


def _compare_reports(zone, cutover, documents, observed):
    result = _empty_comparison()
    parsed = {}
    for side, xml in zip(("before", "after"), documents):
        if xml is None:
            result["reasons"].append(f"{side}_report_missing")
            continue
        try:
            report = _parse(xml, zone)
        except ReportProblem as error:
            result["reasons"].append(f"{side}_{error}")
            continue
        parsed[side] = report
        result[side] = _coverage(report)
        if report.messages < MIN_MESSAGES:
            result["reasons"].append(f"{side}_insufficient_messages")
        if report.declared_error:
            result["reasons"].append(f"{side}_receiver_reported_error")
    if len(parsed) == 2:
        before, after = parsed["before"], parsed["after"]
        result["same_declared_receiver"] = before.receiver == after.receiver
        now = int(datetime.fromisoformat(observed).timestamp())
        result["reasons"].extend(_pair_reasons(before, after, cutover, now))
        if not result["reasons"]:
            result["status"] = "comparable"
            result["changes"] = _changes(before, after)
    return result, frozenset(report.receiver for report in parsed.values())
