"""One exact-zone cutover across independent, declared DMARC receivers."""
from collections import Counter
import re

from . import dmarc_cutover as dmarc
from .public_utility import utc_now

DESCRIPTION = "Compare up to three independent DMARC report pairs for one verified cutover zone."
MAX_BODY_BYTES = 1024 * 1024
REF = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$"
PAIR = {"type": "object", "required": ["ref"], "additionalProperties": False, "properties": {
    "ref": {"type": "string", "pattern": REF, "maxLength": 32},
    "before_xml": dmarc.REPORT_SCHEMA, "after_xml": dmarc.REPORT_SCHEMA,
}}
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["zone", "cutover_utc", "pairs"],
          "properties": {"zone": dmarc.SCHEMA["properties"]["zone"],
                         "cutover_utc": dmarc.SCHEMA["properties"]["cutover_utc"],
                         "pairs": {"type": "array", "minItems": 1, "maxItems": 3, "items": PAIR}}}


def request_values(body):
    if set(body) != {"zone", "cutover_utc", "pairs"} or not isinstance(body["pairs"], list) or not 1 <= len(body["pairs"]) <= 3:
        raise ValueError("Send one cutover zone, UTC cutover time and one to three report pairs.")
    zone, cutover, _ = dmarc.request_values({"zone": body["zone"], "cutover_utc": body["cutover_utc"]})
    pairs = {}
    for pair in body["pairs"]:
        if not isinstance(pair, dict) or set(pair) - PAIR["properties"].keys():
            raise ValueError("Send a reference and optional before and after XML for each pair.")
        ref = pair.get("ref")
        if not isinstance(ref, str) or not re.fullmatch(REF, ref) or ref in pairs:
            raise ValueError("Each report pair needs a distinct short reference.")
        documents = (pair.get("before_xml"), pair.get("after_xml"))
        if any(xml is not None and (not isinstance(xml, str) or len(xml) > dmarc.MAX_XML_BYTES) for xml in documents):
            raise ValueError("Each report must be plain XML up to 128 KiB, or null.")
        pairs[ref] = documents
    return zone, cutover, pairs


def compare(zone, cutover, pairs, authorization):
    result = {"receipt_version": 1, "zone": zone, "cutover_utc": dmarc._iso(cutover),
              "observed_utc": utc_now(), "provenance": "caller_supplied", "coverage": "sampled_declared_receivers",
              "authorization": {key: authorization[key] for key in ("status", "method", "expires_utc") if key in authorization},
              "pairs_requested": len(pairs), "comparable_pairs": 0, "rows": [],
              "minimum_messages_per_window": dmarc.MIN_MESSAGES, "next_action": None}
    authorization_status = authorization["status"]
    if authorization_status != "verified":
        if authorization_status == "required":
            result["next_action"] = {"tool": "bw_cutover_verify", "method": "POST", "path": "/v1/dns/cutover",
                                     "arguments": {"zone": zone}}
        reason = {"unknown": "zone_proof_unavailable", "not_zone_apex": "not_zone_apex"}.get(
            authorization_status, "zone_not_verified")
        return {**result, "status": "inconclusive" if authorization_status == "unknown" else "authorization_required",
                "reason": reason}

    assessed = [(ref, *dmarc.compare_with_receivers(zone, cutover, documents, authorization))
                for ref, documents in pairs.items()]
    use_count = Counter(identity for _, _, identities in assessed for identity in identities)
    comparable_count = Counter(identity for _, receipt, identities in assessed
                               if receipt["status"] == "comparable" for identity in identities)
    for ref, receipt, identities in assessed:
        row = {key: receipt[key] for key in ("status", "reasons", "before", "after", "changes", "same_declared_receiver")}
        # A partial upload must not suppress the sole usable pair for that receiver.
        duplicates = comparable_count if row["status"] == "comparable" else use_count
        if any(duplicates[identity] > 1 for identity in identities):
            row.update(status="inconclusive", changes=None, reasons=[*row["reasons"], "duplicate_declared_receiver"])
        result["rows"].append({"ref": ref, **row})
    count = sum(row["status"] == "comparable" for row in result["rows"])
    return {**result, "status": "comparable" if count == len(pairs) else "partial" if count else "inconclusive",
            "comparable_pairs": count, "reason": None}
