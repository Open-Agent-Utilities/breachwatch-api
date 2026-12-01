"""Discover the RFC 8461 DNS pointer for one mail policy domain."""
import re

from . import dns_propagation as dns, mail_routing
from .public_utility import domain_name, utc_now


DESCRIPTION = "Discover a domain's MTA-STS DNS pointer and policy ID. Covers DNS only."
SCHEMA = {
    "type": "object",
    "required": ["domain"],
    "additionalProperties": False,
    "properties": {"domain": {"type": "string", "maxLength": 254}},
}
VERSION = re.compile(rb"^v=STSv1[ \t]*;")
FIELD = re.compile(rb"([A-Za-z0-9][A-Za-z0-9_.-]{0,31})=([\x21-\x3a\x3c\x3e-\x7e]+)")
POLICY_ID = re.compile(rb"[A-Za-z0-9]{1,32}")


def request_values(body):
    if set(body) != {"domain"}:
        raise ValueError("Send one public domain.")
    domain = domain_name(body["domain"])
    return domain, dns.owner_name("_mta-sts." + domain)


def _policy_id(record):
    _, *fields = record.split(b";")
    policy_id = None
    for index, field in enumerate(fields):
        last = index == len(fields) - 1
        field = field.lstrip(b" \t")
        if last and not field:  # an optional trailing delimiter
            break
        if not last:
            field = field.rstrip(b" \t")
        match = FIELD.fullmatch(field)
        if not match:
            return None
        name, value = match.groups()
        if name == b"v":
            return None
        if name == b"id":
            if policy_id is not None or not POLICY_ID.fullmatch(value):
                return None
            policy_id = value.decode("ascii")
    return policy_id


def _discovery(reply, name):
    state, records, effective_name = mail_routing._records(reply, name, "TXT", service_labels=True)
    if state == "unknown":
        return "unknown", "dns_unavailable", None, None, None
    if state in {"absent", "nxdomain"}:
        return "not_published", "no_txt_record", None, effective_name, None
    try:
        texts = [(dns._txt(row.data), row.ttl) for row in records]
    except ValueError:
        return "unknown", "unreadable_txt", None, effective_name, None
    candidates = [(text, ttl) for text, ttl in texts if VERSION.match(text)]
    if not candidates:
        return "not_published", "no_stsv1_record", None, effective_name, None
    if len(candidates) != 1:
        return "invalid", "multiple_stsv1_records", None, effective_name, None
    record, ttl = candidates[0]
    policy_id = _policy_id(record)
    if policy_id is None:
        return "invalid", "malformed_stsv1_record", None, effective_name, None
    return "published", None, policy_id, effective_name, ttl


def observe(domain, name):
    resolver, address = dns.RESOLVERS[0]
    status, reason, policy_id, effective_name, ttl = _discovery(dns.query(address, name, "TXT"), name)
    return {
        "domain": domain, "name": name, "effective_name": effective_name,
        "status": status, "reason": reason, "policy_id": policy_id, "txt_ttl_seconds": ttl,
        "observed_utc": utc_now(), "resolver": resolver, "scope": "dns_pointer",
    }
