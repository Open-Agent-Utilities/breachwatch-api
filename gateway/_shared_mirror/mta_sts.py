"""Discover the RFC 8461 DNS pointer for one mail policy domain."""
import re

from . import dns_propagation as dns, mail_policy_dns
from .public_utility import utc_now


DESCRIPTION = "Discover a domain's MTA-STS DNS pointer and policy ID. Covers DNS only."
SCHEMA = mail_policy_dns.DOMAIN_SCHEMA
POLICY_ID = re.compile(rb"[A-Za-z0-9]{1,32}")


def request_values(body):
    return mail_policy_dns.request_values(body, "_mta-sts.")


def _policy_id(record):
    policy_id = None
    for field in mail_policy_dns.fields(record):
        if not mail_policy_dns.EXTENSION.fullmatch(field):
            return None
        name, _, value = field.partition(b"=")
        if name == b"v":
            return None
        if name == b"id":
            if policy_id is not None or not POLICY_ID.fullmatch(value):
                return None
            policy_id = value.decode("ascii")
    return policy_id


def _discovery(reply, name):
    status, reason, record, effective_name, ttl = mail_policy_dns.select_txt(reply, name, b"STSv1")
    if record is None:
        return status, reason, None, effective_name, ttl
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
