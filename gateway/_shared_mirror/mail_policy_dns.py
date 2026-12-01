"""Shared DNS record selection for MTA-STS and SMTP TLS reporting."""
import re

from . import dns_propagation as dns, mail_routing
from .public_utility import domain_name


DOMAIN_SCHEMA = {
    "type": "object",
    "required": ["domain"],
    "additionalProperties": False,
    "properties": {"domain": {"type": "string", "maxLength": 254}},
}
EXTENSION = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}=[\x21-\x3a\x3c\x3e-\x7e]+")


def request_values(body, owner_prefix):
    if set(body) != {"domain"}:
        raise ValueError("Send one public domain.")
    domain = domain_name(dns._dns_idna_name(body["domain"]))
    return domain, dns.owner_name(owner_prefix + domain, service_labels=True)


def fields(record):
    _, *parts = record.split(b";")
    for index, field in enumerate(parts):
        last = index == len(parts) - 1
        field = field.lstrip(b" \t")
        if last and not field:  # an optional trailing delimiter
            break
        yield field if last else field.rstrip(b" \t")


def select_txt(reply, name, version):
    state, records, effective_name = mail_routing._records(reply, name, "TXT", service_labels=True)
    if state == "unknown":
        return "unknown", "dns_unavailable", None, None, None
    if state in {"absent", "nxdomain"}:
        return "not_published", "no_txt_record", None, effective_name, None
    try:
        texts = [(dns._txt(row.data), row.ttl) for row in records]
    except ValueError:
        return "unknown", "unreadable_txt", None, effective_name, None
    prefix = re.compile(rb"^v=" + re.escape(version) + rb"[ \t]*;")
    candidates = [(text, ttl) for text, ttl in texts if prefix.match(text)]
    version_id = version.decode("ascii").lower()
    if not candidates:
        return "not_published", f"no_{version_id}_record", None, effective_name, None
    if len(candidates) != 1:
        return "invalid", f"multiple_{version_id}_records", None, effective_name, None
    record, ttl = candidates[0]
    return "candidate", None, record, effective_name, ttl
