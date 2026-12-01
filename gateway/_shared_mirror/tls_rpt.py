"""Discover the RFC 8460 TLS reporting destinations for one domain."""
import re
from urllib.parse import unquote, urlsplit

from . import dns_propagation as dns, mail_policy_dns, mail_routing
from .public_utility import utc_now


DESCRIPTION = "Discover a domain's SMTP TLS reporting destinations from public DNS."
SCHEMA = mail_policy_dns.DOMAIN_SCHEMA
URI = re.compile(rb"[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~:/?#\[\]@$&'()*+=-]|%[0-9A-Fa-f]{2})+")
HTTPS_AUTHORITY = re.compile(r"(?:\[[^\[\]]+\]|[^:\[\]@]+)(?::[0-9]*)?")
SUPPORTED_SCHEMES = {"mailto", "https"}


def request_values(body):
    return mail_policy_dns.request_values(body, "_smtp._tls.")


def _mailboxes(value):
    # TLSRPT escapes commas inside each URI. A decoded comma can be either an
    # address separator or part of a quoted local part.
    decoded = unquote(value, errors="strict")
    start = 0
    quoted = escaped = False
    for index, character in enumerate(decoded):
        if escaped:
            escaped = False
        elif quoted and character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif character == "," and not quoted:
            yield decoded[start:index]
            start = index + 1
    yield decoded[start:]


def _mailto_recipient(parts):
    if parts.netloc or parts.fragment:
        return False
    recipients = [parts.path] if parts.path else []
    for header in parts.query.split("&") if parts.query else ():
        key, separator, value = header.partition("=")
        if not key or not separator:
            return False
        if unquote(key, errors="strict").lower() == "to":
            recipients.append(value)
    if not recipients:
        return False
    return all(mail_routing.syntax(mailbox)["status"] == "valid"
               for value in recipients for mailbox in _mailboxes(value))


def _destination(raw):
    if not URI.fullmatch(raw):
        raise ValueError("Invalid reporting URI")
    uri = raw.decode("ascii")
    parts = urlsplit(uri)
    if parts.scheme == "https":
        if (not HTTPS_AUTHORITY.fullmatch(parts.netloc) or not parts.hostname
                or parts.port is not None and not 1 <= parts.port <= 65535):
            raise ValueError("Invalid HTTPS reporting destination")
    elif parts.scheme == "mailto" and not _mailto_recipient(parts):
        raise ValueError("Invalid mailto reporting destination")
    return {"scheme": parts.scheme, "uri": uri}


def _destinations(record):
    destinations = []
    for field in mail_policy_dns.fields(record):
        tag, _, value = field.partition(b"=")
        if tag == b"rua":
            for raw in re.split(rb"[ \t]*,[ \t]*", value):
                destinations.append(_destination(raw))
        elif tag == b"v" or not mail_policy_dns.EXTENSION.fullmatch(field):
            raise ValueError("Invalid TLS reporting tag")
    if not destinations:
        raise ValueError("Missing rua")
    supported = [destination for destination in destinations if destination["scheme"] in SUPPORTED_SCHEMES]
    return supported, len(destinations) - len(supported)


def observe(domain, name):
    resolver, address = dns.RESOLVERS[0]
    reply = dns.query(address, name, "TXT")
    status, reason, record, effective_name, ttl = mail_policy_dns.select_txt(reply, name, b"TLSRPTv1")
    supported, unsupported = [], 0
    if record is not None:
        try:
            supported, unsupported = _destinations(record)
            if supported:
                status = "published"
            else:
                status, reason = "invalid", "no_supported_destinations"
        except mail_routing.SyntaxUnavailable:
            status, reason = "unknown", "uri_validation_unavailable"
        except ValueError:
            status, reason = "invalid", "malformed_tlsrptv1_record"
    return {
        "domain": domain, "name": name, "effective_name": effective_name,
        "status": status, "reason": reason, "destinations": supported,
        "unsupported_destination_count": unsupported, "txt_ttl_seconds": ttl,
        "observed_utc": utc_now(), "resolver": resolver, "scope": "dns_reporting_destinations",
    }
