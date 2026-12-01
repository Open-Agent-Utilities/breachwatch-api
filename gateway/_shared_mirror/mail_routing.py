"""Validate one SMTP mailbox string and observe its public DNS routing."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import re
import string

try:
    import idna
except ImportError:
    idna = None

from . import dns_propagation as dns
from .public_utility import RESERVED_SUFFIXES, utc_now


DESCRIPTION = "Validate an email address's syntax and public DNS mail routing. Mailbox status remains unknown."
SCHEMA = {
    "type": "object", "required": ["email"], "additionalProperties": False,
    "properties": {"email": {"type": "string", "maxLength": 254}},
}
MAX_MX_HOSTS = 4
IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
ATEXT = set(string.ascii_letters + string.digits + "!#$%&'*+-/=?^_`{|}~")
QUOTED_PART = re.compile(r'"(?:[ !#-\[\]-~]|\\[ -~]|[^\x00-\x7f])*"', re.ASCII)


class SyntaxUnavailable(Exception):
    """The IDNA syntax dependency is unavailable."""


def _local_part(value):
    if value.startswith('"'):
        return QUOTED_PART.fullmatch(value) is not None
    return all(atom and all(char in ATEXT or not char.isascii() for char in atom) for atom in value.split("."))


def _idna_name(value):
    if idna is None:
        raise SyntaxUnavailable
    return idna.encode(value, uts46=True, std3_rules=True, transitional=False).decode("ascii")


def syntax(email):
    outcome = {"status": "invalid", "reason": "invalid_address", "domain": None, "smtp_utf8_required": None}
    if not isinstance(email, str) or not 1 <= len(email) <= 254:
        return outcome
    local, separator, domain = email.rpartition("@")
    if not separator or not domain or not _local_part(local):
        return outcome
    try:
        local_size = len(local.encode("utf-8"))
    except UnicodeError:
        return outcome
    if local_size > 64:
        return {**outcome, "reason": "local_part_too_long"}
    smtputf8 = not local.isascii()
    if domain.startswith("[") and domain.endswith("]"):
        literal = domain[1:-1]
        try:
            if literal.lower().startswith("ipv6:"):
                if "%" in literal:
                    return outcome
                ipaddress.IPv6Address(literal[5:])
            else:
                ipaddress.IPv4Address(literal)
        except ValueError:
            return outcome
        return {**outcome, "status": "unsupported", "reason": "address_literal", "smtp_utf8_required": smtputf8}
    try:
        hostname = _idna_name(domain)
    except UnicodeError:
        return outcome
    if hostname.endswith("."):
        return outcome
    if local_size + 1 + len(hostname) > 254:
        return {**outcome, "reason": "address_too_long"}
    labels = hostname.split(".")
    public = len(labels) >= 2 and labels[-1][0].isalpha() and labels[-1] not in RESERVED_SUFFIXES
    return {"status": "valid", "reason": None if public else "non_public_domain",
            "domain": hostname, "smtp_utf8_required": smtputf8}


def _has_negative_proof(reply, name):
    return any(record.kind == "SOA" and (record.owner == "." or name == record.owner or name.endswith("." + record.owner))
               for record in reply.authority)


def _records(reply, name, kind, *, allow_aliases=True, service_labels=False):
    """Resolve the answer owner through any CNAME chain present in this reply."""
    if reply.status not in {"noerror", "nxdomain"}:
        return "unknown", (), name
    seen = set()
    for _ in range(9):
        records = tuple(row for row in reply.answers if row.owner == name and row.kind == kind)
        aliases = {row.data.strip().lower() for row in reply.answers if row.owner == name and row.kind == "CNAME"}
        if not aliases:
            if records and reply.status == "noerror":
                return "present", records, name
            if not records and _has_negative_proof(reply, name):
                return ("nxdomain" if reply.status == "nxdomain" else "absent"), (), name
            return "unknown", (), name
        if records or len(aliases) != 1 or name in seen:
            return "unknown", (), name
        if not allow_aliases:
            return "alias", (), name
        seen.add(name)
        try:
            name = dns.owner_name(aliases.pop(), service_labels=service_labels)
        except ValueError:
            return "unknown", (), name
    return "unknown", (), name


def _public_address(address):
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    if address.version == 6:
        return address in IPV6_GLOBAL_UNICAST and address.sixtofour is None and address.teredo is None
    return True


def _address(pool, name, *, allow_aliases):
    futures = [(kind, version, pool.submit(dns.query, dns.RESOLVERS[0][1], name, kind))
               for kind, version in (("A", 4), ("AAAA", 6))]
    states = []
    families = []
    for kind, version, future in futures:
        state, rows, _ = _records(future.result(), name, kind, allow_aliases=allow_aliases)
        for row in rows:
            try:
                address = ipaddress.ip_address(row.data)
                if address.version != version or "%" in row.data:
                    raise ValueError("Invalid address record")
            except ValueError:
                state = "unknown"
                continue
            if _public_address(address):
                family = "ipv" + str(version)
                if family not in families:
                    families.append(family)
        states.append(state)
    complete = "unknown" not in states
    if "alias" in states:
        return "unknown", [], "mx_target_is_alias", False
    if families:
        return "usable", families, None, complete
    if not complete:
        return "unknown", [], "address_lookup_unavailable", False
    return "unusable", [], "no_public_address", True


def _mx(row):
    preference, target = row.data.split()
    if not preference.isascii() or not preference.isdecimal() or not 0 <= int(preference) <= 65535:
        raise ValueError("Invalid MX preference")
    return int(preference), target if target == "." else dns.owner_name(target, service_labels=False)


def observe(domain):
    name = domain + "."
    result = {"observed_utc": utc_now(), "resolver": "Cloudflare Public DNS", "status": "unknown",
              "reason": None, "effective_domain": None, "exchangers": [], "mx_record_count": None,
              "address_families": [], "coverage": "unavailable"}
    reply = dns.query(dns.RESOLVERS[0][1], name, "MX")
    mx_state, rows, effective = _records(reply, name, "MX")
    if mx_state == "unknown":
        return {**result, "reason": "mx_lookup_unavailable"}
    result["effective_domain"] = effective.removesuffix(".")
    result["coverage"] = "complete"
    result["mx_record_count"] = len(rows)
    if mx_state == "nxdomain":
        return {**result, "status": "no_route", "reason": "domain_not_found"}

    with ThreadPoolExecutor(max_workers=MAX_MX_HOSTS) as pool:
        if mx_state == "absent":
            state, families, reason, complete = _address(pool, effective, allow_aliases=True)
            outcome = {"usable": "implicit_mx", "unusable": "no_route", "unknown": "unknown"}[state]
            return {**result, "status": outcome, "reason": reason, "address_families": families,
                    "coverage": "complete" if complete else "partial"}
        try:
            entries = sorted({_mx(row) for row in rows})
        except (ValueError, UnicodeError):
            return {**result, "reason": "invalid_mx_records", "coverage": "unavailable"}
        if any(target == "." for _, target in entries):
            if entries == [(0, ".")]:
                return {**result, "status": "no_mail", "reason": "null_mx"}
            return {**result, "reason": "invalid_null_mx", "coverage": "unavailable"}

        by_host = {}
        for priority, target in entries:
            by_host.setdefault(target, priority)
        selected = list(by_host.items())[:MAX_MX_HOSTS]
        complete = len(selected) == len(by_host)
        for target, priority in selected:
            state, families, reason, address_complete = _address(pool, target, allow_aliases=False)
            complete = complete and address_complete
            result["exchangers"].append({"host": target.removesuffix("."), "priority": priority,
                                         "status": state, "address_families": families, "reason": reason})
        states = {exchange["status"] for exchange in result["exchangers"]}
        result["address_families"] = sorted({family for exchange in result["exchangers"]
                                             for family in exchange["address_families"]})
        result["coverage"] = "complete" if complete else "partial"
        if "usable" in states:
            return {**result, "status": "explicit_mx"}
        if not complete:
            return {**result, "reason": "mx_addresses_incomplete"}
        return {**result, "status": "no_route", "reason": "no_usable_mx"}


def receipt(parsed, routing=None):
    if routing is None:
        routing = {"status": "not_checked", "reason": parsed["reason"]}
    return {"syntax": parsed, "routing": routing, "mailbox_status": "unknown"}
