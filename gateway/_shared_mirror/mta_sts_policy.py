"""Validate supplied MTA-STS text and compare its patterns to observed MX."""
import hashlib
import re

from . import dns_propagation as dns, mail_policy_dns, mail_routing
from .public_utility import LABEL, utc_now


DESCRIPTION = "Validate supplied MTA-STS policy text and compare its patterns with the domain's published MX records."
MAX_POLICY_BYTES = 65536
MAX_REQUEST_BYTES = 6 * MAX_POLICY_BYTES + 4096
SCHEMA = {
    **mail_policy_dns.DOMAIN_SCHEMA,
    "required": ["domain", "policy"],
    "properties": {
        **mail_policy_dns.DOMAIN_SCHEMA["properties"],
        "policy": {"type": "string", "minLength": 1, "maxLength": MAX_POLICY_BYTES,
                   "description": "Supplied MTA-STS policy text, up to 65536 UTF-8 bytes."},
    },
}
FIELD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
MAX_AGE = re.compile(r"[0-9]{1,10}")
SINGLETONS = {"version", "mode", "max_age"}


class PolicyError(ValueError):
    def __init__(self, code, line=None):
        self.issue = {"code": code, "line": line}
        super().__init__(code)


def request_values(body):
    if set(body) != {"domain", "policy"}:
        raise ValueError("Send one public domain and its policy text.")
    domain = mail_policy_dns.request_values({"domain": body["domain"]}, "")[0]
    policy = body["policy"]
    if not isinstance(policy, str) or not 1 <= len(policy) <= MAX_POLICY_BYTES:
        raise ValueError("Send nonempty policy text of at most 65536 UTF-8 bytes.")
    try:
        encoded = policy.encode("utf-8")
    except UnicodeError:
        raise ValueError("Send valid UTF-8 policy text.") from None
    if len(encoded) > MAX_POLICY_BYTES:
        raise ValueError("Send policy text of at most 65536 UTF-8 bytes.")
    return domain, policy, hashlib.sha256(encoded).hexdigest()


def _pattern(value, line):
    host = value.removeprefix("*.")
    if (not host.isascii() or len(host) > 253
            or not all(LABEL.fullmatch(label) for label in host.lower().split("."))):
        raise PolicyError("invalid_mx_pattern", line)
    return value.lower()


def parse(policy):
    singletons = {}
    duplicates = set()
    patterns = {}
    lines = policy.replace("\r\n", "\n").removesuffix("\n").split("\n")
    for number, line in enumerate(lines, start=1):
        key, separator, raw = line.partition(":")
        value = raw.strip(" \t")
        if not separator or not FIELD_NAME.fullmatch(key):
            raise PolicyError("invalid_field", number)
        if key in singletons:
            duplicates.add(key)
            continue
        if not value or any(char < " " or char == "\x7f" for char in value):
            raise PolicyError("invalid_field_value", number)
        if key == "mx":
            patterns[_pattern(value, number)] = None
        elif key in SINGLETONS:
            if key == "version" and value != "STSv1":
                raise PolicyError("unsupported_version", number)
            if key == "mode" and value not in {"enforce", "testing", "none"}:
                raise PolicyError("invalid_mode", number)
            if key == "max_age" and (not MAX_AGE.fullmatch(value) or int(value) > 31557600):
                raise PolicyError("invalid_max_age", number)
            singletons[key] = value
    for field in ("version", "mode", "max_age"):
        if field not in singletons:
            raise PolicyError("missing_" + field)
    if singletons["mode"] != "none" and not patterns:
        raise PolicyError("missing_mx")
    return {"status": "valid", "issue": None, "version": singletons["version"],
            "mode": singletons["mode"], "max_age_seconds": int(singletons["max_age"]),
            "mx_patterns": list(patterns), "ignored_duplicate_fields": sorted(duplicates)}


def review(text):
    try:
        return parse(text)
    except PolicyError as error:
        return {"status": "invalid", "issue": error.issue}


def observe_mx(domain):
    resolver, address = dns.RESOLVERS[0]
    name = domain + "."
    state, rows, effective = mail_routing._records(dns.query(address, name, "MX"), name, "MX")
    sample = {"resolver": resolver, "observed_utc": utc_now(), "effective_name": effective,
              "state": state, "reason": None, "entries": ()}
    if state == "unknown":
        return {**sample, "effective_name": None, "reason": "mx_lookup_unavailable"}
    if state != "present":
        return sample
    try:
        entries = sorted({mail_routing._mx(row) for row in rows})
    except ValueError:
        return {**sample, "state": "unknown", "reason": "invalid_mx_records"}
    if any(host == "." for _, host in entries):
        if entries == [(0, ".")]:
            return {**sample, "state": "null_mx"}
        return {**sample, "state": "unknown", "reason": "invalid_null_mx"}
    return {**sample, "entries": entries}


def coverage(policy, sample):
    if sample is None:
        valid = policy["status"] == "valid"
        return {"status": "not_applicable" if valid else "not_checked",
                "reason": "mode_none" if valid else "invalid_policy",
                "resolver": None, "observed_utc": None, "effective_name": None,
                "records": [], "matched_count": None}

    sample = sample.copy()
    state, entries = sample.pop("state"), sample.pop("entries")
    records = []
    matched_count = None
    if state == "present":
        patterns = set(policy["mx_patterns"])
        for preference, target in entries:
            host = target.removesuffix(".")
            candidate = host if host in patterns else "*." + host.partition(".")[2]
            records.append({"preference": preference, "host": host,
                            "matched_pattern": candidate if candidate in patterns else None})
        matched_count = sum(record["matched_pattern"] is not None for record in records)
        if matched_count == len(records):
            status = "all_matched"
        else:
            status = "some_unmatched" if matched_count else "none_matched"
    else:
        status = {"absent": "no_explicit_mx", "nxdomain": "mx_name_not_found"}.get(state, state)
    return {**sample, "status": status, "records": records, "matched_count": matched_count}


def receipt(domain, digest, policy, sample):
    return {"domain": domain, "checked_utc": utc_now(), "scope": "supplied_policy_and_explicit_mx",
            "policy_sha256": digest, "policy": policy, "mx_coverage": coverage(policy, sample)}
