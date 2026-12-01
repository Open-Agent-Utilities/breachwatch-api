"""Compare one expected DNS record across a bounded set of public views."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import ipaddress
import logging
import os
import re
import subprocess

try:
    import idna
except ImportError:
    idna = None

from .public_utility import LABEL, domain_name, utc_now


RESOLVERS = (("cloudflare", "1.1.1.1"), ("google", "8.8.8.8"))
DIG = "/usr/bin/dig"
if not os.access(DIG, os.X_OK):
    logging.getLogger(__name__).warning("DNS propagation requires an executable %s", DIG)
DNS_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
TXT_FRAGMENT = re.compile(r'"((?:[^"\\]|\\.)*)"')
TXT_ESCAPE = re.compile(rb"\\([0-9]{3}|.)")
ADDRESS_TYPES = {"A": ipaddress.IPv4Address, "AAAA": ipaddress.IPv6Address}

DESCRIPTION = "Compare one expected TXT, MX, CNAME, A, or AAAA record across sampled authoritative servers, Cloudflare and Google Public DNS."
SCHEMA = {
    "type": "object",
    "required": ["name", "type", "expected"],
    "additionalProperties": False,
    "properties": {
        "name": {"type": "string", "maxLength": 254, "description": "Exact DNS owner, including labels such as _dmarc."},
        "type": {"type": "string", "enum": ["TXT", "MX", "CNAME", "A", "AAAA"]},
        "expected": {
            "description": "TXT text, MX priority and exchange, CNAME immediate target (up to 254 characters), A IPv4 literal, or AAAA IPv6 literal.",
            "anyOf": [
                {"type": "string", "maxLength": 1024},
                {"type": "object", "required": ["priority", "exchange"], "additionalProperties": False,
                 "properties": {"priority": {"type": "integer", "minimum": 0, "maximum": 65535},
                                "exchange": {"type": "string", "maxLength": 254}}},
            ],
        },
    },
}


def owner_name(value: object, *, service_labels: bool = True) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 254:
        raise ValueError("Enter a DNS record name such as _dmarc.example.com.")
    try:
        labels = value.strip().removesuffix(".").encode("idna").decode("ascii").lower().split(".")
    except UnicodeError:
        raise ValueError("Enter a valid DNS record name.") from None
    pattern = DNS_LABEL if service_labels else LABEL
    name = ".".join(labels)
    if len(name) > 253 or len(labels) < 2 or not all(pattern.fullmatch(label) for label in labels):
        raise ValueError("Enter a valid public DNS name.")
    # Validate the suffix and reject private namespaces using the existing domain rules.
    domain_name("zone." + labels[-1])
    return name + "."


def _dns_idna_name(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 254:
        raise ValueError("Enter a DNS name of at most 254 characters.")
    value = value.strip().translate(str.maketrans("。．｡", "..."))
    if not value.isascii():
        if idna is None:
            raise ValueError("Use an ASCII or punycode DNS name.")
        try:
            labels = value.split(".")
            value = ".".join(label if label.isascii() else
                             idna.encode(label, uts46=True, std3_rules=True, transitional=False).decode("ascii")
                             for label in labels)
        except UnicodeError:
            raise ValueError("Enter a valid DNS name.") from None
    return owner_name(value)


def _address_value(kind: str, value: object) -> str:
    family = "IPv4" if kind == "A" else "IPv6"
    if not isinstance(value, str) or not 1 <= len(value) <= 64 or "%" in value:
        raise ValueError(f"Expected {kind} must be a single {family} address.")
    try:
        return str(ADDRESS_TYPES[kind](value.strip()))
    except ValueError:
        raise ValueError(f"Expected {kind} must be a single {family} address.") from None


def request_values(body: dict) -> tuple[str, str, bytes | tuple[int, str] | str]:
    if set(body) != {"name", "type", "expected"}:
        raise ValueError("Send name, type and expected.")
    record_type = body["type"]
    if not isinstance(record_type, str):
        raise ValueError("Send one DNS record type as text.")
    normalize_name = _dns_idna_name if record_type == "CNAME" or record_type in ADDRESS_TYPES else owner_name
    name = normalize_name(body["name"])
    expected = body["expected"]
    if record_type == "TXT" and isinstance(expected, str):
        try:
            value = expected.encode("utf-8")
        except UnicodeError:
            raise ValueError("Expected TXT must be valid UTF-8.") from None
        if len(value) <= 1024:
            return name, record_type, value
        raise ValueError("Expected TXT must fit within 1024 UTF-8 bytes.")
    if record_type == "MX" and isinstance(expected, dict) and set(expected) == {"priority", "exchange"}:
        priority = expected["priority"]
        exchange = expected["exchange"]
        if type(priority) is int and 0 <= priority <= 65535:
            if exchange == "." and priority == 0:
                return name, record_type, (priority, exchange)
            return name, record_type, (priority, owner_name(exchange, service_labels=False))
    if record_type == "CNAME" and isinstance(expected, str):
        return name, record_type, _dns_idna_name(expected)
    if record_type in ADDRESS_TYPES:
        return name, record_type, _address_value(record_type, expected)
    raise ValueError("Use TXT text, MX priority and exchange, a CNAME target name, or an A or AAAA address.")


@dataclass(frozen=True)
class Record:
    owner: str
    ttl: int
    kind: str
    data: str


@dataclass(frozen=True)
class Reply:
    status: str
    authoritative: bool = False
    answers: tuple[Record, ...] = ()
    authority: tuple[Record, ...] = ()


def _records(section: str, output: str) -> tuple[Record, ...]:
    _, found, tail = output.partition(f";; {section} SECTION:\n")
    if not found:
        return ()
    records = []
    for line in tail.splitlines():
        if not line or line.startswith(";"):
            break
        owner, ttl, _, kind, data = line.split(None, 4)
        records.append(Record(owner.lower(), int(ttl), kind, data))
    return tuple(records)


def query(address: str, name: str, kind: str, *, authoritative: bool = False) -> Reply:
    flags = ["+tcp", "+time=2", "+tries=1", "+noall", "+comments", "+answer", "+authority"]
    if authoritative:
        flags.append("+norecurse")
    try:
        command = [DIG, "-r", "@" + address, name, kind, *flags]
        process = subprocess.run(command, capture_output=True, timeout=3, check=False)
        if process.returncode:
            return Reply("unavailable")
        output = process.stdout.decode("ascii", errors="backslashreplace")
        header = re.search(r"opcode: QUERY, status: ([A-Z]+),", output)
        flags_match = re.search(r"^;; flags: ([^;]*);", output, re.MULTILINE)
        if not header or not flags_match:
            return Reply("unavailable")
        reply_flags = flags_match[1].split()
        if "tc" in reply_flags:
            return Reply("truncated")
        return Reply(header[1].lower(), "aa" in reply_flags,
                     _records("ANSWER", output), _records("AUTHORITY", output))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return Reply("unavailable")


def _encloses(zone: str, name: str) -> bool:
    return name == zone or name.endswith("." + zone)


def _zone(reply: Reply, name: str) -> str | None:
    if reply.status not in {"noerror", "nxdomain"}:
        return None
    candidates = []
    for record in (*reply.answers, *reply.authority):
        if record.kind == "SOA" and _encloses(record.owner, name):
            try:
                candidates.append(owner_name(record.owner))
            except ValueError:
                continue
    return max(candidates, key=len, default=None)


def _server_address(server: str) -> tuple[str | None, str | None]:
    # Pin a public IPv4 address returned by the fixed resolver. Never pass an
    # upstream hostname or an unchecked address to a direct query.
    primary = RESOLVERS[0][1]
    result = query(primary, server, "A")
    if result.status == "nxdomain":
        return None, "no_public_ipv4"
    if result.status != "noerror":
        return None, "address_lookup_failed"
    for candidate in result.answers:
        if candidate.owner != server or candidate.kind != "A":
            continue
        try:
            address = ipaddress.IPv4Address(candidate.data.strip())
        except ValueError:
            continue
        if address.is_global and not (address.is_multicast or address.is_reserved):
            return str(address), None
    return None, "no_public_ipv4"


def _source_zone(primary: str, name: str, kind: str) -> str | None:
    def discover(owner):
        reply = query(primary, owner, "SOA")
        # A recursive SOA lookup can follow the alias and return authority
        # records for its target. Reject this candidate and let the caller try the parent.
        if (kind == "CNAME" or kind in ADDRESS_TYPES) and any(
                row.owner == owner and row.kind == "CNAME" for row in reply.answers):
            return None
        return _zone(reply, owner)

    if kind == "CNAME" and name.count(".") > 2:
        # A published CNAME cannot be at a zone apex, where SOA and NS
        # records are required. Find the enclosing zone via the owner parent
        # without sending an SOA query that follows the alias itself.
        return discover(name.split(".", 1)[1])
    zone = discover(name)
    if zone is None and name.count(".") > 2:
        zone = discover(name.split(".", 1)[1])
    return zone


def _authoritative(executor: ThreadPoolExecutor, name: str, kind: str) -> dict:
    primary = RESOLVERS[0][1]
    zone = _source_zone(primary, name, kind)
    sample = {"zone": zone, "nameserver_count": None, "unusable_nameservers": [], "views": []}
    if zone is None:
        return sample
    answer = query(primary, zone, "NS")
    if answer.status != "noerror":
        return sample
    servers = set()
    for record in answer.answers:
        if record.owner == zone and record.kind == "NS":
            try:
                servers.add(owner_name(record.data.strip(), service_labels=False))
            except ValueError:
                continue

    candidates = sorted(servers)[:4]
    eligible = []
    for server, (address, reason) in zip(candidates, executor.map(_server_address, candidates)):
        if address:
            eligible.append((server, address))
        else:
            sample["unusable_nameservers"].append({"source": server, "dns_status": reason})
    selected = eligible[:2]
    queries = [(server, executor.submit(query, address, name, kind, authoritative=True))
               for server, address in selected]
    sample["views"] = [(server, future.result()) for server, future in queries]
    sample["nameserver_count"] = len(servers)
    return sample


def observe(name: str, kind: str) -> dict:
    with ThreadPoolExecutor(max_workers=4) as executor:
        recursive = [(resolver, executor.submit(query, address, name, kind)) for resolver, address in RESOLVERS]
        authority = _authoritative(executor, name, kind)
        return {"observed_utc": utc_now(), "authority": authority,
                "resolvers": [(resolver, future.result()) for resolver, future in recursive]}


def _txt(data: str) -> bytes:
    # dig renders character strings in quotes, escaping nonprintable octets
    # with decimal escapes. TXT records can contain several adjacent strings.
    cursor = 0
    fragments = []
    while cursor < len(data):
        match = TXT_FRAGMENT.match(data, cursor)
        if not match:
            raise ValueError("Invalid TXT presentation")
        fragment = match[1].encode("ascii")
        fragments.append(TXT_ESCAPE.sub(
            lambda escape: bytes([int(escape[1])]) if len(escape[1]) == 3 else escape[1], fragment))
        cursor = match.end()
        while cursor < len(data) and data[cursor].isspace():
            cursor += 1
    return b"".join(fragments)


def _mx(data: str) -> tuple[int, str]:
    priority, exchange = data.split()
    number = int(priority)
    if not 0 <= number <= 65535:
        raise ValueError("Invalid MX priority")
    # Observed exchanges can contain unusual labels. Preserve them in the
    # report without invalidating otherwise matching records in the RRset.
    return number, exchange.lower().removesuffix(".") + "."


def _value(value: bytes | tuple[int, str] | str) -> str | dict:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="backslashreplace")
    if isinstance(value, str):
        return value
    priority, exchange = value
    return {"priority": priority, "exchange": exchange}


def _view(source: str, name: str, kind: str, expected, reply: Reply, *, zone=None) -> dict:
    view = {"source": source, "status": "unknown", "dns_status": reply.status, "records": []}
    if reply.status not in {"noerror", "nxdomain"}:
        return view
    if zone and not reply.authoritative:
        return {**view, "dns_status": "not_authoritative"}
    records = [record for record in reply.answers if record.owner == name and record.kind == kind]
    if (kind == "CNAME" or kind in ADDRESS_TYPES) and any(
            record.kind == "DNAME" and record.owner != name and _encloses(record.owner, name)
            for record in reply.answers):
        return {**view, "dns_status": "synthetic_cname"}
    owner_alias = any(record.kind == "CNAME" and record.owner == name for record in reply.answers)
    if kind == "CNAME":
        # A CNAME query asks for this RRset itself. NXDOMAIN with an
        # exact-owner CNAME is contradictory here, unlike a chained A lookup.
        if records and (reply.status != "noerror" or any(
                record.owner == name and record.kind not in {"CNAME", "RRSIG", "NSEC", "NSEC3", "SIG", "KEY"}
                for record in reply.answers)):
            return {**view, "dns_status": "conflicting_cname_reply"}
    if kind in ADDRESS_TYPES and records and (owner_alias or reply.status != "noerror"):
        return {**view, "dns_status": "conflicting_address_reply"}
    if records and reply.status == "noerror":
        parse = (lambda data: _address_value(kind, data)) if kind in ADDRESS_TYPES else {
            "TXT": _txt, "MX": _mx, "CNAME": _dns_idna_name}[kind]
        try:
            values = [(parse(record.data), record.ttl) for record in records]
        except (ValueError, UnicodeError):
            return {**view, "dns_status": "invalid_record"}
        observed = [{"value": _value(value), "ttl_seconds": ttl} for value, ttl in sorted(values)]
        if kind == "CNAME" and len({value for value, _ in values}) > 1:
            return {**view, "dns_status": "multiple_cname_targets", "records": observed}
        return {**view, "status": "matched" if any(value == expected for value, _ in values) else "different",
                "records": observed}
    if kind != "CNAME" and owner_alias:
        return {**view, "status": "absent", "dns_status": "cname"}
    # A referral or incomplete empty reply is not evidence that the record
    # is absent. Confirm the enclosing SOA, including for negative replies.
    negative_zone = _zone(reply, name)
    if negative_zone and (not zone or negative_zone == zone):
        return {**view, "status": "absent", "dns_status": "nodata" if reply.status == "noerror" else "nxdomain"}
    return {**view, "dns_status": "unconfirmed_absence"}


def _status(authority: list[dict], resolvers: list[dict]) -> str:
    authoritative = {view["status"] for view in authority}
    recursive = {view["status"] for view in resolvers}
    different = {"absent", "different"}
    if "matched" in authoritative and authoritative & different:
        return "authoritative_disagreement"
    if not authoritative or "unknown" in authoritative:
        return "inconclusive"
    if "matched" not in authoritative:
        return "not_seen_at_authority"
    if recursive & different:
        return "resolver_disagreement"
    return "matched_all_sampled" if recursive == {"matched"} else "inconclusive"


def report(name: str, kind: str, expected, sample: dict) -> dict:
    authority = sample["authority"]
    zone = authority["zone"]
    auth_views = [_view(server, name, kind, expected, reply, zone=zone) for server, reply in authority["views"]]
    resolvers = [_view(resolver, name, kind, expected, reply) for resolver, reply in sample["resolvers"]]
    return {"name": name, "type": kind, "expected": _value(expected), "observed_utc": sample["observed_utc"],
            "status": _status(auth_views, resolvers),
            "authoritative": {"zone": zone, "nameserver_count": authority["nameserver_count"],
                              "unusable_nameservers": authority["unusable_nameservers"], "views": auth_views},
            "resolvers": resolvers}
