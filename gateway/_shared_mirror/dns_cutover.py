"""One-zone DNS cutover receipts after proof of zone control."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import closing
from datetime import datetime, timezone
import hmac
import json
import re
from secrets import compare_digest
from time import monotonic

from . import dns_ownership, dns_propagation as dns
from .public_utility import utc_now

DESCRIPTION = "Request a DNS zone proof or verify three to five cutover expectations on a proven zone."
PROOF_TTL = 24 * 60 * 60
PROOF_VALUE = re.compile(rb"bw-cutover-v1=([0-9]{1,10})\.[0-9a-f]{64}")
MAX_BODY_BYTES = 192 * 1024
MAX_VIEW_BYTES = 1800
MAX_RECORDS = 12
RESOLVER_NAMES = {name for name, _ in dns.RESOLVERS}
NEGATIVE = {"nxdomain", "nodata"}
RULE_SCHEMA = {
    **dns.SCHEMA, "properties": {
        **dns.SCHEMA["properties"],
        "expected": {
            "description": "One expected record value, or null for expected absence.",
            "anyOf": [*dns.SCHEMA["properties"]["expected"]["anyOf"], {"type": "null"}],
        },
    },
}
SCHEMA = {
    "type": "object", "required": ["zone"], "additionalProperties": False,
    "properties": {
        "zone": {"type": "string", "maxLength": 254, "description": "Exact public DNS zone. Send only zone to get a TXT challenge."},
        "rules": {"type": "array", "minItems": 3, "maxItems": 5, "items": RULE_SCHEMA,
                  "description": "Send the plan after publishing the TXT challenge."},
        "previous_receipt": {
            "type": "object", "description": "Previous response data for the same zone and plan. Treated as unverified.",
            "required": ["receipt_version", "zone", "plan", "rules", "observed_utc"],
            "properties": {
                "receipt_version": {"const": 1},
                "zone": {"type": "string"},
                "plan": {"type": "array", "items": RULE_SCHEMA},
                "rules": {"type": "array", "items": {"type": "object"}},
                "observed_utc": {"type": "string", "format": "date-time"},
            },
        },
    },
}


def pilot_allows(config, key_hash: str, zone: str) -> bool:
    try:
        with config.open("rb") as stream:
            payload = stream.read(1025)
        if len(payload) > 1024:
            return False
        proof = json.loads(payload)
        if not isinstance(proof, dict) or set(proof) != {"zone", "key_hash"}:
            return False
        stored = proof["key_hash"]
        return (proof["zone"] == zone and isinstance(stored, str)
                and re.fullmatch(r"[a-f0-9]{64}", stored) is not None
                and compare_digest(stored, key_hash))
    except (OSError, ValueError, RecursionError):
        return False


def zone_value(body: dict) -> str:
    if ("zone" not in body or set(body) - SCHEMA["properties"].keys()
            or ("previous_receipt" in body and "rules" not in body)):
        raise ValueError("Send zone alone for a challenge, or zone and rules with optional previous_receipt.")
    return dns.owner_name(dns._dns_idna_name(body["zone"]), service_labels=False)


def signing_key(path):
    try:
        with path.open("rb") as stream:
            data = stream.read(33)
    except OSError:
        return None
    return data if len(data) == 32 else None


def _now():
    return int(datetime.now(timezone.utc).timestamp())


def _expiry_utc(expiry):
    return datetime.fromtimestamp(expiry, timezone.utc).isoformat()


def _token(secret, key_hash, zone, expiry):
    message = f"breachwatch-dns-cutover-v1\0{zone}\0{key_hash}\0{expiry}".encode("ascii")
    return f"bw-cutover-v1={expiry}." + hmac.digest(secret, message, "sha256").hex()


def challenge(secret, key_hash, zone, *, expiry=None):
    if expiry is None:
        expiry = _now() + PROOF_TTL
    return {"status": "required", "challenge": {"record": zone, "type": "TXT",
            "value": _token(secret, key_hash, zone, expiry), "expires_utc": _expiry_utc(expiry)}}


def pending_challenge(connect, secret, key_hash, zone):
    """Keep one expiry per current credential and exact zone across retries."""
    with closing(connect()) as db, db:
        db.execute("PRAGMA busy_timeout=1000")
        db.execute("BEGIN IMMEDIATE")
        now = _now()
        db.execute("DELETE FROM dns_cutover_pending WHERE expires_at<=?", (now,))
        expiry = now + PROOF_TTL
        db.execute("""INSERT INTO dns_cutover_pending(credential_hash,zone,expires_at) VALUES(?,?,?)
                      ON CONFLICT(credential_hash,zone) DO NOTHING""", (key_hash, zone, expiry))
        expiry = db.execute("""SELECT expires_at FROM dns_cutover_pending WHERE credential_hash=? AND zone=?""",
                            (key_hash, zone)).fetchone()[0]
    return challenge(secret, key_hash, zone, expiry=expiry)


def authorize(secret, key_hash, zone):
    # Apex TXT plus an exact SOA prevents a delegated proof label from authorizing its parent.
    unknown = {"status": "unknown", "reason": "ownership_dns_unavailable"}
    soa = dns_ownership.exact_values(zone, "SOA")
    if soa is None:
        return unknown
    if not soa:
        return {"status": "not_zone_apex"}
    fields = soa[0].split()
    if len(soa) != 1 or len(fields) != 7 or not all(
        re.fullmatch(r"[0-9]{1,10}", field) and int(field) < 2**32 for field in fields[2:]
    ):
        return unknown
    values = dns_ownership.txt_values(zone)
    if values is None:
        return unknown
    now = _now()
    for value in values:
        match = PROOF_VALUE.fullmatch(value)
        if match:
            expiry = int(match[1])
            if now < expiry <= now + PROOF_TTL and compare_digest(
                value, _token(secret, key_hash, zone, expiry).encode("ascii"),
            ):
                return {"status": "verified", "method": "dns_txt", "expires_utc": _expiry_utc(expiry)}
    return {"status": "required"}


def _rules(zone: str, rules: object) -> tuple:
    if not isinstance(rules, list) or not 3 <= len(rules) <= 5:
        raise ValueError("Send three to five unique DNS rules.")
    plan = {}
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {"name", "type", "expected"}:
            raise ValueError("Each rule needs name, type and expected.")
        if rule["expected"] is None:
            kind = rule["type"]
            if not isinstance(kind, str) or kind not in dns.SCHEMA["properties"]["type"]["enum"]:
                raise ValueError("Use TXT, MX, CNAME, A or AAAA.")
            name = dns._dns_idna_name(rule["name"])
            parsed = (name, kind, None)
        else:
            parsed = dns.request_values(rule)
        name, kind, expected = parsed
        if not dns._encloses(zone, name) or (name, kind) in plan:
            raise ValueError("Rules must be unique and within the zone.")
        plan[name, kind] = expected
    return tuple((name, kind, expected) for (name, kind), expected in sorted(plan.items()))


def _plan_data(plan):
    return [{"name": name, "type": kind, "expected": None if expected is None else dns._value(expected)}
            for name, kind, expected in plan]


def _signature(view):
    if view["status"] == "unknown":
        return None
    if view["dns_status"] in NEGATIVE:
        return (view["dns_status"], ())
    values = {json.dumps(record["value"], ensure_ascii=True, sort_keys=True) for record in view["records"]}
    return ("present", tuple(sorted(values)))


def _previous(zone, plan, receipt):
    def invalid():
        return ValueError("Send a previous receipt for the same zone and normalized plan.")

    if (not isinstance(receipt, dict) or type(receipt.get("receipt_version")) is not int
            or receipt["receipt_version"] != 1 or receipt.get("zone") != zone
            or _rules(zone, receipt.get("plan")) != plan):
        raise invalid()
    observed = receipt.get("observed_utc")
    if not isinstance(observed, str) or len(observed) > 40:
        raise invalid()
    try:
        stamp = datetime.fromisoformat(observed)
    except ValueError:
        raise invalid() from None
    if stamp.tzinfo is None:
        raise invalid()
    rules = receipt.get("rules")
    if not isinstance(rules, list) or len(rules) != len(plan):
        raise invalid()
    prior = {}
    for rule, (name, kind, _) in zip(rules, plan):
        if not isinstance(rule, dict) or rule.get("name") != name or rule.get("type") != kind:
            raise invalid()
        for group in ("authoritative", "recursive"):
            packet = rule.get(group)
            views = packet.get("views") if isinstance(packet, dict) else None
            if not isinstance(views, list) or len(views) > 2:
                raise invalid()
            sources = set()
            for view in views:
                if not isinstance(view, dict):
                    raise invalid()
                source, records, state, dns_status = (view.get(field) for field in
                                                      ("source", "records", "status", "dns_status"))
                if (not isinstance(source, str) or not isinstance(dns_status, str) or len(dns_status) > 40
                        or source in sources or state not in ("unknown", "differs", "matches")
                        or not isinstance(records, list) or len(records) > MAX_RECORDS
                        or len(json.dumps(records, ensure_ascii=True)) > MAX_VIEW_BYTES):
                    raise invalid()
                if group == "recursive":
                    if source not in RESOLVER_NAMES:
                        raise invalid()
                elif dns.owner_name(source, service_labels=False) != source:
                    raise invalid()
                sources.add(source)
                for record in records:
                    if not isinstance(record, dict) or set(record) != {"value", "ttl_seconds"}:
                        raise invalid()
                    ttl, value = record["ttl_seconds"], record["value"]
                    if type(ttl) is not int or not 0 <= ttl <= 2**32-1:
                        raise invalid()
                    if kind == "MX":
                        if (not isinstance(value, dict) or set(value) != {"priority", "exchange"}
                                or type(value["priority"]) is not int or not 0 <= value["priority"] <= 65535
                                or not isinstance(value["exchange"], str) or len(value["exchange"]) > 254):
                            raise invalid()
                        value = value["exchange"]
                    elif not isinstance(value, str):
                        raise invalid()
                    try:
                        value.encode("utf-8")
                    except UnicodeError:
                        raise invalid() from None
                if state != "unknown" and not ((dns_status == "noerror" and records) or
                                                  (dns_status in NEGATIVE and not records)):
                    raise invalid()
                prior[name, kind, group, source] = _signature(view)
    return observed, prior


def request_values(zone, body):
    plan = _rules(zone, body["rules"])
    previous = _previous(zone, plan, body["previous_receipt"]) if "previous_receipt" in body else None
    return plan, previous


def _referral(reply, zone, name):
    return (reply.status == "noerror" and not reply.authoritative and not reply.answers
            and any(row.kind == "NS" and row.owner != zone and dns._encloses(zone, row.owner)
                    and dns._encloses(row.owner, name) for row in reply.authority))


def _negative_ttl(reply, zone):
    records = [row for row in reply.authority if row.owner == zone and row.kind == "SOA"]
    if len(records) != 1:
        return None
    soa = records[0]
    parts = soa.data.split()
    if len(parts) != 7 or not parts[-1].isdigit():
        return None
    minimum = int(parts[-1])
    return min(soa.ttl, minimum) if 0 <= soa.ttl <= 2**32-1 and minimum <= 2**32-1 else None


def _view(source, zone, name, kind, expected, reply, *, authoritative, delegated):
    unknown = {"source": source, "status": "unknown", "dns_status": reply.status, "records": []}
    if delegated:
        return {**unknown, "dns_status": "child_delegation"}
    if reply.status not in {"noerror", "nxdomain"}:
        return unknown
    if authoritative and not reply.authoritative:
        return {**unknown, "dns_status": "not_authoritative"}
    if any((row.kind == "CNAME" and row.owner == name and kind != "CNAME") or
           (row.kind == "DNAME" and row.owner != name and dns._encloses(row.owner, name)) for row in reply.answers):
        return {**unknown, "dns_status": "alias"}
    direct = [row for row in reply.answers if row.owner == name and row.kind == kind]
    if direct:
        if reply.status != "noerror":
            return {**unknown, "dns_status": "conflicting_reply"}
        if kind == "TXT":
            try:
                for row in direct:
                    dns._txt(row.data).decode("utf-8")
            except (ValueError, UnicodeError):
                return {**unknown, "dns_status": "invalid_txt"}
        result = dns._view(source, name, kind, expected, reply, zone=zone if authoritative else None)
        records = result["records"]
        if (len(records) > MAX_RECORDS or len(json.dumps(records, ensure_ascii=True)) > MAX_VIEW_BYTES
                or any(not 0 <= record["ttl_seconds"] <= 2**32-1 for record in records)):
            return {**unknown, "dns_status": "rrset_limit"}
        state = {"matched": "matches", "different": "differs"}.get(result["status"], "unknown")
        return {**result, "status": state}
    if reply.answers or (ttl := _negative_ttl(reply, zone)) is None:
        return {**unknown, "dns_status": "unconfirmed_absence"}
    return {**unknown, "dns_status": "nxdomain" if reply.status == "nxdomain" else "nodata",
            "status": "matches" if expected is None else "differs", "negative_ttl_seconds": ttl}


def _state(views, count):
    known = {_signature(view) for view in views if view["status"] != "unknown"}
    if len(known) > 1:
        return "disagreement"
    if not known or len(views) < count or any(view["status"] == "unknown" for view in views):
        return "unknown"
    return views[0]["status"]


def _sample(zone, plan):
    deadline = monotonic() + 16
    ns = dns.query(dns.RESOLVERS[0][1], zone, "NS")
    servers = set()
    if ns.status == "noerror":
        for row in ns.answers:
            if row.kind == "NS" and row.owner == zone:
                try:
                    servers.add(dns.owner_name(row.data, service_labels=False))
                except ValueError:
                    continue
    with ThreadPoolExecutor(max_workers=4) as pool:
        candidates = sorted(servers)[:4]
        eligible, unusable = [], []
        for source, (address, reason) in zip(candidates, pool.map(dns._server_address, candidates)):
            if address is None:
                unusable.append({"source": source, "dns_status": reason})
            else:
                eligible.append((source, address))
        jobs = {}
        for name, kind, _ in plan:
            for group, endpoints in (("authoritative", eligible[:2]), ("recursive", dns.RESOLVERS)):
                for source, address in endpoints:
                    jobs[name, kind, group, source] = pool.submit(
                        dns.query, address, name, kind, authoritative=group == "authoritative")
        done, pending = wait(jobs.values(), timeout=max(0, deadline - monotonic()))
        for future in pending:
            future.cancel()
        results = {key: future.result() if future in done else dns.Reply("deadline_exceeded")
                   for key, future in jobs.items()}
    return {"nameserver_count": len(servers) if ns.status == "noerror" else None,
            "discovery_status": ns.status, "unusable_nameservers": unusable}, results


def _values(signature):
    return {"dns_status": signature[0], "values": [json.loads(value) for value in signature[1]]}


def _diff(name, kind, prior, groups):
    changes = []
    for group, packet in groups.items():
        current = {view["source"]: _signature(view) for view in packet["views"]}
        before = {source: value for (owner, rrtype, scope, source), value in prior.items()
                  if (owner, rrtype, scope) == (name, kind, group)}
        if not before and not current:
            changes.append({"group": group, "source": None, "state": "not_comparable"})
        for source in sorted(before.keys() | current.keys()):
            old, new = before.get(source), current.get(source)
            if old is None or new is None:
                state = "not_comparable"
            else:
                state = "changed" if old != new else "unchanged"
            item = {"group": group, "source": source, "state": state}
            if state == "changed":
                item.update(before=_values(old), after=_values(new))
            changes.append(item)
    states = {change["state"] for change in changes}
    state = "changed" if "changed" in states else "unchanged" if states == {"unchanged"} else "not_comparable"
    return {"name": name, "type": kind, "state": state, "views": changes}


def observe(zone, plan):
    coverage, samples = _sample(zone, plan)
    return receipt_from_samples(zone, plan, coverage, samples, observed=utc_now())


def receipt_from_samples(zone, plan, coverage, samples, *, observed):
    receipt = {"receipt_version": 1, "zone": zone, "plan": _plan_data(plan),
               "observed_utc": observed, "authority_sample": coverage, "rules": []}
    for name, kind, expected in plan:
        replies = {(group, source): reply for (owner, rrtype, group, source), reply in samples.items()
                   if (owner, rrtype) == (name, kind)}
        delegated = any(_referral(reply, zone, name) for (group, _), reply in replies.items()
                        if group == "authoritative")
        groups = {}
        for group in ("authoritative", "recursive"):
            authoritative = group == "authoritative"
            views = [_view(source, zone, name, kind, expected, reply,
                           authoritative=authoritative, delegated=delegated)
                     for (scope, source), reply in replies.items() if scope == group]
            required = min(2, coverage["nameserver_count"] or 0) if authoritative else 2
            groups[group] = {"status": _state(views, required), "views": views}
        lag = (groups["authoritative"]["status"] == "matches" and
               any(view["status"] == "differs" for view in groups["recursive"]["views"]))
        receipt["rules"].append({"name": name, "type": kind, **groups, "lagging_recursive_sample": lag})
    return receipt


def observation_completed(receipt):
    rules = receipt["rules"]
    return bool(rules) and all(
        any(view["status"] in {"matches", "differs"}
            for group in ("authoritative", "recursive") for view in rule[group]["views"])
        for rule in rules
    )


def with_comparison(receipt, previous):
    if previous is None:
        return receipt
    observed, prior = previous
    changes = [_diff(rule["name"], rule["type"], prior, {group: rule[group] for group in ("authoritative", "recursive")})
               for rule in receipt["rules"]]
    return {**receipt, "comparison": {"trust": "caller_supplied_unverified",
                                      "previous_observed_utc": observed, "rules": changes}}
