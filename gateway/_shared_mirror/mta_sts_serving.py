"""Verify ownership and compare one live MTA-STS HTTPS policy to a receipt."""
from datetime import datetime, timezone
import hashlib
import hmac
from http.client import HTTPException, HTTPResponse
import ipaddress
import json
import re
import socket
import ssl
import subprocess
from threading import Event, Timer
from urllib.parse import urlencode

from . import dns_propagation as dns, mail_policy_dns, mail_routing, mta_sts_policy
from .public_utility import utc_now


DESCRIPTION = "Compare a served MTA-STS HTTPS policy with a reviewed SHA-256 after DNS ownership verification."
SCHEMA = {
    **mail_policy_dns.DOMAIN_SCHEMA,
    "properties": {
        **mail_policy_dns.DOMAIN_SCHEMA["properties"],
        "expected_policy_sha256": {
            "type": "string", "pattern": "^[a-fA-F0-9]{64}$", "minLength": 64, "maxLength": 64,
            "description": "Copy policy_sha256 from the supplied-text check. Omit to receive a DNS challenge.",
        },
    },
}
PROOF_PREFIX = "_open-agents-mta-sts."
PROOF_VALUE = re.compile(rb"bw-mta-sts-v1=([0-9]{1,7})\.[0-9a-f]{64}")
PROOF_DAYS = 30
PATH = "/.well-known/mta-sts.txt"
HASH = re.compile(r"[a-fA-F0-9]{64}")
CONTENT_LENGTH = re.compile(r"[0-9]{1,20}")
LIMIT = mta_sts_policy.MAX_POLICY_BYTES


def request_values(body):
    if set(body) - SCHEMA["properties"].keys() or "domain" not in body:
        raise ValueError("Send one domain and an optional expected policy SHA-256.")
    domain, owner = mail_policy_dns.request_values({"domain": body["domain"]}, PROOF_PREFIX)
    expected = body.get("expected_policy_sha256")
    if "expected_policy_sha256" in body:
        if not isinstance(expected, str) or not HASH.fullmatch(expected):
            raise ValueError("Use the 64 hexadecimal characters of policy_sha256.")
        expected = expected.lower()
    return domain, owner, expected


def _token(key_hash, domain, expiry):
    message = f"breachwatch-mta-sts-v1\0{domain}\0{expiry}".encode("ascii")
    return f"bw-mta-sts-v1={expiry}." + hmac.new(bytes.fromhex(key_hash), message, hashlib.sha256).hexdigest()


def _expiry_utc(day):
    return datetime.fromtimestamp(day * 86400, timezone.utc).isoformat()


def _today():
    return int(datetime.now(timezone.utc).timestamp()) // 86400


def _challenge(domain, owner, key_hash, today):
    expiry = today + PROOF_DAYS
    return {"record": owner, "type": "TXT", "value": _token(key_hash, domain, expiry),
            "expires_utc": _expiry_utc(expiry)}


def _proof_values(owner):
    # Mirror EdgeScope's encrypted ownership lookup. The resolver is pinned,
    # and only TXT data at the exact proof owner is eligible.
    query = urlencode({"name": owner, "type": "TXT"})
    command = ["/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https",
               "--resolve", "cloudflare-dns.com:443:1.1.1.1", "--connect-timeout", "2",
               "--max-time", "4", "--max-filesize", str(LIMIT), "--fail", "--silent",
               "--header", "Accept: application/dns-json", "https://cloudflare-dns.com/dns-query?" + query]
    try:
        result = subprocess.run(command, capture_output=True, timeout=5, check=False)
        if result.returncode or len(result.stdout) > LIMIT:
            return None
        data = json.loads(result.stdout)
        if not isinstance(data, dict) or data.get("TC") is True or type(data.get("Status")) is not int:
            return None
        question = data.get("Question")
        if (not isinstance(question, list) or len(question) != 1 or not isinstance(question[0], dict)
                or not isinstance(question[0].get("name"), str)
                or question[0]["name"].lower().removesuffix(".") + "." != owner or question[0].get("type") != 16):
            return None
        if data["Status"] == 3:
            return ()
        answers = data.get("Answer", [])
        if data["Status"] != 0 or not isinstance(answers, list):
            return None
        values = []
        for answer in answers:
            if not isinstance(answer, dict) or not isinstance(answer.get("name"), str):
                return None
            if answer["name"].lower().removesuffix(".") + "." != owner:
                continue
            if answer.get("type") == 5:
                return ()  # a delegated TXT cannot authorize the original owner
            if answer.get("type") == 16:
                if not isinstance(answer.get("data"), str):
                    return None
                values.append(dns._txt(answer["data"]))
        return tuple(values)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def _authorize(domain, owner, key_hash):
    values = _proof_values(owner)
    if values is None:
        return {"status": "unknown", "reason": "ownership_dns_unavailable"}
    today = _today()
    for value in values:
        match = PROOF_VALUE.fullmatch(value)
        if match:
            expiry = int(match[1])
            if today < expiry <= today + PROOF_DAYS and hmac.compare_digest(
                value, _token(key_hash, domain, expiry).encode("ascii"),
            ):
                return {"status": "verified", "expires_utc": _expiry_utc(expiry)}
    return {"status": "required", "challenge": _challenge(domain, owner, key_hash, today)}


def _address(host):
    name = host + "."
    incomplete = False
    for kind, version in (("A", 4), ("AAAA", 6)):
        state, rows, _ = mail_routing._records(dns.query(dns.RESOLVERS[0][1], name, kind), name, kind)
        incomplete = incomplete or state == "unknown"
        for row in rows:
            try:
                address = ipaddress.ip_address(row.data)
            except ValueError:
                incomplete = True
                continue
            if address.version == version and "%" not in row.data and mail_routing._public_address(address):
                return str(address), None
    return None, "address_dns_unavailable" if incomplete else "no_public_address"


def _abort(stream, expired):
    expired.set()
    try:
        stream.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _read_policy(response):
    if response.status != 200:
        return None, "redirect" if 300 <= response.status < 400 else "unexpected_http_status"
    headers = response.headers
    content_types = headers.get_all("Content-Type", [])
    if len(content_types) != 1 or headers.get_content_type() != "text/plain":
        return None, "unexpected_content_type"
    charset = headers.get_content_charset("utf-8")
    if charset not in {"utf-8", "us-ascii"}:
        return None, "unsupported_charset"
    encoding = [value.strip().lower() for value in headers.get_all("Content-Encoding", [])]
    if encoding not in ([], ["identity"]):
        return None, "unsupported_content_encoding"
    lengths = headers.get_all("Content-Length", [])
    transfer = [value.strip().lower() for value in headers.get_all("Transfer-Encoding", [])]
    if ((transfer and (transfer != ["chunked"] or not response.chunked or lengths))
            or len(lengths) > 1 or (lengths and not CONTENT_LENGTH.fullmatch(lengths[0].strip()))):
        return None, "invalid_framing"
    expected_length = int(lengths[0]) if lengths else None
    if expected_length is not None and expected_length > LIMIT:
        return None, "body_too_large"
    raw = response.read(LIMIT + 1)
    if len(raw) > LIMIT:
        return None, "body_too_large"
    if expected_length is not None and len(raw) != expected_length:
        return None, "incomplete_body"
    try:
        raw.decode(charset)
    except UnicodeError:
        return None, "invalid_text_encoding"
    return raw, None


def _fetch(host, address):
    # Reuse the EdgeScope pattern of a literal socket, original TLS name and
    # one fixed read. No HTTP client redirect or proxy behavior is involved.
    tls = "unknown"
    http_status = None
    expired = Event()
    try:
        context = ssl.create_default_context()
        context.hostname_checks_common_name = False
        with socket.create_connection((address, 443), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=host, do_handshake_on_connect=False,
                                     suppress_ragged_eofs=False) as stream:
                deadline = Timer(5, _abort, args=(stream, expired))
                deadline.daemon = True
                deadline.start()
                try:
                    stream.do_handshake()
                    tls = "verified"
                    request = (f"GET {PATH} HTTP/1.1\r\nHost: {host}\r\nAccept: text/plain\r\n"
                               "Accept-Encoding: identity\r\nCache-Control: no-cache\r\n"
                               "User-Agent: BreachWatch-MTA-STS/1.0\r\nConnection: close\r\n\r\n")
                    stream.sendall(request.encode("ascii"))
                    with HTTPResponse(stream, method="GET") as response:
                        response.begin()
                        http_status = response.status
                        body, reason = _read_policy(response)
                    if not expired.is_set():
                        return tls, http_status, body, reason
                finally:
                    deadline.cancel()
    except ssl.SSLCertVerificationError:
        return "invalid", http_status, None, "certificate_verification_failed"
    except (OSError, HTTPException, ValueError):
        pass
    return tls, http_status, None, "https_timeout" if expired.is_set() else "https_unavailable"


def observe(domain, owner, key_hash):
    authorization = _authorize(domain, owner, key_hash)
    observation = {"authorization": authorization, "https": None, "policy": None, "observed_sha256": None}
    if authorization["status"] != "verified":
        return observation
    host = "mta-sts." + domain
    address, reason = _address(host)
    if address is None:
        return {**observation, "https": {"tls_status": "not_checked", "http_status": None, "reason": reason}}
    tls, status, raw, reason = _fetch(host, address)
    observation["https"] = {"tls_status": tls, "http_status": status, "reason": reason}
    if raw is not None:
        observation["observed_sha256"] = hashlib.sha256(raw).hexdigest()
        try:
            observation["policy"] = mta_sts_policy.parse(raw.decode("utf-8"))
        except mta_sts_policy.PolicyError as error:
            observation["policy"] = {"status": "invalid", "issue": error.issue}
    return observation


def receipt(domain, owner, key_hash, expected, observation=None):
    if observation is None:
        observation = {"authorization": {"status": "required", "challenge": _challenge(domain, owner, key_hash, _today())},
                       "https": None, "policy": None, "observed_sha256": None}
    observed = observation["observed_sha256"]
    comparison = "not_checked"
    if observed is not None:
        comparison = "matches" if observed == expected else "differs"
    return {"domain": domain, "scope": "served_policy_https", "checked_utc": utc_now(),
            "policy_url": "https://mta-sts." + domain + PATH, **observation,
            "expected_sha256": expected, "comparison": comparison}
