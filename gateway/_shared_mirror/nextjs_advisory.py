"""One reviewed package advisory and optional bound RemedyProof serving evidence."""
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re

from .public_utility import utc_now

ADVISORY = "CVE-2025-67779"
SOURCE = "https://github.com/advisories/GHSA-5j59-xgg2-r9c4"
DESCRIPTION = "Compare a supplied npm lockfile with CVE-2025-67779 for Next.js 15.5 and optionally verify enrolled serving evidence."
MAX_LOCKFILE_BYTES = 128 * 1024
MAX_SERVING_BYTES = 8000
MAX_BODY_BYTES = 6 * (MAX_LOCKFILE_BYTES + MAX_SERVING_BYTES) + 4096
MAX_EVIDENCE_AGE = timedelta(hours=1)
SCHEMA = {
    "type": "object", "required": ["lockfile"], "additionalProperties": False,
    "properties": {"lockfile": {"type": "string", "minLength": 1, "maxLength": MAX_LOCKFILE_BYTES,
                                "description": "Raw package-lock.json text, at most 131072 UTF-8 bytes."},
                   "serving_evidence": {"type": "string", "minLength": 1, "maxLength": MAX_SERVING_BYTES,
                                        "description": "Original signed observation JSON, at most 8000 UTF-8 bytes."}},
}
SEMVER = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
SIGNED_SCHEMAS = {"oci-deployment-observation-v4", "oci-deployment-observation-v5", "oci-deployment-runtime-monitor-v1"}
SCOPE = ("caseId", "propertyId", "receiptId", "hostname", "keyId")
ARTIFACT = ("manifest", "config", "platform")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def _mapping(value):
    if not isinstance(value, dict):
        raise ValueError
    return value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _parse(value):
    return _mapping(json.loads(value, object_pairs_hook=_unique_pairs))


def _unknown(reason):
    return {"status": "unknown", "reason": reason}


def _version(version):
    if not isinstance(version, str) or not SEMVER.fullmatch(version):
        return _unknown("unsupported_version")
    major, minor, patch = (int(part) for part in version.split("."))
    if (major, minor) != (15, 5) or patch < 8:
        return {"status": "outside_reviewed_range", "version": version}
    return {"status": "affected_version" if patch == 8 else "fixed_version", "version": version}


def _npm_identity(entry, version):
    return (
        isinstance(version, str) and SEMVER.fullmatch(version)
        and entry.get("name", "next") == "next"
        and entry.get("resolved") == f"https://registry.npmjs.org/next/-/next-{version}.tgz"
        and not any(entry.get(flag) for flag in ("dev", "optional", "link", "bundled", "inBundle"))
    )


def _next_identity(path, entry):
    resolved = entry.get("resolved")
    return (path.rsplit("/", 1)[-1] == "next" or entry.get("name") == "next"
            or (isinstance(resolved, str) and "/next/-/next-" in resolved))


def inventory(raw):
    try:
        lock = _parse(raw)
        if type(lock.get("lockfileVersion")) is not int or lock["lockfileVersion"] not in (2, 3):
            raise ValueError
        packages = _mapping(lock["packages"])
        root = _mapping(packages[""])
        if len(packages) > 5000 or root.get("workspaces"):
            raise ValueError
        dependencies = _mapping(root.get("dependencies", {}))
        for field in ("devDependencies", "optionalDependencies", "peerDependencies"):
            if "next" in _mapping(root.get(field, {})):
                raise ValueError
        candidates = [path for path, entry in packages.items() if path and _next_identity(path, _mapping(entry))]
        if lock["lockfileVersion"] == 2:
            legacy = _mapping(lock["dependencies"])
            groups = [(True, legacy)]
            visited = 0
            while groups:
                top, group = groups.pop()
                for path, value in group.items():
                    visited += 1
                    item = _mapping(value)
                    if visited > 5000 or (_next_identity(path, item) and not (top and path == "next")):
                        raise ValueError
                    if "dependencies" in item:
                        groups.append((False, _mapping(item["dependencies"])))
        else:
            legacy = None
        if not candidates and "next" not in dependencies and (legacy is None or "next" not in legacy):
            return {"status": "dependency_absent", "reason": "no_next_in_supported_lockfile"}
        if candidates != ["node_modules/next"] or not isinstance(dependencies.get("next"), str):
            raise ValueError
        requested = dependencies["next"]
        entry = packages["node_modules/next"]
        version = entry.get("version")
        if not _npm_identity(entry, version) or not SEMVER.fullmatch(requested.removeprefix("^").removeprefix("~")):
            raise ValueError
        minimum = tuple(map(int, requested.lstrip("^~").split(".")))
        actual = tuple(map(int, version.split(".")))
        if actual != minimum:
            prefix_length = 2 if requested.startswith("~") else (1 if minimum[0] else (2 if minimum[1] else 3))
            if not requested.startswith(("~", "^")) or actual < minimum or actual[:prefix_length] != minimum[:prefix_length]:
                raise ValueError
        if legacy is not None:
            legacy_next = _mapping(legacy["next"])
            if legacy_next.get("version") != version or not _npm_identity(legacy_next, version):
                raise ValueError
            if legacy_next.get("integrity") != entry.get("integrity"):
                raise ValueError
        return _version(version)
    except (KeyError, ValueError, RecursionError):
        return _unknown("unsupported_or_ambiguous_lockfile")


def _authorized_scope(caller_hash, observation):
    path = os.environ.get("BW_SERVING_TRUST_PATH")
    if not path:
        return None
    with Path(path).open("rb") as stream:
        raw = stream.read(131073)
    if len(raw) > 131072:
        raise ValueError("Collector trust file is oversized")
    scopes = _parse(raw).get(caller_hash, [])
    matches = [scope for scope in scopes if all(isinstance(scope.get(field), str) and scope[field]
                                               and scope[field] == observation.get(field) for field in SCOPE)]
    return matches[0] if len(matches) == 1 else None


def _decode(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_-]+", value):
        raise ValueError
    result = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if base64.urlsafe_b64encode(result).decode().rstrip("=") != value:
        raise ValueError
    return result


def serving(raw, caller_hash):
    if raw is None:
        return _unknown("no_serving_evidence")
    try:
        wire = _parse(raw)
        if set(wire) != {"payload", "signature"} or not isinstance(wire["payload"], str):
            raise ValueError
        observation = _parse(wire["payload"])
        try:
            scope = _authorized_scope(caller_hash, observation)
        except (AttributeError, TypeError, ValueError, OSError, RecursionError):
            return _unknown("collector_trust_unavailable")
        if scope is None:
            return _unknown("collector_not_enrolled_for_caller")
        try:
            from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
            from cryptography.hazmat.primitives.serialization import load_der_public_key
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        except ImportError:
            return _unknown("signature_verifier_unavailable")
        try:
            key = load_der_public_key(_decode(scope["publicKey"]))
        except (KeyError, ValueError, UnsupportedAlgorithm):
            return _unknown("collector_key_unavailable")
        if not isinstance(key, Ed25519PublicKey):
            return _unknown("collector_key_unavailable")
        try:
            key.verify(_decode(wire["signature"]), wire["payload"].encode())
        except InvalidSignature:
            return _unknown("invalid_signature")
        timestamp = observation["observedAt"]
        captured = datetime.fromisoformat(timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp)
        age = datetime.now(timezone.utc) - captured
        if age < -timedelta(minutes=1) or age > MAX_EVIDENCE_AGE:
            return _unknown("stale_or_future_serving_evidence")
        if observation.get("schema") not in SIGNED_SCHEMAS or observation.get("topologyBound") is not True:
            return _unknown("unverified_serving_topology")
        target = _mapping(observation["target"])
        sbom = _mapping(observation["sbom"])
        slots = observation["slots"]
        if (len(slots) != 2 or {slot["slot"] for slot in slots} != {"web-1", "web-2"}
                or len({slot["container"] for slot in slots}) != 2
                or any(not isinstance(slot["container"], str) or not re.fullmatch(r"[a-f0-9]{64}", slot["container"]) for slot in slots)
                or not all(isinstance(target[field], str) and DIGEST.fullmatch(target[field]) for field in ("manifest", "config"))
                or target["platform"] not in {"linux/amd64", "linux/arm64"}
                or any(target[field] != sbom[field] for field in ARTIFACT)
                or any(slot.get("routeBound") is not True or any(slot[field] != target[field] for field in ("manifest", "config"))
                       for slot in slots)):
            return _unknown("incomplete_or_mixed_serving_evidence")
        versions = [component["version"] for component in sbom["components"] if component["name"] == "next"]
        if len(versions) != 1 or any(slot["runtime"]["nextVersion"] != versions[0] for slot in slots):
            return _unknown("unconfirmed_serving_version")
        assessment = _version(versions[0])
        if "version" not in assessment:
            return _unknown("unsupported_serving_version")
        return {"status": "verified_version", "hostname": observation["hostname"], "observed_utc": observation["observedAt"],
                "version": versions[0], "version_assessment": assessment["status"],
                "app_router_observed": all(slot["runtime"].get("nodeAppRouter") is True for slot in slots),
                "covered_slots": 2}
    except (AttributeError, KeyError, TypeError, ValueError, OSError, RecursionError):
        return _unknown("invalid_or_unavailable_serving_evidence")


def receipt(body, caller_hash):
    if set(body) - {"lockfile", "serving_evidence"} or "lockfile" not in body:
        raise ValueError("Send one npm lockfile and optionally signed serving evidence.")
    lockfile = body["lockfile"]
    raw = body.get("serving_evidence")
    if not isinstance(lockfile, str) or ("serving_evidence" in body and not isinstance(raw, str)):
        raise ValueError("Send the lockfile and any signed observation as text.")
    try:
        if not 1 <= len(lockfile.encode("utf-8")) <= MAX_LOCKFILE_BYTES:
            raise ValueError
    except (ValueError, UnicodeError):
        raise ValueError("The lockfile must contain 1 to 131072 UTF-8 bytes.") from None
    try:
        valid_observation = raw is None or 1 <= len(raw.encode("utf-8")) <= MAX_SERVING_BYTES
    except UnicodeError:
        valid_observation = False
    runtime = serving(raw, caller_hash) if valid_observation else _unknown("serving_evidence_outside_byte_limit")
    return {"advisory": {"id": ADVISORY, "source_url": SOURCE, "requires": "App Router",
                         "reviewed_scope": "Next.js 15.5, affected boundary 15.5.8 and fix 15.5.9"},
            "observed_utc": utc_now(), "inventory": inventory(lockfile), "serving": runtime}
