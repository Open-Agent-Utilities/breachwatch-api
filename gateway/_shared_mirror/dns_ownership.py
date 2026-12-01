"""Read exact DNS records for ownership checks over a pinned encrypted resolver."""
import json
import subprocess
from urllib.parse import urlencode

from . import dns_propagation as dns

MAX_RESPONSE_BYTES = 65536
RECORD_TYPES = {"SOA": 6, "TXT": 16}


def _absolute_name(name):
    return name.lower().removesuffix(".") + "."


def exact_values(owner, kind):
    """Return direct answer data, an empty tuple for absence, or None for unknown."""
    number = RECORD_TYPES[kind]
    query = urlencode({"name": owner, "type": kind})
    command = ["/usr/bin/curl", "-q", "--noproxy", "*", "--proto", "=https",
               "--resolve", "cloudflare-dns.com:443:1.1.1.1", "--connect-timeout", "2",
               "--max-time", "4", "--max-filesize", str(MAX_RESPONSE_BYTES), "--fail", "--silent",
               "--header", "Accept: application/dns-json", "https://cloudflare-dns.com/dns-query?" + query]
    try:
        result = subprocess.run(command, capture_output=True, timeout=5, check=False)
        if result.returncode or len(result.stdout) > MAX_RESPONSE_BYTES:
            return None
        data = json.loads(result.stdout)
        if not isinstance(data, dict) or data.get("TC", False) is not False or type(data.get("Status")) is not int:
            return None
        question = data.get("Question")
        if (not isinstance(question, list) or len(question) != 1 or not isinstance(question[0], dict)
                or not isinstance(question[0].get("name"), str)
                or _absolute_name(question[0]["name"]) != owner or question[0].get("type") != number):
            return None
        answers = data.get("Answer", [])
        if data["Status"] == 3:
            return () if answers == [] else None
        if data["Status"] != 0 or not isinstance(answers, list):
            return None
        values = []
        for answer in answers:
            if not isinstance(answer, dict) or not isinstance(answer.get("name"), str):
                return None
            name, answer_type = _absolute_name(answer["name"]), answer.get("type")
            if ((name == owner and answer_type == 5)
                    or (answer_type == 39 and name != owner and dns._encloses(name, owner))):
                return ()
            if name == owner and answer_type == number:
                if not isinstance(answer.get("data"), str):
                    return None
                values.append(answer["data"])
        return tuple(values)
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        return None


def txt_values(owner):
    values = exact_values(owner, "TXT")
    if values is None:
        return None
    try:
        return tuple(dns._txt(value) for value in values)
    except (ValueError, UnicodeError):
        return None
