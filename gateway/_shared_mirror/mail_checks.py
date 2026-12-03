"""Public DNS evidence for a mail domain and an optional DKIM selector."""
from __future__ import annotations

import asyncio
import re

from .public_utility import LABEL, utc_now

POLICIES = {"none", "quarantine", "reject"}


def selector_value(value, domain):
    if value in ("", None):
        return None
    if not isinstance(value, str):
        raise ValueError("Enter a DKIM selector such as google.")
    name = value.strip().lower()
    if not name or len(f"{name}._domainkey.{domain}") > 253 or not all(LABEL.fullmatch(label) for label in name.split(".")):
        raise ValueError("Enter a valid DKIM selector such as google.")
    return name


def tags(record):
    parsed = {}
    for part in record.strip().rstrip(";").split(";"):
        key, equals, value = part.strip().partition("=")
        key = key.strip().lower()
        if not equals or not key or key in parsed:
            return {}
        parsed[key] = value.strip()
    return parsed


def evidence(name, status, records, summary, **fields):
    records = list(records or ())
    return {"name": name, "status": status, "records": [item[:1200] for item in records[:10]], "summary": summary,
            "records_truncated": len(records) > 10 or any(len(item) > 1200 for item in records[:10]), **fields}


def spf(name, answers):
    if answers is None:
        return evidence(name, "unknown", [], "The resolver could not complete the SPF lookup.")
    published = [record for record in answers if re.match(r"^v=spf1(?:\s|$)", record.strip(), re.I)]
    if not published:
        return evidence(name, "absent", [], "No SPF record was observed for this name.")
    if len(published) > 1:
        return evidence(name, "invalid", published, "Multiple SPF records were observed for this name.")
    return evidence(name, "present", published, "One SPF record was observed. Sender authorization depends on the message and SPF mechanisms.")


def mx(name, answers):
    if answers is None:
        return evidence(name, "unknown", [], "The resolver could not complete the MX lookup.")
    if not answers:
        return evidence(name, "absent", [], "No explicit MX record was observed.")
    if any(record.split() == ["0", "."] for record in answers):
        return evidence(name, "null_mx" if len(answers) == 1 else "invalid", answers,
                        "The domain publishes a null MX." if len(answers) == 1 else "A null MX was published alongside mail exchangers.")
    return evidence(name, "present", answers, "Mail exchangers are published for this name.")


def dkim(name, answers):
    if not name:
        return evidence(None, "selector_required", [], "Enter the selector supplied by your mail provider.")
    if answers is None:
        return evidence(name, "unknown", [], "The resolver could not complete the DKIM lookup.")
    candidates = [(record, tags(record)) for record in answers]
    records = [record for record, record_tags in candidates if "p" in record_tags or record.strip().lower().startswith("v=dkim1")]
    if not records:
        return evidence(name, "absent", [], "No DKIM key record was observed at this selector.")
    if len(records) != 1:
        return evidence(name, "invalid", records, "Multiple DKIM key records were observed at this selector.")
    key = tags(records[0])
    if key.get("v", "DKIM1") != "DKIM1" or "p" not in key:
        return evidence(name, "invalid", records, "This selector returned a malformed key record.")
    if not key["p"]:
        return evidence(name, "revoked", records, "This selector publishes an empty public key.")
    return evidence(name, "present", records, "A DKIM public key record was observed. Message verification requires a signature.")


def policy_names(domain):
    labels = domain.split(".")
    return [domain, *(".".join(labels[-count:]) for count in range(min(7, len(labels)-1), 0, -1))]


def dmarc(domain, query):
    queried = []
    candidate = None
    for target in policy_names(domain):
        name = "_dmarc." + target
        if len(name) > 253:
            continue
        queried.append(name)
        answers = query(name, "TXT")
        if answers is None:
            return evidence(name, "unknown", [], "The resolver could not complete the DMARC policy lookup.", queried_names=queried)
        records = [item for item in answers if re.match(r"^v\s*=\s*DMARC1\s*(?:;|$)", item.strip(), re.I)]
        if not records:
            continue
        policy = tags(records[0])
        for tag in ("p", "sp", "np", "psd"):
            if tag in policy:
                policy[tag] = policy[tag].lower()
        if len(records) != 1 or policy.get("p") not in POLICIES:
            if target == domain:
                return evidence(name, "invalid", records, "The queried name returned duplicate or malformed DMARC policy records.", queried_names=queried)
            continue
        if target == domain:
            return evidence(name, "present", records, "A direct DMARC policy is published: " + policy["p"] + ".",
                            policy=policy["p"], scope="direct", queried_names=queried)
        if policy.get("psd") == "y" and candidate:
            organizational = ".".join(domain.split(".")[-(target.count(".") + 2):])
            if candidate[0] == "_dmarc." + organizational:
                break
        candidate = (name, records, policy)
        if policy.get("psd") in ("y", "n"):
            break
    if not candidate:
        return evidence("_dmarc." + domain, "absent", [], "No DMARC policy was observed on the queried DNS names.", queried_names=queried)
    name, records, policy = candidate
    parent_policy = policy.get("sp") if policy.get("sp") in POLICIES else policy["p"]
    return evidence(name, "parent_policy", records, "A parent domain publishes a policy for subdomains: " + parent_policy + ".",
                    policy=parent_policy, scope="parent", queried_names=queried,
                    nonexistent_policy=policy.get("np") if policy.get("np") in POLICIES else None)


def caa(name, answers):
    if answers is None:
        return evidence(name, "unknown", [], "The resolver could not confirm CAA at this name.")
    if not answers:
        return evidence(name, "absent", [], "No CAA was observed at this name. A parent policy may apply.")
    for record in answers:
        fields = record.split(None, 2)
        if (len(fields) != 3 or not re.fullmatch(r"[0-9]{1,3}", fields[0]) or int(fields[0]) > 255
                or not re.fullmatch(r"[A-Za-z0-9]{1,255}", fields[1])
                or not re.fullmatch(r'"(?:[^"\\]|\\.)*"|[^"\s]+', fields[2])):
            return evidence(name, "invalid", answers, "The resolver returned malformed CAA record data.")
    return evidence(name, "present", answers, "CAA records were observed at this name.")


def recommend(checks):
    policy = checks["dmarc"]
    if policy["status"] == "unknown":
        return {"check":"dmarc", "action":"Retry the DNS lookup before changing your DMARC configuration."}
    if policy["status"] in ("absent", "invalid"):
        return {"check":"dmarc", "action":"Review the DMARC TXT record with your mail provider. Publish one valid policy for the sending domain."}
    if checks["spf"]["status"] == "invalid":
        return {"check":"spf", "action":"Ask your mail provider to combine the intended SPF mechanisms into one valid SPF record."}
    if checks["dkim"]["status"] in ("absent", "invalid", "revoked"):
        return {"check":"dkim", "action":"Confirm the selector with your mail provider and publish the provider’s active DKIM key."}
    if policy.get("policy") == "none":
        return {"check":"dmarc", "action":"Review aggregate reports and authenticate every legitimate sender before moving beyond a monitoring policy."}
    return None


async def mail_observation(domain, selector, query):
    dkim_name = f"{selector}._domainkey.{domain}" if selector else None

    async def lookup(name, kind):
        if not name:
            return None
        return await asyncio.to_thread(query, name, kind)

    dmarc_result, spf_answers, mx_answers, dkim_answers, caa_answers = await asyncio.gather(
        asyncio.to_thread(dmarc, domain, query), lookup(domain, 'TXT'), lookup(domain, 'MX'),
        lookup(dkim_name, 'TXT'), lookup(domain, 'CAA'))
    checks = {"dmarc": dmarc_result, "spf": spf(domain, spf_answers), "mx": mx(domain, mx_answers),
              "dkim": dkim(dkim_name, dkim_answers), "caa": caa(domain, caa_answers)}
    return {"domain":domain, "selector":selector, "source":"Cloudflare public DNS", "observed_at":utc_now(),
            "checks":checks, "recommendation":recommend(checks),
            "limits":["Public DNS configuration only.", "Parent policy is a published DNS observation.",
                      "This tool does not verify message alignment or SPF authorization for a sender."]}


MAIL_PAGE = {
    "title":"Email authentication checker",
    "nav":"Email authentication",
    "description":"Inspect DMARC, SPF and MX records. Add a DKIM selector to check the published key, then retest and export the changes.",
    "button":"Check email records",
    "kind":"mail",
    "selector":True,
    "notes":(
        "Enter the domain you use for sending mail. Copy the DKIM selector from your mail provider or the s= field in a DKIM-Signature header.",
        "BreachWatch reads public DNS through Cloudflare. Results report the records it could observe. Retesting asks the resolver again, though cached DNS answers can persist until their TTL expires.",
        "This check observes configuration, including parent DMARC policies when found. Message-level SPF, DKIM and DMARC verification requires the original message and sender details.",
    ),
}
