"""Inputs for the combined mail transport receipt."""
from dataclasses import dataclass

from . import mail_policy_dns, mta_sts, mta_sts_policy, mta_sts_serving, tls_rpt


DESCRIPTION = "Read MTA-STS and TLS reporting DNS together, with optional supplied-policy MX coverage and owner-verified serving proof."
SCHEMA = {
    **mail_policy_dns.DOMAIN_SCHEMA,
    "properties": {
        **mta_sts_policy.SCHEMA["properties"],
        "include_serving": {"type": "boolean", "default": False,
                            "description": "Compare the served policy after DNS ownership verification. Requires policy text."},
    },
}


@dataclass(frozen=True)
class RequestValues:
    domain: str
    pointer_name: str
    reporting_name: str
    policy: dict | None
    policy_sha256: str | None
    proof_name: str | None


def request_values(body):
    if "domain" not in body or set(body) - SCHEMA["properties"].keys():
        raise ValueError("Send one domain and optional policy and include_serving fields.")
    include_serving = body.get("include_serving", False)
    if type(include_serving) is not bool:
        raise ValueError("The include_serving field must be true or false.")
    if include_serving and "policy" not in body:
        raise ValueError("Supply the policy text to check serving.")
    domain, pointer_name = mta_sts.request_values({"domain": body["domain"]})
    _, reporting_name = tls_rpt.request_values({"domain": domain})
    policy = policy_sha256 = proof_name = None
    if "policy" in body:
        _, text, policy_sha256 = mta_sts_policy.request_values({"domain": domain, "policy": body["policy"]})
        policy = mta_sts_policy.review(text)
    if include_serving:
        _, proof_name, _ = mta_sts_serving.request_values({"domain": domain})
    return RequestValues(domain, pointer_name, reporting_name, policy, policy_sha256, proof_name)
