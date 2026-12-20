"""BreachWatch v2.0.0 White-Label MSP Prospect Risk Dossier & BEC Spoofing Engine.

Combines RFC 7208 recursive SPF validation (loop-safe, >10 lookup & >2 void lookup
PermError detection), DMARC/subdomain policy grading, honest common-selector DKIM
spot-check, MTA-STS/TLS-RPT/BIMI, SSRF-safe TLS 443 posture, 1.2s-bounded CT shadow
subdomain risk highlights, zero-FUD CISA KEV stack advisories, public security-media
breach mentions, and Ed25519 signed assessment receipts.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import hashlib
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

import httpx

import kev_index
import signing
from _shared_mirror.public_utility import domain_name, utc_now

DOH_URL = "https://cloudflare-dns.com/dns-query"
COMMON_DKIM_SELECTORS = ("google", "selector1", "selector2", "k1", "s1", "default")
SHADOW_PREFIXES = (
    "vpn", "citrix", "remote", "staging", "stage", "dev", "test", "owa",
    "mail", "autodiscover", "admin", "jenkins", "gitlab", "rdp", "portal", "legacy", "old",
)
HONEST_DISCLAIMER = (
    "External passive assessment based on public DNS, TLS, Certificate Transparency, CISA KEV, "
    "and public security media only. BreachWatch never sells stolen credentials or claims internal access."
)

_CT_CACHE: dict[str, tuple[float, list[str]]] = {}


def is_global_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return addr.is_global and not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


def sanitize_msp_contact(raw: str | None) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("msp_contact must be text up to 120 characters.")
    val = " ".join(raw.strip().split())
    if not val:
        return None
    if len(val) > 120:
        raise ValueError("msp_contact must be at most 120 characters.")
    low = val.lower()
    if any(bad in low for bad in ("javascript:", "data:", "vbscript:", "<script", "<img", "onerror=")):
        raise ValueError("msp_contact must be plain text, an https:// URL, or a mailto: address.")
    if "://" in val:
        parsed = urlsplit(val)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError("msp_contact URLs must use https://.")
    return val


def sanitize_msp_brand(raw: str | None) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("msp_brand_name must be text up to 80 characters.")
    val = " ".join(raw.strip().split())
    if not val:
        return None
    if len(val) > 80:
        raise ValueError("msp_brand_name must be at most 80 characters.")
    if any(ch in val for ch in ("<", ">")):
        raise ValueError("msp_brand_name must not contain HTML angle brackets.")
    return val


async def _doh(client: httpx.AsyncClient, name: str, qtype: str) -> tuple[int, list[str]]:
    """Return (dns_status, answers). Status 0=NOERROR, 3=NXDOMAIN, -1=error."""
    try:
        r = await client.get(
            DOH_URL,
            params={"name": name, "type": qtype},
            headers={"Accept": "application/dns-json"},
        )
        r.raise_for_status()
        body = r.json()
        st = int(body.get("Status", -1))
        answers = []
        for a in body.get("Answer") or []:
            raw = str(a.get("data", ""))
            # Join quoted TXT chunks cleanly
            if qtype == "TXT" and raw.startswith('"'):
                parts = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
                raw = "".join(parts) if parts else raw.strip('"')
            else:
                raw = raw.strip('"')
            if raw:
                answers.append(raw)
        return st, answers
    except Exception:
        return -1, []


async def evaluate_spf_rfc7208(domain: str, doh_fn) -> dict:
    """Loop-safe recursive RFC 7208 SPF evaluator counting lookups and void lookups."""
    st, txts = await doh_fn(domain, "TXT")
    if st == -1:
        return {"status": "unavailable", "record": None, "dns_lookups": 0, "void_lookups": 0, "issues": []}
    spf_recs = [t for t in txts if t.lower().startswith("v=spf1") and (len(t) == 6 or t[6] == " ")]
    if not spf_recs:
        return {"status": "missing", "record": None, "dns_lookups": 0, "void_lookups": 0, "all_qualifier": None, "issues": ["spf_missing"]}
    if len(spf_recs) > 1:
        return {
            "status": "permerror",
            "record": spf_recs[0],
            "record_count": len(spf_recs),
            "dns_lookups": 0,
            "void_lookups": 0,
            "all_qualifier": None,
            "issues": ["spf_multiple_records_permerror"],
        }

    root_rec = spf_recs[0]
    visited: set[str] = {domain.lower()}
    lookups = 0
    void_lookups = 0
    issues: list[str] = []
    all_qual = None
    loop_detected = False

    async def _walk(cur_domain: str, rec_text: str, depth: int):
        nonlocal lookups, void_lookups, all_qual, loop_detected
        if depth > 12:
            issues.append("spf_max_depth_exceeded")
            return
        tokens = rec_text.split()[1:]
        for tok in tokens:
            tlow = tok.lower()
            qual = "+"
            if tlow[0] in ("+", "-", "~", "?"):
                qual = tlow[0]
                mech = tlow[1:]
            else:
                mech = tlow

            if mech == "all":
                if depth == 0:
                    all_qual = qual
                continue
            if mech.startswith("ip4:") or mech.startswith("ip6:") or mech.startswith("exp="):
                continue
            if mech.startswith("include:") or mech.startswith("redirect="):
                target = mech.split(":", 1)[1] if ":" in mech else mech.split("=", 1)[1]
                target = target.strip().rstrip(".")
                if not target or "%" in target:
                    lookups += 1
                    continue
                lookups += 1
                if lookups > 15:
                    continue
                if target in visited:
                    loop_detected = True
                    continue
                visited.add(target)
                cst, ctxts = await doh_fn(target, "TXT")
                if cst == 3 or (cst == 0 and not ctxts):
                    void_lookups += 1
                    continue
                sub = [x for x in ctxts if x.lower().startswith("v=spf1") and (len(x) == 6 or x[6] == " ")]
                if not sub:
                    void_lookups += 1
                    continue
                await _walk(target, sub[0], depth + 1)
            elif mech == "a" or mech.startswith("a:") or mech.startswith("a/"):
                lookups += 1
            elif mech == "mx" or mech.startswith("mx:") or mech.startswith("mx/"):
                lookups += 1
            elif mech == "ptr" or mech.startswith("ptr:"):
                lookups += 1
                if "spf_deprecated_ptr" not in issues:
                    issues.append("spf_deprecated_ptr")
            elif mech.startswith("exists:"):
                lookups += 1

    await _walk(domain, root_rec, 0)

    if loop_detected:
        issues.append("spf_include_loop")
    if lookups > 10:
        issues.append("spf_exceeds_10_lookups_permerror")
    if void_lookups > 2:
        issues.append("spf_exceeds_2_void_lookups_permerror")
    if all_qual == "+":
        issues.append("spf_plus_all_allows_anyone")
    elif all_qual == "?":
        issues.append("spf_neutral_all")
    elif all_qual is None and "redirect=" not in root_rec.lower():
        issues.append("spf_missing_all_terminator")

    if any("permerror" in i for i in issues) or loop_detected:
        status = "permerror"
    elif all_qual in ("+", "?") or all_qual is None:
        status = "weak"
    elif all_qual == "~":
        status = "softfail"
    else:
        status = "strict"

    return {
        "status": status,
        "record": root_rec,
        "dns_lookups": lookups,
        "void_lookups": void_lookups,
        "all_qualifier": all_qual,
        "issues": issues,
    }


def parse_dmarc(txts: list[str]) -> dict:
    recs = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not recs:
        return {"status": "missing", "record": None, "policy": None, "subdomain_policy": None, "pct": None, "rua_present": False}
    rec = recs[0]
    tags = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    policy = (tags.get("p") or "").lower() or None
    sp = (tags.get("sp") or "").lower() or None
    try:
        pct = int(tags["pct"]) if "pct" in tags else 100
    except ValueError:
        pct = 100
    rua = bool(tags.get("rua"))
    if policy == "reject" and pct == 100:
        status = "enforced_reject"
    elif policy == "quarantine" and pct == 100:
        status = "enforced_quarantine"
    elif policy in ("reject", "quarantine"):
        status = "partial_pct"
    elif policy == "none":
        status = "monitoring_only_none"
    else:
        status = "invalid"
    return {
        "status": status,
        "record": rec,
        "policy": policy,
        "subdomain_policy": sp,
        "pct": pct,
        "rua_present": rua,
    }


def _tls_check_sync(domain: str, ip: str, timeout: float = 1.5) -> dict:
    if not is_global_ip(ip):
        return {"status": "blocked_non_public_ip"}
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    ctx = ssl.create_default_context()
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, 443))
        with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()
            issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
            not_after = cert.get("notAfter")
            days_rem = None
            if not_after:
                try:
                    dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_rem = (dt - datetime.now(timezone.utc)).days
                except ValueError:
                    pass
            return {
                "status": "verified",
                "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName"),
                "expires": not_after,
                "days_remaining": days_rem,
                "expiring_soon": days_rem is not None and days_rem < 21,
                "tls_version": ssock.version(),
            }
    except ssl.SSLCertVerificationError as exc:
        return {"status": "certificate_unverified", "reason": str(exc)[:140]}
    except Exception:
        return {"status": "unknown"}
    finally:
        try:
            sock.close()
        except Exception:
            pass


async def _ct_shadow_subdomains(domain: str, timeout: float = 1.2) -> tuple[list[str], list[str], bool]:
    """Return (all_sample, high_risk_shadow, unavailable_flag). Cached 12h, 1.2s hard cap."""
    now = time.monotonic()
    hit = _CT_CACHE.get(domain)
    if hit and (now - hit[0]) < 43200:
        subs = hit[1]
    else:
        try:
            async with httpx.AsyncClient(timeout=timeout, headers={"User-Agent": "BreachWatch/2.0"}) as c:
                r = await c.get(f"https://crt.sh/?q=%.{domain}&output=json")
                r.raise_for_status()
                rows = r.json()
            names = set()
            for row in rows[:400]:
                nv = str(row.get("name_value") or "")
                for line in nv.splitlines():
                    h = line.strip().lower().lstrip("*.")
                    if h.endswith("." + domain) and len(h) <= 253:
                        names.add(h)
            subs = sorted(names)[:60]
            _CT_CACHE[domain] = (now, subs)
        except Exception:
            return [], [], True

    risky = []
    for sub in subs:
        left = sub[: -(len(domain) + 1)]
        labels = [p for p in re.split(r"[.-]", left) if p]
        if any(lbl in SHADOW_PREFIXES for lbl in labels):
            risky.append(sub)
    return subs[:25], risky[:15], False


def _grade_from_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 78:
        return "B"
    if score >= 62:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def _build_remediation_dns(domain: str, spf: dict, dmarc: dict, mta_sts: bool, tls_rpt: bool) -> list[dict]:
    fixes = []
    if dmarc["status"] in ("missing", "monitoring_only_none", "invalid", "partial_pct"):
        fixes.append({
            "control": "DMARC Enforcement",
            "host": f"_dmarc.{domain}",
            "type": "TXT",
            "recommended_value": f"v=DMARC1; p=quarantine; sp=reject; pct=100; adkim=r; aspf=r; rua=mailto:dmarc-reports@{domain}",
            "note": "Start at p=quarantine pct=100 after reviewing aggregate reports, then tighten to p=reject.",
        })
    elif not dmarc.get("subdomain_policy"):
        fixes.append({
            "control": "DMARC Subdomain Lock",
            "host": f"_dmarc.{domain}",
            "type": "TXT",
            "recommended_value": dmarc["record"].rstrip(";") + "; sp=reject",
            "note": "Explicit sp=reject prevents attackers from spoofing unused subdomains.",
        })
    if spf["status"] in ("missing", "permerror", "weak"):
        fixes.append({
            "control": "SPF Cleanup",
            "host": domain,
            "type": "TXT",
            "recommended_value": "v=spf1 include:_spf.google.com -all  (replace with your authorized senders; keep <=10 DNS lookups)",
            "note": "Maintain exactly one v=spf1 record with <=10 DNS lookups and -all or ~all.",
        })
    if not mta_sts:
        fixes.append({
            "control": "MTA-STS Transport Encryption",
            "host": f"_mta-sts.{domain}",
            "type": "TXT",
            "recommended_value": f"v=STSv1; id={datetime.now(timezone.utc).strftime('%Y%m%d')}01",
            "note": f"Serve policy text at https://mta-sts.{domain}/.well-known/mta-sts.txt.",
        })
    if not tls_rpt:
        fixes.append({
            "control": "SMTP TLS Reporting (TLS-RPT)",
            "host": f"_smtp._tls.{domain}",
            "type": "TXT",
            "recommended_value": f"v=TLSRPTv1; rua=mailto:tls-reports@{domain}",
            "note": "Receive daily JSON alerts when inbound mail TLS handshakes fail.",
        })
    return fixes


def _synthesize_dossier(
    *,
    domain: str,
    msp_brand_name: str | None,
    msp_contact: str | None,
    mx_hosts: list[str],
    spf: dict,
    dmarc: dict,
    dkim_found: list[str],
    mta_sts_present: bool,
    tls_rpt_present: bool,
    bimi_present: bool,
    tls_info: dict,
    ct_subdomains: list[str],
    shadow_subdomains: list[str],
    ct_unavailable: bool,
    kev_res: dict,
    news_mentions: list[dict],
    is_synthetic_demo: bool = False,
    mode: str = "trial",
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    findings = []
    deductions = 0
    evidence_gaps = []

    if ct_unavailable:
        evidence_gaps.append("ct_unavailable")
    if spf["status"] == "unavailable":
        evidence_gaps.append("dns_spf_unavailable")
    if kev_res.get("stale"):
        evidence_gaps.append("kev_catalog_stale")

    def add_f(category: str, code: str, severity: str, penalty: int, detail: str):
        nonlocal deductions
        deductions += penalty
        findings.append({"category": category, "code": code, "severity": severity, "penalty": penalty, "detail": detail})

    # BEC / Email Spoofing Scoring
    if dmarc["status"] == "missing":
        add_f("BEC", "dmarc_missing", "critical", 35, f"No DMARC TXT record published at _dmarc.{domain}.")
    elif dmarc["status"] == "monitoring_only_none":
        add_f("BEC", "dmarc_p_none", "critical", 30, "DMARC policy is p=none (monitoring only); unauthenticated spoofing is not blocked.")
    elif dmarc["status"] == "partial_pct":
        add_f("BEC", "dmarc_partial_pct", "high", 15, f"DMARC enforces only {dmarc.get('pct')}% of messages.")
    elif dmarc["status"] == "invalid":
        add_f("BEC", "dmarc_invalid", "high", 25, "DMARC record could not be parsed cleanly.")

    if dmarc["status"] in ("enforced_reject", "enforced_quarantine") and not dmarc.get("subdomain_policy"):
        add_f("BEC", "dmarc_missing_sp_tag", "low", 5, "DMARC does not declare an explicit sp= subdomain policy.")

    if spf["status"] == "missing":
        add_f("BEC", "spf_missing", "high", 20, f"No SPF TXT record published for {domain}.")
    elif spf["status"] == "permerror":
        add_f("BEC", "spf_permerror", "critical", 25, f"SPF fails RFC 7208 validation ({', '.join(spf.get('issues') or ['permerror'])}); receivers cannot evaluate SPF.")
    elif spf["status"] == "weak":
        add_f("BEC", "spf_weak_qualifier", "high", 20, f"SPF uses permissive terminator ({', '.join(spf.get('issues') or ['weak'])}).")
    elif spf["status"] == "softfail" and dmarc["status"] not in ("enforced_reject", "enforced_quarantine"):
        add_f("BEC", "spf_softfail_without_dmarc", "medium", 10, "SPF uses ~all softfail without enforcing DMARC.")

    if not mta_sts_present:
        add_f("Transport", "mta_sts_missing", "low", 6, "No MTA-STS policy record (_mta-sts) observed for inbound SMTP TLS enforcement.")
    if not tls_rpt_present:
        add_f("Transport", "tls_rpt_missing", "low", 4, "No SMTP TLS-RPT record (_smtp._tls) observed.")

    if tls_info.get("status") == "certificate_unverified":
        add_f("TLS", "tls_certificate_unverified", "high", 20, "HTTPS port 443 returned an unverified or expired TLS certificate.")
    elif tls_info.get("expiring_soon"):
        add_f("TLS", "tls_expiring_soon", "medium", 10, f"TLS certificate expires in {tls_info.get('days_remaining')} days (< 21 days).")

    if shadow_subdomains:
        add_f(
            "AttackSurface", "shadow_ct_subdomains_observed", "medium", min(15, 3 * len(shadow_subdomains)),
            f"{len(shadow_subdomains)} high-risk shadow hostname(s) observed in Certificate Transparency ({', '.join(shadow_subdomains[:4])}).",
        )

    score = max(0, 100 - deductions)
    grade = _grade_from_score(score)

    if dmarc["status"] in ("missing", "monitoring_only_none", "invalid") or spf["status"] in ("permerror", "weak"):
        bec_verdict = "CRITICAL_SPOOFABLE"
        sales_hook = (
            f"DMARC is {dmarc['status'].replace('_', ' ')} and SPF is {spf['status']} on {domain}, "
            f"so external senders can attempt unauthenticated executive spoofing using this domain today."
        )
    elif dmarc["status"] == "partial_pct" or spf["status"] in ("missing", "softfail") or not mta_sts_present:
        bec_verdict = "PARTIAL_PROTECTION"
        sales_hook = (
            f"{domain} publishes partial email authentication controls, but gaps remain "
            f"(SPF: {spf['status']}, DMARC: {dmarc['status'].replace('_', ' ')}, MTA-STS: {'present' if mta_sts_present else 'missing'})."
        )
    else:
        bec_verdict = "HARDENED"
        sales_hook = f"{domain} enforces DMARC ({dmarc.get('policy')}) with clean SPF and transport controls."

    baseline_obj = {
        "spf_status": spf["status"],
        "dmarc_status": dmarc["status"],
        "dmarc_policy": dmarc.get("policy"),
        "mta_sts": mta_sts_present,
        "tls_rpt": tls_rpt_present,
        "tls_issuer": tls_info.get("issuer"),
    }
    baseline_fp = hashlib.sha256(signing.canonical_json(baseline_obj)).hexdigest()

    remediations = _build_remediation_dns(domain, spf, dmarc, mta_sts_present, tls_rpt_present)
    white_label_clean = (mode == "production" and bool(msp_brand_name))

    dossier = {
        "domain": domain,
        "observed_utc": utc_now(),
        "ruleset_version": signing.RULESET_VERSION,
        "is_synthetic_demo": is_synthetic_demo,
        "grade": grade,
        "exposure_score": score,
        "bec_verdict": bec_verdict,
        "executive_sales_hook": sales_hook,
        "baseline_fingerprint_sha256": baseline_fp,
        "msp_branding": {
            "brand_name": msp_brand_name,
            "contact": msp_contact,
            "white_label_pdf_clean": white_label_clean,
            "footer_notice": (
                f"Prepared by {msp_brand_name}" + (f" ({msp_contact})" if msp_contact else "")
                if white_label_clean
                else "Preview generated by BreachWatch (upgrade to Starter+ for unbranded white-label MSP PDFs)"
            ),
        },
        "findings": findings,
        "evidence_gaps": evidence_gaps,
        "email_security": {
            "mx_hosts": mx_hosts,
            "spf": spf,
            "dmarc": dmarc,
            "dkim_spot_check": "found" if dkim_found else "not_detected_in_common_selectors",
            "dkim_selectors_checked": list(COMMON_DKIM_SELECTORS),
            "dkim_selectors_found": dkim_found,
            "dkim_note": "Custom DKIM selectors cannot be enumerated externally; absence in common selectors does not prove DKIM is unconfigured.",
            "mta_sts_present": mta_sts_present,
            "tls_rpt_present": tls_rpt_present,
            "bimi_present": bimi_present,
        },
        "attack_surface": {
            "tls": tls_info,
            "ct_subdomain_sample": ct_subdomains,
            "shadow_risk_subdomains": shadow_subdomains,
        },
        "cisa_kev": kev_res,
        "public_breach_media_mentions": news_mentions[:5],
        "remediation_dns": remediations,
        "disclaimer": HONEST_DISCLAIMER,
    }

    receipt = signing.sign_receipt(domain=domain, dossier=dossier, mode=mode, key_path=signing_key_path)
    return {**dossier, "signed_receipt": receipt}


async def generate_dossier(
    body: dict,
    *,
    news_lookup_fn=None,
    mode: str = "trial",
    kev_db=kev_index.DEFAULT_DB,
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    if not isinstance(body, dict):
        raise ValueError("Request body must be a JSON object.")
    if body.get("demo") is True:
        return synthetic_prospect_demo(
            msp_brand_name=sanitize_msp_brand(body.get("msp_brand_name")),
            msp_contact=sanitize_msp_contact(body.get("msp_contact")),
            mode=mode,
            kev_db=kev_db,
            signing_key_path=signing_key_path,
        )

    dom = domain_name(body.get("domain"))
    brand = sanitize_msp_brand(body.get("msp_brand_name"))
    contact = sanitize_msp_contact(body.get("msp_contact"))
    vendor_stack = body.get("vendor_stack") or []
    if not isinstance(vendor_stack, list) or len(vendor_stack) > 15 or not all(isinstance(x, str) for x in vendor_stack):
        raise ValueError("vendor_stack must be an array of up to 15 text strings.")

    async with httpx.AsyncClient(follow_redirects=False, timeout=1.6) as client:
        async def doh_fn(n, t):
            return await _doh(client, n, t)

        (
            spf_res,
            (_, dmarc_txts),
            (_, mx_raw),
            (_, a_raw),
            (_, mta_sts_txts),
            (_, tls_rpt_txts),
            (_, bimi_txts),
            ct_tuple,
            *dkim_results,
        ) = await asyncio.gather(
            evaluate_spf_rfc7208(dom, doh_fn),
            doh_fn(f"_dmarc.{dom}", "TXT"),
            doh_fn(dom, "MX"),
            doh_fn(dom, "A"),
            doh_fn(f"_mta-sts.{dom}", "TXT"),
            doh_fn(f"_smtp._tls.{dom}", "TXT"),
            doh_fn(f"default._bimi.{dom}", "TXT"),
            _ct_shadow_subdomains(dom, timeout=1.2),
            *[doh_fn(f"{sel}._domainkey.{dom}", "TXT") for sel in COMMON_DKIM_SELECTORS],
        )

    mx_hosts = []
    for item in mx_raw:
        parts = item.split()
        host = (parts[-1] if parts else item).rstrip(".").lower()
        if host:
            mx_hosts.append(host)

    dkim_found = []
    for sel, (_, vals) in zip(COMMON_DKIM_SELECTORS, dkim_results):
        if any("v=dkim1" in v.lower() or "p=" in v.lower() for v in vals):
            dkim_found.append(sel)

    dmarc_res = parse_dmarc(dmarc_txts)
    mta_sts_ok = any("v=stsv1" in t.lower() for t in mta_sts_txts)
    tls_rpt_ok = any("v=tlsrptv1" in t.lower() for t in tls_rpt_txts)
    bimi_ok = any("v=bimi1" in t.lower() for t in bimi_txts)

    global_ips = [ip for ip in a_raw if is_global_ip(ip)]
    tls_info = {"status": "no_public_address"}
    if global_ips:
        try:
            tls_info = await asyncio.wait_for(asyncio.to_thread(_tls_check_sync, dom, global_ips[0], 1.4), timeout=1.7)
        except asyncio.TimeoutError:
            tls_info = {"status": "unknown"}

    ct_subs, shadow_subs, ct_unavail = ct_tuple
    kev_res = kev_index.match_stack(vendor_stack, mx_hosts=mx_hosts, db_path=kev_db)
    news_mentions = news_lookup_fn(dom) if callable(news_lookup_fn) else []

    return _synthesize_dossier(
        domain=dom,
        msp_brand_name=brand,
        msp_contact=contact,
        mx_hosts=mx_hosts,
        spf=spf_res,
        dmarc=dmarc_res,
        dkim_found=dkim_found,
        mta_sts_present=mta_sts_ok,
        tls_rpt_present=tls_rpt_ok,
        bimi_present=bimi_ok,
        tls_info=tls_info,
        ct_subdomains=ct_subs,
        shadow_subdomains=shadow_subs,
        ct_unavailable=ct_unavail,
        kev_res=kev_res,
        news_mentions=news_mentions,
        is_synthetic_demo=False,
        mode=mode,
        signing_key_path=signing_key_path,
    )


def synthetic_prospect_demo(
    *,
    msp_brand_name: str | None = "Apex Cyber MSP",
    msp_contact: str | None = "https://apex-cyber-msp.example",
    mode: str = "trial",
    kev_db=kev_index.DEFAULT_DB,
    signing_key_path=signing.DEFAULT_KEY_PATH,
) -> dict:
    """Deterministic synthetic spoofable prospect demo for instant MSP evaluation."""
    spf = {
        "status": "permerror",
        "record": "v=spf1 include:_spf.google.com include:spf.protection.outlook.com include:sendgrid.net include:mailgun.org include:mktomail.com include:hubspotemail.net include:zendesk.com include:freshdesk.com include:salesforce.com include:mailchimp.com include:constantcontact.com ~all",
        "dns_lookups": 13,
        "void_lookups": 1,
        "all_qualifier": "~",
        "issues": ["spf_exceeds_10_lookups_permerror"],
    }
    dmarc = {
        "status": "monitoring_only_none",
        "record": "v=DMARC1; p=none; rua=mailto:it@prospect-mfg.example",
        "policy": "none",
        "subdomain_policy": None,
        "pct": 100,
        "rua_present": True,
    }
    kev_res = kev_index.match_stack(["fortinet", "ivanti"], mx_hosts=["prospect-mfg-example.mail.protection.outlook.com"], db_path=kev_db)
    return _synthesize_dossier(
        domain="prospect-mfg.example",
        msp_brand_name=msp_brand_name or "Apex Cyber MSP",
        msp_contact=msp_contact,
        mx_hosts=["prospect-mfg-example.mail.protection.outlook.com"],
        spf=spf,
        dmarc=dmarc,
        dkim_found=["selector1"],
        mta_sts_present=False,
        tls_rpt_present=False,
        bimi_present=False,
        tls_info={"status": "verified", "issuer": "DigiCert (Synthetic Demo)", "days_remaining": 14, "expiring_soon": True, "tls_version": "TLSv1.3"},
        ct_subdomains=["vpn.prospect-mfg.example", "staging.prospect-mfg.example", "old-owa.prospect-mfg.example", "www.prospect-mfg.example"],
        shadow_subdomains=["vpn.prospect-mfg.example", "staging.prospect-mfg.example", "old-owa.prospect-mfg.example"],
        ct_unavailable=False,
        kev_res=kev_res,
        news_mentions=[],
        is_synthetic_demo=True,
        mode=mode,
        signing_key_path=signing_key_path,
    )
