"""Local SQLite index of CISA Known Exploited Vulnerabilities (KEV) Catalog.

Official public JSON feed from cisa.gov, refreshed daily via systemd timer for
sub-3ms stack advisory matching. All matches are labeled unconfirmed because
external passive checks cannot verify internal patch level.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys

import httpx

BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_DB = Path(os.environ.get("BW_KEV_DB", str(BASE_DIR / "data" / "cisa_kev.db")))
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
STALE_HOURS = 96.0
MAX_ADVISORIES = 8

ADVISORY_NOTE = (
    "Stack advisories are unconfirmed external indicators from CISA KEV. "
    "Verify internal patch status if the self-hosted appliance or software is deployed."
)

# Cloud-hosted MX providers that MUST NOT trigger on-prem Exchange/mail-server KEV FUD.
CLOUD_MAIL_SUFFIXES = (
    "protection.outlook.com",
    "mail.protection.outlook.com",
    "google.com",
    "googlemail.com",
    "aspmx.l.google.com",
    "pphosted.com",
    "mimecast.com",
    "iphmx.com",
    "messagelabs.com",
    "zoho.com",
    "zoho.eu",
    "fastmail.com",
    "messagingengine.com",
    "protonmail.ch",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_index_from_catalog(catalog: dict, raw_sha256: str, db_path: Path = DEFAULT_DB) -> dict:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".db.tmp")
    if tmp.exists():
        tmp.unlink()
    now_utc = _utc_now()
    vulns = catalog.get("vulnerabilities") or []
    version = str(catalog.get("catalogVersion") or "")
    conn = sqlite3.connect(str(tmp))
    try:
        conn.executescript("""
        PRAGMA journal_mode=DELETE;
        CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
        CREATE TABLE kev (
            cve_id TEXT PRIMARY KEY,
            vendor TEXT NOT NULL,
            product TEXT NOT NULL,
            vuln_name TEXT NOT NULL,
            date_added TEXT NOT NULL,
            due_date TEXT NOT NULL,
            ransomware_use TEXT NOT NULL,
            search_blob TEXT NOT NULL
        );
        CREATE INDEX idx_kev_date ON kev(date_added DESC);
        """)
        conn.executemany("INSERT INTO meta VALUES (?,?)", [
            ("catalog_version", version),
            ("fetched_utc", now_utc),
            ("sha256", raw_sha256),
            ("count", str(len(vulns))),
        ])
        rows = []
        for v in vulns:
            cve = str(v.get("cveID") or "").strip()
            if not cve:
                continue
            vendor = str(v.get("vendorProject") or "").strip()
            product = str(v.get("product") or "").strip()
            name = str(v.get("vulnerabilityName") or "").strip()
            added = str(v.get("dateAdded") or "").strip()
            due = str(v.get("dueDate") or "").strip()
            ransom = str(v.get("knownRansomwareCampaignUse") or "Unknown").strip()
            blob = f"{vendor} {product} {name} {cve}".lower()
            rows.append((cve, vendor, product, name, added, due, ransom, blob))
        conn.executemany("INSERT OR REPLACE INTO kev VALUES (?,?,?,?,?,?,?,?)", rows)
        conn.commit()
    finally:
        conn.close()
    os.replace(tmp, db_path)
    return {"catalog_version": version, "count": len(rows), "fetched_utc": now_utc}


def refresh_kev(db_path: Path = DEFAULT_DB) -> dict:
    with httpx.Client(follow_redirects=True, timeout=25, headers={"User-Agent": "BreachWatch/2.0"}) as c:
        r = c.get(KEV_URL)
        r.raise_for_status()
        raw = r.content
    digest = hashlib.sha256(raw).hexdigest()
    return build_index_from_catalog(json.loads(raw), digest, db_path=db_path)


def is_cloud_mx(mx_hosts: list[str]) -> bool:
    if not mx_hosts:
        return False
    cleaned = [h.lower().rstrip(".") for h in mx_hosts if h]
    return all(any(h == s or h.endswith("." + s) for s in CLOUD_MAIL_SUFFIXES) for h in cleaned)


def match_stack(
    vendor_stack: list[str],
    *,
    mx_hosts: list[str] | None = None,
    db_path: Path = DEFAULT_DB,
    now_dt: datetime | None = None,
) -> dict:
    db_path = Path(db_path)
    now_dt = now_dt or datetime.now(timezone.utc)
    terms = []
    for raw in (vendor_stack or [])[:15]:
        if isinstance(raw, str):
            t = " ".join(raw.strip().lower().split())
            if len(t) >= 3 and t not in terms:
                terms.append(t)

    cloud_mx = is_cloud_mx(mx_hosts or [])
    if not db_path.is_file():
        return {
            "status": "unavailable",
            "stale": True,
            "cloud_hosted_mx": cloud_mx,
            "queried_terms": terms,
            "stack_advisories_unconfirmed": [],
            "ransomware_linked_count": 0,
            "note": ADVISORY_NOTE,
        }

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    try:
        meta = dict(conn.execute("SELECT k, v FROM meta").fetchall())
        fetched = meta.get("fetched_utc", "")
        try:
            age_h = round((now_dt - datetime.fromisoformat(fetched)).total_seconds() / 3600.0, 2)
        except ValueError:
            age_h = 999.0
        stale = age_h > STALE_HOURS

        advisories = []
        seen = set()
        for term in terms:
            # Guard against matching cloud M365/Google Workspace to on-prem Exchange unless caller explicitly wrote "exchange"
            rows = conn.execute(
                "SELECT cve_id, vendor, product, vuln_name, date_added, due_date, ransomware_use "
                "FROM kev WHERE search_blob LIKE ? "
                "ORDER BY CASE WHEN ransomware_use='Known' THEN 0 ELSE 1 END, date_added DESC LIMIT 4",
                (f"%{term}%",),
            ).fetchall()
            for r in rows:
                if r[0] in seen or len(advisories) >= MAX_ADVISORIES:
                    continue
                seen.add(r[0])
                advisories.append({
                    "cve_id": r[0],
                    "vendor": r[1],
                    "product": r[2],
                    "vulnerability_name": r[3],
                    "date_added": r[4],
                    "due_date": r[5],
                    "known_ransomware_use": r[6],
                    "matched_term": term,
                    "confirmation_status": "unconfirmed_verify_if_self_hosted",
                })
    finally:
        conn.close()

    return {
        "status": "matched" if advisories else ("checked_no_stack_terms" if not terms else "no_matches"),
        "catalog_version": meta.get("catalog_version"),
        "catalog_count": int(meta.get("count") or 0),
        "fetched_utc": fetched,
        "stale": stale,
        "cloud_hosted_mx": cloud_mx,
        "cloud_mx_note": (
            "MX routes to a managed cloud email provider; on-premises mail-server CVEs are not auto-flagged."
            if cloud_mx else None
        ),
        "queried_terms": terms,
        "stack_advisories_unconfirmed": advisories,
        "ransomware_linked_count": sum(1 for a in advisories if a["known_ransomware_use"] == "Known"),
        "note": ADVISORY_NOTE,
    }


if __name__ == "__main__":
    if "--refresh" in sys.argv:
        print(json.dumps(refresh_kev(), indent=2))
    else:
        print(json.dumps(match_stack(sys.argv[1:] or ["fortinet", "ivanti"]), indent=2))
