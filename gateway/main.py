"""BreachWatch — exposure & breach-news monitoring API.
Third product in the Open Agents family. Same metering/auth skeleton as MIG/DropRadar.

Data philosophy: 100% honest, 100% public-source.
- Breach NEWS: aggregated from public security-media RSS feeds, keyword/entity matched.
- Exposure AUDIT: passive DNS/TLS/CT posture checks for a domain (what an attacker
  would see from outside — nothing scraped from private leaks).

We do NOT claim to hold stolen password data. That honesty is the moat.
"""
from __future__ import annotations

import asyncio
import hashlib
import httpx
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPException as HTTPClientError
from pathlib import Path

import sys as _oa_sys
if "/home/hermes/apps/_shared" not in _oa_sys.path:
    _oa_sys.path.insert(0, "/home/hermes/apps/_shared")
import rapidapi_auth, openapi_polish
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.openapi.docs import get_redoc_html
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("BW_DB_PATH", str(BASE_DIR / "data" / "breachwatch.db"))
ADMIN_USER = os.environ.get("BW_ADMIN_USER", "bwadmin")
ADMIN_PASS = os.environ.get("BW_ADMIN_PASS", "")
UA = {"User-Agent": "Mozilla/5.0 (compatible; BreachWatchBot/1.0; +https://identity-breach-response.org)"}

# ingest token (stable across restarts)
INGEST_TOKEN_FILE = BASE_DIR / "data" / "ingest_token.txt"
INGEST_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
if not INGEST_TOKEN_FILE.exists():
    INGEST_TOKEN_FILE.write_text("bw-" + secrets.token_urlsafe(16))
_INGEST_TOKEN = INGEST_TOKEN_FILE.read_text().strip()

TIERS = {"free": {"monthly_quota": 20}, "watch": {"monthly_quota": 500}, "shield": {"monthly_quota": 2500}}
_LEGACY_PRICES_EUR = {"watch": 19, "shield": 79}

NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("InfoSecurity Magazine", "https://www.infosecurity-magazine.com/rss/news/"),
]
BREACH_WORDS = re.compile(
    r"\b(breach|leak|leaked|ransomware|hacked|hack|exposed|dump|credential|stolen|"
    r"data.?loss|phishing|malware|compromise[d]?|attack|incident|vulnerabilit)\w*", re.I)

app = FastAPI(title="BreachWatch MSP Risk Dossier & BEC API", version="2.0.0", docs_url=None, redoc_url=None)


async def redoc_html(request: Request) -> HTMLResponse:
    root_path = request.scope.get("root_path", "").rstrip("/")
    page = get_redoc_html(openapi_url=f"{root_path}{app.openapi_url}", title=f"{app.title} - ReDoc")
    beacon = b'''<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "094efb4a372040a3b8ea961c698082a1"}'></script>'''
    return HTMLResponse(page.body.replace(b"</head>", beacon + b"\n</head>", 1))


app.add_route("/redoc", redoc_html, include_in_schema=False)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_RUNTIME = Path(__file__).resolve().parents[2] / "_shared"
if not _RUNTIME.is_dir():
    _RUNTIME = Path(__file__).resolve().parent / "_runtime"
_sb.path.insert(0, str(_RUNTIME))
from branding import mount_brand_routes
import checkout_action, quota_admission, stripe_checkout, stripe_paid_period
import paid_catalog

TIERS.update({tier: {"monthly_quota": quota}
              for tier, quota in paid_catalog.quotas("breachwatch").items()})
from gateway_guard import require_admin
from portfolio_stats import PortfolioStats
mount_brand_routes(app, 'breachwatch')
paid_catalog.mount_llms(app, "breachwatch", "BreachWatch")

# --------------------------------------------------------------------------



def _conn():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    return c

_LOCK = threading.Lock()

conn = _conn  # alias


conn = _conn  # compat alias (self-serve IP guard)

def migrate():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS api_keys(key_hash TEXT PRIMARY KEY, prefix TEXT, tier TEXT,
            created_utc TEXT, active INT DEFAULT 1, label TEXT DEFAULT '', email TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS usage_month(month TEXT, key_hash TEXT, calls INT DEFAULT 0,
            PRIMARY KEY(month, key_hash));
        CREATE TABLE IF NOT EXISTS dns_cutover_pending(
            credential_hash TEXT NOT NULL, zone TEXT NOT NULL, expires_at INTEGER NOT NULL,
            PRIMARY KEY(credential_hash,zone));
        CREATE INDEX IF NOT EXISTS dns_cutover_pending_expiry ON dns_cutover_pending(expires_at);
        CREATE TABLE IF NOT EXISTS news(id INTEGER PRIMARY KEY AUTOINCREMENT, published_utc TEXT,
            source TEXT, title TEXT, link TEXT, entities TEXT DEFAULT '', fetched_utc TEXT);
        CREATE TABLE IF NOT EXISTS news_sources(
            source TEXT PRIMARY KEY, attempted_utc TEXT NOT NULL, observed_utc TEXT,
            status TEXT NOT NULL);

        CREATE TABLE IF NOT EXISTS audits(domain TEXT PRIMARY KEY, result_json TEXT, audited_utc TEXT);
        CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            keywords_json TEXT, created_utc TEXT, active INT DEFAULT 1);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        """)
        c.execute("CREATE TABLE IF NOT EXISTS news_data_repairs(name TEXT PRIMARY KEY)")
        fixed = c.execute("INSERT OR IGNORE INTO news_data_repairs VALUES('legacy-publication-time')")
        if fixed.rowcount:
            c.execute("UPDATE news SET published_utc=NULL WHERE published_utc=fetched_utc")
        quota_admission.initialize(c)
        stripe_checkout.initialize(c)
migrate()

from verified_free_keys import VerifiedFreeKeys
_verified_keys = VerifiedFreeKeys(DB_PATH, "bw_", legacy_adoption_enabled=True)
_verified_keys.initialize()

def _h(x): return hashlib.sha256(x.encode()).hexdigest()
def _month():
    n = datetime.now(timezone.utc); return f"{n.year:04d}-{n.month:02d}"

def issue_key(tier, label="", email=""):
    raw = "bw_" + secrets.token_urlsafe(24)
    with _LOCK, conn() as c:
        c.execute("INSERT OR REPLACE INTO api_keys VALUES(?,?,?,?,1,?,?)",
                  (_h(raw), raw[:6], tier, datetime.now(timezone.utc).isoformat(timespec="seconds"), label, email))
    return raw

def lookup_key(raw):
    return _verified_keys.lookup(raw)


def usage(kh):
    r = conn().execute("SELECT calls FROM usage_month WHERE month=? AND key_hash=?", (_month(), kh)).fetchone()
    return r["calls"] if r else 0

def incr(kh, n=1):
    with _LOCK, conn() as c:
        c.execute("INSERT INTO usage_month VALUES(?,?,?) ON CONFLICT(month,key_hash) DO UPDATE SET calls=calls+?",
                  (_month(), kh, n, n))

def remaining(tier, kh):
    return max(0, TIERS[tier]["monthly_quota"] - usage(kh))

def record_inv(source, ext, tier, email, payload={}):
    with conn() as c:
        c.execute("INSERT INTO invoices(created_utc,source,external_id,tier,email,payload_json) VALUES(?,?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(timespec="seconds"), source, ext, tier, email, json.dumps(payload)))

def invoice_seen(ext):
    return conn().execute("SELECT 1 FROM invoices WHERE external_id=?", (ext,)).fetchone() is not None

def require_key(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key", **_KEY_SIGNUP_HELP})
    row = lookup_key(authorization.partition(" ")[2].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    return row


async def auth_dep(request: Request, authorization: str | None = Header(default=None)):
    rapid = rapidapi_auth.authenticate_rapidapi(request, "breachwatch", valid_tiers=("starter", "builder", "pro"))
    if rapid is not None:
        return rapid, 100_000
    row = require_key(authorization)
    row = await _paid_access.authorize(conn, row)
    hold = quota_admission.admit(conn, row["key_hash"], TIERS[row["tier"]]["monthly_quota"])
    if hold is None:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://identity-breach-response.org/#pricing",
            "upgrade_options": paid_catalog.upgrade_options(
                "breachwatch", TIERS[row["tier"]]["monthly_quota"], _CHECKOUT_ORIGIN,
            )})
    request.state.quota_hold = hold
    return row, hold.prior_remaining

_CUTOVER_PATHS = {"/v1/dns/cutover", "/v1/email/dmarc-cutover", "/v1/email/dmarc-cutover-matrix",
                   "/v1/dns/cutover-demo"}


@app.middleware("http")
async def meter_mw(request, call_next):
    resp = await quota_admission.metered(request, call_next, conn, "bw_key", tier_header="X-BW-Tier")
    if request.url.path in _CUTOVER_PATHS:
        resp.headers["Cache-Control"] = "private, no-store"
    cutover_meter = getattr(request.state, "bw_cutover_meter", None)
    if cutover_meter is not None:
        remaining_calls, tier = cutover_meter
        resp.headers["X-QuotaRemaining"] = str(remaining_calls)
        resp.headers["X-BW-Tier"] = tier
    return resp

_PUBLIC_HOST = "identity-breach-response.org"
_PUBLIC_HTML_PATHS = {"/", "/docs", "/bundle", "/dmarc-checker", "/terms", "/privacy"}


@app.middleware("http")
async def canonical_public_pages(request: Request, call_next):
    host = request.headers.get("host", "").partition(":")[0].lower().rstrip(".")
    path = request.scope["path"]
    canonical_path = path[:-1] if len(path) > 2 and path.endswith("/") else path
    if (
        request.method in {"GET", "HEAD"}
        and host in {_PUBLIC_HOST, f"www.{_PUBLIC_HOST}"}
        and canonical_path in _PUBLIC_HTML_PATHS
        and (request.scope["scheme"] != "https" or host != _PUBLIC_HOST or path != canonical_path)
    ):
        query = request.scope["query_string"].decode("latin-1")
        target = f"https://{_PUBLIC_HOST}{canonical_path}"
        if query:
            target += f"?{query}"
        return RedirectResponse(target, status_code=308, headers={"Cache-Control": "no-store"})
    return await call_next(request)


def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}

def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP.Best-effort; IP from CF/XFF headers."""
    ip = _client_ip_loopback_safe(request)
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    conn_.execute("""CREATE TABLE IF NOT EXISTS key_ips(day TEXT, ip TEXT, n INT DEFAULT 0,
                     PRIMARY KEY(day, ip))""")
    row = conn_.execute("SELECT n FROM key_ips WHERE day=? AND ip=?", (day, ip)).fetchone()
    if row and row["n"] >= 5:
        raise HTTPException(429, detail={"error": "too_many_free_keys_from_ip",
            "retry": "tomorrow", "note": "paid tiers unaffected"})
    conn_.execute("""INSERT INTO key_ips(day,ip,n) VALUES(?,?,1)
                     ON CONFLICT(day,ip) DO UPDATE SET n=n+1""", (day, ip))
    conn_.commit()

# --------------------------------------------------------------------------
def http_get(url, timeout=25):
    size_limit = 2 * 1024 * 1024
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as response:
        payload = response.read(size_limit + 1)
    if len(payload) > size_limit:
        raise ValueError("Provider response exceeded the size limit.")
    return payload

# ------------------------- news ingestion ---------------------------------
NEWS_INTERVAL = timedelta(minutes=30)
NEWS_RETRY = timedelta(minutes=5)


def fetch_news_source(source):
    name, feed = source
    try:
        raw = http_get(feed, timeout=20)
        root = ET.fromstring(raw)
        if root.tag != "rss" or root.find("channel") is None:
            return name, None
        articles = []
        for item in root.iter("item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            if title and link:
                articles.append({"title": title, "link": link, "published": item.findtext("pubDate") or "",
                                 "description": (item.findtext("description") or "").strip()[:300]})
        return name, articles
    except (OSError, ET.ParseError, HTTPClientError, ValueError):
        return name, None


def extract_entities(text: str) -> list[str]:
    """Naive capitalized-multiword company extraction from breach headlines."""
    ents = re.findall(r"\b([A-Z][A-Za-z0-9&.\'-]+(?:\s+[A-Z][A-Za-z0-9&.\'-]+){0,3})\b", text)
    stop = {"The","A","An","This","That","New","How","What","Why","Is","Are","Was","Were",
            "Update","Breaking","Report","Exclusive","Users","Million","Billion","Data",
            "Breach","Hackers","Attack","Security","Cyber","Company","Inc","Corp","Ltd","LLC"}
    out, seen = [], set()
    for e in ents:
        e = e.strip(" ,.:;-–—'\"")
        if len(e) < 3 or e in stop or e in seen: continue
        # require at least one non-stopword token
        if any(w.lower() not in {s.lower() for s in stop} for w in e.split()):
            seen.add(e); out.append(e)
    return out[:6]

def news_coverage(c, now):
    sources = []
    observed = 0
    known = {row["source"]: row for row in c.execute("SELECT * FROM news_sources")}
    for name, _ in NEWS_FEEDS:
        row = known.get(name)
        timestamp = row["observed_utc"] if row else None
        attempted = row["attempted_utc"] if row else None
        status = "unknown"
        if row and row["status"] == "observed" and timestamp and now - datetime.fromisoformat(timestamp) < NEWS_INTERVAL:
            status = "observed"
            observed += 1
        elif timestamp:
            status = "stale"
        sources.append({"source": name, "status": status, "observed_utc": timestamp, "attempted_utc": attempted})
    coverage = "observed" if sources and observed == len(sources) else "partial" if observed else "unknown"
    return {"status": coverage, "sources": sources}


def ingest_news(force: bool = False):
    now = datetime.now(timezone.utc)
    attempt = now.isoformat(timespec="microseconds")
    due = []
    with closing(conn()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        seen = {row["source"]: row for row in c.execute("SELECT * FROM news_sources")}
        for source in NEWS_FEEDS:
            name, _ = source
            row = seen.get(name)
            if row:
                delay = NEWS_INTERVAL if row["status"] == "observed" else NEWS_RETRY
                if (not force or row["status"] == "pending") and now - datetime.fromisoformat(row["attempted_utc"]) < delay:
                    continue
            c.execute("""INSERT INTO news_sources(source,attempted_utc,status) VALUES(?,?,'pending')
                         ON CONFLICT(source) DO UPDATE SET attempted_utc=excluded.attempted_utc,status='pending'""",
                      (name, attempt))
            due.append(source)
    if not due:
        return
    with ThreadPoolExecutor(max_workers=len(due)) as pool:
        results = list(pool.map(fetch_news_source, due))
    completed = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with closing(conn()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        for source, items in results:
            if items is None:
                c.execute("UPDATE news_sources SET status='failed' WHERE source=? AND attempted_utc=?", (source, attempt))
                continue
            update = c.execute(
                "UPDATE news_sources SET status='observed',observed_utc=? WHERE source=? AND attempted_utc=?",
                (completed, source, attempt),
            )
            if not update.rowcount:
                continue
            for item in items:
                if not BREACH_WORDS.search(item["title"] + " " + item["description"]):
                    continue
                try:
                    published = parsedate_to_datetime(item["published"])
                    if published.tzinfo is None:
                        published = published.replace(tzinfo=timezone.utc)
                    published = published.astimezone(timezone.utc).isoformat(timespec="seconds")
                except (TypeError, ValueError, OverflowError):
                    published = None
                c.execute(
                    "INSERT INTO news(published_utc,source,title,link,entities,fetched_utc) "
                    "SELECT ?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM news WHERE link=?)",
                    (published, source, item["title"], item["link"], ", ".join(extract_entities(item["title"])),
                     completed, item["link"]),
                )


# ------------------------- exposure audit ---------------------------------
def _flatten_txt(data_str: str) -> str:
    """Join multi-string TXT answers: '"part1" "part2"' -> part1part2, strip outer quotes."""
    t = data_str.strip()
    if not (t.startswith('"') or t.endswith('"')):
        return t
    frags = re.findall(r'"([^"]*)"', t)
    return "".join(frags) if frags else t.strip('"')


def doh_query(name: str, rtype: str = "A", *, timeout: float = 15) -> list[str] | None:
    record_type = {"A": 1, "MX": 15, "TXT": 16, "CAA": 257}[rtype]
    query = urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request("https://cloudflare-dns.com/dns-query?" + query,
                                 headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            result = json.load(response)
    except (OSError, ValueError, HTTPClientError):
        return None
    if not isinstance(result, dict) or result.get("TC") is True or result.get("Status") not in (0, 3):
        return None
    if result["Status"] == 3:
        return []
    answers = result.get("Answer", [])
    if not isinstance(answers, list):
        return None
    records = []
    for answer in answers:
        if not isinstance(answer, dict):
            return None
        if rtype == "CAA":
            if answer.get("type") in (5, 39):
                return None
            if (answer.get("type") == record_type and
                    (not isinstance(answer.get("name"), str)
                     or answer["name"].lower().rstrip(".") != name.lower().rstrip("."))):
                return None
        if answer.get("type") != record_type:
            continue
        data = answer.get("data")
        if not isinstance(data, str) or not data.strip():
            return None
        records.append(_flatten_txt(data) if rtype == "TXT" else data)
    return records

def tls_info(domain: str) -> dict:
    try:
        domain = domain_name(domain)
        address, reason = mta_sts_serving._address(domain)
        if address is None:
            return {"has_tls": None, "status": "unknown", "error": reason}
        context = ssl.create_default_context()
        with socket.create_connection((address, 443), timeout=12) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as stream:
                cert = stream.getpeercert()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        days = (expires - datetime.now(timezone.utc)).days
        return {"has_tls": True, "status": "present",
                "issuer": dict(item[0] for item in cert.get("issuer", [])).get("organizationName", ""),
                "expires_utc": expires.isoformat(), "days_remaining": days, "expiring_soon": days < 21}
    except (OSError, ValueError, KeyError):
        return {"has_tls": None, "status": "unknown", "error": "tls_probe_failed"}


def ct_subdomains(domain: str, limit: int = 25) -> dict:
    try:
        query = urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
        rows = json.loads(http_get("https://crt.sh/?" + query, timeout=15))
        if not isinstance(rows, list):
            raise ValueError("Invalid CT response")
        names = set()
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("name_value"), str):
                raise ValueError("Invalid CT row")
            for raw in row["name_value"].splitlines():
                try:
                    name = domain_name(raw)
                except ValueError:
                    continue
                if name.endswith("." + domain):
                    names.add(name)
    except (OSError, HTTPClientError, ValueError, RecursionError):
        return {"ct_status": "unknown", "ct_subdomains": None, "ct_error": "ct_provider_unavailable"}
    return {"ct_status": "observed", "ct_subdomains": sorted(names)[:limit], "ct_truncated": len(names) > limit}


def exposure_audit(domain: str, include_ct: bool = False) -> dict:
    out = {"domain": domain, "audit_version": 2, "audited_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    mx = doh_query(domain, "MX")
    txt = doh_query(domain, "TXT")
    spf = next((record for record in (txt or []) if record.lower().startswith("v=spf1")), None)
    dmarc = doh_query("_dmarc." + domain, "TXT")
    caa = doh_query(domain, "CAA", timeout=3)
    policy = mail_dmarc(domain, lambda name, kind: dmarc if name == "_dmarc." + domain
                        else doh_query(name, kind, timeout=3))
    authority = caa_evidence(domain, caa)
    out["dns_evidence"] = {"dmarc": policy, "caa": authority}
    out["mx"] = mx[:8] if mx is not None else None
    out["spf_record"] = spf
    out["spf_present"] = bool(spf) if txt is not None else None
    out["dmarc_record"] = dmarc
    out["caa_present"] = bool(caa) if caa is not None else None
    checks = {"mx": None if mx is None else bool(mx), "spf": out["spf_present"],
              "dmarc": None if dmarc is None else bool(dmarc), "caa": out["caa_present"]}
    out["dns_checks"] = {key: "unknown" if value is None else "present" if value else "absent"
                         for key, value in checks.items()}
    out["dns_checks"].update(dmarc=policy["status"], caa=authority["status"])
    out["tls"] = tls_info(domain)
    posture, notes = [], []
    if checks["mx"] is False:
        posture.append("no-mx")
        notes.append("No MX record observed for this name")
    if out["spf_present"] is False:
        posture.append("no-spf")
        notes.append("No SPF record observed for this name")
    if mx and policy["status"] == "absent":
        posture.append("no-dmarc")
        notes.append("No DMARC policy was observed for this domain")
    if policy.get("policy") == "none":
        posture.append("dmarc-monitoring")
        notes.append("The effective DMARC policy is monitoring only")
    if authority["status"] == "absent":
        posture.append("no-caa")
        notes.append("No CAA record was observed at this name. A parent policy may apply.")
    if out["tls"].get("expiring_soon"):
        posture.append("tls-expiring")
        notes.append("TLS certificate expires within 21 days")
    if out["tls"].get("has_tls") is None:
        notes.append("TLS probe did not produce a verified result")
    out["posture_flags"] = posture
    out["notes"] = notes
    if include_ct:
        out.update(ct_subdomains(domain))
    return out

# --------------------------------------------------------------------------
@app.get("/health")
def health():
    return ok({"status": "up", "service": "BreachWatch", "version": "2.0.0"})

@app.get("/v1/breaches/feed")
async def breaches_feed(request: Request, limit: int = Query(default=20, ge=1, le=100),
                        authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    await asyncio.to_thread(ingest_news)
    cap = min(limit, 10) if row["tier"] == "free" else limit
    with closing(conn()) as c:
        rows = c.execute("SELECT published_utc,fetched_utc AS observed_utc,source,title,link,entities FROM news "
                         "ORDER BY COALESCE(published_utc,fetched_utc) DESC,id DESC LIMIT ?", (cap,)).fetchall()
        coverage = news_coverage(c, datetime.now(timezone.utc))
    request.state.bw_key = row
    return ok({"items": [dict(article) for article in rows], "count": len(rows), "source_coverage": coverage})


@app.get("/v1/breaches/search")
async def breaches_search(request: Request, q: str = "", limit: int = Query(default=25, ge=1, le=100),
                          authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    q_low = q.lower().strip()
    if not q_low:
        raise HTTPException(400, detail={"error": "missing_query", "example": "?q=acme.com or ?q=Acme Corp"})
    await asyncio.to_thread(ingest_news)
    with closing(conn()) as c:
        rows = c.execute("SELECT published_utc,fetched_utc AS observed_utc,source,title,link,entities FROM news "
                         "ORDER BY COALESCE(published_utc,fetched_utc) DESC,id DESC LIMIT 500").fetchall()
        coverage = news_coverage(c, datetime.now(timezone.utc))
    matches = [dict(article) for article in rows
               if any(q_low in article[field].lower() for field in ("title", "entities", "link"))]
    matches = matches[:min(limit, 10 if row["tier"] == "free" else 100)]
    request.state.bw_key = row
    return ok({"query": q, "matches": matches, "count": len(matches), "source_coverage": coverage},
              interpretation="keyword match on public breach headlines mentioning your term")


@app.get("/v1/exposure/{domain}/audit")
async def exposure(request: Request, domain: str, ct: int = 0, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    include_ct = bool(ct) and row["tier"] != "free"
    try:
        domain = domain_name(domain)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    with closing(conn()) as c:
        cached = c.execute("SELECT result_json,audited_utc FROM audits WHERE domain=?", (domain,)).fetchone()
    if cached:
        age_min = (datetime.now(timezone.utc) -
                   datetime.fromisoformat(cached["audited_utc"])).total_seconds() / 60
        previous = json.loads(cached["result_json"])
        ttl_minutes = 1440 if row["tier"] == "free" else 60
        if previous.get("audit_version") == 2 and (not include_ct or "ct_status" in previous):
            if ("unknown" in previous["dns_checks"].values() or previous["tls"]["status"] == "unknown"
                    or include_ct and previous["ct_status"] == "unknown"):
                ttl_minutes = 5
            if age_min < ttl_minutes:
                if not include_ct:
                    previous = {key: value for key, value in previous.items() if not key.startswith("ct_")}
                request.state.bw_key = row
                return ok({**previous, "cached_minutes_ago": round(age_min)})
    data = await asyncio.to_thread(exposure_audit, domain, include_ct)
    with _LOCK, closing(conn()) as c, c:
        c.execute("INSERT INTO audits(domain,result_json,audited_utc) VALUES(?,?,?) "
                  "ON CONFLICT(domain) DO UPDATE SET result_json=excluded.result_json,audited_utc=excluded.audited_utc",
                  (domain, json.dumps(data), data["audited_utc"]))
    request.state.bw_key = row
    return ok(data)

@app.post("/v1/watches")
async def add_watch(request: Request, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.bw_key = row
    body = await request.json()
    email = (body.get("email") or "").strip().lower()
    keywords = body.get("keywords") or []
    if "@" not in email or not keywords:
        raise HTTPException(400, detail={"error": "invalid", "need": "email + keywords[]"})
    with conn() as c:
        c.execute("INSERT INTO watches(email,keywords_json,created_utc) VALUES(?,?,?)",
                  (email, json.dumps(keywords), datetime.now(timezone.utc).isoformat(timespec="seconds")))
    return ok({"watch_added": True, "email": email, "keywords": keywords,
               "note": "daily digest via email once SMTP configured; API polling available now"})

from verified_signup_routes import signup_router
app.include_router(signup_router(_verified_keys, "breachwatch"))

_CHECKOUT_ORIGIN = "https://identity-breach-response.org"


@app.post("/checkout/{tier}")
async def checkout(tier: str, request: Request):
    checkout_action.require_origin(request, _CHECKOUT_ORIGIN)
    return await _create_checkout(tier, request)


async def _create_checkout(tier, request, idempotency_key=None):
    return await stripe_checkout.create_plan_checkout(
        "breachwatch", tier, _CHECKOUT_ORIGIN, request, idempotency_key,
    )


@app.get("/pay/{tier}", include_in_schema=False)
async def pay_confirmation(tier: str):
    amount = paid_catalog.price_euros("breachwatch", tier)
    if amount is None:
        raise HTTPException(404, detail={"error": "unknown_tier"})
    return checkout_action.confirmation(
        os.environ.get("STRIPE_SECRET_KEY", ""), "breachwatch", tier,
        f"BreachWatch {tier.title()}", f"€{amount} per month", "/#pricing",
        terms=paid_catalog.checkout_terms(tier, product="breachwatch"),
    )


@app.post("/pay/{tier}", include_in_schema=False)
async def pay_submit(tier: str, request: Request):
    ref, _, _ = await checkout_action.form_intent(
        request, _CHECKOUT_ORIGIN, os.environ.get("STRIPE_SECRET_KEY", ""), "breachwatch", tier,
        terms=paid_catalog.checkout_terms(tier, product="breachwatch"),
    )
    result = await _create_checkout(tier, request, ref)
    return checkout_action.checkout_redirect(result["data"]["checkout_url"])

_CHECKOUT_AMOUNTS = {tier: euros * 100 for tier, euros in _LEGACY_PRICES_EUR.items()}
_paid_access = stripe_paid_period.PaidAccess(
    os.environ.get("STRIPE_SECRET_KEY", ""), "breachwatch", _CHECKOUT_AMOUNTS,
)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(session_id: str = ""):
    return await stripe_checkout.thank_you(conn, "breachwatch", _CHECKOUT_AMOUNTS, "bw_",
        "email", session_id, os.environ.get("STRIPE_SECRET_KEY", ""),
        '<p>If you already saved your key, keep using it. See /docs#get-access for key and order assistance.</p>', allow_inline=True)

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    event = await stripe_checkout.read_event(request, os.environ.get("BW_STRIPE_WEBHOOK_SECRET", ""))
    return await stripe_checkout.plan_webhook_reply(
        event, conn, "breachwatch", _CHECKOUT_AMOUNTS, os.environ.get("STRIPE_SECRET_KEY", ""),
    )

@app.get("/admin/operational-stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    require_admin(creds, ADMIN_USER, ADMIN_PASS)
    with conn() as c:
        return ok({"news_stored": c.execute("SELECT COUNT(*) c FROM news").fetchone()["c"],
                   "audits_cached": c.execute("SELECT COUNT(*) c FROM audits").fetchone()["c"],
                   "watches": c.execute("SELECT COUNT(*) c FROM watches WHERE active=1").fetchone()["c"],
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})



@app.api_route("/og.png", methods=["GET", "HEAD"], include_in_schema=False)
def og_image():
    return FileResponse(STATIC / "og.png", media_type="image/png")


@app.api_route("/bundle", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return HTMLResponse((STATIC / "bundle.html").read_text(), headers={"X-Robots-Tag": "noindex"})


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    raise HTTPException(410, detail={"error": "checkout_unavailable"})

# --------------------------- landing --------------------------------------
STATIC = BASE_DIR / "static"

@app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse, include_in_schema=False)
def home():
    return HTMLResponse(
        (STATIC / "bw_home.html").read_text(),
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
    )

@app.get("/assets/msp-home.js", include_in_schema=False)
def msp_home_js():
    return FileResponse(STATIC / "msp_home.js", media_type="text/javascript", headers={"Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"})

@app.head("/docs", response_class=HTMLResponse, include_in_schema=False)
@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "bw_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, str(_RUNTIME))
from mcp_transport import _proxy, email_signup_help, format_tool_path
from portfolio_mcp_transport import build_mcp_router
from _shared_mirror import monthly_quota
from _shared_mirror import cutover_demo, dmarc_cutover, dns_cutover, mail_routing, mail_transport, mta_sts, mta_sts_policy, mta_sts_serving, tls_rpt
from _shared_mirror.dns_propagation import DESCRIPTION as DNS_PROPAGATION_DESCRIPTION
from _shared_mirror.dns_propagation import SCHEMA as DNS_PROPAGATION_SCHEMA
from _shared_mirror.dns_propagation import observe as observe_dns, report as dns_report, request_values as dns_request_values


_MCP_PORT = 8803
_MCP_NAME, _MCP_VER, _MCP_DESC = (
    'breachwatch',
    '2.0.0',
    'White-Label MSP Prospect Risk Dossier & BEC Spoofing Engine over REST and keyless Streamable HTTP MCP. Grades executive email spoofing risk (RFC 7208 SPF recursion, DMARC/sp=, common-selector DKIM spot-check, MTA-STS, TLS-RPT), TLS 443 posture, shadow CT subdomains, zero-FUD CISA KEV stack advisories, and public breach-media mentions with Ed25519 signed receipts.',
)

from _shared_mirror import nextjs_advisory, dmarc_matrix
import kev_index
import msp_dossier
import signing

_PAID_TIERS = {"starter", "builder", "pro", "watch", "shield"}
_CLIENT_LIMITS = {"free": 1, "starter": 25, "builder": 100, "pro": 500, "watch": 25, "shield": 100}

def _init_msp_tables():
    with closing(conn()) as db, db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS msp_clients(
            owner_key_hash TEXT NOT NULL,
            domain TEXT NOT NULL,
            baseline_fp TEXT DEFAULT '',
            baseline_grade TEXT DEFAULT '',
            baseline_verdict TEXT DEFAULT '',
            last_checked_utc TEXT NOT NULL,
            created_utc TEXT NOT NULL,
            PRIMARY KEY(owner_key_hash, domain)
        );
        """)
_init_msp_tables()

_msp_public_budget = None

def _client_ip_loopback_safe(request: Request) -> str:
    if request.client and request.client.host in ("127.0.0.1", "::1"):
        cf = request.headers.get("cf-connecting-ip", "").strip()
        if cf:
            return cf
    return request.client.host if request.client else "unknown"


def _local_news_mentions(dom: str) -> list[dict]:
    term = dom.lower().split(".")[0]
    if len(term) < 4:
        term = dom.lower()
    with closing(conn()) as c:
        rows = c.execute(
            "SELECT published_utc, source, title, link FROM news ORDER BY COALESCE(published_utc, fetched_utc) DESC LIMIT 200"
        ).fetchall()
    hits = []
    for r in rows:
        blob = f"{r['title']} {r['link']}".lower()
        if dom.lower() in blob or (len(term) >= 5 and re.search(rf"\b{re.escape(term)}\b", blob)):
            hits.append(dict(r))
            if len(hits) >= 5:
                break
    return hits


@app.get("/.well-known/breachwatch-signing-key.json", include_in_schema=False)
def breachwatch_signing_key():
    return JSONResponse(signing.public_key_document(), headers={"Cache-Control": "public, max-age=3600"})


@app.post("/v1/msp/dossier")
async def ep_msp_dossier(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=8192)
    tier = _paid_access.quota_tier(conn, row) if hasattr(_paid_access, "quota_tier") else row["tier"]
    mode = "production" if tier in _PAID_TIERS else "trial"
    try:
        res = await msp_dossier.generate_dossier(body, news_lookup_fn=_local_news_mentions, mode=mode)
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_request", "message": str(err)}) from None
    request.state.bw_key = row
    return ok(res, ruleset_version=signing.RULESET_VERSION, mode=mode)


@app.post("/api/public/msp-dossier", include_in_schema=False)
async def ep_public_msp_dossier(request: Request):
    global _msp_public_budget
    if _msp_public_budget is None:
        _msp_public_budget = PublicBudget()
    _msp_public_budget.spend(_client_ip_loopback_safe(request))
    body = await json_object(request, max_bytes=8192)
    try:
        res = await msp_dossier.generate_dossier(body, news_lookup_fn=_local_news_mentions, mode="trial")
    except ValueError as err:
        raise HTTPException(400, detail=str(err)) from None
    return ok(res, mode="trial", ruleset_version=signing.RULESET_VERSION)


@app.post("/v1/receipts/verify")
async def ep_bw_verify_receipt(request: Request):
    body = await json_object(request, max_bytes=16384)
    receipt = body.get("receipt", body)
    pub_b64 = body.get("public_key_b64") if isinstance(body.get("receipt"), dict) else None
    return ok(signing.verify_receipt(receipt, public_key_b64=pub_b64))


@app.get("/v1/msp/clients")
async def ep_msp_clients_list(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    tier = _paid_access.quota_tier(conn, row) if hasattr(_paid_access, "quota_tier") else row["tier"]
    with closing(conn()) as db:
        rows = db.execute(
            "SELECT domain, baseline_fp, baseline_grade, baseline_verdict, last_checked_utc, created_utc "
            "FROM msp_clients WHERE owner_key_hash=? ORDER BY domain",
            (row["key_hash"],),
        ).fetchall()
    return ok({"clients": [dict(r) for r in rows], "count": len(rows), "limit": _CLIENT_LIMITS.get(tier, 1)})


@app.post("/v1/msp/clients")
async def ep_msp_clients_add(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    tier = _paid_access.quota_tier(conn, row) if hasattr(_paid_access, "quota_tier") else row["tier"]
    limit = _CLIENT_LIMITS.get(tier, 1)
    body = await json_object(request, max_bytes=2048)
    try:
        dom = domain_name(body.get("domain"))
    except ValueError as err:
        raise HTTPException(400, detail={"error": "invalid_domain", "message": str(err)}) from None
    dossier = await msp_dossier.generate_dossier({"domain": dom}, news_lookup_fn=_local_news_mentions, mode="production" if tier in _PAID_TIERS else "trial")
    now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _LOCK, closing(conn()) as db, db:
        cnt = db.execute("SELECT COUNT(*) n FROM msp_clients WHERE owner_key_hash=?", (row["key_hash"],)).fetchone()["n"]
        exists = db.execute("SELECT 1 FROM msp_clients WHERE owner_key_hash=? AND domain=?", (row["key_hash"], dom)).fetchone()
        if not exists and cnt >= limit:
            raise HTTPException(400, detail={"error": "client_limit_reached", "limit": limit, "tier": tier})
        db.execute(
            "INSERT INTO msp_clients VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(owner_key_hash, domain) DO UPDATE SET baseline_fp=excluded.baseline_fp, "
            "baseline_grade=excluded.baseline_grade, baseline_verdict=excluded.baseline_verdict, last_checked_utc=excluded.last_checked_utc",
            (row["key_hash"], dom, dossier["baseline_fingerprint_sha256"], dossier["grade"], dossier["bec_verdict"], now_utc, now_utc),
        )
    request.state.bw_key = row
    return ok({"added": dom, "grade": dossier["grade"], "bec_verdict": dossier["bec_verdict"], "baseline_fp": dossier["baseline_fingerprint_sha256"]})


@app.delete("/v1/msp/clients/{dom}")
async def ep_msp_clients_delete(dom: str, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        clean = domain_name(dom)
    except ValueError:
        raise HTTPException(400, detail={"error": "invalid_domain"}) from None
    with _LOCK, closing(conn()) as db, db:
        cur = db.execute("DELETE FROM msp_clients WHERE owner_key_hash=? AND domain=?", (row["key_hash"], clean))
    return ok({"deleted": bool(cur.rowcount), "domain": clean})


@app.post("/v1/msp/clients/check")
async def ep_msp_clients_check(request: Request, offset: int = 0, limit: int = 25, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    offset = max(0, int(offset))
    limit = max(1, min(50, int(limit)))
    with closing(conn()) as db:
        total_clients = int(db.execute("SELECT COUNT(*) FROM msp_clients WHERE owner_key_hash=?", (row["key_hash"],)).fetchone()[0])
        saved = db.execute(
            "SELECT domain, baseline_fp, baseline_grade, baseline_verdict FROM msp_clients WHERE owner_key_hash=? ORDER BY domain ASC LIMIT ? OFFSET ?",
            (row["key_hash"], limit, offset),
        ).fetchall()
    sem = asyncio.Semaphore(4)
    async def _chk(r):
        async with sem:
            cur = await msp_dossier.generate_dossier({"domain": r["domain"]}, news_lookup_fn=_local_news_mentions, mode="trial")
            drifted = cur["baseline_fingerprint_sha256"] != r["baseline_fp"]
            return {
                "domain": r["domain"],
                "drifted": drifted,
                "baseline_grade": r["baseline_grade"],
                "current_grade": cur["grade"],
                "baseline_verdict": r["baseline_verdict"],
                "current_verdict": cur["bec_verdict"],
                "shadow_subdomains": cur["attack_surface"]["shadow_risk_subdomains"][:5],
            }
    results = await asyncio.gather(*[_chk(r) for r in saved])
    request.state.bw_key = row
    has_more = (offset + len(saved)) < total_clients
    return ok({"checked": len(results), "total_clients": total_clients, "offset": offset, "limit": limit, "has_more": has_more, "next_offset": (offset + len(saved)) if has_more else None, "drifted_count": sum(1 for x in results if x["drifted"]), "results": results})


_MCP_MANIFEST = json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text())
_MANIFEST_BY_NAME = {t["name"]: t for t in _MCP_MANIFEST["tools"]}

_MCP_TOOL_TABLE = [
    {"name": "bw_prospect_dossier", "method": "POST", "path": "/v1/msp/dossier", "body": True},
    {"name": "bw_verify_receipt", "method": "POST", "path": "/v1/receipts/verify", "body": True},
    {"name": "bw_email_auth", "method": "POST", "path": "/v1/email/auth-check", "body": True},
    {"name": "bw_dns_propagation", "method": "POST", "path": "/v1/dns/propagation", "body": True},
    {"name": "bw_cutover_demo", "method": "POST", "path": "/v1/dns/cutover-demo", "body": True},
    {"name": "bw_news", "method": "GET", "path": "/v1/breaches/search?q={keyword}", "body": None},
]

def _mcp_handler(tool, args, caller_key):
    spec_props = (_MANIFEST_BY_NAME[tool["name"]].get("inputSchema") or {}).get("properties", {})
    filled = {k: v for k, v in (args or {}).items()}
    for k, sp in spec_props.items():
        if k not in filled and isinstance(sp, dict) and "default" in sp:
            filled[k] = sp["default"]
    path = format_tool_path(tool["path"], filled)
    payload = filled if tool["body"] is True else None
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key, payload=payload)
    return out.get("data", out) if isinstance(out, dict) else out

def _msp_clients_mcp(arguments, caller_key):
    action = (arguments or {}).get("action")
    if action == "list":
        out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", "/v1/msp/clients", token=caller_key, payload=None)
    elif action == "add":
        out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", "/v1/msp/clients", token=caller_key, payload={"domain": arguments.get("domain")})
    elif action == "check":
        out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", "/v1/msp/clients/check", token=caller_key, payload={})
    elif action == "delete":
        dom = domain_name(arguments.get("domain"))
        with httpx.Client(timeout=10) as c:
            r = c.delete(f"http://127.0.0.1:{_MCP_PORT}/v1/msp/clients/{dom}", headers={"Authorization": f"Bearer {caller_key}"})
            r.raise_for_status()
            out = r.json()
    else:
        raise ValueError("Unsupported action")
    return out.get("data", out) if isinstance(out, dict) else out

def _account_status_mcp(arguments, caller_key):
    rec = monthly_quota.receipt(
        arguments, caller_key, _verified_keys, TIERS,
        effective_tier=lambda key: _paid_access.quota_tier(conn, key),
    )
    tier = rec.get("tier", "free")
    rec["monitored_clients_limit"] = _CLIENT_LIMITS.get(tier, 1)
    rec["white_label_pdf"] = tier in _PAID_TIERS
    rec["signed_receipt_mode"] = "production" if tier in _PAID_TIERS else "trial"
    rec["upgrade_url"] = "https://identity-breach-response.org/#pricing"
    return rec

_build_tools = []
for t in _MCP_TOOL_TABLE:
    spec = _MANIFEST_BY_NAME[t["name"]]
    _build_tools.append({
        "name": t["name"],
        "description": spec["description"],
        "inputSchema": spec["inputSchema"],
        "caller_bound": True,
        "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key)),
    })

for name, fn in (("bw_msp_clients", _msp_clients_mcp), ("bw_account_status", _account_status_mcp)):
    spec = _MANIFEST_BY_NAME[name]
    _build_tools.append({
        "name": name,
        "description": spec["description"],
        "inputSchema": spec["inputSchema"],
        "caller_bound": True,
        "handler": fn,
    })

_KEY_SIGNUP_HELP = email_signup_help(_MCP_MANIFEST["server"]["auth"]["free_key_signup"])
_PORTFOLIO_STATS = PortfolioStats(DB_PATH, "breachwatch", lookup_key)
app.include_router(_PORTFOLIO_STATS.router())
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=_MCP_MANIFEST, signup_help=_KEY_SIGNUP_HELP,
    lookup_key=lookup_key, portfolio_stats=_PORTFOLIO_STATS,
))

# ---- ownership proof files (Grok/Glama, static per Atlas) ----
_GLAMA_JSON = '{"$schema":"https://glama.ai/mcp/schemas/connector.json","claim":"glama_claim_Q6AAcY25nPulVnvCOiu3KagUTXl2RU4E"}'
_REGISTRY_AUTH = 'v=MCPv1; k=ed25519; p=39Tx+7aG/5bGYBsZ9715pRXz69XmePEfOqKjLlsODTg='

@app.get("/.well-known/glama.json", include_in_schema=False)
def _glama_json():
    return Response(content=_GLAMA_JSON, media_type="application/json")

@app.get("/.well-known/mcp-registry-auth", include_in_schema=False)
def _registry_auth():
    return Response(content=_REGISTRY_AUTH + "\n", media_type="text/plain")
# ---- SEO: sitemap.xml + robots.txt (shared module) ----
import sys as _sse
_sse.path.insert(0, str(_RUNTIME))
from _shared_mirror.mail_checks import MAIL_PAGE, caa as caa_evidence, dmarc as mail_dmarc, mail_observation, selector_value
from _shared_mirror.public_utility import Observations, PublicBudget, domain_name, json_object, mount_public_utilities, utc_now

_mail_observations = Observations(parallel=2)
_mail_agent_observations = Observations(parallel=3)
_dns_observations = Observations(parallel=3)
_cutover_observations = Observations(parallel=2)
_cutover_proofs = Observations(parallel=2)
_cutover_authorization = Path(DB_PATH).parent / "cutover-pilot" / "authorization.json"
_cutover_signer = Path(DB_PATH).parent / "cutover-proof.key"
_cutover_budget = PublicBudget()
_cutover_demo_budget = PublicBudget()
_mail_routing_observations = Observations(parallel=3)
_mta_sts_observations = Observations(parallel=3)
_mta_sts_policy_mx_observations = Observations(parallel=3)
_mta_sts_serving_observations = Observations(parallel=2)
_tls_reporting_observations = Observations(parallel=3)


async def _email_auth_report(domain, body, *, observations=_mail_observations):
    selector = selector_value(body.get("selector"), domain)
    refresh = body.get("refresh", False)
    if type(refresh) is not bool:
        raise ValueError("The refresh field must be true or false.")
    key = ("mail", domain, selector)
    if refresh:
        observations.items.pop(key, None)
    return await observations.get(
        key, lambda: mail_observation(domain, selector, lambda name, kind: doh_query(name, kind, timeout=3)), ttl=90,
        cache_if=lambda report: all(check["status"] != "unknown" for check in report["checks"].values()),
    )


@app.post("/v1/email/auth-check")
async def email_auth_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request)
    try:
        result = await _email_auth_report(domain_name(body.get("domain")), body, observations=_mail_agent_observations)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.bw_key = row
    return ok(result)


@app.post("/v1/dns/propagation", description=DNS_PROPAGATION_DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": DNS_PROPAGATION_SCHEMA}}}})
async def dns_propagation(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=8192)
    try:
        name, kind, expected = dns_request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    sample = await _dns_observations.get(
        (name, kind), lambda: asyncio.to_thread(observe_dns, name, kind), cache_if=lambda _: False,
    )
    request.state.bw_key = row
    return ok(dns_report(name, kind, expected, sample))


async def _cutover_zone_authorization(zone, key_hash, *, challenge_only=False):
    if dns_cutover.pilot_allows(_cutover_authorization, key_hash, zone):
        return {"status": "verified", "method": "operator_pilot"}
    secret = dns_cutover.signing_key(_cutover_signer)
    if secret is None:
        raise HTTPException(503, detail="DNS cutover proof is temporarily unavailable.")
    if not challenge_only:
        authorization = await _cutover_proofs.get(
            object(), lambda: asyncio.to_thread(dns_cutover.authorize, secret, key_hash, zone),
            cache_if=lambda _: False,
        )
        if authorization["status"] != "required":
            return authorization
    try:
        return await asyncio.to_thread(dns_cutover.pending_challenge, conn, secret, key_hash, zone)
    except sqlite3.OperationalError:
        raise HTTPException(503, detail="DNS cutover proof is temporarily unavailable.",
                            headers={"Retry-After": "2"}) from None


def _settle_cutover(raw, hold):
    """Charge completed work only while the same credential remains active."""
    try:
        with closing(conn()) as db, db:
            db.execute("PRAGMA busy_timeout=1000")
            db.execute("BEGIN IMMEDIATE")
            current = _verified_keys.lookup_on(db, raw)
            if current is None or current["key_hash"] != hold.principal:
                raise HTTPException(401, detail={"error": "invalid_api_key"})
            if not current["active"]:
                raise HTTPException(403, detail={"error": "key_disabled"})
            remaining_calls, charged = quota_admission.settle_on(db, hold, True, int(time.time()))
            if not charged:
                raise HTTPException(503, detail="Cutover metering reservation expired.")
            return remaining_calls
    except sqlite3.OperationalError:
        raise HTTPException(503, detail="Cutover metering is temporarily unavailable.",
                            headers={"Retry-After": "2"}) from None


async def _charge_cutover(request, actor):
    raw = request.headers["authorization"].partition(" ")[2].strip()
    hold = request.state.quota_hold
    remaining = await asyncio.to_thread(_settle_cutover, raw, hold)
    request.state.bw_cutover_meter = remaining, actor["tier"]
    request.state.quota_hold = None


@app.post("/v1/dns/cutover-demo", description=cutover_demo.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": cutover_demo.SCHEMA}}}})
async def cutover_walkthrough(request: Request, row=Depends(require_key)):
    try:
        scenario = cutover_demo.request_values(await json_object(request, max_bytes=256))
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    _cutover_demo_budget.spend(row["key_hash"])
    return ok(cutover_demo.run(scenario))


@app.post("/v1/dns/cutover", description=dns_cutover.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": dns_cutover.SCHEMA}}}})
async def dns_cutover_verify(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        body = await json_object(request, max_bytes=dns_cutover.MAX_BODY_BYTES)
        zone = dns_cutover.zone_value(body)
        plan, previous = dns_cutover.request_values(zone, body) if "rules" in body else (None, None)
    except RecursionError:
        raise HTTPException(400, detail="The DNS cutover request is too deeply nested.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    _cutover_budget.spend(row["key_hash"])
    authorization = await _cutover_zone_authorization(zone, row["credential_hash"], challenge_only=plan is None)
    if plan is None or authorization["status"] != "verified":
        return ok({"zone": zone, "authorization": authorization})
    sample = await _cutover_observations.get(
        (zone, plan), lambda: asyncio.to_thread(dns_cutover.observe, zone, plan), cache_if=lambda _: False,
    )
    result = dns_cutover.with_comparison(sample, previous)
    if dns_cutover.observation_completed(sample):
        await _charge_cutover(request, row)
    return ok({**result, "authorization": authorization})


@app.post("/v1/email/dmarc-cutover", description=dmarc_cutover.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": dmarc_cutover.SCHEMA}}}})
async def dmarc_cutover_comparison(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        body = await json_object(request, max_bytes=dmarc_cutover.MAX_BODY_BYTES)
        zone, cutover, documents = dmarc_cutover.request_values(body)
    except RecursionError:
        raise HTTPException(400, detail="The DMARC cutover request is too deeply nested.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    _cutover_budget.spend(row["key_hash"])
    authorization = await _cutover_zone_authorization(zone, row["credential_hash"])
    result = dmarc_cutover.compare(zone, cutover, documents, authorization)
    if authorization["status"] == "verified" and any(xml is not None for xml in documents):
        await _charge_cutover(request, row)
    return ok(result)


@app.post("/v1/email/routing", description=mail_routing.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": mail_routing.SCHEMA}}}})
async def email_routing(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=4096)
    if set(body) != {"email"} or not isinstance(body["email"], str) or len(body["email"]) > 254:
        raise HTTPException(400, detail="Send one email address as text, up to 254 characters.")
    try:
        parsed = mail_routing.syntax(body["email"])
    except mail_routing.SyntaxUnavailable:
        raise HTTPException(503, detail="Email syntax validation is temporarily unavailable.") from None
    routing = None
    if parsed["status"] == "valid" and parsed["reason"] is None:
        domain = parsed["domain"]
        routing = await _mail_routing_observations.get(
            domain, lambda: asyncio.to_thread(mail_routing.observe, domain), ttl=90,
            cache_if=lambda item: item["coverage"] == "complete",
        )
    request.state.bw_key = row
    return ok(mail_routing.receipt(parsed, routing))


async def _fresh_mail_observation(observations, key, read, *args):
    return await observations.get(key, lambda: asyncio.to_thread(read, *args), cache_if=lambda _: False)


async def _mta_sts_policy_result(domain, digest, policy):
    sample = None
    if policy["status"] == "valid" and policy["mode"] != "none":
        sample = await _fresh_mail_observation(_mta_sts_policy_mx_observations, domain, mta_sts_policy.observe_mx, domain)
    return mta_sts_policy.receipt(domain, digest, policy, sample)


async def _mta_sts_serving_result(domain, owner, key_hash, expected):
    observation = None
    if expected is not None:
        observation = await _fresh_mail_observation(
            _mta_sts_serving_observations, (domain, key_hash), mta_sts_serving.observe, domain, owner, key_hash,
        )
    return mta_sts_serving.receipt(domain, owner, key_hash, expected, observation)


async def _transport_component(check):
    try:
        return await check
    except HTTPException as error:
        if error.status_code != 503:
            raise
        return {"status": "unavailable", "reason": "checker_busy", "retry_after_seconds": 5}


@app.post("/v1/email/mta-sts", description=mta_sts.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": mta_sts.SCHEMA}}}})
async def mta_sts_discovery(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request)
    try:
        domain, name = mta_sts.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    result = await _fresh_mail_observation(_mta_sts_observations, domain, mta_sts.observe, domain, name)
    request.state.bw_key = row
    return ok(result)


@app.post("/v1/email/mta-sts/policy-check", description=mta_sts_policy.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": mta_sts_policy.SCHEMA}}}})
async def mta_sts_policy_check(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=mta_sts_policy.MAX_REQUEST_BYTES)
    try:
        domain, text, digest = mta_sts_policy.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    result = await _mta_sts_policy_result(domain, digest, mta_sts_policy.review(text))
    request.state.bw_key = row
    return ok(result)


@app.post("/v1/email/mta-sts/serving-proof", description=mta_sts_serving.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": mta_sts_serving.SCHEMA}}}})
async def mta_sts_serving_proof(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request)
    try:
        domain, owner, expected = mta_sts_serving.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    result = await _mta_sts_serving_result(domain, owner, row["credential_hash"], expected)
    request.state.bw_key = row
    return ok(result)


@app.post("/v1/email/tls-reporting", description=tls_rpt.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": tls_rpt.SCHEMA}}}})
async def tls_reporting_discovery(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request)
    try:
        domain, name = tls_rpt.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    result = await _fresh_mail_observation(_tls_reporting_observations, domain, tls_rpt.observe, domain, name)
    request.state.bw_key = row
    return ok(result)


@app.post("/v1/email/transport", description=mail_transport.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": mail_transport.SCHEMA}}}})
async def mail_transport_receipt(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    body = await json_object(request, max_bytes=mta_sts_policy.MAX_REQUEST_BYTES)
    try:
        values = mail_transport.request_values(body)
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    domain = values.domain
    report = {"domain": domain, "scope": "mail_transport", "policy_check": None, "serving_proof": None}
    checks = {
        "mta_sts": _fresh_mail_observation(_mta_sts_observations, domain, mta_sts.observe, domain, values.pointer_name),
        "tls_reporting": _fresh_mail_observation(_tls_reporting_observations, domain, tls_rpt.observe,
                                                 domain, values.reporting_name),
    }
    if values.policy is not None:
        checks["policy_check"] = _mta_sts_policy_result(domain, values.policy_sha256, values.policy)
    if values.proof_name is not None:
        if values.policy["status"] == "valid":
            checks["serving_proof"] = _mta_sts_serving_result(domain, values.proof_name, row["credential_hash"],
                                                              values.policy_sha256)
        else:
            report["serving_proof"] = {"comparison": "not_checked", "reason": "invalid_supplied_policy"}
    results = await asyncio.gather(*(_transport_component(check) for check in checks.values()))
    report.update(zip(checks, results))
    report["assembled_utc"] = utc_now()
    request.state.bw_key = row
    return ok(report)


_public_paths = mount_public_utilities(
    app, origin="https://identity-breach-response.org", brand="BreachWatch",
    contact="support@identity-breach-response.org", static=STATIC,
    pages={"/dmarc-checker": {**MAIL_PAGE, "read": _email_auth_report}},
)

from _shared_mirror.seo import mount_seo_routes as _msr, audit_pages as _audp
from content_routes import ContentPaths, content_router
_SEO_INFO = _msr(app, 'breachwatch', extra_paths=ContentPaths(STATIC, _public_paths))
app.include_router(content_router(STATIC))



_advisory_budget = PublicBudget()


@app.post("/v1/advisories/nextjs", description=nextjs_advisory.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": nextjs_advisory.SCHEMA}}}})
async def supplied_nextjs_advisory(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    _advisory_budget.spend(row["key_hash"])
    body = await json_object(request, max_bytes=nextjs_advisory.MAX_BODY_BYTES)
    try:
        result = await asyncio.to_thread(nextjs_advisory.receipt, body, row["credential_hash"])
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    request.state.bw_key = row
    return ok(result)


@app.post("/v1/email/dmarc-cutover-matrix", description=dmarc_matrix.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": dmarc_matrix.SCHEMA}}}})
async def dmarc_cutover_matrix(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    try:
        body = await json_object(request, max_bytes=dmarc_matrix.MAX_BODY_BYTES)
        zone, cutover, pairs = dmarc_matrix.request_values(body)
    except RecursionError:
        raise HTTPException(400, detail="The cutover matrix request is too deeply nested.") from None
    except ValueError as error:
        raise HTTPException(400, detail=str(error)) from None
    _cutover_budget.spend(row["key_hash"])
    authorization = await _cutover_zone_authorization(zone, row["credential_hash"])
    result = await asyncio.to_thread(dmarc_matrix.compare, zone, cutover, pairs, authorization)
    if authorization["status"] == "verified" and any(xml is not None for documents in pairs.values() for xml in documents):
        await _charge_cutover(request, row)
    return ok(result)


openapi_polish.polish_openapi(app, server_url="https://identity-breach-response.org", title="BreachWatch MSP Risk Dossier & BEC API", version="2.0.0", public_v1_paths=("/v1/receipts/verify",))
