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
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse, JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH = os.environ.get("BW_DB_PATH", str(BASE_DIR / "data" / "breachwatch.db"))
ADMIN_USER = os.environ.get("BW_ADMIN_USER", "bwadmin")
ADMIN_PASS = os.environ.get("BW_ADMIN_PASS", "Breachwatch-adm1n-2026")
UA = {"User-Agent": "Mozilla/5.0 (compatible; BreachWatchBot/1.0; +https://identity-breach-response.org)"}

# ingest token (stable across restarts)
INGEST_TOKEN_FILE = BASE_DIR / "data" / "ingest_token.txt"
INGEST_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
if not INGEST_TOKEN_FILE.exists():
    INGEST_TOKEN_FILE.write_text("bw-" + secrets.token_urlsafe(16))
_INGEST_TOKEN = INGEST_TOKEN_FILE.read_text().strip()

TIERS = {"free": {"monthly_quota": 20}, "watch": {"monthly_quota": 500}, "shield": {"monthly_quota": 2500}}
TIER_PRICES_EUR = {"watch": 19, "shield": 79}

NEWS_FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("InfoSecurity Magazine", "https://www.infosecurity-magazine.com/rss/news/"),
]
BREACH_WORDS = re.compile(
    r"\b(breach|leak|leaked|ransomware|hacked|hack|exposed|dump|credential|stolen|"
    r"data.?loss|phishing|malware|compromise[d]?|attack|incident|vulnerabilit)\w*", re.I)

app = FastAPI(title="BreachWatch API", version="1.0.0", docs_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"], allow_headers=["*"])


# ---- branding ----
import sys as _sb
_sb.path.insert(0, "/home/hermes/apps/_shared")
from branding import mount_brand_routes
mount_brand_routes(app, 'breachwatch')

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
        CREATE TABLE IF NOT EXISTS news(id INTEGER PRIMARY KEY AUTOINCREMENT, published_utc TEXT,
            source TEXT, title TEXT, link TEXT, entities TEXT DEFAULT '', fetched_utc TEXT);
        CREATE TABLE IF NOT EXISTS audits(domain TEXT PRIMARY KEY, result_json TEXT, audited_utc TEXT);
        CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT,
            keywords_json TEXT, created_utc TEXT, active INT DEFAULT 1);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY AUTOINCREMENT, created_utc TEXT,
            source TEXT, external_id TEXT, tier TEXT, email TEXT, payload_json TEXT DEFAULT '{}');
        """)
migrate()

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
    return conn().execute("SELECT key_hash,tier,active FROM api_keys WHERE key_hash=?", (_h(raw),)).fetchone()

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

async def auth_dep(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, detail={"error": "missing_api_key",
            "free_key": "POST /keys/self-serve with {email}"})
    row = lookup_key(authorization.split(None, 1)[1].strip())
    if row is None: raise HTTPException(401, detail={"error": "invalid_api_key"})
    if not row["active"]: raise HTTPException(403, detail={"error": "key_disabled"})
    rem = remaining(row["tier"], row["key_hash"])
    if rem <= 0:
        raise HTTPException(429, detail={"error": "quota_exceeded",
            "upgrade": "https://identity-breach-response.org/#pricing"})
    return row, rem

@app.middleware("http")
async def meter_mw(request, call_next):
    resp = await call_next(request)
    kr = getattr(request.state, "bw_key", None)
    if kr is not None:
        incr(kr["key_hash"])
        resp.headers["X-QuotaRemaining"] = str(max(0, remaining(kr["tier"], kr["key_hash"])))
        resp.headers["X-BW-Tier"] = kr["tier"]
    return resp

def ok(data, **meta): return {"ok": True, "data": data, "meta": meta or {}}

def _selfserve_ip_guard(request, conn_):
    """Rate-limit free key minting: 5/day per IP.Best-effort; IP from CF/XFF headers."""
    ip = (request.headers.get("x-forwarded-for", request.headers.get("cf-connecting-ip", ""))
          .split(",")[0].strip() or (request.client.host if request.client else "unknown"))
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
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()

# ------------------------- news ingestion ---------------------------------
def fetch_feeds() -> list[dict]:
    items = []
    for name, feed in NEWS_FEEDS:
        try:
            raw = http_get(feed, timeout=20)
            root = ET.fromstring(raw)
            for item in root.iter("item"):
                title = (item.findtext("title") or "").strip()
                link = (item.findtext("link") or "").strip()
                pub = item.findtext("pubDate") or ""
                desc = (item.findtext("description") or "").strip()[:300]
                if title:
                    items.append({"source": name, "title": title, "link": link,
                                  "published": pub, "description": desc})
        except Exception as e:
            print(f"[news] {name} err: {e!r:.60}", flush=True)
    return items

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

def ingest_news(force: bool = False):
    with _LOCK, conn() as c:
        last = c.execute("SELECT fetched_utc FROM news ORDER BY fetched_utc DESC LIMIT 1").fetchone()
    if last and not force:
        # throttle to 30 min
        lt = last["fetched_utc"].replace("T"," ").replace("+00:00","")
        try:
            lt_dt = datetime.strptime(lt, "%Y-%m-%d %H:%M:%S")
            if (datetime.now(timezone.utc).replace(tzinfo=None) - lt_dt) < timedelta(minutes=30):
                return {"skipped": "fresh-enough"}
        except Exception:
            pass
    items = fetch_feeds()
    added = 0
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _LOCK, conn() as c:
        for it in items:
            pub = it["published"]
            try:
                pub_dt = parsedate_to_datetime(pub).astimezone(timezone.utc).isoformat(timespec="seconds")
            except Exception:
                pub_dt = now
            # only news items that smell like breach/security incidents
            blob = it["title"] + " " + it["description"]
            if not BREACH_WORDS.search(blob):
                continue
            ents = ", ".join(extract_entities(it["title"]))
            cur = c.execute(
                "INSERT INTO news(published_utc,source,title,link,entities,fetched_utc) "
                "SELECT ?,?,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM news WHERE link=?)",
                (pub_dt, it["source"], it["title"], it["link"], ents, now, it["link"]))
            added += 1 if cur.rowcount > 0 else 0
    return {"fetched": len(items), "stored_new": added}

# ------------------------- exposure audit ---------------------------------
def _flatten_txt(data_str: str) -> str:
    """Join multi-string TXT answers: '"part1" "part2"' -> part1part2, strip outer quotes."""
    t = data_str.strip()
    if not (t.startswith('"') or t.endswith('"')):
        return t
    frags = re.findall(r'"([^"]*)"', t)
    return "".join(frags) if frags else t.strip('"')


def doh_query(name: str, rtype: str = "A", *, timeout: float = 15) -> list[str] | None:
    from http.client import HTTPException as HTTPClientError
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
        if answer.get("type") != record_type:
            continue
        data = answer.get("data")
        if not isinstance(data, str) or not data.strip():
            return None
        records.append(_flatten_txt(data) if rtype == "TXT" else data)
    return records

def tls_info(domain: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=12) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as ss:
                cert = ss.getpeercert()
        nb = cert.get("notBefore"); ne = cert.get("notAfter")
        from email.utils import parsedate_to_datetime as _pd
        exp = _pd(ne) if ne else None
        days = (exp - datetime.now(exp.tzinfo)).days if exp else None
        return {"has_tls": True, "status": "present", "issuer": dict(x[0] for x in cert.get("issuer", [])).get("organizationName",""),
                "expires_utc": exp.isoformat() if exp else "", "days_remaining": days,
                "expiring_soon": days is not None and days < 21}
    except Exception:
        return {"has_tls": None, "status": "unknown", "error": "tls_probe_failed"}

def ct_subdomains(domain: str, limit: int = 25) -> list[str]:
    try:
        raw = http_get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=45)
        j = json.loads(raw)
        subs = set()
        for e in j:
            for nv in e.get("name_value","").split("\n"):
                nv = nv.strip().lower().lstrip("*.")
                if nv.endswith(domain) and nv != domain:
                    subs.add(nv)
        return sorted(subs)[:limit]
    except Exception:
        return []

def exposure_audit(domain: str, include_ct: bool = False) -> dict:
    out = {"domain": domain, "audited_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    mx = doh_query(domain, "MX")
    txt = doh_query(domain, "TXT")
    spf = next((record for record in (txt or []) if record.lower().startswith("v=spf1")), None)
    dmarc = doh_query("_dmarc." + domain, "TXT")
    caa = doh_query(domain, "CAA")
    out["mx"] = mx[:8] if mx is not None else None
    out["spf_record"] = spf
    out["spf_present"] = bool(spf) if txt is not None else None
    out["dmarc_record"] = dmarc
    out["caa_present"] = bool(caa) if caa is not None else None
    checks = {"mx": None if mx is None else bool(mx), "spf": out["spf_present"],
              "dmarc": None if dmarc is None else bool(dmarc), "caa": out["caa_present"]}
    out["dns_checks"] = {key: "unknown" if value is None else "present" if value else "absent"
                         for key, value in checks.items()}
    out["tls"] = tls_info(domain)
    posture, notes = [], []
    if checks["mx"] is False:
        posture.append("no-mx")
        notes.append("No MX record observed for this name")
    if out["spf_present"] is False:
        posture.append("no-spf")
        notes.append("No SPF record observed for this name")
    if mx and checks["dmarc"] is False:
        posture.append("no-dmarc")
        notes.append("No direct DMARC policy record observed for this name")
    if out["tls"].get("expiring_soon"):
        posture.append("tls-expiring")
        notes.append("TLS certificate expires within 21 days")
    if out["tls"].get("has_tls") is None:
        notes.append("TLS probe did not produce a verified result")
    out["posture_flags"] = posture
    out["notes"] = notes
    if include_ct:
        out["ct_subdomains"] = ct_subdomains(domain)
    return out

# --------------------------------------------------------------------------
@app.get("/health")
def health():
    return ok({"status": "up", "service": "BreachWatch", "version": "1.0.0"})

@app.get("/v1/breaches/feed")
async def breaches_feed(request: Request, limit: int = 20, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.bw_key = row
    await asyncio.get_event_loop().run_in_executor(None, ingest_news, False)
    cap = 10 if row["tier"] == "free" else min(limit, 100)
    with conn() as c:
        rows = c.execute("SELECT published_utc,source,title,link,entities FROM news "
                         "ORDER BY published_utc DESC LIMIT ?", (cap,)).fetchall()
    return ok({"items": [dict(r) for r in rows], "count": len(rows)})

@app.get("/v1/breaches/search")
async def breaches_search(request: Request, q: str = "", limit: int = 25,
                          authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.bw_key = row
    await asyncio.get_event_loop().run_in_executor(None, ingest_news, False)
    q_low = q.lower().strip()
    if not q_low:
        raise HTTPException(400, detail={"error": "missing_query", "example": "?q=acme.com or ?q=Acme Corp"})
    with conn() as c:
        rows = c.execute("SELECT published_utc,source,title,link,entities FROM news "
                         "ORDER BY published_utc DESC LIMIT 500").fetchall()
    matches = [dict(r) for r in rows
               if q_low in r["title"].lower() or q_low in r["entities"].lower()
               or q_low in r["link"].lower()][:min(limit, 100 if row["tier"] != "free" else 10)]
    return ok({"query": q, "matches": matches, "count": len(matches)},
              interpretation="keyword match on public breach headlines mentioning your term")

@app.get("/v1/exposure/{domain}/audit")
async def exposure(request: Request, domain: str, ct: int = 0, authpair: tuple = Depends(auth_dep)):
    row, rem = authpair; request.state.bw_key = row
    include_ct = bool(ct) and row["tier"] != "free"
    if not re.match(r"^[a-z0-9.\-]+\.[a-z]{2,}$", domain.lower()):
        raise HTTPException(400, detail={"error": "invalid_domain"})
    cached = conn().execute("SELECT result_json,audited_utc FROM audits WHERE domain=?",
                            (domain.lower(),)).fetchone()
    if cached:
        age_min = (datetime.now(timezone.utc) -
                   datetime.fromisoformat(cached["audited_utc"])).total_seconds()/60
        previous = json.loads(cached["result_json"])
        if "dns_checks" in previous and (not include_ct or "ct_subdomains" in previous):
            ttl_minutes = 1440 if row["tier"] == "free" else 60
            if "unknown" in previous["dns_checks"].values() or previous["tls"]["status"] == "unknown":
                ttl_minutes = 5
            if age_min < ttl_minutes:
                if not include_ct:
                    previous.pop("ct_subdomains", None)
                return ok({**previous, "cached_minutes_ago": round(age_min)})
    data = await asyncio.get_event_loop().run_in_executor(None, exposure_audit, domain.lower(), include_ct)
    with _LOCK, conn() as c:
        c.execute("INSERT INTO audits(domain,result_json,audited_utc) VALUES(?,?,?) "
                  "ON CONFLICT(domain) DO UPDATE SET result_json=excluded.result_json,audited_utc=excluded.audited_utc",
                  (domain.lower(), json.dumps(data), data["audited_utc"]))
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

@app.post("/keys/self-serve")
async def self_serve(request: Request):
    _selfserve_ip_guard(request, conn() if callable(conn) else conn)
    try: body = await request.json()
    except Exception: body = {}
    email = (body.get("email") or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        raise HTTPException(400, detail={"error": "invalid_email"})
    key = issue_key(tier="free", label=f"self-serve:{email}", email=email)
    record_inv(source="comp", ext=f"free:{email}", tier="free", email=email, payload={})
    return {"ok": True, "data": {"api_key": key, "tier": "free",
        "quota": TIERS["free"]["monthly_quota"], "docs": "https://identity-breach-response.org/docs"}}

@app.post("/checkout/{tier}")
async def checkout(tier: str):
    import httpx as _hx
    amt = TIER_PRICES_EUR.get(tier)
    if not amt: raise HTTPException(404, detail={"error": "unknown_tier", "valid": list(TIER_PRICES_EUR)})
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    names = {"watch": "BreachWatch Watch", "shield": "BreachWatch Shield"}
    desc = {"watch": "500 calls/mo, daily breach-news watchlists, exposure audits",
            "shield": "2,500 calls/mo, CT subdomain mapping, 1h cache freshness"}
    form = {"mode": "subscription",
        "success_url": "https://identity-breach-response.org/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://identity-breach-response.org/#pricing",
        "client_reference_id": tier,
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(amt*100),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": names[tier],
        "line_items[0][price_data][product_data][description]": desc[tier]}
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400: raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"],
                                  "tier": tier, "price_eur": amt}}

@app.get("/pay/{tier}", include_in_schema=False)
async def pay_redirect(tier: str):
    j = await checkout(tier)
    return RedirectResponse(j["data"]["checkout_url"], status_code=303)

@app.get("/thanks", response_class=HTMLResponse)
async def thanks(request: Request, session_id: str = ""):
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    if session_id and sk:
        import httpx as _hx
        async with _hx.AsyncClient(timeout=30) as cli:
            r = await cli.get(f"https://api.stripe.com/v1/checkout/sessions/{session_id}",
                              headers={"Authorization": f"Bearer {sk}"})
        if r.status_code == 200:
            sess = r.json()
            if sess.get("payment_status") == "paid":
                email = (sess.get("customer_details") or {}).get("email", "")
                tier = sess.get("client_reference_id", "watch")
                key = issue_key(tier=tier, label=f"stripe:{sess['id']}", email=email)
                record_inv(source="stripe", ext=sess["id"], tier=tier, email=email,
                           payload={**sess, "_issued_key": key})
                import html as _h
                return (f"<h2>You're in! 🛡️</h2><p>Tier: <b>{_h.escape(tier)}</b></p>"
                        f"<p>Your API key:</p><pre style='font-size:18px'>{_h.escape(key)}</pre>"
                        f"<p>Docs: <a href='/docs'>identity-breach-response.org/docs</a></p>")
    return "<h2>Thanks!</h2><p>Key delivery in progress. Email support@identity-breach-response.org if nothing in 10 min.</p>"

@app.post("/webhooks/stripe")
async def stripe_webhook(request: Request):
    import hashlib, hmac as _hm
    payload = await request.body()
    sig = request.headers.get("Stripe-Signature", "")
    secret = os.environ.get("BW_STRIPE_WEBHOOK_SECRET", "")
    if secret and sig:
        parts = dict(p.split("=", 1) for p in sig.split(",") if "=" in p)
        calc = _hm.new(secret.encode(), f"{parts.get('t','')}.".encode() + payload, hashlib.sha256).hexdigest()
        if not _hm.compare_digest(calc, parts.get("v1", "")):
            return JSONResponse(status_code=400, content={"ok": False, "error": "bad_signature"})
    try: ev = json.loads(payload)
    except Exception: return JSONResponse(status_code=400, content={"ok": False, "error": "bad_json"})
    et = ev.get("type", ""); ob = (ev.get("data") or {}).get("object") or {}
    if et == "checkout.session.completed" and ob.get("payment_status") == "paid":
        ext = ob.get("id", "")
        if invoice_seen(ext): return {"ok": True, "data": {"duplicate": True}}
        email = (ob.get("customer_details") or {}).get("email", "")
        tier = ob.get("client_reference_id", "watch")
        key = issue_key(tier=tier, label=f"stripe:{ext}", email=email)
        record_inv(source="stripe", ext=ext, tier=tier, email=email, payload={**ob, "_issued_key": key})
        print(f"[billing] BreachWatch PAID {tier} by {email}", flush=True)
    return {"ok": True, "data": {"ignored": et}}

@app.get("/admin/stats", include_in_schema=False)
async def admin_stats(creds: HTTPBasicCredentials | None = Depends(HTTPBasic(auto_error=False))):
    if creds is None or not (creds.username == ADMIN_USER and creds.password == ADMIN_PASS):
        raise HTTPException(401, detail={"error": "admin_auth_required"}, headers={"WWW-Authenticate": "Basic realm=bw-admin"})
    with conn() as c:
        return ok({"news_stored": c.execute("SELECT COUNT(*) c FROM news").fetchone()["c"],
                   "audits_cached": c.execute("SELECT COUNT(*) c FROM audits").fetchone()["c"],
                   "watches": c.execute("SELECT COUNT(*) c FROM watches WHERE active=1").fetchone()["c"],
                   "paid": c.execute("SELECT COUNT(*) c FROM invoices WHERE source='stripe'").fetchone()["c"],
                   "active_keys": c.execute("SELECT COUNT(*) c FROM api_keys WHERE active=1").fetchone()["c"]})



@app.get("/bundle", response_class=HTMLResponse, include_in_schema=False)
def bundle_page():
    return (STATIC / "bundle.html").read_text()


@app.post("/checkout/bundle", include_in_schema=True)
async def checkout_bundle():
    """Bundle = all four products at discounted rate. Stripe one-session sub with line items per product."""
    import httpx as _hx
    sk = os.environ.get("STRIPE_SECRET_KEY", "")
    line_items = [
        ("MIG Professional", "500k financial data calls/mo", 7900),
        ("DropRadar Desk", "5k domain intel calls/mo", 9900),
        ("BreachWatch Shield", "2.5k exposure audit calls/mo", 7900),
        ("EdgeScope SOC", "250 domains CT radar", 9900),
    ]
    subtotal = sum(p[2] for p in line_items)  # 35600 = 356 eur
    bundle_price = 13500  # €135
    # We charge bundle_price as single line item; product_data describes bundle.
    form = {
        "mode": "subscription",
        "success_url": "https://market-insight-global.com/thanks?session_id={CHECKOUT_SESSION_ID}",
        "cancel_url": "https://market-insight-global.com/bundle",
        "client_reference_id": "infrastructure_bundle",
        "line_items[0][quantity]": "1",
        "line_items[0][price_data][currency]": "eur",
        "line_items[0][price_data][unit_amount]": str(bundle_price),
        "line_items[0][price_data][recurring][interval]": "month",
        "line_items[0][price_data][product_data][name]": "Open Agents Infrastructure Bundle",
        "line_items[0][price_data][product_data][description]": "MIG Pro + DropRadar Desk + BreachWatch Shield + EdgeScope SOC — all four APIs",
    }
    async with _hx.AsyncClient(timeout=30) as cli:
        r = await cli.post("https://api.stripe.com/v1/checkout/sessions", data=form,
                           headers={"Authorization": f"Bearer {sk}"})
    if r.status_code >= 400:
        raise HTTPException(502, detail={"error": "stripe_error", "body": r.text[:200]})
    ss = r.json()
    return {"ok": True, "data": {"checkout_url": ss["url"], "session_id": ss["id"],
                                  "bundle_price_eur": bundle_price/100,
                                  "individual_total_eur": subtotal/100,
                                  "savings_eur": (subtotal-bundle_price)/100}}

# --------------------------- landing --------------------------------------
STATIC = BASE_DIR / "static"

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home(): return (STATIC / "bw_home.html").read_text()

@app.get("/docs", response_class=HTMLResponse)
def docs(): return (STATIC / "bw_docs.html").read_text()



# ---- MCP streamable-HTTP transport (/mcp and /v1/mcp) ----
import sys as _sys
_sys.path.insert(0, "/home/hermes/apps/_shared")
from mcp_transport import build_mcp_router, _proxy, format_tool_path
from _shared_mirror import dmarc_cutover, dns_cutover, mail_routing, mail_transport, mta_sts, mta_sts_policy, mta_sts_serving, tls_rpt
from _shared_mirror.dns_propagation import DESCRIPTION as DNS_PROPAGATION_DESCRIPTION
from _shared_mirror.dns_propagation import SCHEMA as DNS_PROPAGATION_SCHEMA
from _shared_mirror.dns_propagation import observe as observe_dns, report as dns_report, request_values as dns_request_values


_MCP_PORT = 8803
_MCP_NAME, _MCP_VER, _MCP_DESC = ('breachwatch', '1.15.0', 'Breach-news search, domain exposure observations, email authentication, DNS propagation, owner-verified DNS cutovers, DMARC cutover comparison, mail routing and transport receipts, MTA-STS discovery and policy checks, owner-verified serving proof, SMTP TLS reporting discovery, and Next.js advisory applicability. DMARC cutover receiver matrix.')

from _shared_mirror import nextjs_advisory

from _shared_mirror import dmarc_matrix

_MCP_TOOL_TABLE = [
    {"name": "bw_dmarc_cutover_matrix", "description": dmarc_matrix.DESCRIPTION,
     "method": "POST", "path": "/v1/email/dmarc-cutover-matrix", "schema": dmarc_matrix.SCHEMA, "body": True},
    {"name": 'bw_audit', "description": 'Passive domain exposure audit (SPF/DMARC/TLS)', "method": 'GET', "path": '/v1/exposure/{domain}/audit',
     "schema": {'type': 'object', 'properties': {'domain': {'type': 'string'}}, 'required': ['domain']}, "body": None},
    {"name": 'bw_news', "description": 'Breach-news headlines for a keyword', "method": 'GET', "path": '/v1/breaches/search?q={keyword}',
     "schema": {'type': 'object', 'properties': {'keyword': {'type': 'string', 'default': 'breach'}}}, "body": None},
    {'name': 'bw_email_auth', 'description': 'Inspect published DMARC, SPF, MX and optional DKIM records.', 'method': 'POST', 'path': '/v1/email/auth-check', 'schema': {'type': 'object', 'required': ['domain'], 'properties': {'domain': {'type': 'string'}, 'selector': {'type': 'string'}, 'refresh': {'type': 'boolean', 'default': False}}}, 'body': True},
    {"name": "bw_dns_propagation", "description": DNS_PROPAGATION_DESCRIPTION,
     "method": "POST", "path": "/v1/dns/propagation", "schema": DNS_PROPAGATION_SCHEMA, "body": True},
    {"name": "bw_cutover_verify", "description": dns_cutover.DESCRIPTION,
     "method": "POST", "path": "/v1/dns/cutover", "schema": dns_cutover.SCHEMA, "body": True},
    {"name": "bw_dmarc_cutover", "description": dmarc_cutover.DESCRIPTION,
     "method": "POST", "path": "/v1/email/dmarc-cutover", "schema": dmarc_cutover.SCHEMA, "body": True},
    {"name": "bw_email_routing", "description": mail_routing.DESCRIPTION,
     "method": "POST", "path": "/v1/email/routing", "schema": mail_routing.SCHEMA, "body": True},
    {"name": "bw_mta_sts_discovery", "description": mta_sts.DESCRIPTION,
     "method": "POST", "path": "/v1/email/mta-sts", "schema": mta_sts.SCHEMA, "body": True},
    {"name": "bw_mta_sts_policy_check", "description": mta_sts_policy.DESCRIPTION,
     "method": "POST", "path": "/v1/email/mta-sts/policy-check", "schema": mta_sts_policy.SCHEMA, "body": True},
    {"name": "bw_mta_sts_serving_proof", "description": mta_sts_serving.DESCRIPTION,
     "method": "POST", "path": "/v1/email/mta-sts/serving-proof", "schema": mta_sts_serving.SCHEMA, "body": True},
    {"name": "bw_tls_reporting_discovery", "description": tls_rpt.DESCRIPTION,
     "method": "POST", "path": "/v1/email/tls-reporting", "schema": tls_rpt.SCHEMA, "body": True},
    {"name": "bw_mail_transport", "description": mail_transport.DESCRIPTION,
     "method": "POST", "path": "/v1/email/transport", "schema": mail_transport.SCHEMA, "body": True},
    {"name": "bw_nextjs_advisory", "description": nextjs_advisory.DESCRIPTION, "method": "POST",
     "path": "/v1/advisories/nextjs", "schema": nextjs_advisory.SCHEMA, "body": True},
]

def _mcp_handler(tool, args, caller_key):
    props = (tool.get("schema") or {}).get("properties", {})
    filled = {k: v for k, v in args.items()}
    for k, spec_ in props.items():
        if k not in filled and isinstance(spec_, dict) and "default" in spec_:
            filled[k] = spec_["default"]
    path = format_tool_path(tool["path"], filled)
    payload = filled if tool["body"] else None
    if tool["name"] == "bw_email_auth":
        payload = {field: filled[field] for field in props if field in filled}
    out = _proxy(f"http://127.0.0.1:{_MCP_PORT}", path, token=caller_key, payload=payload)
    return out.get("data", out) if isinstance(out, dict) else out

_build_tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["schema"],
                 "caller_bound": True, "handler": (lambda arguments, caller_key, t=t: _mcp_handler(t, arguments, caller_key))} for t in _MCP_TOOL_TABLE]
app.include_router(build_mcp_router(
    _MCP_NAME, _MCP_VER, _MCP_DESC, _MCP_PORT, _build_tools,
    manifest=json.loads((BASE_DIR / "sdks" / "mcp_manifest.json").read_text()),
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
_sse.path.insert(0, "/home/hermes/apps/_shared")
from _shared_mirror.mail_checks import MAIL_PAGE, mail_observation, selector_value
from _shared_mirror.public_utility import Observations, PublicBudget, domain_name, json_object, mount_public_utilities, utc_now

_mail_observations = Observations(parallel=2)
_mail_agent_observations = Observations(parallel=3)
_dns_observations = Observations(parallel=3)
_cutover_observations = Observations(parallel=2)
_cutover_proofs = Observations(parallel=2)
_cutover_authorization = Path(DB_PATH).parent / "cutover-pilot" / "authorization.json"
_cutover_signer = Path(DB_PATH).parent / "cutover-proof.key"
_dmarc_cutover_budget = PublicBudget()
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
    if challenge_only:
        return dns_cutover.challenge(secret, key_hash, zone)
    return await _cutover_proofs.get(
        (zone, key_hash), lambda: asyncio.to_thread(dns_cutover.authorize, secret, key_hash, zone),
        cache_if=lambda _: False,
    )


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
    key_hash = row["key_hash"]
    authorization = await _cutover_zone_authorization(zone, key_hash, challenge_only=plan is None)
    if plan is not None and authorization.get("method") != "operator_pilot":
        request.state.bw_key = row
    if plan is None or authorization["status"] != "verified":
        return ok({"zone": zone, "authorization": authorization})
    sample = await _cutover_observations.get(
        (zone, plan), lambda: asyncio.to_thread(dns_cutover.observe, zone, plan), cache_if=lambda _: False,
    )
    result = dns_cutover.with_comparison(sample, previous)
    request.state.bw_key = row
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
    key_hash = row["key_hash"]
    _dmarc_cutover_budget.spend(key_hash)
    authorization = await _cutover_zone_authorization(zone, key_hash)
    result = dmarc_cutover.compare(zone, cutover, documents, authorization)
    request.state.bw_key = row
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
    result = await _mta_sts_serving_result(domain, owner, row["key_hash"], expected)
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
            checks["serving_proof"] = _mta_sts_serving_result(domain, values.proof_name, row["key_hash"],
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
_SEO_INFO = _msr(app, 'breachwatch', extra_paths=_public_paths)



_advisory_budget = PublicBudget()


@app.post("/v1/advisories/nextjs", description=nextjs_advisory.DESCRIPTION,
          openapi_extra={"requestBody": {"required": True, "content": {
              "application/json": {"schema": nextjs_advisory.SCHEMA}}}})
async def supplied_nextjs_advisory(request: Request, authpair: tuple = Depends(auth_dep)):
    row, _ = authpair
    _advisory_budget.spend(row["key_hash"])
    body = await json_object(request, max_bytes=nextjs_advisory.MAX_BODY_BYTES)
    try:
        result = await asyncio.to_thread(nextjs_advisory.receipt, body, row["key_hash"])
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
    key_hash = row["key_hash"]
    _dmarc_cutover_budget.spend(key_hash)
    authorization = await _cutover_zone_authorization(zone, key_hash)
    result = await asyncio.to_thread(dmarc_matrix.compare, zone, cutover, pairs, authorization)
    request.state.bw_key = row
    return ok(result)
