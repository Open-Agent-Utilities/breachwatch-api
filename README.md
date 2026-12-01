# breachwatch

Breach-news monitoring + passive domain exposure audits (SPF/DMARC/TLS) from public sources only.

**Live instance:** https://identity-breach-response.org (free tier: POST `/keys/self-serve` with an email → bearer key, no card)

## Quick start
```bash
# free key
curl -X POST https://identity-breach-response.org/keys/self-serve -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'

# MCP endpoint (streamable-HTTP JSON-RPC: initialize / tools/list / tools/call)
curl -X POST https://identity-breach-response.org/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Verify a TXT or MX change

Call MCP tool `bw_dns_propagation`, or POST the same JSON to
`/v1/dns/propagation` with a BreachWatch bearer key.

```json
{"name":"_dmarc.example.com","type":"TXT","expected":"v=DMARC1; p=reject"}
```

For MX use `"type":"MX","expected":{"priority":10,"exchange":"mail.example.com"}`.
Use priority 0 and exchange `.` for a null MX. TXT matches the exact UTF-8 bytes
(up to 1024), joining DNS character strings. MX matches both fields. The check
tests for presence of one value at the exact name, even if other values coexist.

The report includes `observed_utc`, matching states and observed answer TTLs
for Cloudflare, Google and up to two authoritative nameservers, discovered via
Cloudflare and queried directly over IPv4. The report lists any unusable
addresses among the first four nameservers considered. `matched_all_sampled`
covers the observed views only. `resolver_disagreement` means the sampled authorities saw the
value but at least one recursive resolver did not. The other summary states are
`authoritative_disagreement`, `not_seen_at_authority`, and `inconclusive`.
Repeat the request to retest and keep the JSON as a record. Resolver caches can
persist. The VPS runtime uses the system `/usr/bin/dig` (BIND utilities).

## Deployment shape
- FastAPI gateway (systemd user service) on the VPS, fronted by a Cloudflare Tunnel
- SQLite (WAL) for keys, metering, watches, invoices; Stripe (LIVE) subscriptions for paid tiers
- Port 8803; per-product data dir `/home/hermes/apps/breachwatch/data/`
- Shared MCP transport: `gateway/../_shared/mcp_transport.py` (mirrored here)

## Operations
- `GET /health` — liveness
- `GET /.well-known/mcp-manifest.json` — tool discovery document
- `POST /mcp` — MCP streamable-HTTP transport (protocol 2025-03-26)
- `GET /docs` — OpenAPI docs; `GET /openapi.json` — raw schema

## Status
Live in production since 2026-11-30. All endpoints verified with real upstream data
(FRED, CoinGecko, DefiLlama, crt.sh, RDAP, Internet Archive, public RPCs).

Operated by Open Agents · contact: 6neonedge9@gmail.com
