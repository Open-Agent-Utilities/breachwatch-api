from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from test_dns_cutover import AUTH, NS_COVERAGE, PLAN, ZONE, negative, txt
from _shared_mirror import dns_cutover as cutover, dns_ownership

with tempfile.TemporaryDirectory() as startup:
    with patch.dict("os.environ", {"BW_DB_PATH": str(Path(startup) / "startup.db")}):
        import main as bw


SIGNER = b"s" * 32
NOW = 1_800_000_000
KEY, OTHER = "a" * 64, "b" * 64
SOA = "ns1.example.net. admin.example.net. 1 3600 600 86400 60"
ROUTE = "/v1/dns/cutover"


class OwnershipTests(unittest.TestCase):
    def test_exact_zone_parsing_and_zone_only_request(self):
        self.assertEqual(cutover.zone_value({"zone": "faß.de"}), "xn--fa-hia.de.")
        self.assertEqual(cutover.zone_value({"zone": " EXAMPLE.COM. "}), ZONE)
        for body in ({"zone": ZONE, "previous_receipt": {}}, {"zone": ZONE, "proof": "caller supplied"},
                     {"zone": "_child.example.com"}, {"zone": "https://example.com"}):
            with self.subTest(body=body), self.assertRaises(ValueError):
                cutover.zone_value(body)

    def test_published_value_binds_signer_key_zone_and_expiry(self):
        with patch.object(cutover, "_now", return_value=NOW):
            challenge = cutover.challenge(SIGNER, KEY, ZONE)["challenge"]
            self.assertEqual((challenge["record"], challenge["type"]), (ZONE, "TXT"))
            expiry = NOW + cutover.PROOF_TTL
            legit = challenge["value"]
            self.assertEqual(legit, cutover._token(SIGNER, KEY, ZONE, expiry))
            with patch.object(dns_ownership, "exact_values", return_value=(SOA,)):
                for value in (None, legit, cutover._token(SIGNER, OTHER, ZONE, expiry),
                              cutover._token(SIGNER, KEY, "child.example.com.", expiry),
                              cutover._token(b"o"*32, KEY, ZONE, expiry),
                              cutover._token(SIGNER, KEY, ZONE, NOW),
                              cutover._token(SIGNER, KEY, ZONE, expiry + 1)):
                    with self.subTest(is_legit=value == legit):
                        txt = () if value is None else (value.encode(),)
                        with patch.object(dns_ownership, "txt_values", return_value=txt):
                            result = cutover.authorize(SIGNER, KEY, ZONE)
                            self.assertEqual(result["status"], "verified" if value == legit else "required")
                            if value == legit:
                                self.assertEqual(result["expires_utc"], challenge["expires_utc"])
                                self.assertEqual(result["method"], "dns_txt")

    def test_requires_proven_apex_and_usable_dns(self):
        for soa, expected in ((None, "unknown"), ((), "not_zone_apex"),
                              (("bad soa",), "unknown"), ((SOA, SOA), "unknown")):
            with patch.object(dns_ownership, "exact_values", return_value=soa) as read, \
                    patch.object(dns_ownership, "txt_values") as txt:
                self.assertEqual(cutover.authorize(SIGNER, KEY, ZONE)["status"], expected)
                read.assert_called_once_with(ZONE, "SOA")
                txt.assert_not_called()
        with patch.object(dns_ownership, "exact_values", return_value=(SOA,)), \
                patch.object(dns_ownership, "txt_values", return_value=None):
            self.assertEqual(cutover.authorize(SIGNER, KEY, ZONE)["status"], "unknown")

    def test_encrypted_soa_lookup_rejects_parent_other_question_and_aliases(self):
        child = "child.example.com."
        direct = {"name": child, "type": 6, "data": SOA}
        base = {"Status": 0, "Question": [{"name": child, "type": 6}]}
        unrelated = {**direct, "name": ZONE}
        cname = {"name": child, "type": 5, "data": "elsewhere.example.com."}
        dname = {"name": ZONE, "type": 39, "data": "elsewhere.example.com."}
        for data, expected in (({**base, "Answer": [direct]}, (SOA,)),
                               ({**base, "Authority": [unrelated]}, ()),
                               ({**base, "Answer": [unrelated]}, ()),
                               ({**base, "Answer": [direct, cname]}, ()),
                               ({**base, "Answer": [dname, direct]}, ()),
                               ({**base, "Question": [{"name": ZONE, "type": 6}], "Answer": [direct]}, None),
                               ({**base, "TC": True, "Answer": [direct]}, None)):
            with patch.object(dns_ownership.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(data).encode(),
            )) as lookup:
                self.assertEqual(dns_ownership.exact_values(child, "SOA"), expected)
            self.assertIn("cloudflare-dns.com:443:1.1.1.1", lookup.call_args.args[0])


class CutoverRouteTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        home = Path(scratch.name)
        self.signer = home / "signer"
        self.signer.write_bytes(SIGNER)
        self.pilot = home / "pilot.json"
        stack = ExitStack()
        self.addCleanup(stack.close)
        for name, value in {
            "DB_PATH": str(home / "test.db"), "_cutover_signer": self.signer,
            "_cutover_authorization": self.pilot, "_cutover_proofs": bw.Observations(parallel=2),
            "_cutover_observations": bw.Observations(parallel=2),
        }.items():
            stack.enter_context(patch.object(bw, name, value))
        bw.migrate()
        store = bw.VerifiedFreeKeys(bw.DB_PATH, "bw_")
        store.initialize()
        stack.enter_context(patch.object(bw, "_verified_keys", store))
        plan, _ = cutover.request_values(ZONE, PLAN)
        samples = {(name, kind, "authoritative", AUTH[0]):
                   txt(name, value.decode()) if value is not None else negative()
                   for name, kind, value in plan}
        self.completed_cutover = cutover.receipt_from_samples(
            ZONE, plan, NS_COVERAGE, samples, observed="2026-12-03T08:00:00+00:00",
        )
        self.raw = bw.issue_key("free", label="ordinary")
        self.other = bw.issue_key("free", label="other")
        self.headers = {"Authorization": f"Bearer {self.raw}"}
        self.client = stack.enter_context(TestClient(bw.app))

    def test_challenge_and_failed_proof_never_sample_plan(self):
        with patch.object(cutover, "authorize", return_value={"status": "unknown"}) as check, \
                patch.object(cutover, "observe") as observe:
            response = self.client.post(ROUTE, json={"zone": ZONE})
            self.assertEqual(response.status_code, 401)
            issued = self.client.post(ROUTE, headers=self.headers, json={"zone": ZONE})
            self.assertEqual(issued.json()["data"]["authorization"]["challenge"]["record"], ZONE)
            self.assertNotIn("X-QuotaRemaining", issued.headers)
            invalid = deepcopy(PLAN)
            invalid["rules"][0]["name"] = "elsewhere.example.net"
            self.assertEqual(self.client.post(ROUTE, headers=self.headers, json=invalid).status_code, 400)
            check.assert_not_called()
            unknown = self.client.post(ROUTE, headers=self.headers, json=PLAN)
            self.assertEqual(unknown.json()["data"], {"zone": ZONE, "authorization": {"status": "unknown"}})
            self.assertNotIn("X-QuotaRemaining", unknown.headers)
            observe.assert_not_called()

    def test_published_txt_is_checked_for_each_plan_and_each_caller(self):
        issued = self.client.post(ROUTE, headers=self.headers, json={"zone": ZONE}).json()["data"]
        proof = issued["authorization"]["challenge"]["value"].encode()
        with (patch.object(dns_ownership, "exact_values", return_value=(SOA,)),
              patch.object(dns_ownership, "txt_values", side_effect=[(proof,), (proof,), ()]) as read,
              patch.object(cutover, "observe", return_value=self.completed_cutover) as observe):
            other = self.client.post(ROUTE, headers={"Authorization": f"Bearer {self.other}"}, json=PLAN)
            self.assertEqual(other.json()["data"]["authorization"]["status"], "required")
            observe.assert_not_called()
            good = self.client.post(ROUTE, headers=self.headers, json=PLAN)
            self.assertEqual(good.json()["data"]["receipt_version"], 1)
            self.assertEqual(good.json()["data"]["authorization"]["method"], "dns_txt")
            self.assertEqual(good.headers["X-QuotaRemaining"], "19")
            removed = self.client.post(ROUTE, headers=self.headers, json=PLAN)
            self.assertEqual(removed.json()["data"]["authorization"]["status"], "required")
            self.assertNotIn("receipt_version", removed.json()["data"])
            self.assertNotIn("X-QuotaRemaining", removed.headers)
            self.assertEqual(read.call_count, 3)
            observe.assert_called_once()

    def test_operator_pilot_remains_available_without_signer(self):
        self.pilot.write_text(json.dumps({"zone": ZONE, "key_hash": bw._h(self.raw)}))
        self.signer.unlink()
        with patch.object(cutover, "authorize") as proof, \
                patch.object(cutover, "observe", return_value=self.completed_cutover) as observe:
            result = self.client.post(ROUTE, headers=self.headers, json=PLAN)
            self.assertEqual(result.json()["data"]["authorization"], {"status": "verified", "method": "operator_pilot"})
            self.assertEqual(result.headers["X-QuotaRemaining"], "19")
            other = self.client.post(ROUTE, headers={"Authorization": f"Bearer {self.other}"}, json=PLAN)
            self.assertEqual(other.status_code, 503)
            proof.assert_not_called()
            observe.assert_called_once()

    def test_mcp_zone_only_request_keeps_authenticated_caller_and_schema(self):
        def loopback(base, path, token, payload=None):
            self.assertEqual((path, token), (ROUTE, self.raw))
            response = self.client.post(path, headers=self.headers, json=payload)
            response.raise_for_status()
            return response.json()

        with patch.object(bw, "_proxy", side_effect=loopback):
            response = self.client.post("/mcp", headers=self.headers, json={
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "bw_cutover_verify", "arguments": {"zone": ZONE}},
            }).json()["result"]
        self.assertFalse(response["isError"])
        self.assertEqual(json.loads(response["content"][0]["text"])["authorization"]["status"], "required")
        manifest = self.client.get("/.well-known/mcp-manifest.json").json()
        source = json.loads((bw.BASE_DIR / "sdks" / "mcp_manifest.json").read_text())
        self.assertEqual(manifest, source)
        tool = next(t for t in manifest["tools"] if t["name"] == "bw_cutover_verify")
        self.assertEqual(tool["inputSchema"], cutover.SCHEMA)
        body_schema = bw.app.openapi()["paths"][ROUTE]["post"]["requestBody"]["content"]["application/json"]["schema"]
        self.assertEqual(body_schema, cutover.SCHEMA)
