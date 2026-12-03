from contextlib import ExitStack, closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

import main as gateway
from _shared_mirror import dns_propagation as dns
from _shared_mirror.public_utility import domain_name


class MailRepairs(TestCase):
    def setUp(self):
        self.scratch = TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        database = str(Path(self.scratch.name) / "breachwatch.db")
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(gateway, "DB_PATH", database))
        stack.enter_context(patch.object(gateway, "_verified_keys", gateway.VerifiedFreeKeys(database, "bw_")))
        gateway.migrate()
        gateway._verified_keys.initialize()

    def test_tls_does_not_connect_when_resolver_returns_only_nonpublic_addresses(self):
        def answer(_resolver, name, kind):
            values = {"A": "10.0.0.1", "AAAA": "fc00::1"}
            return dns.Reply("noerror", answers=(dns.Record(name, 60, kind, values[kind]),))

        with patch.object(dns, "query", side_effect=answer), patch.object(gateway.socket, "create_connection") as connect:
            result = gateway.tls_info("example.com")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["error"], "no_public_address")
        connect.assert_not_called()

    def test_tls_connects_to_vetted_address_with_original_server_name(self):
        with patch.object(gateway.mta_sts_serving, "_address", return_value=("93.184.216.34", None)), \
                patch.object(gateway.socket, "create_connection") as connect, \
                patch.object(gateway.ssl, "create_default_context") as context:
            context.return_value.wrap_socket.return_value.__enter__.return_value.getpeercert.return_value = {
                "notAfter": "Jan  1 00:00:00 2035 GMT",
            }
            self.assertEqual(gateway.tls_info("Example.COM.")["status"], "present")
        connect.assert_called_once_with(("93.184.216.34", 443), timeout=12)
        context.return_value.wrap_socket.assert_called_once_with(
            connect.return_value.__enter__.return_value, server_hostname="example.com",
        )

    def test_ct_distinguishes_empty_from_unknown_and_keeps_label_boundaries(self):
        payload = json.dumps([{"name_value": "one.example.com\nxexample.com\n*.example.com"}]).encode()
        with patch.object(gateway, "http_get", return_value=payload):
            result = gateway.ct_subdomains("example.com")
        self.assertEqual(result, {"ct_status": "observed", "ct_subdomains": ["one.example.com"], "ct_truncated": False})
        with patch.object(gateway, "http_get", return_value=b"[]"):
            self.assertEqual(gateway.ct_subdomains("example.com")["ct_subdomains"], [])
        with patch.object(gateway, "http_get", side_effect=OSError):
            result = gateway.ct_subdomains("example.com")
        self.assertEqual(result["ct_status"], "unknown")
        self.assertIsNone(result["ct_subdomains"])

    def test_news_backoff_is_independent_of_story_inserts_and_bounds_limits(self):
        sources = [("Quiet", "https://quiet.example.com"), ("Down", "https://down.example.com")]
        key = gateway.issue_key("free")
        headers = {"Authorization": f"Bearer {key}"}
        client = TestClient(gateway.app)

        def fetch(source):
            return source[0], [] if source[0] == "Quiet" else None

        with patch.object(gateway, "NEWS_FEEDS", sources), patch.object(gateway, "fetch_news_source", side_effect=fetch) as load:
            first = client.get("/v1/breaches/feed?limit=1", headers=headers)
            self.assertEqual(first.status_code, 200)
            result = first.json()["data"]
            self.assertEqual(result["items"], [])
            self.assertEqual(result["source_coverage"]["status"], "partial")
            self.assertEqual([x["status"] for x in result["source_coverage"]["sources"]], ["observed", "unknown"])
            with closing(gateway.conn()) as db, db:
                stamp = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
                db.executemany("INSERT INTO news(published_utc,source,title,link,entities,fetched_utc) VALUES (?,?,?,?,?,?)",
                               [(stamp, "Quiet", "Article", f"https://quiet.example.com/{n}", "", stamp) for n in range(2)])
            second = client.get("/v1/breaches/feed?limit=1", headers=headers)
            self.assertEqual(second.json()["data"]["count"], 1)
            self.assertEqual(client.get("/v1/breaches/feed?limit=-1", headers=headers).status_code, 422)
            self.assertEqual(client.get("/v1/breaches/search?q=Article&limit=101", headers=headers).status_code, 422)
        self.assertEqual(load.call_count, 2)

    def test_dns_idna_is_identical_for_every_record_kind(self):
        expected = {"A": "93.184.216.34", "AAAA": "2001:4860:4860::8888", "TXT": "example",
                    "CNAME": "faß.de", "MX": {"priority": 10, "exchange": "faß.de"}}
        for kind, value in expected.items():
            name, _, resolved = dns.request_values({"name": "faß.de", "type": kind, "expected": value})
            self.assertEqual(name, "xn--fa-hia.de.")
            if kind == "MX":
                self.assertEqual(resolved, (10, "xn--fa-hia.de."))
        self.assertEqual(domain_name("faß.de"), "xn--fa-hia.de")
        self.assertEqual(dns.owner_name("_dmarc.faß.de"), "_dmarc.xn--fa-hia.de.")
