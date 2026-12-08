from unittest import TestCase

from fastapi.testclient import TestClient

from main import app


CLIENT = TestClient(app, follow_redirects=False)
ORIGIN = "https://identity-breach-response.org"
QUERY = "?utm_source=directory&next=%2Fdocs%3Fx%3D1"
PAGES = ("/", "/docs", "/bundle", "/dmarc-checker", "/privacy", "/terms")


class PublicUrlTests(TestCase):
    def test_public_aliases_redirect_directly(self):
        for origin in (
            "http://identity-breach-response.org", "http://www.identity-breach-response.org",
            "https://www.identity-breach-response.org",
        ):
            for path in PAGES:
                with self.subTest(origin=origin, path=path):
                    response = CLIENT.get(origin + path + QUERY)
                    self.assertEqual(response.status_code, 308)
                    self.assertEqual(response.headers["location"], ORIGIN + path + QUERY)
                    self.assertEqual(CLIENT.get(response.headers["location"]).status_code, 200)

    def test_public_head_on_www_and_trailing_slash_redirect_directly(self):
        for path in PAGES:
            with self.subTest(path=path):
                alias_path = path + "/" if path != "/" else path
                redirect = CLIENT.head("https://www.identity-breach-response.org" + alias_path)
                self.assertEqual(redirect.status_code, 308)
                self.assertEqual(redirect.headers["location"], ORIGIN + path)
                response = CLIENT.head(redirect.headers["location"])
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, b"")
                self.assertTrue(response.headers["content-type"].startswith("text/html"))

    def test_api_discovery_and_unauthenticated_rest_on_www_do_not_redirect(self):
        alias = "https://www.identity-breach-response.org"
        self.assertEqual(CLIENT.get(alias + "/v1/breaches/search?q=example").status_code, 401)
        for path in ("/mcp", "/v1/mcp"):
            with self.subTest(path=path):
                response = CLIENT.post(alias + path, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.json()["result"]["tools"])

    def test_double_slash_does_not_redirect_to_home(self):
        response = CLIENT.get("https://www.identity-breach-response.org//")
        self.assertNotEqual(response.headers.get("location"), ORIGIN + "/")
