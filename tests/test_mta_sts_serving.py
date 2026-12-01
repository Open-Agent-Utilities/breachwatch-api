from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import io
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from _shared_mirror import dns_propagation as dns, mta_sts_serving as serving


DOMAIN = "example.com"
OWNER = "_open-agents-mta-sts.example.com."
HOST = "mta-sts.example.com"
KEY = "11" * 32
OTHER_KEY = "22" * 32
TODAY = 21000
BODY = b"version: STSv1\r\nmode: none\r\nmax_age: 0\r\n"
DIGEST = hashlib.sha256(BODY).hexdigest()


def owner_value(expiry=TODAY + 30, key=KEY, domain=DOMAIN):
    return serving._token(key, domain, expiry)


def http(status=200, raw=BODY, headers=()):
    message = Message()
    for key, value in headers:
        message[key] = value
    result = io.BytesIO(raw)
    return SimpleNamespace(status=status, headers=message, read=result.read, chunked=False)


@contextmanager
def tls_fixture():
    class PolicyHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.requests.append((self.path, self.headers["Host"], self.headers.get("Authorization")))
            status, body = self.server.response
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            if self.server.send_length:
                self.send_header("Content-Length", str(len(body)))
            if status == 302:
                self.send_header("Location", "https://example.net/unused")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    with TemporaryDirectory(prefix="mta-sts-test-tls-") as directory:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(minutes=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .sign(key, hashes.SHA256())
        )
        certificate = Path(directory) / "certificate.pem"
        private_key = Path(directory) / "key.pem"
        certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        private_key.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(certificate, private_key)
        client_tls = ssl.create_default_context(cafile=str(certificate))
        with ThreadingHTTPServer(("127.0.0.1", 0), PolicyHandler) as server:
            server.socket = server_tls.wrap_socket(server.socket, server_side=True)
            server.requests = []
            server.response = (200, BODY)
            server.send_length = True
            background = Thread(target=server.serve_forever)
            background.start()
            try:
                yield server, client_tls
            finally:
                server.shutdown()
                background.join()


class ServingProofTests(unittest.TestCase):
    def test_domain_hash_and_exact_challenge(self):
        domain, owner, expected = serving.request_values({"domain": "faß.de", "expected_policy_sha256": DIGEST.upper()})
        self.assertEqual((domain, owner, expected), ("xn--fa-hia.de", "_open-agents-mta-sts.xn--fa-hia.de.", DIGEST))
        for body in ({}, {"domain": "https://example.com"}, {"domain": DOMAIN, "expected_policy_sha256": None},
                     {"domain": DOMAIN, "expected_policy_sha256": "short"}, {"domain": DOMAIN, "port": 444}):
            with self.subTest(body=body), self.assertRaises(ValueError):
                serving.request_values(body)
        with patch.object(serving, "_today", return_value=TODAY):
            result = serving.receipt(DOMAIN, OWNER, KEY, None)
            self.assertEqual(result["authorization"]["challenge"]["value"], owner_value())
            self.assertEqual(result["authorization"]["challenge"]["record"], OWNER)
            self.assertEqual(result["policy_url"], "https://" + HOST + serving.PATH)
            self.assertEqual(result["comparison"], "not_checked")

    def test_dns_expiry_key_and_domain_scope(self):
        for tokens, expected in ((None, "unknown"), ((), "required"),
                                 ((owner_value(TODAY).encode(),), "required"),
                                 ((owner_value(TODAY + 31).encode(),), "required"),
                                 ((owner_value(key=OTHER_KEY).encode(),), "required"),
                                 ((owner_value(domain="example.net").encode(),), "required"),
                                 ((owner_value().encode(),), "verified")):
            with patch.object(serving, "_today", return_value=TODAY), patch.object(serving, "_proof_values", return_value=tokens):
                self.assertEqual(serving._authorize(DOMAIN, OWNER, KEY)["status"], expected)
                if expected != "verified":
                    with patch.object(serving, "_address") as resolve, patch.object(serving, "_fetch") as fetch:
                        self.assertIsNone(serving.observe(DOMAIN, OWNER, KEY)["https"])
                    resolve.assert_not_called()
                    fetch.assert_not_called()

    def test_encrypted_lookup_checks_question_and_exact_txt_owner(self):
        token = owner_value()
        txt = {"name": OWNER, "type": 16, "data": f'"{token[:20]}" "{token[20:]}"'}
        alias = {"name": OWNER, "type": 5, "data": "alias.example.net."}
        wrong = {**txt, "name": "alias.example.net."}
        base = {"Status": 0, "Question": [{"name": OWNER, "type": 16}]}
        for data, expected in (({**base, "Answer": [txt]}, (token.encode(),)),
                               ({**base, "Answer": [wrong, alias]}, ()),
                               ({**base, "Answer": [txt, alias]}, ()),
                               ({**base, "Status": 3}, ()),
                               ({**base, "Status": 2}, None),
                               ({**base, "Question": [{"name": "wrong.example", "type": 16}], "Answer": [txt]}, None)):
            with patch.object(serving.dns_ownership.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=json.dumps(data).encode()
            )) as lookup:
                self.assertEqual(serving._proof_values(OWNER), expected)
            self.assertIn("cloudflare-dns.com:443:1.1.1.1", lookup.call_args.args[0])

    def test_resolver_rejects_nonpublic_addresses_and_checks_owner(self):
        records = [dns.Record(HOST + ".", 60, "A", value) for value in ("127.0.0.1", "169.254.169.254", "10.1.2.3")]
        unrelated = dns.Record("elsewhere.example.com.", 60, "A", "1.1.1.1")
        unsafe6 = [dns.Record(HOST + ".", 60, "AAAA", value) for value in ("::1", "::ffff:1.1.1.1", "2002:0101:0101::")]
        a = dns.Reply("noerror", False, tuple(records + [unrelated]), ())
        aaaa = dns.Reply("noerror", False, tuple(unsafe6), ())
        with patch.object(dns, "query", side_effect=[a, aaaa]):
            self.assertEqual(serving._address(HOST), (None, "no_public_address"))
        with patch.object(dns, "query", side_effect=[a, dns.Reply(
            "noerror", False, (dns.Record(HOST + ".", 60, "AAAA", "2606:4700:4700::1111"),), ()
        )]):
            self.assertEqual(serving._address(HOST), ("2606:4700:4700::1111", None))

    def test_status_content_type_encoding_and_size(self):
        plain = [("Content-Type", "text/plain; charset=utf-8")]
        for response, reason in ((http(302), "redirect"), (http(404), "unexpected_http_status"),
                                 (http(200), "unexpected_content_type"),
                                 (http(headers=plain + [("Content-Type", "text/html")]), "unexpected_content_type"),
                                 (http(headers=plain + [("Content-Encoding", "gzip")]), "unsupported_content_encoding"),
                                 (http(headers=[("Content-Type", "text/plain; charset=iso-8859-1")]), "unsupported_charset"),
                                 (http(raw=b"\xff", headers=plain), "invalid_text_encoding"),
                                 (http(headers=plain + [("Transfer-Encoding", "chunked"), ("Content-Length", "0")]), "invalid_framing"),
                                 (http(headers=plain + [("Content-Length", str(len(BODY) + 1))]), "incomplete_body"),
                                 (http(raw=b"x" * (serving.LIMIT + 1), headers=plain), "body_too_large")):
            with self.subTest(reason=reason):
                self.assertEqual(serving._read_policy(response), (None, reason))
        self.assertEqual(serving._read_policy(http(headers=plain)), (BODY, None))

    def test_fixture_https_matches_differs_and_does_not_follow_redirect(self):
        real_connect = socket.create_connection
        with tls_fixture() as (server, context):
            def pinned_connection(destination, **kwargs):
                self.assertEqual(destination, ("1.1.1.1", 443))
                return real_connect(("127.0.0.1", server.server_port), **kwargs)

            with (
                patch.object(serving, "_authorize", return_value={"status": "verified"}),
                patch.object(serving, "_address", return_value=("1.1.1.1", None)),
                patch.object(socket, "create_connection", side_effect=pinned_connection),
                patch.object(ssl, "create_default_context", return_value=context),
            ):
                observation = serving.observe(DOMAIN, OWNER, KEY)
                self.assertEqual(observation["https"], {"tls_status": "verified", "http_status": 200, "reason": None})
                self.assertEqual(observation["policy"]["mode"], "none")
                self.assertEqual(serving.receipt(DOMAIN, OWNER, KEY, DIGEST, observation)["comparison"], "matches")
                self.assertEqual(serving.receipt(DOMAIN, OWNER, KEY, "0" * 64, observation)["comparison"], "differs")
                server.response = (302, b"")
                self.assertEqual(serving.observe(DOMAIN, OWNER, KEY)["https"]["reason"], "redirect")
                self.assertEqual(serving._fetch("mta-sts.other.example.com", "1.1.1.1")[3], "certificate_verification_failed")
                server.response = (200, BODY)
                server.send_length = False
                self.assertEqual(serving._fetch(HOST, "1.1.1.1"),
                                 ("verified", 200, None, "https_unavailable"))
            self.assertEqual(server.requests, [(serving.PATH, HOST, None)] * 3)
