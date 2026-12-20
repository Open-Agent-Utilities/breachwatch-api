"""Unit tests for BreachWatch v2.0.0 White-Label MSP Prospect Risk Dossier & BEC Engine."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

GATEWAY_DIR = Path(__file__).resolve().parents[1] / "gateway"
SHARED_DIR = Path(__file__).resolve().parents[2] / "_shared"
sys.path.insert(0, str(GATEWAY_DIR))
sys.path.insert(0, str(SHARED_DIR))

import kev_index
import msp_dossier
import paid_catalog
import signing


class MspDossierTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.key_path = self.tmp_path / "test-bw-ed25519.pem"
        self.kev_db = self.tmp_path / "kev.db"
        kev_index.build_index_from_catalog(
            {
                "catalogVersion": "2026.12.18",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-24472",
                        "vendorProject": "Fortinet",
                        "product": "FortiOS",
                        "vulnerabilityName": "Fortinet FortiOS Auth Bypass",
                        "dateAdded": "2025-03-18",
                        "dueDate": "2025-04-08",
                        "knownRansomwareCampaignUse": "Known",
                    },
                    {
                        "cveID": "CVE-2024-99999",
                        "vendorProject": "Microsoft",
                        "product": "Exchange Server",
                        "vulnerabilityName": "On-Prem Exchange RCE",
                        "dateAdded": "2024-11-01",
                        "dueDate": "2024-11-22",
                        "knownRansomwareCampaignUse": "Unknown",
                    },
                ],
            },
            "testsha",
            db_path=self.kev_db,
        )

    def tearDown(self):
        self.tmp.cleanup()

    async def test_spf_multiple_records_exceeds_10_and_loop_guard(self):
        # Multiple v=spf1 -> instant PermError
        async def dup_doh(name, qtype):
            return 0, ["v=spf1 include:_spf.google.com -all", "v=spf1 include:spf.protection.outlook.com -all"]
        r_dup = await msp_dossier.evaluate_spf_rfc7208("dup.example", dup_doh)
        self.assertEqual(r_dup["status"], "permerror")
        self.assertIn("spf_multiple_records_permerror", r_dup["issues"])

        # >10 lookups -> PermError
        async def ten_doh(name, qtype):
            if name == "big.example":
                return 0, ["v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11)) + " -all"]
            return 0, ["v=spf1 ip4:198.51.100.1 -all"]
        r_ten = await msp_dossier.evaluate_spf_rfc7208("big.example", ten_doh)
        self.assertEqual(r_ten["status"], "permerror")
        self.assertIn("spf_exceeds_10_lookups_permerror", r_ten["issues"])
        self.assertEqual(r_ten["dns_lookups"], 11)

        # Include loop -> loop_detected without infinite recursion
        async def loop_doh(name, qtype):
            if name == "a.example":
                return 0, ["v=spf1 include:b.example -all"]
            return 0, ["v=spf1 include:a.example -all"]
        r_loop = await msp_dossier.evaluate_spf_rfc7208("a.example", loop_doh)
        self.assertEqual(r_loop["status"], "permerror")
        self.assertIn("spf_include_loop", r_loop["issues"])

    def test_msp_brand_and_contact_xss_sanitization(self):
        with self.assertRaises(ValueError):
            msp_dossier.sanitize_msp_contact("javascript:alert(1)")
        with self.assertRaises(ValueError):
            msp_dossier.sanitize_msp_contact("http://insecure.example")
        with self.assertRaises(ValueError):
            msp_dossier.sanitize_msp_brand("<script>alert(1)</script>")
        self.assertEqual(msp_dossier.sanitize_msp_contact("https://apex-msp.com/book"), "https://apex-msp.com/book")
        self.assertEqual(msp_dossier.sanitize_msp_brand("Apex Cyber MSP"), "Apex Cyber MSP")

    def test_kev_cloud_mx_non_fud_and_unconfirmed_labels(self):
        # Cloud outlook.com MX with no vendor_stack MUST NOT emit Exchange KEV FUD
        k_cloud = kev_index.match_stack([], mx_hosts=["contoso.mail.protection.outlook.com"], db_path=self.kev_db)
        self.assertTrue(k_cloud["cloud_hosted_mx"])
        self.assertEqual(k_cloud["stack_advisories_unconfirmed"], [])
        self.assertIn("not auto-flagged", k_cloud["cloud_mx_note"])

        # Explicit vendor_stack=['fortinet'] matches with unconfirmed label + ransomware flag
        k_fort = kev_index.match_stack(["fortinet"], mx_hosts=["contoso.mail.protection.outlook.com"], db_path=self.kev_db)
        self.assertEqual(len(k_fort["stack_advisories_unconfirmed"]), 1)
        self.assertEqual(k_fort["stack_advisories_unconfirmed"][0]["confirmation_status"], "unconfirmed_verify_if_self_hosted")
        self.assertEqual(k_fort["ransomware_linked_count"], 1)

    async def test_dkim_honest_non_claim_and_ct_timeout_gap(self):
        async def mock_doh(client, name, qtype):
            if qtype == "TXT" and name == "clean-corp.org":
                return 0, ["v=spf1 ip4:198.51.100.1 -all"]
            if qtype == "TXT" and name == "_dmarc.clean-corp.org":
                return 0, ["v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@clean-corp.org"]
            if qtype == "TXT" and name == "_mta-sts.clean-corp.org":
                return 0, ["v=STSv1; id=20261220"]
            if qtype == "TXT" and name == "_smtp._tls.clean-corp.org":
                return 0, ["v=TLSRPTv1; rua=mailto:tls@clean-corp.org"]
            if qtype == "MX":
                return 0, ["10 aspmx.l.google.com."]
            return 3, []

        with (
            patch.object(msp_dossier, "_doh", side_effect=mock_doh),
            patch.object(msp_dossier, "_ct_shadow_subdomains", new=AsyncMock(return_value=([], [], True))),
        ):
            res = await msp_dossier.generate_dossier(
                {"domain": "clean-corp.org", "msp_brand_name": "Apex MSP"},
                mode="production",
                kev_db=self.kev_db,
                signing_key_path=self.key_path,
            )
        self.assertEqual(res["email_security"]["dkim_spot_check"], "not_detected_in_common_selectors")
        self.assertIn("ct_unavailable", res["evidence_gaps"])
        self.assertTrue(res["msp_branding"]["white_label_pdf_clean"])
        self.assertEqual(res["bec_verdict"], "HARDENED")

    def test_ed25519_receipt_issuer_key_pinned_and_tamper(self):
        demo = msp_dossier.synthetic_prospect_demo(mode="production", kev_db=self.kev_db, signing_key_path=self.key_path)
        rcpt = demo["signed_receipt"]
        v_ok = signing.verify_receipt(rcpt, key_path=self.key_path)
        self.assertTrue(v_ok["valid"])
        self.assertTrue(v_ok["issuer_key_pinned"])

        pub_b64 = signing.public_key_document(key_path=self.key_path)["public_key_b64"]
        v_ext = signing.verify_receipt(rcpt, public_key_b64=pub_b64, key_path=self.key_path)
        self.assertTrue(v_ext["valid"])
        self.assertFalse(v_ext["issuer_key_pinned"])

        v_bad = signing.verify_receipt({**rcpt, "grade": "A"}, key_path=self.key_path)
        self.assertFalse(v_bad["valid"])
        self.assertEqual(v_bad["reason"], "signature_mismatch")

    def test_breachwatch_pricing_and_legacy_retention(self):
        self.assertEqual(paid_catalog.price_euros("breachwatch", "starter"), 49)
        self.assertEqual(paid_catalog.price_euros("breachwatch", "builder"), 99)
        self.assertEqual(paid_catalog.price_euros("breachwatch", "pro"), 199)
        self.assertEqual(paid_catalog.allowed_amounts_cents("breachwatch", "starter"), {900, 4900})
        self.assertEqual(paid_catalog.allowed_amounts_cents("breachwatch", "builder"), {1900, 9900})
        self.assertEqual(paid_catalog.allowed_amounts_cents("breachwatch", "pro"), {4900, 19900})
        # Siblings untouched
        self.assertEqual(paid_catalog.price_euros("mig", "starter"), 29)
        self.assertEqual(paid_catalog.price_euros("registrylens", "starter"), 39)
        self.assertEqual(paid_catalog.price_euros("edgescope", "starter"), 49)
        self.assertEqual(paid_catalog.price_euros("onchainwatch", "starter"), 9)


if __name__ == "__main__":
    unittest.main()
