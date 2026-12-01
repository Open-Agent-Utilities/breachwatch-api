import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from _shared_mirror import nextjs_advisory as notice


def lockfile(version):
    return {"lockfileVersion":3,"packages":{
        "":{"dependencies":{"next":version}},
        "node_modules/next":{"version":version,"resolved":f"https://registry.npmjs.org/next/-/next-{version}.tgz"},
    }}


def encode(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


class AdvisoryTests(TestCase):
    def test_inventory_evidence_is_separate(self):
        for version, status in (("15.5.8","affected_version"), ("15.5.9","fixed_version"),
                                ("16.0.10","outside_reviewed_range"), ("15.5.7","outside_reviewed_range")):
            result = notice.receipt({"lockfile":json.dumps(lockfile(version))},"fixture")
            self.assertEqual(result["inventory"]["status"],status)
            self.assertEqual(result["serving"]["status"],"unknown")
        absent = {"lockfileVersion":3,"packages":{"":{}}}
        self.assertEqual(notice.inventory(json.dumps(absent))["status"],"dependency_absent")
        ambiguous = lockfile("15.5.9")
        ambiguous["packages"]["node_modules/other/node_modules/next"] = {"version":"15.5.8"}
        self.assertEqual(notice.inventory(json.dumps(ambiguous))["status"],"unknown")
        self.assertEqual(notice.inventory('{"lockfileVersion":3,"lockfileVersion":2}')["status"],"unknown")

    def test_bound_signature_and_runtime_coverage(self):
        private=Ed25519PrivateKey.generate()
        scope={"caseId":"case","propertyId":"property","receiptId":"receipt","hostname":"example.org","keyId":"collector"}
        pub=encode(private.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
        target={"manifest":"sha256:"+"a"*64,"config":"sha256:"+"b"*64,"platform":"linux/arm64"}
        observed={"schema":"oci-deployment-observation-v4",**scope,"observedAt":datetime.now(timezone.utc).isoformat(),
                  "topologyBound":True,"target":target,
                  "sbom":{**target,"components":[{"name":"next","version":"15.5.9"}]},
                  "slots":[{"slot":f"web-{i}","container":str(i)*64,"routeBound":True,
                            "manifest":target["manifest"],"config":target["config"],
                            "runtime":{"nextVersion":"15.5.9","nodeAppRouter":True}} for i in (1,2)]}
        def signed(observation, signer=private):
            payload=json.dumps(observation,separators=(",",":"))
            return json.dumps({"payload":payload,"signature":encode(signer.sign(payload.encode()))})
        with TemporaryDirectory() as directory:
            trust=Path(directory,"trust.json")
            trust.write_text(json.dumps({"approved":[{**scope,"publicKey":pub}]}))
            with patch.dict("os.environ",{"BW_SERVING_TRUST_PATH":str(trust)}):
                good=notice.serving(signed(observed),"approved")
                self.assertEqual((good["status"],good["version"]),("verified_version","15.5.9"))
                self.assertEqual(notice.serving(signed(observed),"wrong")["reason"],"collector_not_enrolled_for_caller")
                self.assertEqual(notice.serving(signed(observed,Ed25519PrivateKey.generate()),"approved")["reason"],"invalid_signature")
                self.assertEqual(notice.serving(signed({**observed,"hostname":"wrong.example.org"}),"approved")["status"],"unknown")
                stale={**observed,"observedAt":(datetime.now(timezone.utc)-timedelta(hours=2)).isoformat()}
                self.assertEqual(notice.serving(signed(stale),"approved")["reason"],"stale_or_future_serving_evidence")
                observed["slots"][1]["runtime"]["nextVersion"]="15.5.8"
                self.assertEqual(notice.serving(signed(observed),"approved")["reason"],"unconfirmed_serving_version")

    def test_bad_optional_evidence_keeps_inventory(self):
        result = notice.receipt({"lockfile": json.dumps(lockfile("15.5.9")),
                                 "serving_evidence": "é" * 4001}, "fixture")
        self.assertEqual(result["inventory"]["status"], "fixed_version")
        self.assertEqual(result["serving"]["reason"], "serving_evidence_outside_byte_limit")
