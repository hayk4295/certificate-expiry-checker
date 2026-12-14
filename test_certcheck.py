import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
PEM = ROOT / "demo-certificate.pem"


def run(inventory, when):
    return subprocess.run([sys.executable, str(ROOT / "certcheck.py"), "--inventory", str(inventory),
                           "--as-of", when, "--json"], capture_output=True, text=True, timeout=5)


class CertCliTests(unittest.TestCase):
    def test_time_categories_for_real_certificate(self):
        inventory = ROOT / "inventory.json"
        for when, code, state in [
            ("2020-01-01T00:00:00Z", 1, "not_yet_valid"),
            ("2027-06-01T00:00:00Z", 0, "valid"),
            ("2028-12-01T00:00:00Z", 1, "expiring"),
            ("2029-01-01T00:00:00Z", 1, "expired"),
        ]:
            with self.subTest(when=when):
                output = run(inventory, when)
                self.assertEqual(output.returncode, code, output.stderr)
                obs, = json.loads(output.stdout)["certificates"]
                self.assertEqual(obs["state"], state)
                self.assertEqual(obs["not_after"][:10], "2028-12-13")
                self.assertEqual(len(obs["sha256"]), 64)

    def test_der_and_pem_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pem = PEM.read_bytes()
            der = base64.b64decode(b"".join(pem.splitlines()[1:-1]))
            (root / "demo.der").write_bytes(der)
            (root / "bundle.pem").write_bytes(pem + pem)
            inv = root / "config.json"
            inv.write_text(json.dumps({"certificates": [
                {"name": "der", "path": "demo.der"}, {"name": "bundle", "path": "bundle.pem"},
            ]}))
            output = run(inv, "2027-06-01T00:00:00+00:00")
            self.assertEqual(output.returncode, 0, output.stderr)
            rows = json.loads(output.stdout)["certificates"]
            self.assertEqual([r["certificate"] for r in rows], [1, 1, 2])
            self.assertEqual(len({x["sha256"] for x in rows}), 1)

    def test_malformed_input_does_not_hide_other_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad.pem").write_bytes(PEM.read_bytes()[:-15])
            inv = root / "config.json"
            inv.write_text(json.dumps({"certificates": [
                {"name": "bad", "path": "bad.pem"}, {"name": "good", "path": str(PEM)},
            ]}))
            output = run(inv, "2027-06-01T00:00:00Z")
            self.assertEqual(output.returncode, 2)
            self.assertEqual([x["state"] for x in json.loads(output.stdout)["certificates"]], ["error", "valid"])

    def test_timezone_required(self):
        output = run(ROOT / "inventory.json", "2027-06-01T00:00:00")
        self.assertEqual(output.returncode, 2)
        self.assertIn("timezone", output.stderr)
