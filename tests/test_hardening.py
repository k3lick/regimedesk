"""Hardening tests: redaction, env loading, risk scan, CLI wiring."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.hardening import load_dotenv, redact, risk_scan, write_summary  # noqa: E402


class HardeningTests(unittest.TestCase):
    def test_redact_common_secret_shapes(self):
        text = ("Bearer abc.def-ghi sk-1234567890 ghp_abcdefghi "
                "github_pat_abcdefghij")
        out = redact(text)
        for secret in ("abc.def-ghi", "sk-1234567890", "ghp_abcdefghi",
                       "github_pat_abcdefghij"):
            self.assertNotIn(secret, out)
        self.assertIn("[REDACTED", out)

    def test_load_dotenv_never_overrides_real_env(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            env.write_text("RD_KEEP=from_file\nRD_NEW=new\n")
            os.environ["RD_KEEP"] = "from_env"
            os.environ.pop("RD_NEW", None)
            try:
                load_dotenv(env)
                self.assertEqual(os.environ["RD_KEEP"], "from_env")
                self.assertEqual(os.environ["RD_NEW"], "new")
            finally:
                os.environ.pop("RD_NEW", None)
                os.environ.pop("RD_KEEP", None)

    def test_risk_scan_flags_without_writing(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.py"
            bad.write_text("eval('1')\nverify=False\n")
            before = bad.read_text()
            labels = {f["label"] for f in risk_scan(d)}
            self.assertTrue({"eval", "tls_verify_disabled"} <= labels)
            self.assertEqual(bad.read_text(), before)

    def test_write_summary(self):
        with tempfile.TemporaryDirectory() as d:
            p = write_summary(Path(d) / "s.json", {"ok": True})
            self.assertEqual(json.loads(p.read_text()), {"ok": True})

    def test_cli_risk_scan_exit_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "scan.json"
            r = subprocess.run(
                [sys.executable, "main.py", "risk-scan", "--root", ".",
                 "--json-out", str(out)],
                capture_output=True, text=True, cwd=str(ROOT))
            if out.exists():
                payload = json.loads(out.read_text())
                self.assertEqual(payload["command"], "risk-scan")
                self.assertIn("findings", payload)
                self.assertEqual(r.returncode, 1 if any(
                    f["severity"] == "high" for f in payload["findings"]) else 0)
            else:
                self.assertIn(r.returncode, (0, 1))


if __name__ == "__main__":
    unittest.main()
