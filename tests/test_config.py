import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("VULNSCAN_HOST", "testnode")
os.environ.setdefault("VULNSCAN_SKIP_DOCKER_HOST", "1")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
import vulnscan  # noqa: E402


class TestConfigValidation(unittest.TestCase):
    def _write_ini(self, tmp, content, name="vulnscan.ini"):
        p = Path(tmp) / name
        p.write_text(content)
        return p

    def test_defaults_valid_without_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Using check_files=False or DEFAULT_CONFIG path allows defaults.
            errs, warns = vulnscan.validate_config(Path(tmp) / "missing.ini", check_files=False)
            self.assertEqual(errs, [])
            self.assertEqual(warns, [])

    def test_missing_explicit_config_file_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            errs, _ = vulnscan.validate_config(Path(tmp) / "does-not-exist.ini", check_files=True)
            self.assertTrue(any("Config file not found" in e for e in errs))

    def test_example_ini_is_valid(self):
        example = REPO_ROOT / "config" / "vulnscan.ini.example"
        errs, warns = vulnscan.validate_config(example, check_files=True)
        self.assertEqual(errs, [])
        self.assertEqual(warns, [])

    def test_unknown_section_and_key_warn(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_ini(tmp, "[bogus]\nx = 1\n[scan]\nunknown_key = 2\n")
            errs, warns = vulnscan.validate_config(p, check_files=True)
            self.assertEqual(errs, [])
            self.assertEqual(len(warns), 2)

    def test_invalid_schedule_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_ini(tmp, """
[schedule]
mode = hourly
time = 25:99
fallback_hours = 200
""")
            errs, _ = vulnscan.validate_config(p)
            self.assertEqual(len(errs), 3)

    def test_valid_schedule_modes(self):
        for mode in ("auto", "daily", "automaint"):
            with tempfile.TemporaryDirectory() as tmp:
                p = self._write_ini(tmp, f"[schedule]\nmode = {mode}\ntime = 02:15\nfallback_hours = 12\n")
                errs, warns = vulnscan.validate_config(p)
                self.assertEqual(errs, [], msg=f"mode={mode}")
                self.assertEqual(warns, [])

    def test_invalid_scan_and_log_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_ini(tmp, """
[paths]
base_dir =

[log]
level = verbose

[scan]
compose_roots =
workers = 0
priority = realtime
sbom_dir =
sbom_max_age_days = -1
scan_timeout = 10
node_max_age_hours = 0
image_namespace = Bad Namespace!
""")
            errs, _ = vulnscan.validate_config(p)
            self.assertEqual(len(errs), 10)

    def test_invalid_report_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_ini(tmp, """
[report]
url = ftp://example.com
snapshot_days = 0
update_command =
""")
            errs, _ = vulnscan.validate_config(p)
            self.assertEqual(len(errs), 3)

    def test_valid_report_url_and_custom_update_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_ini(tmp, """
[report]
url = https://vulnscan.example.com:8443/
snapshot_days = 30
update_command = docker compose up -d --pull always
""")
            errs, warns = vulnscan.validate_config(p)
            self.assertEqual(errs, [])
            self.assertEqual(warns, [])

    def test_email_enabled_validation_and_smtp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            smtp = Path(tmp) / "smtp.ini"
            smtp.write_text("[smtp]\nuser = alert@example.com\npassword = secretpass\n")
            os.chmod(smtp, 0o644)
            p = self._write_ini(tmp, f"""
[email]
enabled = yes
to = sec@example.com, Ops <ops@example.org>
smtp_host = smtp.example.com
smtp_port = 587
credentials_file = {smtp}
top_images = 5
""")
            errs, warns = vulnscan.validate_config(p, check_files=True)
            self.assertEqual(errs, [])
            self.assertTrue(any("chmod 600" in w for w in warns))

            os.chmod(smtp, 0o600)
            errs, warns = vulnscan.validate_config(p, check_files=True)
            self.assertEqual(errs, [])
            self.assertEqual(warns, [])

    def test_email_enabled_invalid_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write_ini(tmp, f"""
[email]
enabled = yes
to = not-an-email
smtp_host =
smtp_port = 99999
credentials_file = {tmp}/missing-smtp.ini
top_images = -2
""")
            errs, _ = vulnscan.validate_config(p, check_files=True)
            self.assertEqual(len(errs), 5)

    def test_cli_check_config_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = self._write_ini(tmp, "[schedule]\nmode = auto\ntime = 04:00\n", "good.ini")
            bad = self._write_ini(tmp, "[schedule]\ntime = nope\n", "bad.ini")
            env = {**os.environ, "VULNSCAN_HOST": "testnode", "VULNSCAN_SKIP_DOCKER_HOST": "1"}
            r_good = subprocess.run([sys.executable, str(REPO_ROOT / "vulnscan.py"), "check-config", "--config", str(good)],
                                    capture_output=True, text=True, env=env)
            r_bad = subprocess.run([sys.executable, str(REPO_ROOT / "vulnscan.py"), "check-config", "--config", str(bad)],
                                   capture_output=True, text=True, env=env)
            self.assertEqual(r_good.returncode, 0, r_good.stderr)
            self.assertEqual(r_bad.returncode, 1)


if __name__ == "__main__":
    unittest.main()
