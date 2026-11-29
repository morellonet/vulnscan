import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("VULNSCAN_HOST", "testnode")
os.environ.setdefault("VULNSCAN_SKIP_DOCKER_HOST", "1")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
import vulnscan  # noqa: E402


class TestCoreLogic(unittest.TestCase):
    def test_normalize_ref_and_short_ref(self):
        self.assertEqual(vulnscan.normalize_ref("nginx"), "docker.io/library/nginx:latest")
        self.assertEqual(vulnscan.normalize_ref("ghcr.io/org/app:1.2"), "ghcr.io/org/app:1.2")
        self.assertEqual(vulnscan.short_ref("docker.io/library/alpine:3.23"), "alpine:3.23")
        self.assertEqual(vulnscan.short_ref("docker.io/org/app:latest"), "org/app:latest")

    def test_repo_candidates_without_hardcoded_namespace(self):
        fake_ls = mock.Mock(returncode=0, stdout="myapp\nmyorg/myapp\nother/app\n")
        with mock.patch.object(vulnscan, "run", return_value=fake_ls):
            cands = vulnscan._repo_candidates("myapp", namespace="customns")
        self.assertEqual(cands[0], "myapp")
        self.assertIn("customns/myapp", cands)
        self.assertIn("myorg/myapp", cands)
        self.assertNotIn("other/app", cands)
        self.assertFalse(any(c.startswith("morello/") for c in cands))

    def test_compute_cve_delta(self):
        prev_entry = {
            "counts": {"Critical": 3, "High": 5, "Medium": 4, "Low": 2},
            "remaining": {"Critical": 3, "High": 5, "Other": 6},
            "vulns": [
                {"id": "CVE-1", "package": "openssl", "severity": "Critical"},
                {"id": "CVE-2", "package": "curl", "severity": "High"},
            ],
        }
        new_res = {
            "counts": {"Critical": 1, "High": 2, "Medium": 2, "Low": 1},
            "vulns": [],
        }
        resolved, now_rem, prev_rem, counts_out = vulnscan._compute_cve_delta(prev_entry, None, new_res)
        self.assertEqual(resolved, {"Critical": 2, "High": 3, "Other": 3})
        self.assertEqual(now_rem, {"Critical": 1, "High": 2, "Other": 3})
        self.assertEqual(prev_rem, {"Critical": 3, "High": 5, "Other": 6})
        self.assertEqual(counts_out["Other"], 3)

    def test_parse_maintenance_and_same_day_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            ini = Path(tmp) / "v.ini"
            ini.write_text(f"[paths]\nbase_dir = {tmp}/data\n[scan]\nsbom_dir = {tmp}/sboms\n")
            ctx = vulnscan.Ctx(str(ini))
            day = vulnscan.dt.datetime.now().astimezone().replace(hour=2, minute=0, second=0, microsecond=0)
            m1 = {
                "host": "testnode",
                "started": day.isoformat(),
                "finished": (day + vulnscan.dt.timedelta(minutes=5)).isoformat(),
                "ok": True,
                "steps": [{"name": "Update", "ok": True, "lines": ["1 updated"]}],
                "update": {
                    "ok": True,
                    "images_updated": 1,
                    "images_current": 3,
                    "updated_services": ["app/web"],
                    "updates": [{"stack": "app", "service": "web", "image": "nginx:latest"}],
                },
            }
            m2 = {
                "host": "testnode",
                "started": (day + vulnscan.dt.timedelta(hours=1)).isoformat(),
                "finished": (day + vulnscan.dt.timedelta(hours=1, minutes=2)).isoformat(),
                "ok": True,
                "steps": [{"name": "Update", "ok": True, "lines": ["1 updated"]}],
                "update": {
                    "ok": True,
                    "images_updated": 1,
                    "images_current": 3,
                    "updated_services": ["db/pg"],
                    "updates": [{"stack": "db", "service": "pg", "image": "postgres:16"}],
                },
            }
            vulnscan.save_maintenance(ctx, json.dumps(m1))
            vulnscan.save_maintenance(ctx, json.dumps(m2))
            loaded = vulnscan.load_maintenance(ctx, "testnode")
            self.assertEqual(set(loaded["update"]["updated_services"]), {"app/web", "db/pg"})
            self.assertEqual(loaded["update"]["images_updated"], 2)

    def test_render_page_and_email_use_custom_update_command(self):
        report = {
            "generated": "2026-11-29T02:30:00+00:00",
            "report_host": "testnode",
            "actions": [{
                "ref": "nginx:latest",
                "key": "docker.io/library/nginx:latest",
                "kind": "update",
                "how": "custom-update-cmd",
                "fixes": {"Critical": 1, "High": 0},
                "fixes_kev": 0,
                "adds": {"Critical": 0, "High": 0},
                "after": {"Critical": 0, "High": 0},
                "now": {"Critical": 1, "High": 0},
            }],
            "other_pending": [],
            "grype_version": "0.90.0",
            "syft_version": "1.20.0",
            "db_built": "2026-11-29T00:00:00Z",
            "totals": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Negligible": 0, "Unknown": 0},
            "fixable": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Negligible": 0, "Unknown": 0},
            "images": [{
                "key": "docker.io/library/nginx:latest",
                "ref": "nginx:latest",
                "norm": "docker.io/library/nginx:latest",
                "kind": "compose",
                "projects": [{"project": "web", "service": "nginx"}],
                "running": [{"node": "testnode", "name": "nginx", "project": "web"}],
                "counts": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Negligible": 0, "Unknown": 0},
                "fixable": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0, "Negligible": 0, "Unknown": 0},
                "kev": 0,
                "vulns": [{
                    "id": "CVE-2026-0001", "alias": "", "severity": "Critical",
                    "package": "openssl", "version": "1.0", "fix": ["1.1"],
                    "fix_state": "fixed", "epss": 0.5, "kev": False, "url": "https://example.invalid/cve",
                }],
                "update": {
                    "digest": "sha256:abc",
                    "counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
                    "vulns": [],
                },
            }],
            "nodes": [{"host": "testnode", "at": "2026-11-29T02:30:00+00:00", "stale": False,
                       "containers": 1, "images": 1, "maintenance": None}],
            "url": "http://localhost:8080/",
            "update_command": "custom-update-cmd",
        }
        page = vulnscan.render_page(report)
        self.assertIn("custom-update-cmd", page)
        self.assertNotIn("cc.sh -update", page)
        txt = vulnscan.render_email_text(report)
        self.assertIn("nginx:latest", txt)
        html_mail = vulnscan.render_email(report)
        self.assertIn("Open the full report", html_mail)

    def test_schedule_mode_auto(self):
        with tempfile.TemporaryDirectory() as tmp:
            ini = Path(tmp) / "v.ini"
            ini.write_text(f"[paths]\nbase_dir = {tmp}/data\n[scan]\nsbom_dir = {tmp}/sboms\n")
            ctx = vulnscan.Ctx(str(ini))
            mode, fb = vulnscan.schedule_mode(ctx)
            self.assertEqual(mode, "auto")
            self.assertEqual(fb, 12.0)


if __name__ == "__main__":
    unittest.main()
