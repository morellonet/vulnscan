import gzip
import http.server
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

os.environ.setdefault("VULNSCAN_HOST", "testnode")
os.environ.setdefault("VULNSCAN_SKIP_DOCKER_HOST", "1")

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
import vulnscan  # noqa: E402


class TestServeMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.site = Path(self.tmp.name)
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), vulnscan.make_report_handler(self.site))
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def _url(self, path):
        return f"http://127.0.0.1:{self.port}{path}"

    def test_healthz_and_pending_placeholder(self):
        with urllib.request.urlopen(self._url("/healthz")) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual(r.read(), b"ok\n")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")

        with urllib.request.urlopen(self._url("/")) as r:
            self.assertEqual(r.status, 200)
            body = r.read().decode()
            self.assertIn("Initial vulnerability scan is in progress", body)

    def test_serves_index_report_and_gzip(self):
        (self.site / "index.html").write_text("<html><body><h1>Report</h1></body></html>")
        (self.site / "report.json").write_text('{"totals":{"Critical":0}}')

        req = urllib.request.Request(self._url("/"), headers={"Accept-Encoding": "gzip"})
        with urllib.request.urlopen(req) as r:
            self.assertEqual(r.status, 200)
            self.assertEqual(r.headers.get("Content-Encoding"), "gzip")
            self.assertIn("<h1>Report</h1>", gzip.decompress(r.read()).decode())

        with urllib.request.urlopen(self._url("/report.json")) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("application/json", r.headers.get("Content-Type", ""))
            self.assertIn("Critical", r.read().decode())

    def test_blocks_traversal_and_non_get_methods(self):
        secret = Path(self.tmp.name).parent / "outside.txt"
        for bad_path in ("/../outside.txt", "/%2e%2e/outside.txt", "/sub/../../outside.txt"):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(self._url(bad_path))
            self.assertIn(ctx.exception.code, (400, 403, 404), msg=f"path={bad_path}, {secret}")

        req = urllib.request.Request(self._url("/"), data=b"x", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 405)


if __name__ == "__main__":
    unittest.main()
