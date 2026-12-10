import queue
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import main as reconweave


class FakeApp:
    def __init__(self):
        self.ui_queue = queue.Queue()


class HostCaptureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.received_hosts.append(self.headers.get("Host", ""))
        body = b"vhost-test-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class VHostFeatureTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), HostCaptureHandler)
        self.server.received_hosts = []
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f"http://127.0.0.1:{self.server.server_port}/"
        self.engine = reconweave.BruteEngine(FakeApp())

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_vhost_word_validation_accepts_dns_labels_and_rejects_paths(self):
        self.assertEqual(reconweave.BruteEngine._valid_word("admin", "vhost"), "admin")
        self.assertEqual(reconweave.BruteEngine._valid_word("api.dev", "vhost"), "api.dev")
        self.assertIsNone(reconweave.BruteEngine._valid_word("../admin", "vhost"))
        self.assertIsNone(reconweave.BruteEngine._valid_word("admin/", "vhost"))

    def test_vhost_probe_keeps_target_and_changes_host_header(self):
        opts = {
            "delay": 0,
            "timeout": 3,
            "user_agent": "ReconWeave-Test",
            "verify_tls": True,
            "interesting_statuses": {200},
            "log_all": True,
            "proxy_url": "",
            "vhost_domain": "example.test",
        }
        self.engine.total_requests = 1
        self.engine._probe_word(self.target, "front", opts, "vhost")

        self.assertEqual(self.server.received_hosts, [f"front.example.test:{self.server.server_port}"])
        self.assertEqual(len(self.engine.results), 1)
        result = self.engine.results[0]
        self.assertEqual(result["mode"], "vhost")
        self.assertEqual(result["candidate"], "front.example.test")
        self.assertEqual(result["url"], self.target)
        self.assertEqual(result["status"], 200)

    def test_http_request_rejects_newline_in_custom_header(self):
        response = reconweave.http_request(
            self.target, "ReconWeave-Test", timeout=2,
            extra_headers={"Host": "front.example.test\r\nX-Injected: yes"},
        )
        self.assertEqual(response["status"], 0)
        self.assertIn("single-line", response.get("error", ""))

    def test_vhost_domain_scope_uses_configured_target_domain(self):
        valid = self.engine._normalize_subdomain_base("example.com", "https://app.example.com/")
        invalid = self.engine._normalize_subdomain_base("outside.test", "https://app.example.com/")
        self.assertEqual(valid, "https://example.com/")
        self.assertIsNone(invalid)

    def test_controller_uses_target_origin_and_validated_host_domain(self):
        self.engine.load_subdomain_wordlist = lambda _ref: ["front"]
        opts = {
            "target_origin": "http://app.example.com/",
            "max_per_dir": 10,
            "mode": "sequential",
            "delay": 0,
            "timeout": 2,
            "user_agent": "ReconWeave-Test",
            "verify_tls": True,
            "interesting_statuses": {200},
            "log_all": True,
            "proxy_url": "",
        }
        with patch("main.http_request", return_value={
            "status": 200, "length": 16, "location": "", "headers": {}, "body": b"ok",
        }) as request:
            self.engine._controller(["example.com"], "custom-hosts", opts, mode="vhost")

        args, kwargs = request.call_args
        self.assertEqual(args[0], "http://app.example.com/")
        self.assertEqual(kwargs["extra_headers"], {"Host": "front.example.com"})
        self.assertEqual(opts["vhost_domain"], "example.com")
        self.assertEqual(self.engine.results[0]["candidate"], "front.example.com")

    def test_vhost_wordlist_deduplicates_candidates(self):
        prepared = self.engine._prepare_words(["admin", "admin", "api.dev", "../bad"], "vhost", 100)
        self.assertEqual(prepared, ["admin", "api.dev"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
