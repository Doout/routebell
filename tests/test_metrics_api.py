import http.client
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import metrics_api as api


def samples(seconds):
    call = dict(event="http_request", state="cold", service="catalog", headers_us=300,
                elapsed_us=530, complete=True, status=200, input_bytes=20, output_bytes=11)
    for r in (call, {**call, "status": 502, "complete": False}, {"method": "legacy"},
              dict(event="http_traffic", interval_us=500000, service="catalog",
                   input_bytes=50, output_bytes=125)):
        yield json.dumps({"__REALTIME_TIMESTAMP": "100", "MESSAGE": json.dumps(r)})


class MetricsApi(unittest.TestCase):
    def setUp(self):
        self.server = api.MetricsServer(0)
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, path, host="127.0.0.1", method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, headers={"Host": host})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    @patch.object(api, "journal", samples)
    def test_requests_without_parameters_use_defaults(self):
        for view in ("summary", "calls", "traffic"):
            with self.subTest(view=view):
                status, body = self.get("/v1/metrics/" + view)
                self.assertEqual(status, 200)
                self.assertTrue(body.endswith(b"\n"))
                result = json.loads(body)
                self.assertEqual(result["seconds"], 900)
                self.assertTrue(result[view])
        self.assertEqual(self.get("/v1/metrics/summary?seconds")[0], 400)

    @patch.object(api, "journal", samples)
    def test_views_and_bounds(self):
        base = "/v1/metrics/"
        status, body = self.get(base + "summary?service=catalog")
        self.assertEqual(status, 200)
        row, = json.loads(body)["summary"]
        self.assertEqual((row["calls"], row["errors_5xx"], row["incomplete"], row["elapsed_p95_us"]),
                         (2, 1, 1, 530))
        status, body = self.get(base + "calls?limit=1")
        self.assertTrue(json.loads(body)["truncated"])
        self.assertEqual(len(json.loads(body)["calls"]), 1)
        status, body = self.get(base + "traffic")
        self.assertEqual(json.loads(body)["traffic"][0]["output_Bps"], 250)
        self.assertEqual(self.get(base + "calls?seconds=86401")[0], 400)
        self.assertEqual(self.get(base + "calls?service=a&service=b")[0], 400)
        self.assertEqual(self.get(base + "calls", host="external.example")[0], 403)
        self.assertEqual(self.get(base + "calls", method="POST")[0], 501)
