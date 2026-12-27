import gzip
import http.client
import threading
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from gateway import control_plane


def _html(title="panel"):
    return ("<!DOCTYPE html><html><head><title>" + title + "</title></head><body><main>panel</main></body></html>").encode()


class _PanelUpstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen_accept_encoding = []
    routes = {}

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        self.seen_accept_encoding.append(self.headers.get("Accept-Encoding"))
        spec = self.routes.get(self.path.split("?", 1)[0])
        if spec is None:
            spec = (404, {"Content-Type": "text/plain"}, b"not found")
        status, headers, body = spec
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


class PanelProxyEncodingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _PanelUpstream)
        cls.upstream_thread = threading.Thread(target=cls.upstream.serve_forever, daemon=True)
        cls.upstream_thread.start()
        cls.server = control_plane.ControlServer(
            ("127.0.0.1", 0), None, None,
            "127.0.0.1", cls.upstream.server_address[1],
        )
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.upstream.shutdown()
        cls.upstream.server_close()

    def setUp(self):
        _PanelUpstream.routes.clear()
        _PanelUpstream.seen_accept_encoding.clear()

    def _get(self, path, accept_encoding="gzip, deflate, br"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", path, headers={"Accept-Encoding": accept_encoding})
            response = conn.getresponse()
            body = response.read()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, body
        finally:
            conn.close()

    def _assert_injected(self, path, title):
        status, headers, body = self._get(path)
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("<!DOCTYPE html>", text)
        self.assertIn(title, text)
        self.assertIn("/control/ui/nav.js?v=1", text)
        self.assertIn("/control/ui/widget.js?v=3", text)
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertNotIn("content-encoding", headers)
        self.assertNotIn("etag", headers)
        self.assertTrue(_PanelUpstream.seen_accept_encoding)
        for seen in _PanelUpstream.seen_accept_encoding:
            self.assertEqual(seen, "gzip, deflate")

    def test_gzip_html_is_decoded_and_injected_without_binary_garbage(self):
        page = _html("gzip-task")
        _PanelUpstream.routes["/gzip"] = (200, {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip", "ETag": '"x"'}, gzip.compress(page))
        self._assert_injected("/gzip", "gzip-task")

    def test_deflate_html_is_decoded_and_injected(self):
        page = _html("deflate-task")
        _PanelUpstream.routes["/deflate"] = (200, {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "deflate"}, zlib.compress(page))
        self._assert_injected("/deflate", "deflate-task")

    def test_plain_html_mislabeled_gzip_is_safely_injected(self):
        page = _html("mislabeled-task")
        _PanelUpstream.routes["/mislabeled"] = (200, {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip"}, page)
        self._assert_injected("/mislabeled", "mislabeled-task")

    def test_gzip_body_without_content_encoding_is_sniffed_and_injected(self):
        page = _html("missing-header-task")
        _PanelUpstream.routes["/missing"] = (200, {"Content-Type": "text/html; charset=utf-8"}, gzip.compress(page))
        self._assert_injected("/missing", "missing-header-task")

    def test_unsupported_brotli_html_passes_through_untouched(self):
        opaque = b"\x8b\x02\x80brotli-opaque-payload\x03"
        _PanelUpstream.routes["/brotli"] = (200, {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "br"}, opaque)
        status, headers, body = self._get("/brotli")
        self.assertEqual(status, 200)
        self.assertEqual(body, opaque)
        self.assertEqual(headers.get("content-encoding"), "br")

    def test_compressed_non_html_asset_is_not_corrupted(self):
        payload = b"console.log('artex panel asset');" * 20
        packed = gzip.compress(payload)
        _PanelUpstream.routes["/asset.js"] = (200, {"Content-Type": "application/javascript", "Content-Encoding": "gzip"}, packed)
        status, headers, body = self._get("/asset.js")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-encoding"), "gzip")
        self.assertEqual(body, packed)
        self.assertEqual(gzip.decompress(body), payload)


if __name__ == "__main__":
    unittest.main()
