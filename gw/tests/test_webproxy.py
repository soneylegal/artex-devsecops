import ipaddress
import socket
import threading
import unittest
from unittest import mock

from gateway import config, webproxy


class ParsingTests(unittest.TestCase):
    def test_parse_connect_target(self):
        self.assertEqual(webproxy._parse_connect_target("example.com:443"), ("example.com", 443))
        self.assertEqual(webproxy._parse_connect_target("example.com"), ("example.com", 443))
        self.assertEqual(webproxy._parse_connect_target("[::1]:8443"), ("::1", 8443))
        self.assertEqual(webproxy._parse_connect_target("[::1]"), ("::1", 443))
        for value in ("", "bad host:443", "example.com:0", "example.com:99999", "[::1]x", "a:b:c"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    webproxy._parse_connect_target(value)

    def test_parse_headers_skips_malformed(self):
        lines = [
            b"Host: example.com",
            b"X-Test: ok",
            b"Bad Header: value",
            b"X-Control: a\x01b",
            b"X-Newline: a\rb",
            b"no-colon",
        ]
        self.assertEqual(webproxy._parse_headers(lines), [("Host", "example.com"), ("X-Test", "ok")])

    def test_recv_request_head_crlf_and_body(self):
        client, server = socket.socketpair()
        try:
            client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\nBODY")
            lines, rest = webproxy._recv_request_head(server)
        finally:
            client.close()
            server.close()
        self.assertEqual(lines[0], b"CONNECT example.com:443 HTTP/1.1")
        self.assertEqual(rest, b"BODY")

    def test_recv_request_head_limit(self):
        client, server = socket.socketpair()
        try:
            client.sendall(b"X" * (webproxy.MAX_HEADER_BYTES + 100))
            with self.assertRaises(webproxy.HeaderTooLarge):
                webproxy._recv_request_head(server)
        finally:
            client.close()
            server.close()

    def test_safe_path_for_log(self):
        self.assertEqual(webproxy._safe_path_for_log("/a b\x01c"), "/a_b_c")
        self.assertEqual(webproxy._safe_path_for_log(""), "/")
        self.assertEqual(
            webproxy._safe_path_for_log("/search?token=supersecret&q=x#frag"),
            "/search",
        )
        self.assertEqual(webproxy._safe_path_for_log("?token=supersecret"), "/")



class WebProxyServerTests(unittest.TestCase):
    def setUp(self):
        self.patches = [
            mock.patch.object(config, "WEB_HOST", "127.0.0.1"),
            mock.patch.object(config, "WEB_PORT", 0),
            mock.patch.object(config, "WEB_PROXY_ENABLED", True),
            mock.patch.object(config, "WEB_PROXY_ALLOW", ("example.com",)),
            mock.patch.object(config, "LAB_CIDR", ipaddress.ip_network("10.66.0.0/24")),
            mock.patch.object(config, "LAB_HOSTS", frozenset()),
            mock.patch.object(config, "MAX_UPLOAD_BYTES", 16),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server = webproxy.create_server()
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop_server)

    def _stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _request(self, raw: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.settimeout(5)
            sock.sendall(raw)
            chunks = []
            while True:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def test_redaction_token_not_logged(self):
        import logging

        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(record.getMessage())

        handler = Capture()
        previous_level = webproxy.log.level
        webproxy.log.setLevel(logging.INFO)
        webproxy.log.addHandler(handler)

        def cleanup_logging():
            webproxy.log.removeHandler(handler)
            webproxy.log.setLevel(previous_level)

        self.addCleanup(cleanup_logging)
        response = self._request(
            b"GET http://blocked.invalid/search?token=supersecret HTTP/1.1\r\n"
            b"Host: blocked.invalid\r\n\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 403"))
        joined = "\n".join(records)
        self.assertNotIn("supersecret", joined)
        self.assertIn("path=/search", joined)

    def test_denied_connect_returns_403(self):
        response = self._request(
            b"CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\n\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 403"), response[:80])

    def test_denied_http_returns_403(self):
        response = self._request(
            b"GET http://blocked.invalid/path HTTP/1.1\r\nHost: blocked.invalid\r\n\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 403"), response[:80])

    def test_http_content_length_over_limit_returns_413_before_connect(self):
        response = self._request(
            b"POST http://example.com/upload HTTP/1.1\r\n"
            b"Host: example.com\r\nContent-Length: 64\r\n\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 413"), response[:80])

    def test_chunked_http_upload_returns_411(self):
        response = self._request(
            b"POST http://example.com/upload HTTP/1.1\r\n"
            b"Host: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 411"), response[:80])


if __name__ == "__main__":
    unittest.main()
