import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from dlp_proxy.proxy import AuditLogStore, make_proxy_handler
from dlp_proxy.sanitizer import DLPPolicyMode, DLPSanitizer


class TestDLPProxyServer(unittest.TestCase):
    def _start_server(
        self,
        mode: DLPPolicyMode = DLPPolicyMode.BALANCED,
        upstream_caller=None,
    ) -> tuple[ThreadingHTTPServer, int, AuditLogStore]:
        sanitizer = DLPSanitizer(mode=mode)
        audit_store = AuditLogStore()
        handler = make_proxy_handler(
            sanitizer=sanitizer,
            audit_store=audit_store,
            upstream_caller=upstream_caller,
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port, audit_store

    def test_sanitize_and_audit_endpoints(self) -> None:
        server, port, audit_store = self._start_server()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/sanitize",
                data=json.dumps({"text": "Email saya ani@contoh.id"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(body["action"], "REDACT")
                self.assertNotIn("ani@contoh.id", body["sanitized_text"])

            self.assertEqual(len(audit_store.list_entries()), 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_strict_chat_proxy_blocks_secrets(self) -> None:
        called = False

        def mock_upstream(_url: str, _payload: dict) -> dict:
            nonlocal called
            called = True
            return {"choices": []}

        server, port, _ = self._start_server(
            mode=DLPPolicyMode.STRICT, upstream_caller=mock_upstream
        )
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/v1/proxy/chat/completions",
                data=json.dumps(
                    {
                        "model": "gpt-5",
                        "messages": [
                            {
                                "role": "user",
                                "content": "Use key sk-proj1234567890abcdefghij",
                            }
                        ],
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req)
            self.assertEqual(ctx.exception.code, 403)
            self.assertFalse(called)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
