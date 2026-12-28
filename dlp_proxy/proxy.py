"""Stdlib HTTP proxy server & audit log for outbound LLM prompt sanitization."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from dlp_proxy.sanitizer import DLPPolicyMode, DLPSanitizer


class AuditLogStore:
    """In-memory structured audit log for ISO 27001 A.8.12 compliance evidence."""

    def __init__(self, max_entries: int = 1000) -> None:
        self.max_entries = max_entries
        self._entries: list[dict[str, Any]] = []

    def record(self, event: dict[str, Any]) -> None:
        self._entries.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                **event,
            }
        )
        if len(self._entries) > self.max_entries:
            self._entries = self._entries[-self.max_entries :]

    def list_entries(self) -> list[dict[str, Any]]:
        return list(self._entries)


def sanitize_chat_payload(
    payload: dict[str, Any],
    sanitizer: DLPSanitizer,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Sanitize OpenAI-compatible chat completion payloads (`messages` or `prompt`)."""
    cleaned_payload = json.loads(json.dumps(payload))
    all_findings: list[dict[str, Any]] = []
    blocked_reasons: list[str] = []
    actions: list[str] = []

    if isinstance(cleaned_payload.get("prompt"), str):
        res = sanitizer.scan_and_sanitize(cleaned_payload["prompt"])
        cleaned_payload["prompt"] = res.sanitized_text
        actions.append(res.action)
        all_findings.extend(res.to_dict()["findings"])
        blocked_reasons.extend(res.blocked_reasons)

    messages = cleaned_payload.get("messages")
    if isinstance(messages, list):
        for msg in messages:
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                res = sanitizer.scan_and_sanitize(msg["content"])
                msg["content"] = res.sanitized_text
                actions.append(res.action)
                all_findings.extend(res.to_dict()["findings"])
                blocked_reasons.extend(res.blocked_reasons)

    overall_action = "ALLOW"
    if "BLOCK" in actions:
        overall_action = "BLOCK"
    elif "REDACT" in actions:
        overall_action = "REDACT"

    summary = {
        "action": overall_action,
        "finding_count": len(all_findings),
        "blocked_reasons": sorted(set(blocked_reasons)),
        "findings": all_findings,
    }
    return cleaned_payload, summary


def make_proxy_handler(
    sanitizer: DLPSanitizer,
    audit_store: AuditLogStore,
    upstream_url: str | None = None,
    upstream_caller: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
) -> type[BaseHTTPRequestHandler]:
    """Create a ThreadingHTTPServer handler configured with a sanitizer & audit store."""

    class DLPProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(
                    HTTPStatus.OK,
                    {"status": "ok", "mode": sanitizer.mode.value},
                )
                return
            if self.path == "/v1/audit":
                self._send_json(
                    HTTPStatus.OK,
                    {"entries": audit_store.list_entries()},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            payload = self._read_json()
            if payload is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return

            if self.path == "/v1/sanitize":
                text = payload.get("text")
                if not isinstance(text, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'text' (string) is required"},
                    )
                    return
                result = sanitizer.scan_and_sanitize(text)
                audit_store.record(
                    {
                        "endpoint": "/v1/sanitize",
                        "action": result.action,
                        "finding_count": len(result.findings),
                        "original_sha256": result.original_sha256,
                    }
                )
                status = (
                    HTTPStatus.FORBIDDEN
                    if result.action == "BLOCK"
                    else HTTPStatus.OK
                )
                self._send_json(status, result.to_dict())
                return

            if self.path == "/v1/proxy/chat/completions":
                cleaned_payload, summary = sanitize_chat_payload(payload, sanitizer)
                audit_store.record(
                    {
                        "endpoint": "/v1/proxy/chat/completions",
                        "action": summary["action"],
                        "finding_count": summary["finding_count"],
                        "blocked_reasons": summary["blocked_reasons"],
                    }
                )
                if summary["action"] == "BLOCK":
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "error": "Blocked by ISO 27001 A.8.12 DLP policy",
                            "dlp": summary,
                        },
                    )
                    return

                if upstream_caller is not None:
                    upstream_resp = upstream_caller(
                        upstream_url or "mock://upstream", cleaned_payload
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"dlp": summary, "upstream_response": upstream_resp},
                    )
                    return

                if upstream_url:
                    req = urllib.request.Request(
                        upstream_url,
                        data=json.dumps(cleaned_payload).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=15) as resp:
                            resp_data = json.loads(resp.read().decode("utf-8"))
                        self._send_json(
                            HTTPStatus.OK,
                            {"dlp": summary, "upstream_response": resp_data},
                        )
                    except (urllib.error.URLError, json.JSONDecodeError) as exc:
                        self._send_json(
                            HTTPStatus.BAD_GATEWAY,
                            {"error": f"Upstream error: {exc}", "dlp": summary},
                        )
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {"dlp": summary, "forwarded_payload": cleaned_payload},
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return DLPProxyHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8088,
    mode: DLPPolicyMode | str = DLPPolicyMode.BALANCED,
    upstream_url: str | None = None,
) -> ThreadingHTTPServer:
    """Instantiate the DLP proxy server."""
    sanitizer = DLPSanitizer(mode=mode)
    audit_store = AuditLogStore()
    handler_cls = make_proxy_handler(
        sanitizer=sanitizer,
        audit_store=audit_store,
        upstream_url=upstream_url,
    )
    return ThreadingHTTPServer((host, port), handler_cls)
