"""Optional FastAPI adapter for environments using FastAPI + Uvicorn."""

from __future__ import annotations

from typing import Any

from dlp_proxy.proxy import AuditLogStore, sanitize_chat_payload
from dlp_proxy.sanitizer import DLPPolicyMode, DLPSanitizer


def create_fastapi_app(mode: DLPPolicyMode | str = DLPPolicyMode.BALANCED) -> Any:
    """Build a FastAPI application wrapping DLPSanitizer."""
    try:
        from fastapi import FastAPI, HTTPException
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "FastAPI is not installed. Install with: pip install dlp-prompt-sanitizer-proxy[fastapi]"
        ) from exc

    app = FastAPI(title="DLP Prompt-Sanitizer Proxy", version="0.1.0")
    sanitizer = DLPSanitizer(mode=mode)
    audit_store = AuditLogStore()

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": sanitizer.mode.value}

    @app.post("/v1/sanitize")
    def sanitize(body: dict[str, Any]) -> dict[str, Any]:
        text = body.get("text")
        if not isinstance(text, str):
            raise HTTPException(status_code=400, detail="Field 'text' is required")
        result = sanitizer.scan_and_sanitize(text)
        audit_store.record({"endpoint": "/v1/sanitize", "action": result.action})
        if result.action == "BLOCK":
            raise HTTPException(status_code=403, detail=result.to_dict())
        return result.to_dict()

    @app.post("/v1/proxy/chat/completions")
    def proxy_chat(body: dict[str, Any]) -> dict[str, Any]:
        cleaned, summary = sanitize_chat_payload(body, sanitizer)
        audit_store.record(
            {"endpoint": "/v1/proxy/chat/completions", "action": summary["action"]}
        )
        if summary["action"] == "BLOCK":
            raise HTTPException(status_code=403, detail=summary)
        return {"dlp": summary, "forwarded_payload": cleaned}

    return app
