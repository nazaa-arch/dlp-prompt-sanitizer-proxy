"""CLI entrypoint for dlp-prompt-sanitizer-proxy."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dlp_proxy.proxy import create_server
from dlp_proxy.sanitizer import DLPPolicyMode, DLPSanitizer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dlp-proxy",
        description="ISO/IEC 27001:2022 A.8.12 prompt-sanitizer proxy & CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("sanitize", help="Scan and sanitize text or file")
    scan_p.add_argument("--text", help="Inline prompt text to sanitize")
    scan_p.add_argument("--file", help="Path to prompt file to sanitize")
    scan_p.add_argument(
        "--mode",
        choices=[m.value for m in DLPPolicyMode],
        default=DLPPolicyMode.BALANCED.value,
    )
    scan_p.add_argument("--json", action="store_true", help="Output JSON report")

    serve_p = sub.add_parser("serve", help="Start HTTP DLP proxy server")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8088)
    serve_p.add_argument(
        "--mode",
        choices=[m.value for m in DLPPolicyMode],
        default=DLPPolicyMode.BALANCED.value,
    )
    serve_p.add_argument("--upstream-url", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "sanitize":
        if args.text is not None:
            raw = args.text
        elif args.file is not None:
            raw = Path(args.file).read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()

        sanitizer = DLPSanitizer(mode=args.mode)
        result = sanitizer.scan_and_sanitize(raw)
        if args.json:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(f"[{result.action}] findings={len(result.findings)}")
            print(result.sanitized_text)
        return 2 if result.action == "BLOCK" else 0

    if args.command == "serve":
        server = create_server(
            host=args.host,
            port=args.port,
            mode=args.mode,
            upstream_url=args.upstream_url,
        )
        print(f"DLP Proxy listening on http://{args.host}:{args.port} (mode={args.mode})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
