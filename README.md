# DLP Prompt-Sanitizer Proxy (ISO/IEC 27001:2022 A.8.12 Lite)

Lightweight **Data Leakage Prevention (DLP)** middleware proxy, CLI, and TypeScript SDK that inspects outbound LLM prompts for Indonesian PII (NIK, NPWP, phone numbers, email), API secrets/tokens, payment cards, and proprietary source code markers before forwarding to public AI providers.

Aligned with **ISO/IEC 27001:2022 Control A.8.12**, **UU PDP (UU No. 27/2022)**, **SE Menkominfo No. 9 Tahun 2023**, and corporate AI governance policies prohibiting unredacted sensitive data ingestion into non-enterprise LLM endpoints.

## Features

- **Three Enforcement Modes**:
  - `balanced` (default): deterministically redacts PII and secrets with reversible placeholders (`[NIK_ID_1]`, `[SECRET_KEY_1]`) before forwarding.
  - `strict`: blocks (`HTTP 403`) prompts containing critical credentials, payment cards, or `CONFIDENTIAL` / `PROPRIETARY` code markers.
  - `audit_only`: records compliance findings without modifying prompts.
- **Zero-Dependency Core & Proxy Server**: runs on Python 3.10+ standard library (`ThreadingHTTPServer`) with an optional FastAPI adapter (`dlp_proxy/fastapi_app.py`).
- **SHA-256 Compliance Audit Trail**: logs prompt hashes, actions (`ALLOW`, `REDACT`, `BLOCK`), and rule references via `/v1/audit`.
- **TypeScript Client SDK**: typed `DLPPromptClient` (`ts/src/index.ts`) for Next.js/Node.js applications.

## Installation

```bash
# Editable install (core CLI + stdlib proxy requires zero external packages)
pip install -e .

# Optional FastAPI + Uvicorn adapter
pip install -e ".[fastapi]"
```

## Usage

### 1. CLI Sanitization

```bash
python -m dlp_proxy.cli sanitize \
  --mode balanced \
  --text "Cek NIK: 3578012345678901 dan email budi@perusahaan.co.id" \
  --json
```

### 2. Run the DLP Proxy Server

```bash
python -m dlp_proxy.cli serve --host 127.0.0.1 --port 8088 --mode strict
```

Endpoints:
- `GET /health` — server readiness & active policy mode
- `POST /v1/sanitize` — sanitize raw text (`{"text": "..."}`)
- `POST /v1/proxy/chat/completions` — sanitize OpenAI-compatible chat payloads before forwarding
- `GET /v1/audit` — view compliance audit events

### 3. TypeScript SDK

```ts
import { DLPPromptClient } from "./ts/src";

const dlp = new DLPPromptClient({ proxyBaseUrl: "http://127.0.0.1:8088" });
const res = await dlp.sanitizeText("NIK: 3578012345678901");
console.log(res.action, res.sanitized_text);
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
