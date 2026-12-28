/**
 * TypeScript SDK & fetch middleware for DLP Prompt-Sanitizer Proxy (ISO 27001 A.8.12).
 */

export type DLPPolicyMode = "strict" | "balanced" | "audit_only";

export interface DLPFinding {
  category: string;
  severity: "critical" | "high" | "medium";
  rule_id: string;
  control_ref: string;
  matched_preview: string;
  replacement: string;
}

export interface SanitizationResult {
  action: "ALLOW" | "REDACT" | "BLOCK";
  sanitized_text: string;
  original_sha256: string;
  sanitized_sha256: string;
  finding_count: number;
  blocked_reasons: string[];
  findings: DLPFinding[];
}

export interface DLPClientConfig {
  proxyBaseUrl: string;
  headers?: Record<string, string>;
}

export class DLPPromptClient {
  private readonly baseUrl: string;
  private readonly headers: Record<string, string>;

  constructor(config: DLPClientConfig) {
    this.baseUrl = config.proxyBaseUrl.replace(/\/+$/, "");
    this.headers = config.headers ?? {};
  }

  async sanitizeText(text: string): Promise<SanitizationResult> {
    const response = await fetch(`${this.baseUrl}/v1/sanitize`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...this.headers,
      },
      body: JSON.stringify({ text }),
    });

    const data = (await response.json()) as SanitizationResult;
    if (response.status === 403) {
      throw new Error(
        `Prompt blocked by ISO 27001 A.8.12 policy: ${data.blocked_reasons.join(", ")}`
      );
    }
    if (!response.ok) {
      throw new Error(`DLP proxy error (${response.status})`);
    }
    return data;
  }

  async sendSafeChatCompletion(
    messages: Array<{ role: string; content: string }>,
    model: string
  ): Promise<Record<string, unknown>> {
    const response = await fetch(`${this.baseUrl}/v1/proxy/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...this.headers,
      },
      body: JSON.stringify({ model, messages }),
    });

    const payload = (await response.json()) as Record<string, unknown>;
    if (!response.ok) {
      throw new Error(`Chat completion blocked or failed: ${JSON.stringify(payload)}`);
    }
    return payload;
  }
}
