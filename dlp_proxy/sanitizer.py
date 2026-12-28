"""ISO/IEC 27001:2022 A.8.12 Data Leakage Prevention sanitizer engine."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable


class DLPPolicyMode(str, Enum):
    """Policy enforcement modes for outbound LLM prompts."""

    STRICT = "strict"       # Block prompts containing high-risk secrets or proprietary code
    BALANCED = "balanced"   # Redact PII/secrets deterministically and allow prompt forwarding
    AUDIT_ONLY = "audit_only"  # Log findings without mutating or blocking prompt


@dataclass(frozen=True)
class DLPFinding:
    """Single detected sensitive data occurrence."""

    category: str
    severity: str  # "critical" | "high" | "medium"
    rule_id: str
    control_ref: str
    matched_preview: str
    start: int
    end: int
    replacement: str


@dataclass
class SanitizationResult:
    """Structured result of scanning and sanitizing an outbound prompt."""

    action: str  # "ALLOW" | "REDACT" | "BLOCK"
    sanitized_text: str
    original_sha256: str
    sanitized_sha256: str
    findings: list[DLPFinding] = field(default_factory=list)
    blocked_reasons: list[str] = field(default_factory=list)
    token_map: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "sanitized_text": self.sanitized_text,
            "original_sha256": self.original_sha256,
            "sanitized_sha256": self.sanitized_sha256,
            "finding_count": len(self.findings),
            "blocked_reasons": self.blocked_reasons,
            "findings": [
                {
                    "category": f.category,
                    "severity": f.severity,
                    "rule_id": f.rule_id,
                    "control_ref": f.control_ref,
                    "matched_preview": f.matched_preview,
                    "replacement": f.replacement,
                }
                for f in self.findings
            ],
        }


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_preview(value: str) -> str:
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:3]}***{value[-2:]}"


@dataclass(frozen=True)
class _PatternRule:
    rule_id: str
    category: str
    severity: str
    control_ref: str
    pattern: re.Pattern[str]
    tag: str
    validator: Callable[[re.Match[str]], bool] | None = None
    group: int = 0


_DEFAULT_RULES: list[_PatternRule] = [
    _PatternRule(
        rule_id="A812-SEC-001",
        category="API_KEY_OR_SECRET",
        severity="critical",
        control_ref="ISO27001:A.8.12 / SE-Menkominfo-9-2023",
        pattern=re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
        tag="SECRET_KEY",
    ),
    _PatternRule(
        rule_id="A812-SEC-002",
        category="PRIVATE_KEY_PEM",
        severity="critical",
        control_ref="ISO27001:A.8.12",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
        tag="PRIVATE_KEY",
    ),
    _PatternRule(
        rule_id="A812-SEC-003",
        category="BEARER_OR_JWT",
        severity="high",
        control_ref="ISO27001:A.8.12",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b"),
        tag="JWT_TOKEN",
    ),
    _PatternRule(
        rule_id="A812-PII-001",
        category="ID_NIK",
        severity="high",
        control_ref="UU-PDP-27-2022 / ISO27001:A.8.12",
        pattern=re.compile(
            r"(?i)(?:\bnik\b|\bktp\b|nomor\s+induk)\s*[:=#-]?\s*(\d{16})\b"
        ),
        tag="NIK_ID",
        group=1,
    ),
    _PatternRule(
        rule_id="A812-PII-002",
        category="ID_NPWP",
        severity="high",
        control_ref="UU-PDP-27-2022 / ISO27001:A.8.12",
        pattern=re.compile(r"\b\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}\b"),
        tag="NPWP_ID",
    ),
    _PatternRule(
        rule_id="A812-PII-003",
        category="EMAIL_ADDRESS",
        severity="medium",
        control_ref="UU-PDP-27-2022",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        tag="EMAIL",
    ),
    _PatternRule(
        rule_id="A812-PII-004",
        category="ID_PHONE_NUMBER",
        severity="medium",
        control_ref="UU-PDP-27-2022",
        pattern=re.compile(r"(?<!\d)(?:\+62|62|0)8[1-9][0-9]{6,10}(?!\d)"),
        tag="PHONE_ID",
    ),
    _PatternRule(
        rule_id="A812-FIN-001",
        category="PAYMENT_CARD",
        severity="critical",
        control_ref="ISO27001:A.8.12 / PCI-DSS",
        pattern=re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        tag="CARD_PAN",
        validator=lambda m: _luhn_valid(re.sub(r"[ -]", "", m.group(0))),
    ),
    _PatternRule(
        rule_id="A812-CODE-001",
        category="INTERNAL_SOURCE_CODE",
        severity="high",
        control_ref="IndonesiaRe-Policy-1 / ISO27001:A.8.12",
        pattern=re.compile(
            r"(?im)(?:CONFIDENTIAL|INTERNAL ONLY|PROPRIETARY)[^\n]{0,80}(?:\n|$)"
        ),
        tag="INTERNAL_CONFIDENTIAL_CODE",
    ),
    _PatternRule(
        rule_id="A812-CODE-002",
        category="DB_CONNECTION_STRING",
        severity="critical",
        control_ref="ISO27001:A.8.12",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s'\"`]+:[^\s'\"`]+@[^\s'\"`]+"
        ),
        tag="DB_URI",
    ),
]


class DLPSanitizer:
    """Deterministic prompt sanitizer aligned with ISO/IEC 27001:2022 A.8.12."""

    def __init__(
        self,
        mode: DLPPolicyMode | str = DLPPolicyMode.BALANCED,
        block_internal_code_markers: bool = True,
        enterprise_approved: bool = False,
    ) -> None:
        self.mode = DLPPolicyMode(mode)
        self.block_internal_code_markers = block_internal_code_markers
        self.enterprise_approved = enterprise_approved

    def scan_and_sanitize(self, prompt: str) -> SanitizationResult:
        """Scan `prompt` for PII, secrets, and internal code markers."""
        original_hash = hashlib.sha256(prompt.encode("utf-8")).hexdigest()

        if self.enterprise_approved:
            return SanitizationResult(
                action="ALLOW",
                sanitized_text=prompt,
                original_sha256=original_hash,
                sanitized_sha256=original_hash,
            )

        raw_matches: list[tuple[int, int, _PatternRule, str]] = []
        for rule in _DEFAULT_RULES:
            for match in rule.pattern.finditer(prompt):
                if rule.validator and not rule.validator(match):
                    continue
                start, end = match.span(rule.group)
                raw_matches.append((start, end, rule, prompt[start:end]))

        # Sort by start offset and deduplicate overlapping spans (prefer earlier/longer)
        raw_matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        filtered: list[tuple[int, int, _PatternRule, str]] = []
        last_end = -1
        for start, end, rule, text in raw_matches:
            if start >= last_end:
                filtered.append((start, end, rule, text))
                last_end = end

        counters: dict[str, int] = {}
        findings: list[DLPFinding] = []
        token_map: dict[str, str] = {}
        pieces: list[str] = []
        cursor = 0

        for start, end, rule, secret_val in filtered:
            counters[rule.tag] = counters.get(rule.tag, 0) + 1
            placeholder = f"[{rule.tag}_{counters[rule.tag]}]"
            findings.append(
                DLPFinding(
                    category=rule.category,
                    severity=rule.severity,
                    rule_id=rule.rule_id,
                    control_ref=rule.control_ref,
                    matched_preview=_mask_preview(secret_val),
                    start=start,
                    end=end,
                    replacement=placeholder,
                )
            )
            token_map[placeholder] = secret_val
            pieces.append(prompt[cursor:start])
            pieces.append(placeholder if self.mode != DLPPolicyMode.AUDIT_ONLY else secret_val)
            cursor = end

        pieces.append(prompt[cursor:])
        sanitized_text = "".join(pieces)
        sanitized_hash = hashlib.sha256(sanitized_text.encode("utf-8")).hexdigest()

        blocked_reasons: list[str] = []
        if self.mode == DLPPolicyMode.STRICT:
            for f in findings:
                if f.severity == "critical" or (
                    self.block_internal_code_markers and f.category == "INTERNAL_SOURCE_CODE"
                ):
                    blocked_reasons.append(f"{f.rule_id}:{f.category}")

        if blocked_reasons:
            action = "BLOCK"
        elif findings and self.mode != DLPPolicyMode.AUDIT_ONLY:
            action = "REDACT"
        else:
            action = "ALLOW"

        return SanitizationResult(
            action=action,
            sanitized_text=sanitized_text,
            original_sha256=original_hash,
            sanitized_sha256=sanitized_hash,
            findings=findings,
            blocked_reasons=sorted(set(blocked_reasons)),
            token_map=token_map,
        )

    @staticmethod
    def restore_placeholders(response_text: str, token_map: dict[str, str]) -> str:
        """Rehydrate redacted placeholders in an authorized local response."""
        restored = response_text
        for placeholder, original_val in token_map.items():
            restored = restored.replace(placeholder, original_val)
        return restored
