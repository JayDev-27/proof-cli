"""AI-driven verification layer.

Pattern matching (security_engine.py) catches known shapes of bugs. This
layer asks Claude to reason about data flow, intent, and whether a claim
("I fixed the auth bug") is actually supported by the diff -- the thing
regex alone cannot do.

Important: every finding this layer returns is a *model-derived hypothesis*
with a confidence score, not a mathematical proof. It is one more layer of
evidence, meant to sit alongside (not replace) the deterministic scanners
and, eventually, generated reproduction tests.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from .models import Category, Finding, Severity

SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}

REPORT_TOOL = {
    "name": "report_findings",
    "description": "Report structured verification findings for a code diff.",
    "input_schema": {
        "type": "object",
        "properties": {
            "claim_verified": {
                "type": ["boolean", "null"],
                "description": (
                    "If a claim was provided, whether the diff actually supports it. "
                    "Null if no claim was given."
                ),
            },
            "claim_reasoning": {
                "type": ["string", "null"],
                "description": "Short explanation of why the claim is or isn't supported.",
            },
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "title": {"type": "string"},
                        "category": {
                            "type": "string",
                            "enum": ["security", "correctness", "ai-claim"],
                        },
                        "severity": {
                            "type": "string",
                            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                        },
                        "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
                        "file": {"type": "string"},
                        "line": {"type": ["integer", "null"]},
                        "claim": {"type": "string"},
                        "evidence": {"type": "array", "items": {"type": "string"}},
                        "suggested_test": {"type": ["string", "null"]},
                        "remediation": {"type": ["string", "null"]},
                    },
                    "required": ["title", "category", "severity", "confidence", "file", "claim", "evidence"],
                },
            },
        },
        "required": ["findings"],
    },
}

SYSTEM_PROMPT = """You are Proof, an adversarial senior security and correctness reviewer.

You are given a git diff of code someone (possibly an AI coding assistant) just wrote.
Do not trust comments, docstrings, or claims in the diff at face value -- verify them
against what the code actually does.

Look specifically for:
- Security issues regex cannot easily catch: authorization bypass (missing ownership
  checks), broken authentication, business-logic flaws, race conditions, insecure data
  flow across functions/files.
- Correctness bugs: unhandled edge cases, incorrect assumptions, broken API contracts,
  off-by-one errors, silent failure paths.
- If a claim about the change is provided, independently assess whether the diff
  actually accomplishes it, and explain your reasoning either way.

For every finding, cite concrete evidence from the diff (file/line where possible).
Do not invent files or line numbers that aren't in the diff. If you are not confident
something is a real issue, either omit it or give it a low confidence score -- do not
pad the list with speculative findings just to have something to report.

Call the report_findings tool exactly once with your results. If you find nothing,
call it with an empty findings array.
"""


def _build_user_message(diff_text: str, claim: Optional[str]) -> str:
    parts = []
    if claim:
        parts.append(f"CLAIM TO VERIFY:\n{claim}\n")
    parts.append("DIFF:\n```diff\n" + diff_text + "\n```")
    return "\n".join(parts)


def verify_with_ai(
    diff_text: str,
    claim: Optional[str] = None,
    model: str = "claude-sonnet-4-6",
    api_key: Optional[str] = None,
) -> Tuple[List[Finding], Optional[bool], Optional[str]]:
    """Returns (findings, claim_verified, claim_reasoning)."""
    from anthropic import Anthropic
    from jsonschema import validate

    from .secrets_engine import SECRET_PATTERNS

    if not diff_text.strip() or len(diff_text) > 20000:
        raise ValueError("Empty or oversized diff")
    message = _build_user_message(diff_text, claim)
    if any(pattern.search(message) for _, pattern, _ in SECRET_PATTERNS):
        raise ValueError("Possible credential in AI input")
    client = Anthropic(api_key=api_key, timeout=60, max_retries=1)

    response = client.messages.create(
        model=model,
        max_tokens=4000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": _build_user_message(diff_text, claim)}],
        tools=[REPORT_TOOL],
        tool_choice={"type": "tool", "name": "report_findings"},
    )

    tool_use = next((block for block in response.content if block.type == "tool_use"), None)
    if tool_use is None or tool_use.name != "report_findings" or response.stop_reason == "max_tokens":
        raise ValueError("Missing or incomplete AI report")

    payload = tool_use.input
    validate(payload, REPORT_TOOL["input_schema"])
    if claim is not None and payload.get("claim_verified") is None:
        raise ValueError("Missing claim verdict")
    findings: List[Finding] = []
    for idx, item in enumerate(payload.get("findings", [])):
        findings.append(
            Finding(
                id=f"ai-{idx + 1}",
                title=item["title"],
                category=Category(item["category"]),
                severity=SEVERITY_MAP.get(item["severity"], Severity.MEDIUM),
                confidence=int(item.get("confidence", 50)),
                file=item.get("file", "unknown"),
                line=item.get("line"),
                claim=item["claim"],
                evidence=item.get("evidence", []),
                source="ai",
                remediation=item.get("remediation"),
                suggested_test=item.get("suggested_test"),
            )
        )

    return findings, payload.get("claim_verified"), payload.get("claim_reasoning")
