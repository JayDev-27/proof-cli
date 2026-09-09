from typing import List, Optional

from proof.models import Finding


def verify_claim(diff: List[tuple], claim: str, config) -> List[Finding]:
    findings: List[Finding] = []

    if not config.ai.enabled:
        return findings

    prompt = (
        f"Claim: {claim}\n"
        f"Diff:\n{''.join(patch for _, patch in diff)}\n"
        "Verify whether the claim is supported by the diff."
    )

    try:
        import anthropic
        client = anthropic.Anthropic()
        response = client.messages.create(
            model=config.ai.model,
            max_tokens=1024,
            messages=[{"role": "user", "content": prompt}],
        )
        answer = response.content[0].text.strip()
        confidence = 0.8 if "yes" in answer.lower() else 0.3
        findings.append(
            Finding(
                category="ai",
                title="Claim verification",
                file="(AI Review)",
                line="",
                severity="info",
                confidence=confidence,
                evidence=answer,
            )
        )
    except Exception as exc:
        findings.append(
            Finding(
                category="ai",
                title="Claim verification failed",
                file="(AI Review)",
                line="",
                severity="low",
                confidence=0.0,
                evidence=str(exc),
            )
        )

    return findings
