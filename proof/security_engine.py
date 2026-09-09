"""Pattern-based static analysis for common vulnerability classes.

This is intentionally a fast, transparent first pass over added diff lines.
It is deliberately paired with the AI verification layer in `ai_engine.py`,
which reasons about data flow and intent across a whole diff — the thing
line-by-line regex cannot do. Neither layer is a substitute for the other;
that pairing (fast deterministic checks + a reasoning pass) is the actual
product bet, not either one alone.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Sequence

from .git_engine import FileDiff
from .models import Category, Finding, Severity


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    cwe: str
    pattern: re.Pattern
    extensions: Sequence[str]
    claim: str
    remediation: str
    confidence: int = 75


RULES: List[Rule] = [
    Rule(
        id="sec-sqli-fstring",
        title="Possible SQL injection via string formatting",
        severity=Severity.CRITICAL,
        cwe="CWE-89",
        pattern=re.compile(
            r"""(?i)\.execute\s*\(\s*(f['"]|['"].*['"]\s*(%|\+)|['"].*\{.*\}.*['"]\s*\.format)"""
        ),
        extensions=(".py",),
        claim="User-influenced data may be concatenated directly into a SQL query.",
        remediation="Use parameterized queries / prepared statements instead of string interpolation.",
        confidence=80,
    ),
    Rule(
        id="sec-sqli-jsconcat",
        title="Possible SQL injection via string concatenation",
        severity=Severity.CRITICAL,
        cwe="CWE-89",
        pattern=re.compile(r"""(?i)(query|sql)\s*=\s*.*['"`].*\+\s*\w+"""),
        extensions=(".js", ".ts"),
        claim="A SQL string is being built by concatenating a variable directly.",
        remediation="Use a parameterized query builder (prepared statements / an ORM's bound params).",
        confidence=65,
    ),
    Rule(
        id="sec-cmd-injection-shell-true",
        title="Command injection risk: subprocess with shell=True",
        severity=Severity.CRITICAL,
        cwe="CWE-78",
        pattern=re.compile(r"subprocess\.(run|call|Popen|check_output)\([^)]*shell\s*=\s*True"),
        extensions=(".py",),
        claim="Running a shell command with shell=True and interpolated input can allow command injection.",
        remediation="Avoid shell=True; pass arguments as a list, or strictly allow-list/escape input.",
        confidence=70,
    ),
    Rule(
        id="sec-cmd-os-system",
        title="Command injection risk: os.system with dynamic input",
        severity=Severity.HIGH,
        cwe="CWE-78",
        pattern=re.compile(r"""os\.system\s*\(\s*(f['"]|.*\+)"""),
        extensions=(".py",),
        claim="os.system is called with a dynamically built string.",
        remediation="Use subprocess with an argument list and no shell, or an allow-list of commands.",
        confidence=75,
    ),
    Rule(
        id="sec-eval-exec",
        title="Use of eval()/exec() on dynamic input",
        severity=Severity.HIGH,
        cwe="CWE-95",
        pattern=re.compile(r"\b(eval|exec)\s*\("),
        extensions=(".py", ".js", ".ts"),
        claim="eval/exec on untrusted input allows arbitrary code execution.",
        remediation="Avoid eval/exec entirely; use safe parsing (json.loads, ast.literal_eval) instead.",
        confidence=60,
    ),
    Rule(
        id="sec-insecure-deserialization-pickle",
        title="Insecure deserialization: pickle.loads",
        severity=Severity.HIGH,
        cwe="CWE-502",
        pattern=re.compile(r"pickle\.(loads|load)\s*\("),
        extensions=(".py",),
        claim="Unpickling data from an untrusted source can execute arbitrary code.",
        remediation="Use a safe serialization format (JSON) or sign/verify data before unpickling.",
        confidence=70,
    ),
    Rule(
        id="sec-unsafe-yaml-load",
        title="Insecure deserialization: yaml.load without SafeLoader",
        severity=Severity.HIGH,
        cwe="CWE-502",
        pattern=re.compile(r"yaml\.load\s*\((?!.*SafeLoader)"),
        extensions=(".py",),
        claim="yaml.load without SafeLoader can instantiate arbitrary Python objects.",
        remediation="Use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
        confidence=80,
    ),
    Rule(
        id="sec-xss-innerhtml",
        title="Possible DOM XSS via innerHTML assignment",
        severity=Severity.HIGH,
        cwe="CWE-79",
        pattern=re.compile(r"\.innerHTML\s*="),
        extensions=(".js", ".ts", ".jsx", ".tsx"),
        claim="Assigning to innerHTML with unsanitized input can allow script injection.",
        remediation="Use textContent for plain text, or sanitize HTML with a trusted library (e.g. DOMPurify).",
        confidence=55,
    ),
    Rule(
        id="sec-xss-dangerously-set",
        title="Possible XSS via dangerouslySetInnerHTML",
        severity=Severity.HIGH,
        cwe="CWE-79",
        pattern=re.compile(r"dangerouslySetInnerHTML"),
        extensions=(".jsx", ".tsx", ".js", ".ts"),
        claim="dangerouslySetInnerHTML renders raw HTML without React's escaping.",
        remediation="Sanitize the HTML (e.g. DOMPurify) before rendering, or avoid raw HTML entirely.",
        confidence=60,
    ),
    Rule(
        id="sec-path-traversal-open",
        title="Possible path traversal in file open",
        severity=Severity.HIGH,
        cwe="CWE-22",
        pattern=re.compile(r"""open\s*\(\s*(f['"].*\{|os\.path\.join\([^)]*request)"""),
        extensions=(".py",),
        claim="A file path built from request data is passed to open() without normalization/allow-listing.",
        remediation="Resolve the path and verify it stays within an allowed base directory before opening.",
        confidence=55,
    ),
    Rule(
        id="sec-ssrf-requests",
        title="Possible SSRF: outbound request to user-controlled URL",
        severity=Severity.HIGH,
        cwe="CWE-918",
        pattern=re.compile(r"requests\.(get|post|put|delete)\s*\(\s*(url\s*=\s*)?\w*request\w*"),
        extensions=(".py",),
        claim="An outbound HTTP request appears to use a URL derived from request input.",
        remediation="Validate against an allow-list of hosts/schemes before making the outbound request.",
        confidence=50,
    ),
    Rule(
        id="sec-tls-verify-disabled",
        title="TLS certificate verification disabled",
        severity=Severity.HIGH,
        cwe="CWE-295",
        pattern=re.compile(r"verify\s*=\s*False"),
        extensions=(".py",),
        claim="TLS verification is explicitly disabled for an HTTP client call.",
        remediation="Remove verify=False; fix the underlying certificate issue instead.",
        confidence=85,
    ),
    Rule(
        id="sec-weak-hash-password",
        title="Weak hash algorithm used near password/secret handling",
        severity=Severity.MEDIUM,
        cwe="CWE-327",
        pattern=re.compile(r"(?i)(md5|sha1)\s*\(.*(password|passwd|secret)"),
        extensions=(".py", ".js", ".ts"),
        claim="MD5/SHA1 are not appropriate for password hashing.",
        remediation="Use a password hashing algorithm such as bcrypt, scrypt, or Argon2.",
        confidence=70,
    ),
    Rule(
        id="sec-debug-true",
        title="Debug mode enabled",
        severity=Severity.MEDIUM,
        cwe="CWE-489",
        pattern=re.compile(r"(?i)\bDEBUG\s*=\s*True\b"),
        extensions=(".py",),
        claim="Debug mode can leak stack traces, environment variables, and internal paths in production.",
        remediation="Ensure DEBUG is False in production, driven by an environment variable.",
        confidence=60,
    ),
    Rule(
        id="sec-cors-wildcard",
        title="Permissive CORS policy",
        severity=Severity.MEDIUM,
        cwe="CWE-942",
        pattern=re.compile(r"""(?i)Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]"""),
        extensions=(".py", ".js", ".ts"),
        claim="A wildcard CORS policy allows any origin to make credentialed requests.",
        remediation="Restrict Access-Control-Allow-Origin to a specific allow-list of trusted origins.",
        confidence=75,
    ),
    Rule(
        id="sec-insecure-random-token",
        title="Non-cryptographic random used for a security-sensitive value",
        severity=Severity.MEDIUM,
        cwe="CWE-330",
        pattern=re.compile(
            r"(?i)(?:(?:random\.random|Math\.random)\s*\(.*\).*(?:token|password|secret|session)"
            r"|(?:token|password|secret|session)\w*\s*=.*(?:random\.random|Math\.random))"
        ),
        extensions=(".py", ".js", ".ts"),
        claim="A non-cryptographic PRNG appears to be used to generate a security-sensitive value.",
        remediation="Use secrets.token_urlsafe() (Python) or crypto.randomBytes() (Node) instead.",
        confidence=45,
    ),
]


def _matches_extension(path: str, extensions: Sequence[str]) -> bool:
    return any(path.endswith(ext) for ext in extensions)


def scan_security(parsed_diff: Dict[str, FileDiff]) -> List[Finding]:
    findings: List[Finding] = []
    counter = 0

    for path, file_diff in parsed_diff.items():
        applicable_rules = [r for r in RULES if _matches_extension(path, r.extensions)]
        if not applicable_rules:
            continue

        for diff_line in file_diff.added_lines:
            for rule in applicable_rules:
                if rule.pattern.search(diff_line.content):
                    counter += 1
                    findings.append(
                        Finding(
                            id=f"{rule.id}-{counter}",
                            title=rule.title,
                            category=Category.SECURITY,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            file=path,
                            line=diff_line.line_no,
                            claim=rule.claim,
                            evidence=[
                                f"Line matched pattern for {rule.id} ({rule.cwe}).",
                                diff_line.content.strip()[:200],
                            ],
                            source="pattern",
                            remediation=rule.remediation,
                            cwe=rule.cwe,
                            snippet=diff_line.content.strip()[:200],
                        )
                    )
    return findings
