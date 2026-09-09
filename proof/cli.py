import click
from rich.console import Console

from proof.config import load_config
from proof.git_engine import get_diff
from proof.security_engine import scan_diff
from proof.secrets_engine import scan_secrets
from proof.dependency_engine import scan_dependencies
from proof.ai_engine import verify_claim
from proof.scorer import compute_confidence
from proof.report import render_report


console = Console()


@click.group()
def main():
    pass


@main.command()
@click.option("--target", default=".", help="Target repository path")
def init(target):
    pass


@main.command()
@click.option("--mode", default="unstaged", help="Diff mode: unstaged, staged, all, branch")
@click.option("--base", default="HEAD", help="Base ref for branch mode")
@click.option("--claim", default=None, help="Optional claim to verify")
@click.option("--no-ai", is_flag=True, help="Skip AI verification")
@click.option("--no-deps", is_flag=True, help="Skip dependency scanning")
@click.option("--fail-on", default="critical", help="Fail threshold")
@click.option("--json", default=None, help="Write JSON report to file")
def scan(mode, base, claim, no_ai, no_deps, fail_on, json):
    config = load_config()
    diff = get_diff(mode, base)
    findings = []

    findings.extend(scan_secrets(diff))
    findings.extend(scan_diff(diff))

    if not no_deps:
        findings.extend(scan_dependencies(config))

    ai_findings = []
    if not no_ai and claim:
        ai_findings = verify_claim(diff, claim, config)
        findings.extend(ai_findings)

    confidence = compute_confidence(findings, ai_findings)
    render_report(findings, confidence, json)


@main.command()
@click.argument("claim")
def verify(claim):
    config = load_config()
    diff = get_diff("unstaged", "HEAD")
    findings = verify_claim(diff, claim, config)
    confidence = compute_confidence(findings, findings)
    render_report(findings, confidence)


if __name__ == "__main__":
    main()
