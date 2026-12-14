"""Command line entry point for Proof."""

from pathlib import Path

import click

from . import __version__, hooks
from .ai_engine import verify_with_ai
from .config import load_config
from .dependency_engine import scan_dependencies
from .git_engine import GitError, get_diff, is_git_repo, parse_unified_diff
from .models import ScanResult
from .report import render
from .scorer import SEVERITY_THRESHOLD_RANK, compute_ship_confidence, overall_verdict, should_fail_ci
from .secrets_engine import scan_secrets
from .security_engine import scan_security

THRESHOLD = click.Choice(list(SEVERITY_THRESHOLD_RANK))


@click.group()
@click.version_option(__version__, prog_name="proof")
def main():
    """Review changes in a Git working tree. Scans are local by default."""


def require_repo():
    if not is_git_repo():
        raise click.UsageError("Run inside a Git working tree.")


@main.command()
def init():
    """Create a local policy without storing credentials."""
    require_repo()
    try:
        with Path(".proof.yml").open("x", encoding="utf8") as out:
            out.write("fail_on: critical\n")
    except FileExistsError:
        click.echo("Keeping existing .proof.yml")
    else:
        click.echo("Created .proof.yml")


def hook_result(result):
    ok, message = result
    if not ok:
        raise click.ClickException(message)
    click.echo(message)


@main.command()
@click.option("--fail-on", type=THRESHOLD, default="critical")
def install_hook(fail_on):
    """Install a local-only staged scan at the repository root."""
    require_repo()
    hook_result(hooks.install_hook(fail_on=fail_on))


@main.command()
def uninstall_hook():
    """Remove Proof's pre-commit hook."""
    require_repo()
    hook_result(hooks.uninstall_hook())


def _run_pipeline(mode, use_ai, use_deps, config, claim=None, base_ref=None):
    try:
        diff = get_diff(mode, base_ref=base_ref)
    except GitError as exc:
        raise click.UsageError("Cannot read Git diff. Check HEAD and the base ref.") from exc

    parsed = parse_unified_diff(diff)
    steps = ["Local pattern and credential checks"]
    findings = scan_secrets(parsed) + scan_security(parsed)
    errors = []
    verified = reasoning = None
    if use_deps:
        try:
            if not config.dependency_scan_enabled:
                raise ValueError
            findings.extend(scan_dependencies("."))
            steps.append("Dependency check (OSV)")
        except Exception:
            errors.append("OSV incomplete. Check policy, pinned manifests, advisory count and connectivity.")
    if use_ai:
        if not config.ai_enabled or not config.api_key:
            errors.append("AI unavailable. Check policy and ANTHROPIC_API_KEY.")
        elif not diff.strip() or len(diff) > 20000:
            errors.append("AI needs a nonempty diff of at most 20,000 characters.")
        else:
            try:
                extra, verified, reasoning = verify_with_ai(
                    diff, claim=claim, model=config.model, api_key=config.api_key
                )
                findings.extend(extra)
                steps.append("Anthropic review")
            except Exception:
                # SDK errors may include source text. Never print the raw exception.
                errors.append("AI incomplete. Check input for credentials, AI extra, model and connection.")
    score = compute_ship_confidence(findings)
    verdict = overall_verdict(score, findings)
    if not parsed and not findings and not use_deps:
        verdict = "NO TEXT CHANGES"
    if verified is False:
        verdict = "CLAIM UNSUPPORTED"
    return ScanResult(
        files_analyzed=len(parsed),
        findings=findings,
        ship_confidence=score,
        verdict="INCOMPLETE" if errors else verdict,
        steps_run=steps,
        errors=errors,
        claim=claim,
        claim_verified=verified,
        claim_reasoning=reasoning,
    )


@main.command()
@click.option("--mode", type=click.Choice(["working", "staged", "all", "branch"]), default="working")
@click.option("--base", default="origin/main", help="Base ref for branch mode.")
@click.option("--ai/--no-ai", default=False, help="Send diff to Anthropic.")
@click.option("--deps/--no-deps", default=False, help="Send package names and versions to OSV.")
@click.option("--fail-on", type=THRESHOLD)
@click.option("--json", "json_out", type=click.Path(dir_okay=False), help="New report file.")
def scan(mode, base, ai, deps, fail_on, json_out):
    """Review added lines and optionally check dependency manifests."""
    require_repo()
    config = load_config()
    result = _run_pipeline(mode, ai, deps, config, base_ref=base)
    render(result)
    if json_out:
        try:
            with Path(json_out).open("x", encoding="utf8") as out:
                out.write(result.to_json() + "\n")
        except OSError as exc:
            raise click.UsageError("Cannot create report. Choose a new writable path.") from exc
    if result.errors:
        raise click.exceptions.Exit(2)
    if should_fail_ci(result.findings, fail_on or config.fail_on):
        raise click.exceptions.Exit(1)


@main.command()
@click.option("--claim", required=True)
@click.option("--mode", type=click.Choice(["working", "staged", "all"]), default="working")
def verify(claim, mode):
    """Send a diff and claim to Anthropic for review."""
    require_repo()
    if not claim.strip():
        raise click.UsageError("Supply a nonempty claim.")
    result = _run_pipeline(mode, True, False, load_config(), claim=claim)
    render(result)
    if result.errors or result.claim_verified is None:
        raise click.exceptions.Exit(2)
    if result.claim_verified is not True:
        raise click.exceptions.Exit(1)


if __name__ == "__main__":
    main()
