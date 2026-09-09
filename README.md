# Proof

**AI writes the code. Proof checks whether it's actually safe to ship.**

Proof is a CLI that runs against your `git diff` — the exact surface area an
AI coding agent (Cursor, Claude Code, Copilot, Codex...) just touched — and
tells you, with evidence, whether it's safe. It combines three layers:

1. **Deterministic pattern scanning** — fast, local, no API key needed.
   Catches known shapes of SQL injection, command injection, hardcoded
   secrets, insecure deserialization, XSS, disabled TLS verification, and
   more.
2. **Dependency vulnerability lookup** — checks `requirements.txt` /
   `package.json` against [OSV.dev](https://osv.dev), a free, open
   vulnerability database. No API key required.
3. **AI verification** — sends the diff (and, optionally, a specific claim
   like *"I fixed the auth bug"*) to Claude, which reasons about data flow,
   intent, and whether the claim actually holds — the class of bug regex
   can't catch, and the reason this exists at all.

Every finding ships with a **claim → evidence → confidence** structure
instead of a bare "this looks unsafe." That's the whole design philosophy.

> **Honest framing:** this is heuristic + LLM-assisted review, not formal
> verification. Treat `confidence` scores as calibrated hints, not
> guarantees — the same way you'd treat a very fast, very well-read senior
> reviewer's first pass.

---

## Quickstart

```bash
git clone <this-repo>
cd proof-cli
pip install -e .
proof init          # creates .proof.yml and .env in your target repo
```

Add your key to `.env` to enable the AI layer:

```
ANTHROPIC_API_KEY=sk-ant-...
```

Then, in any git repo:

```bash
proof scan                     # scans your current unstaged changes
proof scan --mode staged       # scans what's staged for commit
proof scan --mode all          # staged + unstaged vs HEAD
proof scan --mode branch --base origin/main   # for CI, PR-style
```

Try it against an intentionally vulnerable file (no API key needed):

```bash
cp examples/vulnerable_app.py app.py
git add app.py
proof scan --mode staged --no-ai --no-deps
```

Ask Proof to independently verify a specific claim (needs an API key):

```bash
proof verify --claim "Fixed the SQL injection in the search endpoint"
```

`proof verify` exits non-zero if the claim isn't actually supported by the
diff — wire this into an agent loop and it becomes a real write → verify →
fix → re-verify cycle instead of "trust the agent's summary."

---

## Reproduction tests — proving a finding, not just asserting it

With `--reproduce`, any AI finding that comes with a `suggested_test` gets
that test actually **executed** in a local sandbox, and the result (PASSED /
FAILED / TIMEOUT / ERROR) is attached as evidence:

```bash
proof scan --reproduce
```

- **FAILED** → the test's own assertions failed, meaning the vulnerability
  reproduced against your real code. Confidence goes up.
- **PASSED** → the code behaved safely under the generated test — likely a
  false positive. Confidence goes down.

> **Read this before using `--reproduce` on a machine with real credentials
> on it.** This is a *best-effort* sandbox: a subprocess with a timeout, a
> scrubbed environment, and CPU/memory/process limits (via `resource` on
> Linux/macOS) — not container- or VM-level isolation. It cannot stop a
> generated test from reading files your user account can read. Use
> `--reproduce` in CI or a disposable container, not on a laptop with
> production secrets, until a hardened sandbox backend exists (see Roadmap).

## Fixing findings

```bash
proof fix --index 2          # shows a proposed patch, asks before applying
proof fix --index 2 --apply  # applies without prompting (for scripts/CI)
```

Proof asks Claude for the smallest patch that resolves *that specific
finding* — not a rewrite — and applies it with `git apply` only after you
confirm (or pass `--apply`). If the model doesn't have enough context for a
safe automated fix, it says so instead of guessing.

`--index` refers to the numbered list from your last `proof scan`/`proof
verify` run (cached at `.proof/last-scan.json`); you can also target a
finding by `--id` (shown in JSON output and at the bottom of `proof
explain`).

## Explaining a finding

```bash
proof explain --index 2
```

Prints the full claim → evidence → remediation chain for one finding from
the last run, including its reproduction test result if one was run.

## Running automatically on every commit

```bash
proof install-hook                    # local scanners only, fails on CRITICAL
proof install-hook --ai --fail-on high   # also runs the AI layer, needs a key
proof uninstall-hook
```

Installs a `.git/hooks/pre-commit` script that runs `proof scan --mode
staged` before every commit and blocks the commit if findings at/above the
threshold exist. Proof refuses to overwrite a pre-commit hook it didn't
install itself.

---

## CI usage

`proof scan` exits non-zero when a finding at or above `--fail-on`'s
threshold exists (default: `critical`). See
[`.github/workflows/proof.yml`](.github/workflows/proof.yml) for a ready-to-use
GitHub Actions job that gates PRs and uploads a JSON report artifact.

```bash
proof scan --mode branch --base origin/main --fail-on high --json report.json
```

---

## Configuration (`.proof.yml`)

```yaml
ai:
  enabled: true
  model: claude-sonnet-5
dependency_scan:
  enabled: true
fail_on: critical
ignore_paths:
  - "tests/"
  - "*.md"
```

## Project layout

```
proof/
  cli.py                 CLI commands (init, scan, verify, fix, explain, install-hook)
  git_engine.py           diff retrieval + unified-diff parsing
  security_engine.py      pattern-based SAST rules (SQLi, RCE, XSS, ...)
  secrets_engine.py        hardcoded credential detection
  dependency_engine.py    OSV.dev lookups (requirements.txt, package.json,
                           package-lock.json v1-v3, Pipfile.lock)
  ai_engine.py            Claude-based reasoning + claim verification
  fix_engine.py            AI-generated patches + git-apply integration
  sandbox.py               best-effort local execution of reproduction tests
  hooks.py                 git pre-commit hook install/uninstall
  cache.py                 .proof/last-scan.json for fix/explain lookups
  scorer.py               ship-confidence scoring, CI fail-threshold logic
  report.py               terminal rendering
  models.py                Finding / ScanResult data model
  config.py                .proof.yml + .env loading
```

---

## Why this exists (the bigger thesis)

Code generation got radically cheaper. Verification didn't. Proof is meant
to sit **after any coding agent and before production** — not as another
general-purpose AppSec scanner, but specifically as the layer that checks
an AI agent's *claims* against what its diff actually does.

## Roadmap

Shipped:
- [x] AI-generated reproduction tests that execute in a local sandbox (`--reproduce`)
- [x] AI-generated patches with `git apply` integration (`proof fix`)
- [x] Lockfile-aware dependency parsing (`package-lock.json` v1-v3, `Pipfile.lock`)
- [x] Git pre-commit hook (`proof install-hook`)

Not yet built (intentionally, so each release stays shippable):
- [ ] Hardened sandbox backend for `--reproduce` (container/VM isolation instead
      of the current best-effort subprocess limits)
- [ ] More languages: Go, Java, Rust rule packs
- [ ] Full `unidiff`-grade parsing (renames, binary files, multi-parent merges)
- [ ] `poetry.lock`, `yarn.lock`, `Gemfile.lock` support
- [ ] VS Code extension surfacing findings inline as you type
- [ ] Team dashboard + org-wide policies ("no AI-authored auth change ships
      without independent verification") — once the CLI has proven the loop
      is actually useful to individual developers

## Honest competitive note

Semgrep, Snyk, and GitHub Advanced Security already do static + dependency
scanning well. Proof's bet isn't "better SAST" — it's the AI-claim-
verification loop (`proof verify --claim "..."`) as the primary product,
with the deterministic scanners as a fast, free first pass underneath it.
If that loop doesn't prove out with real users, the deterministic layer
alone isn't a sufficient reason for this to exist as a separate product.

## License

MIT — see [LICENSE](LICENSE).
