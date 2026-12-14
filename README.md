# Proof CLI

Review added lines in a Git diff before you commit. Proof flags patterns such as embedded credentials and risky Python or JavaScript calls, then shows the file, line, severity and suggested fix. The default scan works offline without an account.

## Try it in a disposable repository

Use Git and Python 3.9+ (a maintained Python release is recommended). These shell commands install from source and stage an intentionally unsafe example. You never need to run the example.

```sh
git clone https://github.com/Wareeday/proof-cli.git
cd proof-cli
python -m venv .venv
. .venv/bin/activate
python -m pip install .
demo=$(mktemp -d)
git init -q "$demo"
cp example/vulnerable_app.py "$demo/app.py"
(cd "$demo" && git add app.py && proof scan --mode staged)
```

Expect a critical finding for a synthetic AWS key and exit code 1. The local report omits raw source lines. Switch to your own project and run from its root.

| Command | Scope |
| --- | --- |
| `proof scan` | Unstaged changes to tracked files |
| `proof scan --mode staged` | Staged changes, including new files added with Git |
| `proof scan --mode all` | Combined tracked changes relative to HEAD |
| `proof scan --mode branch --base origin/master` | Merge base through HEAD. Fetch both histories first. The default base is origin/main. |
| `proof scan --json proof-report.json` | Write a new JSON report, refusing to overwrite existing files |

## Commit and CI checks

Run `proof install-hook --fail-on high` from the root of a standard checkout with a .git/hooks directory. The hook runs locally on staged changes and needs the proof executable on PATH. Custom hooks paths and linked worktrees are unsupported. Remove with `proof uninstall-hook`.

In CI, install a trusted version of Proof, check out the change with full history and run `proof scan --mode branch --base origin/master --fail-on high`. Pass the threshold explicitly for untrusted changes. The repository workflow tests the CLI itself.

| Exit | Meaning for scan and verify |
| --- | --- |
| 0 | No finding meets the chosen scan threshold, or the model supported the claim |
| 1 | Threshold met, or the model rejected the claim |
| 2 | Invalid invocation, missing base, report write failure or incomplete requested check |

`proof init` creates an optional .proof.yml in the current directory. Example policy for an offline team follows.

```yaml
fail_on: high
ai:
  enabled: false
dependency_scan:
  enabled: false
```

The threshold defaults to critical. Choose critical, high, medium, low or none. The none setting still reports incomplete checks. Setting enabled to true permits an explicit request. It never initiates one. Legacy ignore_paths entries trigger a warning and have no effect.

## Optional network checks

- `proof scan --deps` sends package names and versions to OSV. In the current directory it prefers Pipfile.lock over requirements.txt and package-lock.json (v2/v3) over package.json. It checks pinned versions, skips ranges, and reads working files even in staged or branch mode. Missing pins, failed queries and more than 15 advisory lookups mark this check incomplete. Missing or unreadable CVSS scores default to medium.
- Install with `python -m pip install '.[ai]'` from the source checkout for Anthropic support. Set ANTHROPIC_API_KEY through your environment. Proof does not load .env. Set PROOF_MODEL to override ai.model or the claude-sonnet-4-6 default.
- `proof scan --ai` and `proof verify --claim "Handles empty input"` send the diff, including context and deletions, and any claim to Anthropic. Charges may apply. The client rejects empty diffs, diffs over 20,000 characters and recognized credential patterns. Review inputs yourself before sending. Model output can be wrong and can echo private data. Verify assesses the claim separately from the scan severity threshold.

## Limits

Rules inspect added text lines. Binary changes, untracked files, unchanged code and Git history are outside that scan. Renames are treated as delete/add. Language coverage varies. A score reflects fixed severity penalties, never a probability of safety. Review findings, run your tests and keep reports private. Proof never executes suggested tests from the CLI.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT license](LICENSE)
