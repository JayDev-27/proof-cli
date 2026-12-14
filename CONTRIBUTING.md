# Contributing to Proof

Start with a small change on a topic branch. Include the expected behavior, a synthetic test case and any CLI or privacy changes in your pull request. Keep network calls mocked in tests and use fabricated credentials only.

From a virtual environment in the checkout, run

```sh
python -m pip install -e '.[dev,ai]'
python -m pytest -q
ruff check proof tests
ruff format --check proof tests
python -m build
python -m twine check --strict dist/*
```

For locked installs use `uv sync --locked --extra ai --extra dev` and activate .venv. Update uv.lock with uv lock after dependency changes. For a new rule add matching and benign examples, document its scope and avoid printing code excerpts. Use the [security policy](SECURITY.md) for sensitive reports.
