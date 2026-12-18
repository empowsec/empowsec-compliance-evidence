# Contributing

Thank you for helping. Bug reports, fixes, new destinations and documentation improvements are welcome.

## Before you start

- Security problems: report them privately to support@empowsec.com (see [SECURITY.md](SECURITY.md)),
  never in a public issue.
- For a larger change, open an issue first so we can agree on the approach.
- Questions about your EmpowSec account or data go to EmpowSec support, not to this repository.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install "empowsec @ https://github.com/empowsec/empowsec-python/archive/refs/tags/v0.1.0.tar.gz"
pip install -e . --group dev
```

## Checks

```bash
pytest --cov                     # offline; must stay above 90 % coverage
ruff check . && ruff format --check .
mypy                             # strict
```

The tests never contact EmpowSec, Microsoft, Google or AWS: the EmpowSec API (from the examples in
`spec/empowsec-api.yaml`), Microsoft Graph and the Google Drive API are mocked with `respx`, and S3 is a
stub of the two `boto3` methods used. Do not add tests that need network access or real credentials.

## Rules for changes

- Use only operations of the published API description (`spec/empowsec-api.yaml`; refresh it with
  `python scripts/update_spec.py`). List every operation the tool calls in
  `src/empowsec_evidence/operations.py`; `tests/test_parity.py` checks it against the spec.
- Never add mappings or claims of your own about which framework control a piece of evidence satisfies:
  the tool files what the API returns.
- Destinations must never overwrite or delete. Add a destination by implementing the `Destination`
  protocol (`describe`, `upload`, `close`) and its URI scheme in `destinations/__init__.py`, with
  offline tests.
- Keep credentials out of logs, exceptions, the manifest and test output.
- Examples and tests use `example.com` addresses and fictitious names such as "Jane Example".
- Python 3.10+ syntax, type hints everywhere (mypy strict), ASCII source where practical, LF line endings.
- Document user-visible changes in [README.md](README.md) and [CHANGELOG.md](CHANGELOG.md). Every
  command-line option must appear in the README (a test checks this).

## Pull requests

Keep pull requests focused, describe what changed and why, and make sure CI passes. By contributing you
agree that your contribution is licensed under the MIT License of this project.
