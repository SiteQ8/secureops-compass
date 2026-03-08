# Contributing

Thanks for your interest in contributing to SecureOps Compass.

## Ways to contribute

- Improve the assessment rules and scoring logic
- Add control families or cloud-specific checks
- Improve the Streamlit GUI and report quality
- Expand test coverage
- Improve examples and documentation

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .[all]
```

## Branch and commit guidance

- Create a feature branch from `main`
- Keep pull requests focused and easy to review
- Write clear commit messages
- Update tests and documentation when behavior changes

## Before submitting a pull request

Run these locally:

```bash
pytest
bandit -r secureops_compass -x tests
pip-audit
```

## Pull request expectations

Please include:

- a short problem statement
- the proposed solution
- screenshots for GUI changes when relevant
- notes on backward compatibility
- updated documentation or examples when needed

## Coding expectations

- Prefer clear, readable Python over clever abstractions
- Keep rules small and easy to extend
- Preserve deterministic scoring behavior where possible
- Avoid introducing unnecessary external dependencies

## Reporting security issues

Please do **not** open public GitHub issues for suspected vulnerabilities. Follow the instructions in [SECURITY.md](SECURITY.md).
