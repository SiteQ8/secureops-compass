# Contributing

A correction to a question, its points or its NIST CSF outcome is as welcome as code. If you disagree with one, open an issue and say why.

## Set up

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .[all]
```

## Add or change a question

Each question is one entry in `secureops_compass/rules.py`: where the answer is in the inventory, the question, the gap, its severity and points, why it matters, what to do, and the outcome of NIST CSF 2.0. Add it to the table in the README and to `examples/sample_inventory.yml` as well. The tests check that the README lists every question.

## Before you open a pull request

```bash
pytest
bandit -r secureops_compass -x tests
pip-audit
```

Keep it to one change, and say what it fixes. Do not attach a real inventory or a real report.

Report a vulnerability in private, as [SECURITY.md](SECURITY.md) describes, and not in an issue.
