# SecureOps Compass

SecureOps Compass is an open source **security posture assessment toolkit** with both a **Python CLI** and a **Streamlit GUI**.

It is designed for security consulting, architecture reviews, and transformation engagements where you need to explain a client's current state, identify gaps, and produce practical remediation guidance aligned to the **NIST Cybersecurity Framework (CSF)**.

![GUI overview](assets/screenshots/gui-overview.png)

## What it covers

- **Enterprise networking and segmentation** — flat network detection, east-west controls, admin-plane isolation, and Zero Trust maturity
- **Identity and federation** — central IdP strategy, MFA for admins, access reviews, break-glass protections, B2B/B2C identity considerations
- **Privileged Access Management** — JIT access, password vaulting, session recording, separate admin identities
- **Unix hardening** — SSH root login policy, password-auth hardening, EDR deployment, patch cadence, sudo logging
- **DevSecOps and GRC** — SAST, secret scanning, dependency scanning, IaC scanning, exception tracking, governance practices
- **NIST CSF mapping** — each finding includes an associated CSF function/category reference

## Why this project is useful

Security transformation work often needs two things at the same time:

1. **A simple technical assessment tool** that can be repeated across clients or environments.
2. **A stakeholder-friendly interface** that explains what is being measured and why it matters.

SecureOps Compass gives you both:

- a CLI for automation and repeatable scoring
- a GUI for demos, workshops, and executive walkthroughs
- Markdown and JSON output for reporting
- a clean repository structure suitable for GitHub portfolio use

## Screenshots

### GUI overview

![SecureOps Compass GUI overview](assets/screenshots/gui-overview.png)

### Assessment results view

![SecureOps Compass results](assets/screenshots/gui-results.png)

### CLI report output

![SecureOps Compass CLI report](assets/screenshots/cli-report.png)

## Quick start

### Install the CLI

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

### Run a CLI assessment

```bash
python -m secureops_compass.cli assess examples/sample_inventory.yml --format markdown --output report.md
```

### Print JSON to stdout

```bash
python -m secureops_compass.cli assess examples/sample_inventory.yml --format json
```

### Run the GUI

```bash
pip install -e .[gui]
streamlit run streamlit_app.py
```

## Example inventory

```yaml
organization:
  name: Example Corp
  industry: Financial Services

network:
  segmented: true
  east_west_controls: true
  admin_plane_isolated: false
  zero_trust_maturity: developing

identity:
  central_idp: true
  providers:
    - Active Directory
    - Google Cloud Identity
    - Salesforce
  mfa_for_admins: true
  quarterly_access_reviews: false
  break_glass_protected: false

pam:
  jit_access: false
  password_vault: true
  session_recording: false
  separate_admin_accounts: true

unix:
  ssh_root_login_disabled: true
  password_auth_disabled: true
  edr_installed: true
  patch_sla_days: 45
  sudo_logging: false

devsecops:
  sast: true
  secret_scanning: true
  iac_scanning: false
  dependency_scanning: true
  exceptions_tracked: false

governance:
  risk_register: true
  incident_tabletop_last_12_months: false
  nist_csf_adopted: true
```

## Sample output

The assessment returns:

- overall posture score
- domain-level scores
- findings grouped by domain
- severity, rationale, and recommendations
- NIST CSF mappings for each finding

## Repository governance files included

This repository includes the standard project-health files expected on mature GitHub repositories:

- `README.md`
- `LICENSE`
- `CHANGELOG.md`
- `CODEOWNERS`
- `CODE_OF_CONDUCT.md`
- `CONTRIBUTING.md`
- `SUPPORT.md`
- `SECURITY.md`
- `.github/dependabot.yml`
- `.github/workflows/ci.yml`
- `.github/workflows/security.yml`
- `.github/ISSUE_TEMPLATE/`
- `.github/PULL_REQUEST_TEMPLATE.md`
- `.gitignore`

## Development

Install all local dependencies:

```bash
pip install -e .[all]
```

Run tests:

```bash
pytest
```

Run local security checks:

```bash
bandit -r secureops_compass -x tests
pip-audit
```

## Branch protection note

`CODEOWNERS` designates ownership, but GitHub only **enforces required reviewer approval** when branch protection rules are enabled for your default branch. For a production repo, enable “Require review from Code Owners” in GitHub branch protection.

## License

This project uses the **MIT License**, which is appropriate for an open-source portfolio project and allows reuse with attribution.

## Author

**Ali AlEnezi**  
Email: Site@hotmail.com  
GitHub: SiteQ8
