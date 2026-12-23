# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> SecureOps Compass

<!-- film -->
![Ten seconds of SecureOps Compass: the answers that are false, one command, and the report with the gap that costs most on top](about/flow.gif)

Twenty-six questions that end with what to fix first.

**[How it works](https://github.3li.info/secureops-compass/)** | [بالعربية](#بالعربية)
<!-- /film -->

The questions are about the network, identity, privileged access, Unix servers, software delivery and governance. You answer them in a YAML file, and every gap comes back with its reason, what to do about it and the outcome of NIST CSF 2.0 it belongs to. It is made for a first review of a client or a department, and for measuring the same place again six months later.

## Run it

It needs Python 3.10 or later.

```bash
git clone https://github.com/SiteQ8/secureops-compass.git
cd secureops-compass
pip install -e .
secureops-compass assess examples/sample_inventory.yml --format html --output report.html
```

The sample is a made-up company. It scores 85 of 100, with 10 gaps.

| Command | What it does |
|---|---|
| `secureops-compass assess file.yml` | Writes the report as Markdown to the screen |
| `--format html` | One page with its own style, to send or to print |
| `--format json` | The same result for another program |
| `--output report.html` | Writes to a file |
| `secureops-compass questions` | Lists the questions and their names in the inventory |

### In the browser

```bash
pip install -e .[gui]
streamlit run streamlit_app.py
```

Open an inventory or change the sample, press Assess, and save the report as HTML, Markdown or JSON. It runs on your own machine.

## The inventory

Copy [`examples/sample_inventory.yml`](examples/sample_inventory.yml) and answer for your organisation. Most answers are `true` or `false`:

```yaml
organization:
  name: Example Corp
  industry: Financial Services

identity:
  central_idp: true
  providers:
    - Active Directory
    - Google Cloud Identity
  mfa_for_admins: true
  quarterly_access_reviews: false
  break_glass_protected: false

unix:
  patch_sla_days: 45
```

These are all the questions, with the points a gap costs and the outcome of NIST CSF 2.0 it belongs to:

| Name in the inventory | Question | Points | CSF |
|---|---|---|---|
| `network.segmented` | Are users, servers and critical systems on separate segments? | 18 | PR.IR-01 |
| `network.east_west_controls` | Is traffic between internal systems filtered? | 14 | PR.IR-01 |
| `network.admin_plane_isolated` | Are management interfaces on a network of their own? | 10 | PR.IR-01 |
| `network.zero_trust_maturity` | How far has zero trust gone? None, ad hoc, initial and unknown count as a gap. | 8 | PR.IR-01 |
| `identity.mfa_for_admins` | Does every administrator sign in with a second factor? | 20 | PR.AA-03 |
| `identity.central_idp` | Do applications sign people in through one identity provider? | 15 | PR.AA-01 |
| `identity.providers` | Which identity providers are in use? A list. | 6 | ID.AM-02 |
| `identity.quarterly_access_reviews` | Is access reviewed every quarter? | 10 | PR.AA-05 |
| `identity.break_glass_protected` | Are the emergency accounts in a vault, with an alert when one is used? | 12 | PR.AA-01 |
| `pam.jit_access` | Are administrator rights given for a limited time? | 14 | PR.AA-05 |
| `pam.password_vault` | Are privileged passwords kept in a vault? | 18 | PR.AA-01 |
| `pam.session_recording` | Are privileged sessions recorded? | 8 | DE.CM-03 |
| `pam.separate_admin_accounts` | Do administrators have a separate account for administration? | 12 | PR.AA-05 |
| `unix.ssh_root_login_disabled` | Is root login over SSH switched off? | 12 | PR.AA-05 |
| `unix.password_auth_disabled` | Does SSH refuse passwords? | 10 | PR.AA-03 |
| `unix.edr_installed` | Do the Unix servers have EDR, or something that sees the same? | 14 | DE.CM-09 |
| `unix.patch_sla_days` | Within how many days are updates installed? More than 30 counts as a gap. | 8 | PR.PS-02 |
| `unix.sudo_logging` | Is the use of sudo logged? | 7 | PR.PS-04 |
| `devsecops.sast` | Is source code scanned in the pipeline? | 8 | PR.PS-06 |
| `devsecops.secret_scanning` | Are commits scanned for secrets? | 12 | PR.PS-06 |
| `devsecops.iac_scanning` | Are infrastructure files scanned before they are applied? | 9 | PR.PS-01 |
| `devsecops.dependency_scanning` | Are libraries checked for known vulnerabilities? | 9 | ID.RA-01 |
| `devsecops.exceptions_tracked` | Are security exceptions recorded, with an end date? | 7 | ID.RA-07 |
| `governance.risk_register` | Is there a risk register that is kept up to date? | 8 | GV.RM-06 |
| `governance.incident_tabletop_last_12_months` | Was there an incident exercise in the last 12 months? | 5 | ID.IM-02 |
| `governance.nist_csf_adopted` | Is NIST CSF the common framework for controls and reports? | 5 | GV.RM-05 |

## How the score works

Each area starts at 100 and loses the points of its gaps: 18 or 20 for a critical one, 12 to 18 for a high one, 6 to 10 for a medium one and 5 for a low one. The overall score is the average of the six areas. A question without an answer counts as a gap. The points of an area do not add up to 100, so with every gap open the score is 54 and not 0. The points are in [`rules.py`](secureops_compass/rules.py), one entry for each question, and you can change them to suit your organisation.

## Limits

It scans nothing and checks no evidence: the score is as true as the answers. The 26 questions make a first review, not an audit, and the points are a judgement that helps you compare one visit with the next. Do not compare two organisations by them. An inventory describes where an organisation is weak, so keep it, and the reports, out of public repositories.

## Work on the code

```bash
pip install -e .[dev]
pytest
bandit -r secureops_compass -x tests
pip-audit
```

How to propose a change is in [CONTRIBUTING.md](CONTRIBUTING.md), and how to report a vulnerability in private is in [SECURITY.md](SECURITY.md).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The four questions on privileged access are a section of Chapter 6 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). It explains why administrative accounts live in a vault, are released for one task and have their sessions recorded, and it has the three questions that regulators here ask about them.

SecureOps Compass is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
ستة وعشرون سؤالا تعرف في آخرها ما تصلحه أولا.

**[شرحها](https://github.3li.info/secureops-compass/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أسئلة الصلاحيات الحساسة الأربعة باب من فصل الهوية في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، ففيه لماذا تحفظ هذه الحسابات في خزنة وتمنح صلاحياتها عند الحاجة فقط وتسجل جلساتها، ولماذا هي أول ما يبحث عنه المهاجم.

&rlm;SecureOps Compass من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
