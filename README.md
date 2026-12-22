<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="SecureOps Compass">
  </picture>
</p>
<!-- /logo -->

# SecureOps Compass

SecureOps Compass scores how an organisation is protected from 26 answers in a YAML file, and says what to fix first. It covers the network, identity, privileged access, Unix servers, software delivery and governance, and ties every gap to an outcome of NIST CSF 2.0. It is made for a first review of a client or a department, and for measuring the same place again six months later.

![The report for the sample organisation: 85 of 100, the score of each area, and the gaps with the worst first](assets/report.png)

## Run it

It needs Python 3.10 or later.

```bash
git clone https://github.com/SiteQ8/secureops-compass.git
cd secureops-compass
pip install -e .
secureops-compass assess examples/sample_inventory.yml --format html --output report.html
```

The sample is a made up company. It scores 85 of 100, with 10 gaps.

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
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

SecureOps Compass is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When two people read one question in two ways, it is not clear enough. It is written again here, and so is the paragraph behind it in the chapter. It adds:

- Every gap beside its outcome in NIST CSF 2.0, a worked example of tying an assessment to a framework (chapter 4, Laws, Regulations, and Standards)
- A way to turn 26 answers into a score that compares one visit with the next, and what that score cannot say (chapter 5, Principles of Security Engineering and Risk)
- The four questions on privileged access and the weight of each, from the vault to the separate account (chapter 6, Identity, Access and National Digital Identity)
- Four questions that show what the operations team can really see on a server: EDR, the sudo log, recorded sessions, and an alert when an emergency account signs in (chapter 19, Security Operations, Threat Intelligence and Incident Response)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة تقيم حماية المؤسسة من 26 سؤالا عن الشبكة والهوية والصلاحيات الحساسة وخوادم يونكس وتطوير البرمجيات والحوكمة، فتعطي كل مجال درجة وترتب الفجوات من الأشد إلى الأخف مع علاج كل منها.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

إذا فهم شخصان سؤالا واحدا على وجهين فصياغته غير واضحة، فيكتب من جديد في الأداة وتراجع معه الفقرة التي يقوم عليها في الفصل.

- طريقة تحول 26 جوابا إلى درجة يقارن بها التقييم بالذي يليه، وما الذي لا تقوله هذه الدرجة (الفصل 3، إدارة المخاطر)
- كل فجوة مع ما يقابلها من مخرجات الإطار NIST CSF 2.0، مثال كامل على الربط بين التقييم والإطار (الفصل 4، الحوكمة والسياسات والأطر والامتثال)
- أسئلة الصلاحيات الحساسة الأربعة ووزن كل منها، من خزنة كلمات المرور إلى الحساب المنفصل للإدارة (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- أربعة أسئلة تبين ما يراه فريق المراقبة فعلا على الخوادم، من برنامج EDR وسجل sudo وتسجيل الجلسات إلى التنبيه عند استخدام حساب الطوارئ (الفصل 14، مراقبة الأمن والعمليات الأمنية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT. See [LICENSE](LICENSE).
