# Student Support Case Management System

A secure Flask web application for a university **Student Support Service**. Students submit support requests (academic, financial, wellbeing, disability, accommodation) and follow their progress. Advisers manage the cases assigned to them. Administrators allocate work, manage accounts and oversee an audit trail.

It replaces an email-and-spreadsheet process that had poor security, no auditing and inconsistent case handling.

> COM7033 Secure Software Development – Assessment 1 (Software Artefact).

## Features

| Role | Can do |
|---|---|
| **Student** | Register, submit requests, see own cases and status, edit a request while it is *New*, message their adviser |
| **Staff** | See their assigned caseload, change status (New → In Progress → Awaiting Student → Closed), message the student, write **staff-only internal notes** |
| **Admin** | Overview dashboard, assign cases, archive / restore / permanently delete cases, create staff and admin accounts, change roles, deactivate and unlock users, view and verify the audit log |

## Security at a glance

| Control | How it is implemented |
|---|---|
| Separate databases | `users.db` (accounts), `cases.db` (case data), `audit.db` (audit trail) |
| Encryption at rest | Descriptions, messages and internal notes encrypted with **Fernet** (AES + HMAC); key kept outside the database |
| Password storage | **bcrypt** with per-password salt; policy of 12+ characters including a letter and a number, plus a common-password deny-list |
| Brute-force protection | Account lockout after 5 failures (15 min) and per-IP rate limiting (**Flask-Limiter**) |
| Access control | Role decorators **plus** object-level checks; other users' cases return 404 |
| Internal notes | Separate table, never loaded for students; tested |
| CSRF | **Flask-WTF** tokens on every form; logout is POST-only |
| Sessions | HttpOnly, SameSite, Secure (production) cookies; 30-minute idle timeout; session cleared at login; all sessions invalidated on logout, password change, role change or deactivation |
| Injection and XSS | SQLAlchemy ORM (parameterised queries), allow-list validation, Jinja2 auto-escaping, strict **Content-Security-Policy** |
| Accountability | Every action logged in a **SHA-256 hash-chained** audit log; tampering is detected and shown to admins |
| Safe failure | Custom error pages, no stack traces; production refuses to start with placeholder secrets |
| Supply chain | Pinned dependencies, `pip-audit` in CI, Dependabot updates |

The full analysis is in [`docs/`](docs/).

## Quick start

Requirements: **Python 3.12+**.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                  # Windows: copy .env.example .env
```

Put real values for `SECRET_KEY` and `ENCRYPTION_KEY` in `.env` (the commands to generate them are inside `.env.example`). Development falls back to built-in keys if you skip this, but production will not start without real ones.

```bash
flask --app run seed-demo             # demo users and cases (development only)
python run.py                         # open http://127.0.0.1:5000
```

### Demo accounts (created by `seed-demo`)

All demo accounts use the password **`DemoPass2026!`**. These are local demonstration data only; the command refuses to run in production.

| Role | Email |
|---|---|
| Admin | `admin@demo.ac.uk` |
| Staff | `priya.staff@demo.ac.uk`, `tom.staff@demo.ac.uk` |
| Student | `jane@demo.ac.uk`, `omar@demo.ac.uk` |

To start with an empty system instead, run `flask --app run create-admin`.

## Running the tests

```bash
python -m pytest                                        # 78 tests
python -m pytest --cov=app --cov-report=term-missing    # coverage (94%)
```

The suite has unit, integration and end-to-end tests, including attack attempts for each high-risk STRIDE threat. GitHub Actions runs it on every push.

## Project structure

```
app/
  __init__.py        application factory
  config.py          development / testing / production settings
  models.py          data model across the three databases
  crypto.py          Fernet field encryption (EncryptedText column type)
  audit.py           hash-chained audit log
  security.py        password hashing and policy, role_required
  services.py        case operations + central object-level access check
  case_views.py      actions shared by staff and admin
  hardening.py       security headers and error pages
  cli.py             create-admin, seed-demo, verify-audit
  auth/ student/ staff/ admin/   one blueprint per role
  templates/ static/
tests/               unit, integration, end-to-end and security tests
docs/                SSDLC documentation
```

## Documentation

| SSDLC stage | Document |
|---|---|
| Requirements | [Requirements specification](docs/01-requirements-specification.md) |
| Planning | [Project plan and risk assessment](docs/02-project-plan-and-risk.md) |
| Threat modelling | [STRIDE threat model and trust boundaries](docs/03-threat-model.md) |
| Design | [Design document (architecture, ERD, decisions)](docs/04-design-document.md) |
| Testing | [Test plan and report](docs/05-test-plan-and-report.md) |
| Deployment | [Deployment guide](docs/06-deployment-guide.md) |
| Evaluation | [Evaluation report (residual risk, trade-offs, ethics)](docs/07-evaluation-report.md) |
| References | [References](docs/08-references.md) |

## Version control

- `main` holds released versions only (tagged, e.g. `v1.0`).
- `develop` is the integration branch.
- `feature/*` and `docs/*` branches hold one feature each, merged into `develop` after its tests pass.

## AI use

See [AI_USE_STATEMENT.md](AI_USE_STATEMENT.md).
