# 2. Project Plan and Risk Assessment

**SSDLC stage:** Planning

## 2.1 Approach

The project follows a Secure Software Development Lifecycle: security activities happen in every phase, not only at the end (Microsoft, n.d.; National Institute of Standards and Technology, 2022). Development is iterative. Each feature is built on its own git branch with its tests, then merged into `develop`. `main` holds released versions only.

| Phase | Security activity | Output |
|---|---|---|
| Requirements | Data classification, security requirements derived from business needs | [01-requirements-specification.md](01-requirements-specification.md) |
| Planning | Preliminary risk assessment (below), STRIDE threat model | This document, [03-threat-model.md](03-threat-model.md) |
| Design | Trust boundaries, separate databases, encryption design | [04-design-document.md](04-design-document.md) |
| Implementation | Secure coding (OWASP Foundation, 2025a), each feature reviewed on its own branch before merging, tests written with each feature | Source code, git history |
| Testing | Unit, integration, end-to-end and STRIDE-based security tests; dependency audit | [05-test-plan-and-report.md](05-test-plan-and-report.md) |
| Deployment | Hardened configuration, secrets management | [06-deployment-guide.md](06-deployment-guide.md) |
| Evaluation | Residual risk and trade-off analysis | [07-evaluation-report.md](07-evaluation-report.md) |

## 2.2 Milestones and branches

| Milestone | Branch | Content |
|---|---|---|
| M1 Project setup and analysis | `main` | Skeleton, requirements, threat model |
| M2 Secure data layer | `feature/core-data-layer` | Three databases, field encryption, audit chain |
| M3 Authentication | `feature/authentication` | Hashing, lockout, sessions |
| M4 Student features | `feature/student-cases` | Create, view, edit, message |
| M5 Staff features | `feature/staff-caseload` | Caseload, notes, status lifecycle |
| M6 Admin features | `feature/admin-console` | Allocation, archive/delete, users, audit viewer |
| M7 Hardening | `feature/security-hardening` | Headers, error handling, CLI |
| M8 Interface | `feature/ui-design` | Polished, accessible UI |
| M9 Testing and CI | `feature/e2e-tests-and-ci` | End-to-end tests, GitHub Actions, Dependabot |
| M10 Documentation and release | `docs/project-documentation` → `main` (tag `v1.0`) | Full documentation |

## 2.3 Resources

| Resource | Choice | Reason |
|---|---|---|
| Language / framework | Python 3.12, Flask 3 | Required by the brief; mature security extensions |
| Database | SQLite (three files) via SQLAlchemy | No server to secure for a single-site deployment; ORM prevents SQL injection; files can be separated physically |
| Security libraries | bcrypt, cryptography (Fernet), Flask-Login, Flask-WTF, Flask-Limiter | Well-maintained, widely audited third-party solutions instead of hand-written crypto |
| Testing | pytest, pytest-cov | Standard Python testing with coverage |
| Version control / CI | Git, GitHub, GitHub Actions, Dependabot | Branching, review history, automated testing and dependency alerts |

## 2.4 Preliminary risk assessment

Project risks (to delivery) and product risks (to the system's users) were assessed at the start. Product risks are analysed in detail with STRIDE in the threat model.

| ID | Risk | Type | Likelihood | Impact | Response |
|---|---|---|---|---|---|
| PR1 | Sensitive disclosures (disability, wellbeing) leaked | Product | Medium | High | Encryption, strict access control, separate DBs (SR5 to SR8) |
| PR2 | Student accesses another student's case | Product | High | High | Central object-level checks, tested (T-I1) |
| PR3 | Accounts compromised by password guessing | Product | High | High | bcrypt, lockout, rate limits (SR2 to SR4) |
| PR4 | Misuse by staff cannot be proven | Product | Medium | Medium | Hash-chained audit log (SR13) |
| PR5 | Encryption key lost → data unrecoverable | Product | Low | High | Key backup procedure in deployment guide |
| PR6 | Vulnerable third-party dependency | Product | Medium | Medium | Pinned versions, pip-audit in CI, Dependabot |
| DR1 | Scope too large for the time available | Delivery | Medium | High | Prioritised highest-scored threats first; out-of-scope list in requirements |
| DR2 | Regression when adding features | Delivery | Medium | Medium | Tests written with each feature; CI on every push |
| DR3 | Loss of work | Delivery | Low | High | Frequent commits pushed to GitHub |
