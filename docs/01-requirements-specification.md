# 1. Requirements Specification

**Project:** Student Support Case Management System (SSCMS)
**SSDLC stage:** Requirements Analysis

## 1.1 Scenario summary

A university Student Support Service handles requests about wellbeing, academic support, financial concerns, disability support and accommodation. It currently relies on email and spreadsheets. This causes three concrete problems that the system must solve:

| Problem today | Consequence | What the system must provide |
|---|---|---|
| Sensitive data sits in mailboxes and shared spreadsheets | Anyone with the file or mailbox can read every case; copies spread uncontrolled | Central, access-controlled storage with encryption of sensitive fields |
| No reliable record of who changed what | Disputes cannot be resolved; misuse cannot be detected | Tamper-evident audit trail of every case operation |
| Cases tracked inconsistently | Requests are lost or forgotten; students wait without updates | A defined case lifecycle (New → In Progress → Awaiting Student → Closed), assignment and dashboards |

## 1.2 Business objectives

| ID | Objective |
|---|---|
| BO1 | Students can request support and follow progress without email. |
| BO2 | Every case has a single responsible staff member and a clear status. |
| BO3 | Sensitive personal and special-category data is only visible to people who need it. |
| BO4 | All case activity is accountable and auditable. |
| BO5 | The service complies with UK GDPR / Data Protection Act 2018 duties of confidentiality, minimisation and integrity (Data Protection Act 2018; Information Commissioner's Office, n.d.). |

## 1.3 Stakeholders

| Stakeholder | Interest | Role in system |
|---|---|---|
| Students | Get help quickly; trust that disclosures stay confidential | `student` |
| Support staff (advisers) | Manage their caseload efficiently; keep private working notes | `staff` |
| Service manager / system administrator | Allocate work, manage accounts, oversee quality and compliance | `admin` |
| University Data Protection Officer | Lawful processing, breach prevention, subject-access/erasure requests | Consumer of audit log and documentation |
| IT / hosting team | Secure deployment and backups | Out of application scope (see deployment guide) |

## 1.4 Data inventory and classification

The scenario's attributes, plus the extra attributes needed for security and accountability, classified by sensitivity. Classification drives the controls in section 1.7.

| Attribute | Stored in | Classification | Justification |
|---|---|---|---|
| Student ID | users DB | Confidential | Personal identifier linking to university records |
| Student name, email, course | users DB | Confidential (personal data) | Identifies a living person (UK GDPR Art. 4) |
| Password hash, failed-login counter, lockout time | users DB | Restricted (security data) | Compromise enables account takeover |
| Role, active flag | users DB | Internal | Controls authorisation |
| Support request ID, category, status, dates | cases DB | Internal | Operational metadata; category alone can hint at health (treated with care) |
| Support request description | cases DB | **Highly sensitive, encrypted** | May contain health, disability or financial detail: special-category data (UK GDPR Art. 9) |
| Messages between student and staff | cases DB | **Highly sensitive, encrypted** | Continuation of the student's disclosure |
| Internal staff notes | cases DB | **Highly sensitive, encrypted, staff-only** | Professional opinions about a student; never shown to students |
| Assigned staff member | cases DB | Internal | Needed for accountability |
| Audit log entries | audit DB | Restricted, append-only | Evidence for accountability; must not be alterable |

**Data minimisation:** the system stores no date of birth, address, phone number or medical documents. These are not needed to manage a case.

## 1.5 Role-based access matrix

| Operation | Student | Staff | Admin |
|---|---|---|---|
| Register own account | ✔ (student role only) | No | No |
| Create support request | ✔ own | No | No |
| View case | own only | assigned to them | all |
| Edit request description | own, only while status is *New* | No | No |
| Post message on case | own case | assigned case | any case |
| View internal staff notes | ✘ never | assigned case | all |
| Add internal staff note | ✘ | assigned case | any case |
| Change case status | ✘ | assigned case | any case |
| Assign / reassign case | ✘ | ✘ | ✔ |
| Archive case (soft delete) | ✘ | ✘ | ✔ |
| Permanently delete case (erasure request) | ✘ | ✘ | ✔ archived cases only |
| Create staff/admin accounts, change roles, deactivate users | ✘ | ✘ | ✔ |
| View audit log / verify integrity | ✘ | ✘ | ✔ |

## 1.6 Functional requirements

### Students
| ID | Requirement | Objective |
|---|---|---|
| FR-S1 | Register with student ID, name, university email, course and password. | BO1 |
| FR-S2 | Log in and log out. | BO1 |
| FR-S3 | Submit a support request choosing a category and describing the issue. | BO1 |
| FR-S4 | See a dashboard of their own cases with status and last-updated date. | BO1, BO2 |
| FR-S5 | Edit the description of their own request while it is still *New*. | BO1 |
| FR-S6 | Read and reply to messages from staff on their own cases (e.g. when *Awaiting Student*). | BO1 |

### Staff
| ID | Requirement | Objective |
|---|---|---|
| FR-ST1 | See a dashboard of cases assigned to them, filterable by status. | BO2 |
| FR-ST2 | Update case status following the defined lifecycle. | BO2 |
| FR-ST3 | Add internal staff-only notes to a case. | BO2, BO3 |
| FR-ST4 | Message the student on a case. | BO1 |

### Administrators
| ID | Requirement | Objective |
|---|---|---|
| FR-A1 | View all cases and filter by status, category and assignee. | BO2 |
| FR-A2 | Assign or reassign a case to an active staff member. | BO2 |
| FR-A3 | Archive a case (hidden from normal views, retained for records). | BO5 |
| FR-A4 | Permanently delete an archived case to fulfil an erasure request. | BO5 |
| FR-A5 | Create staff and admin accounts, change roles, deactivate and reactivate users. | BO3 |
| FR-A6 | View the audit log and verify that it has not been tampered with. | BO4 |

### All users
| ID | Requirement |
|---|---|
| FR-G1 | Every create, update, status change, assignment, archive, delete, login and account change is recorded in the audit log with actor, action, target and timestamp. |
| FR-G2 | Friendly error pages that never reveal technical details. |

## 1.7 Security requirements (derived from business requirements)

Each security requirement is traced to the business need that creates it. The threat model (document 3) traces the same requirements to STRIDE threats.

| ID | Security requirement | Derived from | Control implemented |
|---|---|---|---|
| SR1 | Users must be authenticated before accessing any case data. | BO3, FR-S2 | Flask-Login session authentication |
| SR2 | Passwords must never be stored or logged in plain text. | BO3 | bcrypt salted hashing (cost 12) (Provos and Mazières, 1999; OWASP Cheat Sheet Series, n.d.-g) |
| SR3 | Password policy: minimum 12 characters, letters and digits, not a common password. | BO3 | Server-side validator |
| SR4 | Brute-force login attempts must be limited. | BO3 | Account lockout after 5 failures (15 min) + per-IP rate limiting (Flask-Limiter) (OWASP Cheat Sheet Series, n.d.-a) |
| SR5 | Every request must be authorised by role **and** by ownership/assignment of the record. | BO3, §1.5 | Role decorators + object-level checks; non-permitted cases return 404 to avoid revealing existence (OWASP Cheat Sheet Series, n.d.-b) |
| SR6 | Internal staff notes must never be returned to a student. | BO3, FR-ST3 | Separate table, separate query path, template never receives notes for students; tested |
| SR7 | Highly sensitive fields must be encrypted at rest. | BO3, BO5, §1.4 | Fernet (AES-128-CBC + HMAC-SHA256) field encryption; key held outside the database in an environment variable (Fernet, n.d.; Python Cryptographic Authority, n.d.) |
| SR8 | Account data and case data must be stored separately. | BO3, scenario | Separate SQLite databases for users, cases and audit; a leak of one does not expose the others |
| SR9 | All input must be validated server-side; output must be escaped. | Integrity | WTForms validators, allow-lists for category/status, Jinja2 auto-escaping (OWASP Cheat Sheet Series, n.d.-e) |
| SR10 | Database queries must not be injectable. | Integrity | SQLAlchemy ORM with bound parameters; no string-built SQL |
| SR11 | State-changing requests must be protected against CSRF. | Integrity | Flask-WTF CSRF tokens on every POST form (OWASP Cheat Sheet Series, n.d.-d) |
| SR12 | Sessions must be protected against theft and fixation and expire when idle. | BO3 | HttpOnly + SameSite cookies (Secure in production), 30-minute idle timeout, session cleared on login, session invalidated on logout, deactivation or role change (OWASP Cheat Sheet Series, n.d.-h) |
| SR13 | Audit records must be append-only and tamper-evident. | BO4 | Separate audit DB; each entry stores a SHA-256 hash chained to the previous entry; admin integrity check (Schneier and Kelsey, 1999; National Institute of Standards and Technology, 2015) |
| SR14 | Errors must not disclose implementation details. | Confidentiality | Custom error handlers; debug mode off |
| SR15 | The browser must be instructed to block framing, sniffing and untrusted scripts. | Confidentiality | Security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy) (Pallets, n.d.; OWASP Cheat Sheet Series, n.d.-c) |
| SR16 | Records must not be destroyed accidentally; deletion must be deliberate. | BO5, availability | Two-step archive → permanent delete, admin only, logged |
| SR17 | Secrets (session key, encryption key) must not be in source control. | BO3 | `.env` file ignored by git; app refuses to start in production without them |

## 1.8 Ethical, legal and professional requirements

| ID | Requirement | Basis |
|---|---|---|
| ER1 | Process personal data lawfully, for the support purpose only (purpose limitation). | UK GDPR Art. 5(1)(b) |
| ER2 | Collect only data needed to manage a case (data minimisation). | UK GDPR Art. 5(1)(c) |
| ER3 | Apply appropriate technical measures for special-category data. | UK GDPR Art. 9, Art. 32 |
| ER4 | Support the right to erasure where it applies, while keeping an audit record that erasure happened (without the erased content). | UK GDPR Art. 17, Art. 5(2) accountability |
| ER5 | Staff notes must be written professionally: students may obtain them through a subject-access request. | UK GDPR Art. 15 |
| ER6 | Follow OWASP Top 10 and OWASP ASVS guidance for secure coding (OWASP Foundation, 2025a; 2025b). | Professional practice |
| ER7 | Be transparent: document how data is protected in the README and user guide. | Transparency principle |

## 1.9 Out of scope

- Single sign-on with the university identity provider (discussed as a future improvement in the evaluation).
- Email notifications.
- File attachments (avoided to reduce malware and data-volume risk).
