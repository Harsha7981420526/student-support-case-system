# 3. Threat Model (STRIDE) and Trust Boundaries

**SSDLC stage:** Planning / Design

## 3.1 Data flow diagram and trust boundaries

```mermaid
flowchart LR
    subgraph TB1["Trust boundary 1: Internet / user device (untrusted)"]
        S[Student browser]
        ST[Staff browser]
        A[Admin browser]
    end

    subgraph TB2["Trust boundary 2: Flask application (trusted code)"]
        AUTH[Authentication<br/>login, lockout, sessions]
        AUTHZ[Authorisation<br/>role + ownership checks]
        LOGIC[Case logic<br/>validation, lifecycle]
        CRYPTO[Field encryption<br/>Fernet]
        AUDIT[Audit logger<br/>hash chain]
    end

    subgraph TB3["Trust boundary 3: Data storage (most trusted)"]
        UDB[(users.db<br/>accounts, hashes)]
        CDB[(cases.db<br/>encrypted case data)]
        ADB[(audit.db<br/>append-only log)]
    end

    KEY{{Secrets in environment<br/>SECRET_KEY, ENCRYPTION_KEY}}

    S -- HTTPS form posts + CSRF token --> AUTH
    ST -- HTTPS --> AUTH
    A -- HTTPS --> AUTH
    AUTH --> AUTHZ --> LOGIC
    LOGIC --> CRYPTO --> CDB
    AUTH --> UDB
    LOGIC --> UDB
    LOGIC --> AUDIT --> ADB
    KEY -. loaded at start-up .-> CRYPTO
    KEY -. signs session cookie .-> AUTH
```

### Trust boundaries

| Boundary | What crosses it | Why it is a boundary | Controls at the boundary |
|---|---|---|---|
| **TB1 → TB2**: browser to application | HTTP requests, form data, cookies | Everything from the browser can be forged or modified by an attacker | TLS in deployment; authentication; CSRF tokens; server-side validation of every field; rate limiting; security headers on responses; output escaping |
| **Inside TB2**: between roles | A request from one role touching another role's data | A logged-in user is authenticated but not trusted with everything | Role decorators on every route; object-level checks (student owns case, staff assigned to case); internal notes only loaded for staff/admin |
| **TB2 → TB3**: application to storage | SQL queries, stored values | A database file can be copied, backed up or stolen independently of the app | ORM parameterised queries; sensitive fields encrypted before they reach the DB; separate DB files for users, cases and audit; key stored outside the DB |
| **Secrets** | Session signing key, encryption key | If the key is with the data, encryption is useless | Keys only in environment / `.env` (git-ignored); production start-up refuses default keys |

## 3.2 STRIDE analysis

Threats are classified with Microsoft's STRIDE model (Shostack, 2014; Microsoft, 2022). Risk = Likelihood × Impact (each 1 to 3). Residual risk is evaluated in the evaluation report.

### Spoofing (pretending to be another user)
| ID | Threat | L | I | Risk | Mitigation | Requirement |
|---|---|---|---|---|---|---|
| T-S1 | Password guessing / credential stuffing against the login form | 3 | 3 | 9 | Account lockout after 5 failures for 15 min; per-IP rate limit (10/min); strong password policy; generic "invalid credentials" message | SR3, SR4 |
| T-S2 | Stolen session cookie used to impersonate a user | 2 | 3 | 6 | HttpOnly, SameSite=Lax, Secure (prod) cookies; 30-min idle timeout; CSP reduces XSS cookie theft | SR12, SR15 |
| T-S3 | Session fixation | 1 | 3 | 3 | Session cleared at login before the user is logged in | SR12 |
| T-S4 | Self-registering as staff or admin | 2 | 3 | 6 | Registration form has no role field; role is always `student`; only admins create staff/admins | SR5 |

### Tampering (modifying data)
| ID | Threat | L | I | Risk | Mitigation | Requirement |
|---|---|---|---|---|---|---|
| T-T1 | SQL injection through form fields or URL parameters | 2 | 3 | 6 | SQLAlchemy ORM with bound parameters; integer route converters | SR10 |
| T-T2 | Cross-site request forgery makes a logged-in staff member change a case | 2 | 3 | 6 | CSRF token on every POST; SameSite cookies | SR11 |
| T-T3 | Student edits a request after staff started working on it, or sets an invalid status | 2 | 2 | 4 | Edit only allowed while status is *New*; status and category checked against allow-lists server-side | SR9 |
| T-T4 | Someone with file access edits encrypted data in the DB | 1 | 3 | 3 | Fernet includes an HMAC: modified ciphertext fails to decrypt and is detected | SR7 |

### Repudiation (denying an action)
| ID | Threat | L | I | Risk | Mitigation | Requirement |
|---|---|---|---|---|---|---|
| T-R1 | Staff member denies changing a case status or writing a note | 2 | 2 | 4 | Every action logged with actor ID, action, target, timestamp | SR13, FR-G1 |
| T-R2 | Audit entries edited or deleted to hide misuse | 1 | 3 | 3 | Separate audit DB; no update/delete code paths; SHA-256 hash chain detects any change; admin integrity check | SR13 |

### Information disclosure (data leak)
| ID | Threat | L | I | Risk | Mitigation | Requirement |
|---|---|---|---|---|---|---|
| T-I1 | Student changes the case ID in the URL to read another student's case (IDOR) | 3 | 3 | 9 | Object-level ownership check on every case route; returns 404 so the case's existence is not revealed | SR5 |
| T-I2 | Student sees internal staff notes | 2 | 3 | 6 | Notes stored in a separate table and only queried for staff/admin; automated test asserts they are absent from the student view | SR6 |
| T-I3 | Stolen database file or backup reveals sensitive disclosures | 2 | 3 | 6 | Field-level encryption with key held outside the DB; password hashes only; separate databases | SR2, SR7, SR8 |
| T-I4 | Stored XSS in a description or message steals data from staff | 2 | 3 | 6 | Jinja2 auto-escaping; Content-Security-Policy disallowing inline scripts | SR9, SR15 |
| T-I5 | Stack traces or debug pages reveal internals | 2 | 2 | 4 | Debug off; custom 403/404/429/500 pages | SR14 |
| T-I6 | Username enumeration through login or registration messages | 2 | 1 | 2 | Same message for unknown user and wrong password | SR4 |

### Denial of service
| ID | Threat | L | I | Risk | Mitigation | Requirement |
|---|---|---|---|---|---|---|
| T-D1 | Flooding login or registration endpoints | 2 | 2 | 4 | Flask-Limiter rate limits per IP | SR4 |
| T-D2 | Very large form submissions | 2 | 1 | 2 | Field length limits; `MAX_CONTENT_LENGTH` 1 MB | SR9 |
| T-D3 | Attacker locks out a victim by repeatedly failing their login | 2 | 2 | 4 | Lockout is temporary (15 min) and admin can unlock; trade-off discussed in evaluation | SR4 |
| T-D4 | Accidental deletion of cases | 2 | 2 | 4 | Archive first; permanent delete only for archived cases, admin only, logged | SR16 |

### Elevation of privilege
| ID | Threat | L | I | Risk | Mitigation | Requirement |
|---|---|---|---|---|---|---|
| T-E1 | Student or staff calls an admin URL directly | 3 | 3 | 9 | `@role_required` decorator on every admin route, returns 403 | SR5 |
| T-E2 | Staff accesses a case not assigned to them | 2 | 2 | 4 | Assignment check in the shared case-access helper | SR5 |
| T-E3 | Demoted or deactivated user keeps using an existing session | 2 | 3 | 6 | Session token includes a per-user session version; role change, deactivation and logout increment it, invalidating old sessions | SR12 |
| T-E4 | Admin removes the last admin account and locks everyone out | 1 | 2 | 2 | Admin cannot deactivate or demote their own account | SR5 |

## 3.3 Highest risks and priority

The three risks scored 9 (T-S1 brute force, T-I1 IDOR, T-E1 privilege escalation) were implemented first and have dedicated automated tests (see the test report).
