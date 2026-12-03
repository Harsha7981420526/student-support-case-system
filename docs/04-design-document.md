# 4. Design Document

**SSDLC stage:** Design

## 4.1 Architecture

The application uses the Flask application-factory pattern with one blueprint per role. Security rules sit in shared modules, so every route applies the same checks.

```mermaid
flowchart TB
    subgraph Presentation["Presentation (Jinja2 templates, CSS, JS – no inline code)"]
        T[templates/]
    end
    subgraph Routes["Blueprints (one per role)"]
        AUTH[auth/]
        STU[student/]
        STF[staff/]
        ADM[admin/]
    end
    subgraph Core["Shared security and business logic"]
        SEC[security.py<br/>hashing, policy, role_required]
        SVC[services.py<br/>get_case_for: object-level access]
        CV[case_views.py<br/>shared staff/admin actions]
        AUD[audit.py<br/>hash-chained log]
        CRY[crypto.py<br/>EncryptedText]
        HARD[hardening.py<br/>headers, error pages]
    end
    subgraph Data["models.py → three SQLite databases"]
        U[(users.db)]
        C[(cases.db)]
        A[(audit.db)]
    end
    T --- Routes
    AUTH & STU & STF & ADM --> SEC
    STU & STF & ADM --> SVC
    STF & ADM --> CV --> SVC
    SVC --> AUD --> A
    SVC --> CRY --> C
    AUTH --> U
```

| Module | Responsibility |
|---|---|
| `app/__init__.py` | Application factory: loads config, starts extensions, registers blueprints |
| `app/config.py` | Development, testing and production settings; secrets from the environment |
| `app/models.py` | Data model and allow-lists (roles, categories, statuses, transitions) |
| `app/crypto.py` | Fernet field encryption as a transparent SQLAlchemy column type |
| `app/audit.py` | Writes and verifies the tamper-evident audit chain |
| `app/security.py` | Password hashing and policy, `role_required` decorator, safe redirects |
| `app/services.py` | Case operations and **the single object-level authorisation function** |
| `app/case_views.py` | Message, note and status actions shared by staff and admin |
| `app/hardening.py` | Security headers and error handlers |
| `app/cli.py` | `create-admin`, `seed-demo`, `verify-audit` commands |

## 4.2 Database design

### Why three separate databases?

The scenario asks for separate databases. Each one has a different sensitivity and different people who need it:

| Database | Contents | Why separate |
|---|---|---|
| `users.db` | Identities, password hashes, roles, lockout state | Credential data. Can be backed up and secured on its own. A leak of case data does not leak password hashes, and the reverse |
| `cases.db` | Cases, messages, internal notes (sensitive fields encrypted) | The bulk of the sensitive data. Even if this file is copied, the encrypted fields cannot be read without the key, and names are not in it: the student is only an ID |
| `audit.db` | Append-only audit trail | Isolated so case operations cannot change it by accident. It could be placed on write-once storage in production |

**Trade-off:** SQLite cannot enforce foreign keys across database files, and one transaction cannot commit atomically across them. The application validates user IDs itself (for example, `assign_case` checks the target is an active staff member). The evaluation report discusses this.

### Entity relationship diagram

```mermaid
erDiagram
    USERS {
        int id PK
        string student_id UK "students only"
        string name
        string email UK
        string course
        string role "student|staff|admin"
        string password_hash "bcrypt"
        bool active
        int failed_logins
        datetime locked_until
        int session_version
        datetime created_at
        datetime last_login
    }
    SUPPORT_CASES {
        int id PK
        string reference UK "SR-YYYY-NNNNN"
        int student_user_id "users.id (validated in app)"
        string category
        string title
        text description "ENCRYPTED"
        string status
        int assigned_staff_id "users.id"
        datetime submitted_at
        datetime updated_at
        bool archived
        datetime archived_at
    }
    CASE_MESSAGES {
        int id PK
        int case_id FK
        int author_user_id
        text body "ENCRYPTED"
        datetime created_at
    }
    INTERNAL_NOTES {
        int id PK
        int case_id FK
        int author_user_id
        text body "ENCRYPTED, staff only"
        datetime created_at
    }
    AUDIT_LOG {
        int id PK
        string timestamp
        int actor_user_id
        string actor_role
        string action
        string target_type
        string target_id
        string details "never sensitive"
        string ip_address
        string prev_hash
        string entry_hash UK
    }
    SUPPORT_CASES ||--o{ CASE_MESSAGES : has
    SUPPORT_CASES ||--o{ INTERNAL_NOTES : has
```

`USERS` is in users.db, `AUDIT_LOG` is in audit.db, and the other tables are in cases.db.

### Scalability

- All database access goes through SQLAlchemy, so moving to PostgreSQL only needs a change to the connection URLs in `config.py`. PostgreSQL would be the choice for many concurrent staff users, because SQLite allows only one writer at a time.
- Columns used for lookups and filters are indexed: `email`, `student_user_id`, `assigned_staff_id`, `reference`, `case_id`, `action`.
- The audit log is paginated (50 rows per page), so the viewer stays fast as the log grows.
- The app holds no per-user state in memory (sessions are signed cookies), so it can run as several processes behind a load balancer. The rate-limiter storage would then move from memory to Redis (one setting).

## 4.3 Key secure design decisions

| Decision | Alternatives considered | Justification |
|---|---|---|
| **Fernet field encryption** for description, messages and notes | Whole-database encryption (SQLCipher); no encryption | Fernet is authenticated (detects tampering) and needs no extra native build. Encrypting only the sensitive fields keeps searchable metadata (status, category) usable. The key is held outside the database (Fernet, n.d.) |
| **bcrypt (cost 12)** for passwords | SHA-256, PBKDF2, Argon2 | bcrypt is salted and deliberately slow, and a well-supported library is available. Argon2 is stronger against GPU attacks; that trade-off is noted in the evaluation (Provos and Mazières, 1999; Biryukov et al., 2021) |
| **404 for cases you cannot access** | 403 | Does not confirm that a case ID exists, which reduces enumeration |
| **One central `get_case_for()` function** | Checks written in each route | A single place to audit and test; a new route cannot forget the ownership rule |
| **Internal notes in their own table** | A `visibility` flag on messages | Notes are structurally separate. A student page never queries that table, so a template mistake cannot leak them |
| **Session version counter** | Server-side session store | Lets the app invalidate every session for a user (logout, role change, deactivation) while keeping simple signed cookies |
| **Hash-chained audit log** | Plain log table | Any change or deletion is detectable, which supports non-repudiation (Schneier and Kelsey, 1999) |
| **Archive before delete** | Immediate delete | Prevents accidental loss while still supporting GDPR erasure |
| **Strict CSP, no inline JS/CSS** | Allowing `'unsafe-inline'` | Removes the most common XSS execution path (OWASP Cheat Sheet Series, n.d.-c) |
| **Self-registration only creates students** | Role field on the form | Removes the privilege-escalation path at the source |

## 4.4 Case lifecycle

```mermaid
stateDiagram-v2
    [*] --> New: student submits
    New --> InProgress: staff starts work
    New --> Closed
    InProgress --> AwaitingStudent: staff needs information
    InProgress --> Closed
    AwaitingStudent --> InProgress: student replies (automatic) / staff
    AwaitingStudent --> Closed
    Closed --> InProgress: re-opened
    Closed --> Archived: admin archives (any status can be archived)
    Archived --> [*]: admin permanently deletes (erasure)
```

`InProgress` and `AwaitingStudent` stand for the statuses *In Progress* and *Awaiting Student*. Transitions are enforced on the server from `ALLOWED_TRANSITIONS` in `models.py`. The interface only offers transitions that are valid.
