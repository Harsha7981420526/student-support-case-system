# 7. Evaluation Report

**SSDLC stage:** Evaluation and Maintenance

## 7.1 How well the business objectives are met

| Objective | Evaluation |
|---|---|
| BO1 Students request help and follow progress without email | Met. Students register, submit, edit and message online, and can see status and last-updated dates. The automatic move from *Awaiting Student* back to *In Progress* when a student replies stops cases stalling. |
| BO2 One owner and a clear status per case | Met. Admins assign each case to one active adviser. Unassigned cases are highlighted on the admin overview. The lifecycle is enforced on the server. |
| BO3 Sensitive data only visible to those who need it | Largely met. Role and object-level checks are enforced centrally and tested. Admins can still see all cases, which is necessary for oversight but is a concentration of privilege (see 7.3). |
| BO4 Accountability | Met. Every security-relevant action is recorded in a hash-chained audit log that admins can verify. |
| BO5 Data protection compliance | Supported. Encryption, minimisation, archive and erasure, and audit trails meet the technical side. Policies (retention periods, DPIA, privacy notice) are organisational tasks outside the software. |

## 7.2 Effectiveness of the security controls

| Control | Threats mitigated | Effectiveness and evidence |
|---|---|---|
| Object-level access in `get_case_for()` | T-I1, T-E2 | **High.** A single point of enforcement, tested for every case route and in the end-to-end attacker journey. |
| Fernet field encryption | T-I3, T-T4 | **High against database or backup theft**, because tests show only ciphertext in the files. **No protection** if the running server is compromised, since the app must hold the key in memory. |
| bcrypt + lockout + rate limiting | T-S1, T-D1 | **High.** Online guessing is limited to about 5 attempts per 15 minutes per account. bcrypt slows offline cracking if users.db leaks. |
| CSRF tokens + SameSite cookies | T-T2 | **High.** Every POST form is protected, verified with CSRF switched on in the end-to-end tests. |
| Jinja2 escaping + strict CSP | T-I4 | **High.** There are two layers: even if escaping were bypassed, the CSP blocks inline script. |
| Session version + idle timeout | T-S2, T-E3 | **Medium-high.** Stale sessions are rejected immediately after logout, demotion or deactivation. A cookie stolen *while it is valid* still works until timeout, apart from Flask-Login's strong-mode fingerprint check. |
| Hash-chained audit log | T-R1, T-R2 | **Medium-high.** Edits and deletions are detected. However, someone with full write access to audit.db could rebuild the whole chain after a change. Anchoring the latest hash externally (see 7.5) would close this. |
| Archive-before-delete | T-D4 | **High** against accidental loss; deletion still relies on the admin's judgement. |

## 7.3 Residual risks

| Residual risk | Why it remains | Level | Possible treatment |
|---|---|---|---|
| Malicious or compromised **admin** account | Admins need wide access to oversee the service | Medium | Multi-factor authentication for admins; two-person approval for permanent deletion; routine audit review by the Data Protection Officer |
| **Server compromise** exposes the key and plaintext | Field encryption protects data at rest, not data in use | Medium | Host hardening; a key-management service (e.g. Azure Key Vault) so the key never sits on disk |
| **Targeted lockout** (an attacker deliberately locks out a student) | Side effect of account lockout | Low-medium | Lockout is temporary and admins can unlock; could move to progressive delays or CAPTCHA |
| **Insider misuse by staff** on cases assigned to them | Staff legitimately read their cases | Low-medium | Audit review; least-privilege assignment |
| **Audit chain rewritten** by someone with write access to audit.db | Hash chain without an external anchor | Low | Periodically publish or sign the latest hash; write-once storage |
| **Cross-database inconsistency** | SQLite cannot commit atomically across files | Low | PostgreSQL schemas with a single transaction; a periodic consistency check |
| **Category leaks sensitivity** (e.g. "Disability" is not encrypted) | Kept in plaintext for filtering and reports | Low | Accepted: access-controlled, and much less detail than the encrypted description |
| **No MFA** | Out of scope for this version | Medium | University SSO with MFA (OIDC/SAML) |

## 7.4 Trade-offs between usability, performance and security

- **Generic login errors vs. helpful messages:** Students are not told whether the email exists or the account is locked. This blocks enumeration but can confuse a locked-out user. The message mentions the possibility of a lock, and admins can unlock.
- **30-minute idle timeout:** This protects shared or library computers, which matter here given the sensitivity of the data, but staff writing long notes may be logged out. 30 minutes balances the two; the timer resets on each request.
- **bcrypt cost 12:** About 0.2 s per login. That is negligible for users but slows offline attacks substantially. A higher cost would make logins slower and load the server more at peak times.
- **Field encryption vs. search:** Descriptions and notes cannot be searched in SQL. Filtering on unencrypted metadata (status, category, adviser) covers the main workflows. Full-text search would need a different design, such as a searchable encrypted index.
- **Edit only while *New*:** This protects the integrity of what staff are working on, at the cost of flexibility. Students add information through messages instead, which also keeps a history.
- **Separate databases:** Stronger isolation in exchange for no cross-database foreign keys and more complex transactions.
- **Strict CSP:** All JavaScript and CSS must be in external files. This slightly slows development but removes a whole class of XSS.

## 7.5 Possible improvements and alternatives

1. **University SSO with MFA** (OpenID Connect via Microsoft Entra ID, using a library such as Authlib), replacing local passwords for staff and admins.
2. **Argon2id** instead of bcrypt (stronger against GPU attacks; `argon2-cffi`) (Biryukov et al., 2021).
3. **Breached-password checking** with the Have I Been Pwned k-anonymity API instead of a small deny-list, as recommended by NIST (National Institute of Standards and Technology, 2025; Troy Hunt, n.d.).
4. **External anchoring of the audit chain**, e.g. a daily signed hash sent to a separate system.
5. **PostgreSQL** with row-level security for multi-user scale.
6. **Notifications** (email or Teams) when status changes, without including sensitive content.
7. **Retention automation:** flag closed cases for archive after the agreed retention period.
8. **Browser-based end-to-end tests** (Playwright) and **dynamic scanning** (OWASP ZAP) in CI.

## 7.6 Ethical reflection

The system stores some of the most sensitive information a student can share: mental health, disability and financial hardship. A breach could cause real harm, from embarrassment to discrimination, and it would discourage students from asking for help at all. This shaped several decisions beyond pure security:

- **Data minimisation:** No date of birth, address or document uploads are collected, because they are not needed to give support.
- **Confidentiality inside the institution:** Staff only see cases assigned to them. Being employed by the university is not on its own a reason to read a student's disclosure.
- **Honesty about internal notes:** The interface reminds staff that notes may be disclosed through a subject access request. This encourages factual, professional writing.
- **Accountability without surveillance:** Following OWASP logging guidance (OWASP Cheat Sheet Series, n.d.-f), the audit log records *who did what*, but never the content of disclosures, so the log does not become a second copy of the sensitive data.
- **Right to erasure balanced with accountability:** Permanent deletion removes the content while the audit log keeps only a record that the deletion happened.
- **Accessibility:** Clear language, keyboard navigation, a skip link and sufficient colour contrast, so the service works for the disabled students it is meant to support (World Wide Web Consortium, 2023).

## 7.7 Conclusion

The application meets its functional goals, and each security requirement is traced from a business need through a STRIDE threat to an implemented, tested control. Its main remaining weaknesses are the concentration of privilege in admin accounts, the lack of MFA, and protection of data in use on the server. These are best addressed by integrating university SSO with MFA and a managed key store in a future version.
