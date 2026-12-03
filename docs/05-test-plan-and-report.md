# 5. Test Plan and Test Report

**SSDLC stage:** Testing

## 5.1 Strategy

Testing ran alongside development: every feature branch added its tests before it was merged into `develop`, and GitHub Actions runs the whole suite on every push and pull request. Four levels are used:

| Level | Purpose | Files |
|---|---|---|
| **Unit** | Test one security mechanism in isolation | `test_crypto.py`, `test_audit.py`, `test_password_policy.py` |
| **Integration** | Test routes, database and access control together through Flask's test client | `test_auth.py`, `test_student_cases.py`, `test_staff_cases.py`, `test_admin.py`, `test_security.py` |
| **End-to-end** | Drive complete multi-user journeys through real HTML pages, with **CSRF protection on** and tokens scraped from the forms | `test_e2e_workflow.py` |
| **Security (STRIDE-based)** | Each high-scored threat has at least one test that attempts the attack | Spread across the files above; mapped in 5.3 |

Every test gets a fresh, empty set of in-memory databases (see `tests/conftest.py`), so tests are independent and repeatable. Dependency vulnerabilities are checked separately with `pip-audit`.

### How to run

```bash
python -m pytest                          # all tests
python -m pytest --cov=app --cov-report=term-missing   # with coverage
pip-audit -r requirements.txt             # dependency vulnerability scan
```

## 5.2 Results

| Measure | Result |
|---|---|
| Tests | **78 passed, 0 failed** |
| Statement coverage | **94%** of the `app` package |
| Dependency audit (`pip-audit`) | No known vulnerabilities |
| Manual browser check | All pages render with no console errors and no CSP violations |

Coverage by module (from `pytest --cov`):

| Module | Coverage | | Module | Coverage |
|---|---|---|---|---|
| audit.py | 100% | | services.py | 94% |
| config.py | 100% | | auth/routes.py | 94% |
| models.py | 99% | | admin/routes.py | 93% |
| student/routes.py | 97% | | case_views.py | 93% |
| staff/routes.py | 97% | | crypto.py | 84% |
| security.py | 96% | | cli.py | 78% |
| hardening.py | 96% | | **Total** | **94%** |

The lines not covered are mostly defensive error branches, such as an invalid encryption key at start-up and the interactive `create-admin` prompt.

## 5.3 Functional test cases (CRUD and workflow)

| Requirement | Operation | Test(s) | Result |
|---|---|---|---|
| FR-S1 | Register | `test_student_can_register_and_password_is_hashed`, `test_duplicate_registration_rejected` | Pass |
| FR-S2 | Log in / out | `test_login_success_redirects_to_role_dashboard`, `test_logout_invalidates_session` | Pass |
| FR-S3 | **Create** case | `test_student_can_create_case`, `test_invalid_category_rejected` | Pass |
| FR-S4 | **Read** own cases | `test_dashboard_lists_only_own_cases` | Pass |
| FR-S5 | **Update** own case (New only) | `test_student_can_edit_only_while_new` | Pass |
| FR-S6 | Messaging | `test_student_reply_moves_awaiting_case_to_in_progress`, `test_staff_message_visible_to_student` | Pass |
| FR-ST1 | Staff caseload | `test_staff_dashboard_shows_only_assigned_cases` | Pass |
| FR-ST2 | **Update** status | `test_staff_status_follows_lifecycle` | Pass |
| FR-ST3 | Internal notes | `test_staff_can_add_internal_note_which_is_encrypted` | Pass |
| FR-A2 | Assign | `test_admin_assigns_case_to_staff`, `test_cannot_assign_to_non_staff_or_inactive` | Pass |
| FR-A3/A4 | Archive, **Delete** | `test_archive_then_delete_permanently`, `test_archived_case_hidden_from_student_and_staff` | Pass |
| FR-A5 | User management | `test_admin_creates_staff_account`, `test_deactivation_blocks_user`, `test_admin_unlocks_account` | Pass |
| FR-A6 | Audit viewer | `test_audit_page_reports_tampering` | Pass |
| All | Complete lifecycle | `test_full_case_lifecycle` (end-to-end) | Pass |

## 5.4 STRIDE-based security test cases

| Threat | Attack attempted | Test(s) | Expected | Result |
|---|---|---|---|---|
| T-S1 Brute force | 5 wrong passwords, then the correct one | `test_account_locks_after_five_failures`, `test_rate_limiting_on_login` | Locked; HTTP 429 after limit | Pass |
| T-S3 Session fixation | Plant a value in the session, then log in | `test_session_cleared_on_login` | Old session data discarded | Pass |
| T-S4 Self-promotion | Extra `role=admin` field on registration | `test_registration_cannot_create_admin` | Role stays student | Pass |
| T-T1 SQL injection | `' OR '1'='1` in login and filters | `test_sql_injection_in_login_is_harmless`, `test_sql_injection_in_filters_is_ignored` | No bypass, no error | Pass |
| T-T2 CSRF | POST without token | `test_csrf_token_required`, `test_attacker_journey_is_blocked` | HTTP 400 | Pass |
| T-T3 Invalid state | Illegal transition / invalid status value / edit after New | `test_staff_status_follows_lifecycle`, `test_invalid_status_value_rejected`, `test_student_can_edit_only_while_new` | Rejected | Pass |
| T-T4 Ciphertext tampering | Modify encrypted value | `test_tampered_ciphertext_is_rejected` | DecryptionError | Pass |
| T-R1/R2 Repudiation | Edit or delete an audit row | `test_modifying_an_entry_is_detected`, `test_deleting_an_entry_is_detected`, `test_audit_page_reports_tampering` | Chain broken and reported | Pass |
| T-I1 IDOR | Student opens, edits or messages another student's case by ID | `test_student_cannot_view_another_students_case`, `test_attacker_journey_is_blocked` | HTTP 404, no data | Pass |
| T-I2 Notes leak | Student views a case with internal notes | `test_student_never_sees_internal_notes`, `test_full_case_lifecycle` | Note absent | Pass |
| T-I3 DB theft | Read raw DB columns | `test_description_is_stored_encrypted_in_database`, `test_staff_can_add_internal_note_which_is_encrypted` | Only ciphertext | Pass |
| T-I4 Stored XSS | `<script>` / `<img onerror>` in fields | `test_html_in_description_is_escaped`, `test_attacker_journey_is_blocked`, `test_security_headers_present` | Escaped; CSP set | Pass |
| T-I5 Error leakage | Unknown URL | `test_custom_404_does_not_leak_details` | Friendly page, no traceback | Pass |
| T-I6 Enumeration | Unknown user vs wrong password | `test_wrong_password_and_unknown_user_give_same_message` | Identical response | Pass |
| T-D2 Large payload | 2 MB description | `test_oversized_request_rejected` | HTTP 413 | Pass |
| T-D4 Accidental delete | Delete a live case | `test_archive_then_delete_permanently` | HTTP 400 until archived | Pass |
| T-E1 Privilege escalation | Student/staff call admin URLs | `test_students_cannot_reach_admin_routes`, `test_staff_cannot_access_admin_pages` | HTTP 403 | Pass |
| T-E2 Staff over-reach | Staff open an unassigned case | `test_staff_cannot_open_unassigned_case` | HTTP 404 | Pass |
| T-E3 Stale privileges | Reuse a session after logout/demotion | `test_old_session_rejected_after_logout_elsewhere`, `test_role_change_signs_user_out` | Session rejected | Pass |
| T-E4 Admin lock-out | Admin demotes self | `test_admin_cannot_demote_or_deactivate_self` | Refused | Pass |
| SR17 Secrets | Production with placeholder keys | `test_production_refuses_placeholder_secrets` | App refuses to start | Pass |

## 5.5 Limitations of testing

- The end-to-end tests drive the real HTTP stack but not a real browser, so JavaScript behaviour (the confirmation dialogs and bar widths) was checked manually. Browser automation (for example Playwright) would be the next step.
- No independent penetration test or automated scanner (for example OWASP ZAP) has been run against a deployed instance.
- No load or performance testing was done; SQLite's single-writer limit is discussed in the evaluation.
