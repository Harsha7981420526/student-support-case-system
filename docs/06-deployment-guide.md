# 6. Deployment Guide

**SSDLC stage:** Deployment

## 6.1 Local / development setup

Requirements: Python 3.12+, Git.

```bash
git clone <repository-url>
cd <repository-folder>
python -m venv .venv
# Windows: .venv\Scripts\activate      macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # Windows: copy .env.example .env
```

Generate real secrets and put them in `.env`:

```bash
python -c "import secrets; print(secrets.token_hex(32))"                                   # SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # ENCRYPTION_KEY
```

Create the databases and an administrator, or load demo data:

```bash
flask --app run create-admin      # prompts for name, email, password
flask --app run seed-demo         # OR: demo users and cases (development only)
python run.py                     # http://127.0.0.1:5000
```

The three database files are created automatically in `instance/`.

## 6.2 Production deployment checklist

| # | Step | Why |
|---|---|---|
| 1 | Set `FLASK_ENV=production`. The app then refuses to start without real `SECRET_KEY` and `ENCRYPTION_KEY` | Prevents running with development secrets (SR17) |
| 2 | Serve **only over HTTPS** behind a reverse proxy (e.g. Nginx) with TLS 1.2+ | Production config sets `Secure` cookies and HSTS; without HTTPS, logins would be sent in clear text |
| 3 | Run with a production WSGI server, e.g. `gunicorn -w 4 "app:create_app('production')"` – never `python run.py` or debug mode | The development server is not hardened; debug mode allows code execution |
| 4 | Store secrets in the host's secret manager or environment, never in the repository | Keeps keys away from the data and from source control |
| 5 | **Back up the `ENCRYPTION_KEY` separately from the database backups** (e.g. in the university key vault) | Without the key, encrypted case data cannot be recovered; with the key stored beside the data, encryption gives no protection |
| 6 | Restrict file permissions on `instance/` to the service account (`chmod 700`) | Stops other local users from copying the databases |
| 7 | Put `audit.db` on separate storage with append-only / restricted write access and send copies to a central log system | Makes audit tampering harder (T-R2) |
| 8 | Use Redis for rate-limit storage (`RATELIMIT_STORAGE_URI=redis://...`) when running several workers | In-memory limits are per process |
| 9 | Set `STUDENT_EMAIL_DOMAIN` to the university domain | Only university members can self-register |
| 10 | Encrypted, tested daily backups of all three databases; restore test each term | Availability and integrity |
| 11 | Keep dependencies patched: act on Dependabot pull requests; CI runs `pip-audit` | Known-vulnerability management |
| 12 | Plan to migrate to PostgreSQL if concurrent use grows (change the connection URLs only) | SQLite allows a single writer |

## 6.3 Key rotation

1. Generate a new Fernet key.
2. Run a one-off migration script that, for every encrypted column, decrypts with the old key and re-encrypts with the new one. Fernet's `MultiFernet` supports this with its `rotate()` method.
3. Replace `ENCRYPTION_KEY` and restart.
4. Changing `SECRET_KEY` logs out every user, which is a useful response after a suspected session compromise.

## 6.4 Optional containerisation

A container is not required. If one is used: base it on `python:3.12-slim`, run as a non-root user, mount `instance/` as a volume, pass secrets as environment variables or Docker secrets (never in the image), and run gunicorn as the entry point.
