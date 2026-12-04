# ZED International Platform

A bilingual Arabic/English customer and operations platform for ZED International, deployed with FastAPI, Neon PostgreSQL and Railway.

## Current release
- Customer, Team and Management accounts with server-side role checks.
- Customer registration and login API; secure session cookies.
- Services and visa categories, applications, appointment recording, refund workflow.
- Vodafone Cash / cash payment records and Management verification.
- Private document uploads up to 30 MB, with authenticated download.
- Team task management and consent-based task transfer.
- Customer assignment using alphabetical round-robin across active Team members.
- Notifications, announcements, audit events and role-aware global search.
- Arabic/English interface and dark/light theme.

## Railway configuration
Set the following environment variables in Railway:
- `DATABASE_URL`: pooled Neon PostgreSQL connection string.
- `ZED_SECRET_KEY`: random secret with at least 32 characters.
- `ZED_ADMIN_EMAIL`: initial Management login email.
- `ZED_ADMIN_PASSWORD`: unique initial password of at least 16 characters.
- `UPLOAD_DIR=/app/uploads`: attach a persistent Railway Volume at this path before storing real customer documents.
Railway supplies `PORT` automatically.

Health check: `/api/health`.

## Local development
```bash
python -m venv .venv
# Activate the environment, then:
pip install -r requirements.txt
export DATABASE_URL='postgresql://...'
export ZED_SECRET_KEY='replace-with-a-random-secret-at-least-32-characters'
export ZED_ADMIN_EMAIL='admin@example.com'
export ZED_ADMIN_PASSWORD='replace-with-a-unique-password-at-least-16-characters'
uvicorn app.main:app --reload
```

## Important release notes
- Exact service prices are intentionally unset and must be configured by Management.
- Email verification, password-reset email, push notifications, ZED AI inference, payment gateway processing and external flight/hotel/embassy integrations require separate providers and configuration.
- Vodafone Cash and cash are recorded for manual Management verification; this release does not move money.
- Booking records are entered manually; the app does not book with embassies or travel suppliers.
- Do not store real passport scans until the persistent file storage, backup policy and security review have been completed.
- The existing GitHub repository is public. Never commit credentials, customer data, receipts or passport documents.
