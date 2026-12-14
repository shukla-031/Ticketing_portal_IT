# Innovatiview Helpdesk & Asset Management — PostgreSQL Database

Production-ready PostgreSQL schema for the Innovatiview IT Helpdesk and Asset
Management platform. Designed to be independent of the frontend/backend and to
plug into a **FastAPI** backend later (via SQLAlchemy / asyncpg + Alembic).

## Requirements
- PostgreSQL **14+** (tested on 15/16)
- `psql` client
- (optional) Python 3.11+ for Alembic later

## Directory layout
```
.
├── schema.sql            # full DDL
├── seed.sql              # reference data only (roles, statuses, categories)
├── migrations/           # versioned migrations (Alembic-compatible)
├── .env.example          # connection placeholder variables
├── README.md
├── ER_DIAGRAM.md
└── DATABASE_DESIGN.md
```

## Setup

```bash
# 1. Create database
createdb innovatiview_helpdesk

# 2. Apply schema
psql -v ON_ERROR_STOP=1 -d innovatiview_helpdesk -f schema.sql

# 3. Load reference data
psql -v ON_ERROR_STOP=1 -d innovatiview_helpdesk -f seed.sql

# 4. Verify
psql -d innovatiview_helpdesk -c "\dt"
```

### Least-privilege DB roles
```sql
-- run as superuser once
CREATE ROLE innovatiview_app    LOGIN PASSWORD '***' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE innovatiview_migrator LOGIN PASSWORD '***' NOSUPERUSER NOCREATEDB NOCREATEROLE;

GRANT CONNECT ON DATABASE innovatiview_helpdesk TO innovatiview_app, innovatiview_migrator;
GRANT USAGE   ON SCHEMA public TO innovatiview_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES    IN SCHEMA public TO innovatiview_app;
GRANT USAGE,  SELECT             ON ALL SEQUENCES IN SCHEMA public TO innovatiview_app;
GRANT CREATE                     ON SCHEMA public TO innovatiview_migrator;

ALTER DEFAULT PRIVILEGES FOR ROLE innovatiview_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO innovatiview_app;
```

## Environment variables (see `.env.example`)
```
DATABASE_URL=postgresql+asyncpg://innovatiview_app:CHANGE_ME@localhost:5432/innovatiview_helpdesk
MIGRATOR_DATABASE_URL=postgresql://innovatiview_migrator:CHANGE_ME@localhost:5432/innovatiview_helpdesk
```
Never commit real credentials. Use your platform's secret store in production.

## Migrations
`schema.sql` is the canonical **baseline**. Future changes should be added as
versioned files under `migrations/versions/` and mirrored into Alembic.
Rollbacks must be written for every migration (see `migrations/README.md`).

## Security checklist
- Passwords hashed **only** at the application layer (argon2id recommended).
- Password-reset and session tokens stored **hashed**.
- UUIDs for PKs → no guessable IDs.
- Constraints + enums prevent invalid states.
- Least-privilege roles (`innovatiview_app` vs `innovatiview_migrator`).
- TLS required in production (`sslmode=require`).
