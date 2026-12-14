# Database Design – Innovatiview

Full explanation of every table, its columns, why it exists, and the indexes
that protect performance.

## A. Authentication & Users

### `roles`
System + custom roles. `is_system_role` protects built-ins from accidental
deletion. Referenced by `user_roles` and `role_permissions`.

### `permissions`
One row per atomic action (`ticket:create`, `asset:assign`, …). Keys are
namespaced `resource:action` for easy RBAC checks in FastAPI.

### `role_permissions`
Junction. Composite PK; cascade-deletes when either side is removed.

### `users`
Central identity table. Key columns:
- `employee_id` UNIQUE — business identifier.
- `official_email` UNIQUE + regex CHECK — prevents malformed emails.
- `password_hash` — **never plaintext**; CHECK enforces ≥20 chars (bcrypt/argon2 output).
- `reporting_manager_id` self-FK for hierarchy.
- `failed_login_count`, `is_locked` — brute-force lockout.
Indexes: department, manager, account_status.

### `user_roles`
Many-to-many users↔roles; `assigned_by` supports audit.

### `password_reset_tokens`
Stores **hash** of token only. Partial index on unused, unexpired tokens.
Constraint ensures `expires_at > created_at`.

### `login_sessions`
One row per refresh session. `session_token` is a hash. Partial index on
active sessions (`revoked_at IS NULL`).

## B. Ticket Management

### `ticket_categories`, `ticket_priorities`, `ticket_statuses`
Controlled vocabularies. `is_active` lets you retire values without breaking
historical FKs. `is_terminal` flags statuses like Resolved/Closed for
lifecycle enforcement.

### `tickets`
- `ticket_number` UNIQUE (business ID).
- `requester_id` RESTRICT (can't delete a user with tickets).
- `assigned_engineer_id` SET NULL (removing engineer keeps ticket).
- `resolution_at` / `closed_at` with CHECK ordering.
Indexes: requester, engineer, status, priority, category, created_at DESC,
plus a partial index on open tickets.

### `ticket_assignments`
Full audit of who was assigned when, by whom; `unassigned_at` for history.

### `ticket_comments`
`is_internal` hides notes from requesters (enforce in app layer).

### `ticket_attachments`
Stores metadata + `storage_uri` (S3/GCS/local path) — binaries never in DB.
`checksum_sha256` for dedupe/integrity.

### `ticket_activity`
Append-only JSONB diff (`old_value`, `new_value`) for status changes,
assignments, SLA events.

### `ticket_escalations`
Records who escalated to whom and why (SLA breach or manual).

## C. SLA Management

### `sla_policies`
Named rule sets. Assigned to tickets indirectly via matching rule.

### `sla_rules`
Per (policy, priority, category) pair. CHECK ensures resolution ≥ response.
A unique functional index (`COALESCE` on nullable scope columns) guarantees
exactly one rule per scope.

### `sla_tracking`
One row per ticket (unique index). Stores computed due timestamps plus
`first_response_at` / `resolved_at` to evaluate breaches. `paused_seconds`
supports pause/resume around "Pending User".

### `sla_breaches`
Immutable record of each breach with `minutes_overdue`.

## D. Asset Management

### `assets`
Physical inventory. `asset_code` and `serial_number` UNIQUE.
Optional hardware detail columns. `created_by` for provenance. CHECK on
warranty date ordering.

### `asset_categories`, `asset_statuses`
Lookup tables. `is_assignable` marks which statuses allow assignment.

### `asset_assignments`
Full lifecycle per assignment. **Partial unique index** enforces a single
`active` row per asset. Condition in/out captured for damage tracking.

### `asset_assignment_history`
Append-only state transitions (`assigned` → `returned` → `transferred`), with
JSONB snapshots for point-in-time reconstruction.

### `asset_audit_logs`
Field-level audit (old/new values) for compliance.

## E. Audit & System Logs

- `audit_logs` — user/admin actions against any entity. Indexed by entity and
  actor; JSONB before/after snapshots.
- `system_logs` — application/engine logs with severity levels.
- `email_logs` — outbound email audit, provider message IDs, error capture.
- `notifications` — in-app / email / SMS queue per user; partial index on
  unread rows keeps the inbox fast.

## F. Finance (skeleton)

- `expense_categories` — reference.
- `finance_records` — high-level financial entries.
- `transactions` — granular child rows referencing a finance record.
- `transaction_attachments` — metadata for receipt/bill images.

No business logic, workflow, or accounting rules are implemented; schema is
ready for future modules.

## Cross-cutting decisions

| Concern | Decision |
|---|---|
| PKs | UUID v4 (`gen_random_uuid()`) |
| Timestamps | `TIMESTAMPTZ`, default `NOW()` (UTC) |
| Deletion | Prefer `SET NULL`/`RESTRICT` over `CASCADE` for user links |
| Enums | PostgreSQL native `ENUM` for stable small vocabularies |
| Security | Password/token hashes only, length CHECK, email regex |
| RBAC | `roles` + `permissions` + junction tables |
| Auditing | Central `audit_logs` + per-module activity/history tables |
| Migration | `schema_migrations` ledger, `migrations/versions/` |
| Performance | FKs indexed; partial indexes for "open"/"active"/"unread" |
| Future | Alembic-ready, finance skeleton already in place |