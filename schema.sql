-- Innovatiview Helpdesk Schema (Backend Compatible)
BEGIN;

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    employee_code VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    designation VARCHAR(255) DEFAULT '',
    manager VARCHAR(255) DEFAULT '',
    manager_email VARCHAR(255) DEFAULT '',
    department VARCHAR(255) DEFAULT '',
    floor VARCHAR(255) DEFAULT '',
    location VARCHAR(255) DEFAULT '',
    mobile VARCHAR(255) DEFAULT '',
    user_type VARCHAR(50) DEFAULT 'User',
    status VARCHAR(50) DEFAULT 'Active',
    password_salt VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    force_change BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS engineers (
    id SERIAL PRIMARY KEY,
    employee_code VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    phone VARCHAR(255) DEFAULT '',
    role VARCHAR(255) DEFAULT 'IT Support Engineer',
    status VARCHAR(50) DEFAULT 'Active',
    password_salt VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS full_tickets (
    id VARCHAR(255) PRIMARY KEY,
    data_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ticket_activity (
    ticket_id VARCHAR(255) PRIMARY KEY,
    activity_json JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS assets (
    id SERIAL PRIMARY KEY,
    asset_code VARCHAR(255) UNIQUE,
    data_json JSONB NOT NULL,
    assigned_to VARCHAR(255) DEFAULT '',
    serial_number VARCHAR(255),
    asset_type VARCHAR(255) DEFAULT '',
    brand VARCHAR(255) DEFAULT '',
    model VARCHAR(255) DEFAULT '',
    specifications TEXT DEFAULT '',
    asset_status VARCHAR(50) DEFAULT 'Available',
    added_by VARCHAR(255) DEFAULT '',
    added_at TIMESTAMPTZ DEFAULT NOW(),
    last_updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS asset_assignments (
    id SERIAL PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    serial_number VARCHAR(255) DEFAULT '',
    employee_code VARCHAR(255) DEFAULT '',
    action VARCHAR(50) NOT NULL,
    previous_employee_code VARCHAR(255) DEFAULT '',
    actor VARCHAR(255) DEFAULT '',
    assigned_at TIMESTAMPTZ DEFAULT NOW(),
    recovered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    action VARCHAR(255) NOT NULL,
    actor VARCHAR(255) DEFAULT '',
    target VARCHAR(255) DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS email_logs (
    id SERIAL PRIMARY KEY,
    ticket_id VARCHAR(255) DEFAULT '',
    recipient VARCHAR(255) NOT NULL,
    email_type VARCHAR(255) NOT NULL,
    status VARCHAR(50) NOT NULL,
    error_message TEXT DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_status ON users(status);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_asset_assignments_asset ON asset_assignments(asset_id);
CREATE INDEX IF NOT EXISTS idx_assignments_employee ON asset_assignments(employee_code);
CREATE INDEX IF NOT EXISTS idx_assignments_action ON asset_assignments(action);
CREATE UNIQUE INDEX IF NOT EXISTS ux_email_confirmation ON email_logs(ticket_id, email_type) WHERE email_type='ticket_confirmation';

COMMIT;