CREATE TABLE IF NOT EXISTS approval_tickets (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    cwd TEXT NOT NULL,
    command TEXT NOT NULL,
    reason TEXT NOT NULL,
    risk_tier INTEGER NOT NULL,
    trust_key TEXT,
    status TEXT NOT NULL,
    exit_code INTEGER,
    output_redacted TEXT,
    error_message TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_approval_tickets_status_expires
    ON approval_tickets(status, expires_at);

CREATE INDEX IF NOT EXISTS idx_approval_tickets_created_at
    ON approval_tickets(created_at DESC);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint TEXT UNIQUE NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    user_agent TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id TEXT,
    host_id TEXT NOT NULL,
    command TEXT NOT NULL,
    risk_tier INTEGER NOT NULL,
    decision TEXT NOT NULL,
    exit_code INTEGER,
    duration_ms INTEGER NOT NULL,
    output_preview TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_host_created
    ON audit_logs(host_id, created_at DESC);
