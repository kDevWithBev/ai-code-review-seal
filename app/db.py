import sqlite3
from contextlib import contextmanager
from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    pr_number INTEGER,
    ref TEXT,
    head_sha TEXT,
    status TEXT NOT NULL, -- pending|reviewed|passed|failed|resubmitted
    passed INTEGER NOT NULL DEFAULT 0,
    score INTEGER NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT '',
    report_md TEXT NOT NULL DEFAULT '',
    report_path TEXT,
    seal_id TEXT,
    parent_review_id TEXT,
    mode TEXT NOT NULL DEFAULT 'free', -- free|llm
    seal_eligible INTEGER NOT NULL DEFAULT 0,
    cost_estimate_json TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    review_id TEXT NOT NULL,
    severity TEXT NOT NULL, -- critical|high|medium|low|info
    category TEXT NOT NULL,
    file TEXT,
    line TEXT,
    message TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    FOREIGN KEY(review_id) REFERENCES reviews(id)
);

CREATE TABLE IF NOT EXISTS seals (
    id TEXT PRIMARY KEY,
    review_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    repo_full_name TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    score INTEGER NOT NULL,
    status TEXT NOT NULL, -- valid|revoked
    payload_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    seal_token TEXT NOT NULL UNIQUE,
    image_path TEXT,
    FOREIGN KEY(review_id) REFERENCES reviews(id)
);

CREATE TABLE IF NOT EXISTS payment_quotes (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    repo_url TEXT NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    pr_number INTEGER,
    ref TEXT,
    head_sha TEXT,
    wallet_address TEXT NOT NULL,
    subtotal_usd REAL NOT NULL,
    fee_usd REAL NOT NULL,
    total_usd REAL NOT NULL,
    eth_usd REAL NOT NULL,
    amount_wei TEXT NOT NULL,
    amount_eth TEXT NOT NULL,
    receiver TEXT NOT NULL,
    chain_id INTEGER NOT NULL,
    estimate_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'quoted', -- quoted|paid|used|expired
    tx_hash TEXT,
    used_review_id TEXT,
    bundle_total INTEGER NOT NULL DEFAULT 3,
    bundle_remaining INTEGER NOT NULL DEFAULT 3
);

CREATE INDEX IF NOT EXISTS idx_reviews_repo ON reviews(repo_owner, repo_name);
CREATE INDEX IF NOT EXISTS idx_findings_review ON findings(review_id);
CREATE INDEX IF NOT EXISTS idx_seals_review ON seals(review_id);
CREATE INDEX IF NOT EXISTS idx_quotes_status ON payment_quotes(status);
"""


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(conn, table: str, col: str, decl: str):
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if col not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def init_db():
    conn = get_conn()
    try:
        conn.executescript(SCHEMA)
        # migrations for existing DBs
        _ensure_column(conn, "reviews", "mode", "TEXT NOT NULL DEFAULT 'free'")
        _ensure_column(conn, "reviews", "seal_eligible", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "reviews", "cost_estimate_json", "TEXT")
        _ensure_column(conn, "reviews", "payment_quote_id", "TEXT")
        _ensure_column(conn, "reviews", "payment_tx_hash", "TEXT")
        _ensure_column(conn, "reviews", "payer_wallet", "TEXT")
        _ensure_column(conn, "payment_quotes", "bundle_total", "INTEGER NOT NULL DEFAULT 3")
        _ensure_column(conn, "payment_quotes", "bundle_remaining", "INTEGER NOT NULL DEFAULT 3")
        conn.commit()
    finally:
        conn.close()


@contextmanager
def db():
    conn = get_conn()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
