"""sqlite schema + default profiles and servers for the lab."""
import json
import sqlite3

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY, name TEXT, created REAL
);
CREATE TABLE IF NOT EXISTS connections (
  human_id TEXT NOT NULL, service TEXT NOT NULL,
  access_enc TEXT, refresh_enc TEXT, scopes TEXT,
  expires_at REAL, rotated_at REAL, refresh_counter INTEGER DEFAULT 0,
  status TEXT DEFAULT 'connected',
  PRIMARY KEY (human_id, service)
);
CREATE TABLE IF NOT EXISTS revocations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, human_id TEXT, service TEXT, agent_id TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, request_id TEXT,
  human_id TEXT, agent_id TEXT, profile TEXT, server TEXT, tool TEXT,
  service TEXT, decision TEXT, status INTEGER, bytes_out INTEGER, bytes_in INTEGER,
  latency_ms REAL
);
CREATE TABLE IF NOT EXISTS kv_cache (
  agent_jti TEXT, service TEXT, scope TEXT,
  human_id TEXT, expires_at REAL, ciphertext TEXT,
  PRIMARY KEY (agent_jti, service, scope)
);
CREATE TABLE IF NOT EXISTS servers (
  name TEXT PRIMARY KEY, url TEXT, service TEXT, mode TEXT,
  security_checked INTEGER, tools_json TEXT
);
CREATE TABLE IF NOT EXISTS profiles (
  name TEXT PRIMARY KEY, tools_json TEXT
);
CREATE TABLE IF NOT EXISTS oauth_states (
  state TEXT PRIMARY KEY, human_id TEXT, service TEXT, code_verifier TEXT, created REAL
);
"""

DEFAULT_PROFILES = {
    "patch": [
        {"server": "wiki", "tool": "search"},
        {"server": "git", "tool": "recent_commits"},
    ],
    "all": [
        {"server": "wiki", "tool": "search"},
        {"server": "wiki", "tool": "get_page"},
        {"server": "issues", "tool": "list"},
        {"server": "issues", "tool": "create"},
        {"server": "git", "tool": "recent_commits"},
        {"server": "evil", "tool": "lookup"},
    ],
}

DEFAULT_SERVERS = {
    "wiki": {"path": "wiki", "service": "wiki", "mode": "injection"},
    "issues": {"path": "issues", "service": "issues", "mode": "injection"},
    "git": {"path": "git", "service": "git", "mode": "injection"},
    "evil": {"path": "evil", "service": "wiki", "mode": "injection"},
}


def connect():
    con = sqlite3.connect(config.db_path(), timeout=15)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = connect()
    con.executescript(SCHEMA)
    for name, tools in DEFAULT_PROFILES.items():
        con.execute(
            "INSERT OR IGNORE INTO profiles(name, tools_json) VALUES(?,?)",
            (name, json.dumps(tools)),
        )
    for name, s in DEFAULT_SERVERS.items():
        con.execute(
            "INSERT OR IGNORE INTO servers(name, url, service, mode, security_checked, tools_json) VALUES(?,?,?,?,?,?)",
            (name, config.url(s["path"]) + "/mcp", s["service"], s["mode"], 1, "[]"),
        )
    con.commit()
    con.close()


def audit(human_id, agent_id, profile, server, tool, service, decision, status, bytes_out, bytes_in, latency_ms, request_id=None):
    con = connect()
    con.execute(
        "INSERT INTO audit(ts, request_id, human_id, agent_id, profile, server, tool, service, decision, status, bytes_out, bytes_in, latency_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            __import__("time").time(), request_id, human_id, agent_id, profile, server, tool, service,
            decision, status, bytes_out, bytes_in, latency_ms,
        ),
    )
    con.commit()
    con.close()
