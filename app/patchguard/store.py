"""Saved scans, model answers and human decisions, in one SQLite file."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

TABLES = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, name TEXT,
  sample TEXT, code TEXT, findings TEXT);
CREATE TABLE IF NOT EXISTS answers(scan INTEGER REFERENCES scans ON DELETE CASCADE, finding INTEGER,
  condition TEXT, result TEXT, PRIMARY KEY(scan, finding, condition));
CREATE TABLE IF NOT EXISTS decisions(scan INTEGER REFERENCES scans ON DELETE CASCADE, finding INTEGER,
  decision TEXT, note TEXT, created TEXT, PRIMARY KEY(scan, finding));
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def db():
    config.VAR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.VAR / "patchguard.db")
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(TABLES)
        yield conn
        conn.commit()
    finally:
        conn.close()


def add_scan(name, sample, code, findings):
    with db() as conn:
        return conn.execute("INSERT INTO scans(created,name,sample,code,findings) VALUES(?,?,?,?,?)",
                            (now(), name, sample, code, json.dumps(findings))).lastrowid


def list_scans():
    with db() as conn:
        rows = conn.execute("SELECT s.id, s.created, s.name, json_array_length(s.findings) AS warnings, "
                            "(SELECT count(*) FROM decisions d WHERE d.scan=s.id) AS decided "
                            "FROM scans s ORDER BY s.id DESC LIMIT 100").fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id):
    with db() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return None
        scan = {**dict(row), "findings": json.loads(row["findings"])}
        for finding in scan["findings"]:
            finding["answers"], finding["decision"] = {}, None
        for a in conn.execute("SELECT * FROM answers WHERE scan=?", (scan_id,)):
            scan["findings"][a["finding"]]["answers"][a["condition"]] = json.loads(a["result"])
        for d in conn.execute("SELECT * FROM decisions WHERE scan=?", (scan_id,)):
            scan["findings"][d["finding"]]["decision"] = {k: d[k] for k in ("decision", "note", "created")}
    return scan


def save_answer(scan_id, finding, result):
    with db() as conn:
        conn.execute("INSERT OR REPLACE INTO answers VALUES(?,?,?,?)",
                     (scan_id, finding, result["condition"], json.dumps(result)))


def save_decision(scan_id, finding, decision, note):
    with db() as conn:
        if decision is None:
            conn.execute("DELETE FROM decisions WHERE scan=? AND finding=?", (scan_id, finding))
        else:
            conn.execute("INSERT OR REPLACE INTO decisions VALUES(?,?,?,?,?)",
                         (scan_id, finding, decision, note, now()))


def delete_scan(scan_id):
    with db() as conn:
        conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
