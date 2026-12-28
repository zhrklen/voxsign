"""Platform-side storage (SQLite): accounts, key directory, message envelopes,
deliveries and the demo event log.

Envelopes are stored byte-exact (the Opus file and the signature as received)
and are forwarded without re-encoding. A delivery is one routing of an
envelope to a recipient in a chat; replay/forward attacks add deliveries that
point to an existing envelope.
"""
import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    user_id TEXT PRIMARY KEY,
    created_ms INTEGER NOT NULL,
    flagged INTEGER NOT NULL,
    enroll_spoof_risk REAL,
    enroll_bitrate INTEGER,
    enroll_codec TEXT,
    enroll_opus_size INTEGER,
    enroll_seconds REAL
);
CREATE TABLE IF NOT EXISTS keys (
    user_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    public_key BLOB NOT NULL,
    created_ms INTEGER NOT NULL,
    reason TEXT NOT NULL,
    PRIMARY KEY (user_id, version)
);
CREATE TABLE IF NOT EXISTS envelopes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id TEXT NOT NULL,
    recipient_id TEXT NOT NULL,
    chat_id TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    opus BLOB NOT NULL,
    signature BLOB NOT NULL,
    sha256 TEXT NOT NULL,
    received_ms INTEGER NOT NULL,
    platform_sig_ok INTEGER NOT NULL,
    codec TEXT,
    bitrate_hint INTEGER,
    seconds REAL,
    spoof_risk REAL,
    hamming REAL,
    analysis_error TEXT,
    tag TEXT
);
CREATE TABLE IF NOT EXISTS deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    envelope_id INTEGER NOT NULL,
    routed_from TEXT NOT NULL,
    routed_to TEXT NOT NULL,
    routed_chat TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    processed INTEGER NOT NULL DEFAULT 0,
    result_json TEXT
);
CREATE TABLE IF NOT EXISTS log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    data_json TEXT
);
"""


def now_ms():
    return int(time.time() * 1000)


class PlatformStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(self.path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    # ---------- accounts and key directory ----------
    def account(self, user_id):
        with self.lock:
            r = self.db.execute("SELECT * FROM accounts WHERE user_id=?", (user_id,)).fetchone()
            return dict(r) if r else None

    def create_account(self, user_id, public_key, flagged, spoof_risk, bitrate, codec, size, seconds):
        with self.lock:
            t = now_ms()
            self.db.execute(
                "INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?)",
                (user_id, t, int(flagged), spoof_risk, bitrate, codec, size, seconds))
            self.db.execute("INSERT INTO keys VALUES (?,?,?,?,?)",
                            (user_id, 1, bytes(public_key), t, "enroll"))
            self.db.commit()

    def add_key(self, user_id, public_key, reason="rekey"):
        with self.lock:
            cur = self.current_key(user_id)
            version = (cur["version"] if cur else 0) + 1
            self.db.execute("INSERT INTO keys VALUES (?,?,?,?,?)",
                            (user_id, version, bytes(public_key), now_ms(), reason))
            self.db.commit()
            return version

    def current_key(self, user_id):
        with self.lock:
            r = self.db.execute(
                "SELECT * FROM keys WHERE user_id=? ORDER BY version DESC LIMIT 1", (user_id,)).fetchone()
            return dict(r) if r else None

    def accounts(self):
        with self.lock:
            rows = self.db.execute("SELECT * FROM accounts ORDER BY created_ms").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                k = self.current_key(d["user_id"])
                d["key_version"] = k["version"]
                d["public_key"] = bytes(k["public_key"])
                out.append(d)
            return out

    # ---------- envelopes and deliveries ----------
    def add_envelope(self, sender_id, recipient_id, chat_id, timestamp_ms, seq, opus, signature,
                     platform_sig_ok, codec, bitrate_hint, seconds, spoof_risk, hamming,
                     analysis_error, tag):
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO envelopes (sender_id, recipient_id, chat_id, timestamp_ms, seq, opus,"
                " signature, sha256, received_ms, platform_sig_ok, codec, bitrate_hint, seconds,"
                " spoof_risk, hamming, analysis_error, tag) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (sender_id, recipient_id, chat_id, int(timestamp_ms), int(seq), bytes(opus),
                 bytes(signature), hashlib.sha256(bytes(opus)).hexdigest(), now_ms(),
                 int(platform_sig_ok), codec, bitrate_hint, seconds, spoof_risk, hamming,
                 analysis_error, tag))
            self.db.commit()
            return cur.lastrowid

    def envelope(self, envelope_id):
        with self.lock:
            r = self.db.execute("SELECT * FROM envelopes WHERE id=?", (envelope_id,)).fetchone()
            return dict(r) if r else None

    def add_delivery(self, envelope_id, routed_from, routed_to, routed_chat, kind):
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO deliveries (envelope_id, routed_from, routed_to, routed_chat, kind,"
                " created_ms) VALUES (?,?,?,?,?,?)",
                (envelope_id, routed_from, routed_to, routed_chat, kind, now_ms()))
            self.db.commit()
            return cur.lastrowid

    def delivery(self, delivery_id):
        with self.lock:
            r = self.db.execute("SELECT * FROM deliveries WHERE id=?", (delivery_id,)).fetchone()
            return dict(r) if r else None

    def pending_deliveries(self, user_id):
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM deliveries WHERE routed_to=? AND processed=0 ORDER BY id",
                (user_id,)).fetchall()
            return [dict(r) for r in rows]

    def set_result(self, delivery_id, result):
        with self.lock:
            self.db.execute("UPDATE deliveries SET processed=1, result_json=? WHERE id=?",
                            (json.dumps(result), delivery_id))
            self.db.commit()

    def results_for(self, user_id):
        with self.lock:
            rows = self.db.execute(
                "SELECT result_json FROM deliveries WHERE routed_to=? AND processed=1 ORDER BY id",
                (user_id,)).fetchall()
            return [json.loads(r["result_json"]) for r in rows]

    def all_deliveries(self, limit=100):
        with self.lock:
            rows = self.db.execute(
                "SELECT d.id, d.envelope_id, d.routed_from, d.routed_to, d.routed_chat, d.kind,"
                " d.created_ms, e.seq, e.sender_id, e.recipient_id, e.chat_id, e.tag"
                " FROM deliveries d JOIN envelopes e ON e.id=d.envelope_id"
                " ORDER BY d.id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    # ---------- log ----------
    def log(self, kind, text, **data):
        with self.lock:
            self.db.execute("INSERT INTO log (ts_ms, kind, text, data_json) VALUES (?,?,?,?)",
                            (now_ms(), kind, text, json.dumps(data) if data else None))
            self.db.commit()

    def logs(self, after_id=0, limit=200):
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM log WHERE id>? ORDER BY id DESC LIMIT ?", (after_id, limit)).fetchall()
            return [dict(r) for r in rows][::-1]

    def reset(self):
        with self.lock:
            for t in ("accounts", "keys", "envelopes", "deliveries", "log"):
                self.db.execute(f"DELETE FROM {t}")
            self.db.execute("DELETE FROM sqlite_sequence")
            self.db.commit()

    def close(self):
        with self.lock:
            self.db.close()
