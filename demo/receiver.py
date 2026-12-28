"""Receiver-side checks and the four-label decision rule.

DeviceStore simulates the storage of each receiver's own device (pinned sender
keys for TOFU, last accepted sequence numbers). It is a separate SQLite file
from the platform store. The browser receiver panel additionally re-verifies
every Ed25519 signature locally with WebCrypto.

Decision rule (paper):
  1. signature, freshness (timestamp window, sequence) or binding (sender,
     recipient, chat) fails             -> Rejected (not shown to the user)
  2. both risks at or below threshold   -> Safe
  3. exactly one risk above threshold   -> Suspicious
  4. both risks above threshold         -> Dangerous
A risk that cannot be computed (audio not decodable) counts as above (fail closed).
"""
import sqlite3
import threading
from pathlib import Path

from . import demo_config as C
from . import protocol as P

SAFE, SUSPICIOUS, DANGEROUS, REJECTED = "Safe", "Suspicious", "Dangerous", "Rejected"

DEVICE_SCHEMA = """
CREATE TABLE IF NOT EXISTS pins (
    receiver TEXT NOT NULL,
    sender TEXT NOT NULL,
    public_key BLOB NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    PRIMARY KEY (receiver, sender)
);
CREATE TABLE IF NOT EXISTS seqs (
    receiver TEXT NOT NULL,
    sender TEXT NOT NULL,
    chat TEXT NOT NULL,
    key_fp TEXT NOT NULL,
    last_seq INTEGER NOT NULL,
    PRIMARY KEY (receiver, sender, chat, key_fp)
);
"""


def decide_label(checks_ok, hamming_above, spoof_above):
    if not checks_ok:
        return REJECTED
    n = int(bool(hamming_above)) + int(bool(spoof_above))
    return (SAFE, SUSPICIOUS, DANGEROUS)[n]


class DeviceStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(self.path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(DEVICE_SCHEMA)
        self.db.commit()

    def pinned(self, receiver, sender):
        with self.lock:
            r = self.db.execute("SELECT public_key FROM pins WHERE receiver=? AND sender=?",
                                (receiver, sender)).fetchone()
            return bytes(r["public_key"]) if r else None

    def pin(self, receiver, sender, public_key, t_ms):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO pins VALUES (?,?,?,?)",
                            (receiver, sender, bytes(public_key), t_ms))
            self.db.commit()

    def last_seq(self, receiver, sender, chat, key_fp):
        with self.lock:
            r = self.db.execute(
                "SELECT last_seq FROM seqs WHERE receiver=? AND sender=? AND chat=? AND key_fp=?",
                (receiver, sender, chat, key_fp)).fetchone()
            return r["last_seq"] if r else None

    def set_seq(self, receiver, sender, chat, key_fp, seq):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO seqs VALUES (?,?,?,?,?)",
                            (receiver, sender, chat, key_fp, int(seq)))
            self.db.commit()

    def contacts(self, receiver):
        with self.lock:
            rows = self.db.execute("SELECT sender, public_key FROM pins WHERE receiver=?",
                                   (receiver,)).fetchall()
            return {r["sender"]: bytes(r["public_key"]) for r in rows}

    def reset(self):
        with self.lock:
            self.db.execute("DELETE FROM pins")
            self.db.execute("DELETE FROM seqs")
            self.db.commit()

    def close(self):
        with self.lock:
            self.db.close()


def _risk(value, thr, error):
    if value is None:
        return {"value": None, "threshold": thr["value"], "above": True,
                "provisional": thr["provisional"], "note": error or "not available (fail closed)"}
    return {"value": value, "threshold": thr["value"], "above": bool(value > thr["value"]),
            "provisional": thr["provisional"], "note": None}


def process_delivery(platform, device, thresholds, delivery, now_ms):
    """Runs the receiver checks for one delivery and returns the result dict.
    Updates device state (pins, sequence numbers) only for accepted messages."""
    env = platform.envelope(delivery["envelope_id"])
    me = delivery["routed_to"]
    routed_from = delivery["routed_from"]
    routed_chat = delivery["routed_chat"]
    checks = {}

    key = platform.current_key(routed_from)
    pub = bytes(key["public_key"]) if key else None
    checks["sender_key"] = {"ok": key is not None,
                            "detail": f"directory key v{key['version']}" if key else "sender has no key"}

    data = P.message_bytes(env["sender_id"], env["recipient_id"], env["chat_id"],
                           env["timestamp_ms"], env["seq"], env["opus"])
    sig_ok = pub is not None and P.verify(pub, data, env["signature"])
    checks["signature"] = {"ok": sig_ok, "detail": "Ed25519 valid" if sig_ok else "Ed25519 INVALID"}

    checks["sender_binding"] = {"ok": env["sender_id"] == routed_from,
                                "detail": f"signed sender={env['sender_id']}, delivered as={routed_from}"}
    checks["recipient_binding"] = {"ok": env["recipient_id"] == me,
                                   "detail": f"signed recipient={env['recipient_id']}, me={me}"}
    checks["chat_binding"] = {"ok": env["chat_id"] == routed_chat,
                              "detail": f"signed chat={env['chat_id']}, delivered in={routed_chat}"}

    age_s = (now_ms - env["timestamp_ms"]) / 1000.0
    ts_ok = -C.FRESHNESS_MAX_FUTURE_S <= age_s <= C.FRESHNESS_MAX_AGE_S
    checks["timestamp"] = {"ok": ts_ok,
                           "detail": f"age {age_s:.1f} s (window -{C.FRESHNESS_MAX_FUTURE_S}..+{C.FRESHNESS_MAX_AGE_S} s)"}

    key_fp = P.fingerprint(pub) if pub else "-"
    last = device.last_seq(me, routed_from, routed_chat, key_fp)
    seq_ok = last is None or env["seq"] > last
    checks["sequence"] = {"ok": seq_ok,
                          "detail": f"seq {env['seq']}, last accepted {last if last is not None else 'none'}"}

    accepted = all(c["ok"] for c in checks.values())

    # TOFU: pin the sender key on the first accepted message, warn on change.
    pinned = device.pinned(me, routed_from)
    if pinned is None:
        pin_status = "first_contact"
    elif pub is not None and pinned == pub:
        pin_status = "match"
    else:
        pin_status = "changed"

    badges = []
    if accepted:
        device.set_seq(me, routed_from, routed_chat, key_fp, env["seq"])
        if pin_status == "first_contact":
            device.pin(me, routed_from, pub, now_ms)
            badges.append("first_contact")
        elif pin_status == "changed":
            badges.append("key_changed")
    acct = platform.account(routed_from)
    flagged = bool(acct and acct["flagged"])
    if accepted and flagged:
        badges.append("flagged_account")

    h = _risk(env["hamming"], thresholds["hamming"], env["analysis_error"])
    s = _risk(env["spoof_risk"], thresholds["aasist_spoof_risk"], env["analysis_error"])
    label = decide_label(accepted, h["above"], s["above"])
    reasons = [k for k, c in checks.items() if not c["ok"]]

    return {
        "delivery_id": delivery["id"],
        "envelope_id": env["id"],
        "kind": delivery["kind"],
        "from": routed_from,
        "to": me,
        "chat": routed_chat,
        "signed": {"sender_id": env["sender_id"], "recipient_id": env["recipient_id"],
                   "chat_id": env["chat_id"], "timestamp_ms": env["timestamp_ms"], "seq": env["seq"]},
        "signature_b64": P.b64e(env["signature"]),
        "sender_public_key_b64": P.b64e(pub) if pub else None,
        "key": {"fingerprint": key_fp, "version": key["version"] if key else None,
                "pin_status": pin_status,
                "pinned_fingerprint": P.fingerprint(pinned) if pinned else None},
        "checks": checks,
        "risks": {"hamming": h, "spoof_risk": s},
        "label": label,
        "shown": label != REJECTED,
        "reasons": reasons,
        "badges": badges,
        "flagged_sender": flagged,
        "opus_size": len(env["opus"]),
        "signature_size": len(env["signature"]),
        "codec": env["codec"],
        "seconds": env["seconds"],
        "bitrate_hint": env["bitrate_hint"],
        "sha256": env["sha256"],
        "tag": env["tag"],
        "processed_ms": now_ms,
    }
