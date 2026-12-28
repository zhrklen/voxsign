"""Simulated key management service (KMS) for the per-user projection keys.

Kept in its own module and its own file (kms/projection_keys.json), separate
from the template database, as in the paper: a stolen template database alone
is useless without these keys. The comparison service fetches a key only at
comparison time and does not keep it.
"""
import json
import os
import secrets
import threading
from pathlib import Path


class KMS:
    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "projection_keys.json"
        self._lock = threading.Lock()

    def _load(self):
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text())

    def _save(self, data):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1))
        os.replace(tmp, self.path)

    def new_key(self, user_id):
        """Creates (or renews) the user's projection key and returns its version."""
        with self._lock:
            data = self._load()
            version = data.get(user_id, {}).get("version", 0) + 1
            data[user_id] = {"version": version, "key": secrets.token_hex(32)}
            self._save(data)
            return version

    def fetch_key(self, user_id):
        """Returns (key_bytes, version) or (None, None)."""
        with self._lock:
            entry = self._load().get(user_id)
        if entry is None:
            return None, None
        return bytes.fromhex(entry["key"]), entry["version"]

    def reset(self):
        with self._lock:
            if self.path.exists():
                self.path.unlink()
