"""Cancelable voiceprint template (random orthogonal projection + sign binarization).

per-user key (from KMS) -> seed -> Gaussian 192x192 -> QR -> orthogonal R
template = sign(R e) as 192 bits; comparison = normalized Hamming distance.

Only the protected bit template is stored here (templates.json). Raw audio and
raw embeddings are never written to disk. The projection key lives in the KMS
(kms.py) and is fetched only inside compare()/enroll().
"""
import hashlib
import json
import os
import threading
from pathlib import Path

import numpy as np

DIM = 192


def projection_matrix(key, dim=DIM):
    seed = int.from_bytes(hashlib.sha256(b"VoxSign/projection/v1" + key).digest(), "big")
    rng = np.random.default_rng(seed)
    g = rng.standard_normal((dim, dim))
    q, r = np.linalg.qr(g)
    q = q * np.sign(np.diag(r))   # unique (Haar-distributed) orthogonal matrix
    return q


def protect(embedding, key):
    e = np.asarray(embedding, dtype=np.float64).reshape(-1)
    if e.shape[0] != DIM:
        raise ValueError(f"expected a {DIM}-dim embedding, got {e.shape[0]}")
    bits = (projection_matrix(key) @ e) > 0
    return np.packbits(bits.astype(np.uint8))   # 24 bytes


def hamming(a_packed, b_packed):
    a = np.unpackbits(np.asarray(a_packed, dtype=np.uint8))[:DIM]
    b = np.unpackbits(np.asarray(b_packed, dtype=np.uint8))[:DIM]
    return float(np.count_nonzero(a != b)) / DIM


class TemplateDB:
    """Protected template store plus the comparison service that uses the KMS."""

    def __init__(self, directory, kms):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "templates.json"
        self.kms = kms
        self._lock = threading.Lock()

    def _load(self):
        if not self.path.exists():
            return {}
        return json.loads(self.path.read_text())

    def _save(self, data):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1))
        os.replace(tmp, self.path)

    def enroll(self, user_id, embedding):
        version = self.kms.new_key(user_id)
        key, _ = self.kms.fetch_key(user_id)
        tpl = protect(embedding, key)
        del key
        with self._lock:
            data = self._load()
            data[user_id] = {"template": tpl.tobytes().hex(), "key_version": version}
            self._save(data)
        return version

    def has(self, user_id):
        with self._lock:
            return user_id in self._load()

    def compare(self, user_id, embedding):
        """Normalized Hamming distance between the embedding and the user's template."""
        with self._lock:
            entry = self._load().get(user_id)
        if entry is None:
            return None
        key, version = self.kms.fetch_key(user_id)
        if key is None or version != entry["key_version"]:
            return None
        probe = protect(embedding, key)
        del key
        return hamming(np.frombuffer(bytes.fromhex(entry["template"]), dtype=np.uint8), probe)

    def reset(self):
        with self._lock:
            if self.path.exists():
                self.path.unlink()
