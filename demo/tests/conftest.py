"""Shared fixtures for the VoxSign demo tests.

Run from the repository root:  python -m pytest demo/tests -q
Audio tests use small bona fide wav files from ~/voxsign_data/release_in_the_wild
(skipped if the folder is missing). LA files are not needed.
"""
import csv
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import soundfile as sf  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402

from config import ITW_DIR  # noqa: E402
from demo import protocol as P  # noqa: E402
from demo.scoring import Scorer, StubScorer  # noqa: E402
from demo.server import create_app  # noqa: E402


# The server only answers to Host 127.0.0.1:<port> / localhost:<port> (local-only API).
BASE_URL = "http://127.0.0.1:8000"


def _pick_itw(n_same=3, min_s=2.0, max_s=6.0):
    """Returns n_same short bona fide files of one speaker plus one of another speaker."""
    meta = ITW_DIR / "meta.csv"
    if not meta.exists():
        return None
    by_spk = {}
    for row in csv.DictReader(open(meta)):
        if row["label"] != "bona-fide":
            continue
        p = ITW_DIR / row["file"]
        try:
            info = sf.info(str(p))
        except Exception:  # noqa: BLE001
            continue
        if min_s <= info.duration <= max_s:
            by_spk.setdefault(row["speaker"], []).append(p)
        good = [s for s, fs in by_spk.items() if len(fs) >= n_same]
        if good and len(by_spk) >= 2:
            spk = good[0]
            other = next(fs[0] for s, fs in by_spk.items() if s != spk)
            return by_spk[spk][:n_same], other
    return None


@pytest.fixture(scope="session")
def itw_opus(tmp_path_factory):
    """Opus (Ogg, 24 kbit/s) bytes of short ITW files: {'same': [b1, b2, b3], 'other': b4}."""
    picked = _pick_itw()
    if picked is None:
        pytest.skip("In-the-Wild data not found")
    from audio_utils import opus_encode
    d = tmp_path_factory.mktemp("opus")
    same, other = picked
    out = {"same": [], "other": None, "files": [str(p) for p in same] + [str(other)]}
    for i, p in enumerate(same + [other]):
        o = d / f"{i}.opus"
        opus_encode(p, o, "24k")
        if i < len(same):
            out["same"].append(o.read_bytes())
        else:
            out["other"] = o.read_bytes()
    return out


@pytest.fixture(scope="session")
def real_scorer():
    s = Scorer()
    s.load()
    return s


@pytest.fixture
def no_thresholds(tmp_path):
    return tmp_path / "missing_thresholds.json"


@pytest.fixture
def real_client(tmp_path, real_scorer, no_thresholds):
    app = create_app(data_dir=tmp_path / "demo", scorer=real_scorer, thresholds_path=no_thresholds)
    with TestClient(app, base_url=BASE_URL) as c:
        yield c


@pytest.fixture
def stub_scorer():
    return StubScorer()


@pytest.fixture
def stub_client_factory(tmp_path, stub_scorer):
    clients = []

    def make(thresholds=None):
        tp = tmp_path / "thresholds.json"
        if thresholds is not None:
            import json
            tp.write_text(json.dumps(thresholds))
        app = create_app(data_dir=tmp_path / "demo_stub", scorer=stub_scorer, thresholds_path=tp)
        c = TestClient(app, base_url=BASE_URL)
        c.__enter__()
        clients.append(c)
        return c

    yield make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture(scope="session")
def tone_opus(tmp_path_factory):
    """A synthetic 2 s tone encoded to Opus (for stub-scorer tests, no dataset needed)."""
    import numpy as np
    d = tmp_path_factory.mktemp("tone")
    t = np.arange(32000) / 16000
    x = (0.3 * np.sin(2 * np.pi * 220 * t)).astype("float32")
    wav = d / "tone.wav"
    sf.write(wav, x, 16000)
    out = d / "tone.opus"
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(wav), "-c:a", "libopus", "-b:a", "24k",
                    "-application", "voip", str(out)], check=True)
    return out.read_bytes()


# ---------------------------------------------------------------- client-side helpers
class Device:
    """A simulated sender device (what the browser does), using PyNaCl."""

    def __init__(self, user_id):
        self.user_id = user_id
        self.sk = SigningKey.generate()
        self.seq = {}

    @property
    def pub(self):
        return bytes(self.sk.verify_key)

    def next_seq(self, chat):
        self.seq[chat] = self.seq.get(chat, 0) + 1
        return self.seq[chat]

    def enroll(self, client, opus, bitrate=24000):
        ts = int(time.time() * 1000)
        sig = self.sk.sign(P.enrollment_bytes(self.user_id, self.pub, ts, opus)).signature
        return client.post("/api/enroll", data={
            "user_id": self.user_id, "public_key": P.b64e(self.pub), "timestamp_ms": str(ts),
            "signature": P.b64e(sig), "bitrate": str(bitrate)},
            files={"audio": ("a.opus", opus, "application/octet-stream")})

    def rekey(self, client):
        self.sk = SigningKey.generate()
        self.seq = {}
        ts = int(time.time() * 1000)
        sig = self.sk.sign(P.rekey_bytes(self.user_id, self.pub, ts)).signature
        return client.post("/api/rekey", data={
            "user_id": self.user_id, "public_key": P.b64e(self.pub), "timestamp_ms": str(ts),
            "signature": P.b64e(sig)})

    def send(self, client, recipient, opus, chat=None, ts=None, seq=None, tamper=None, tag="normal"):
        chat = chat or P.default_chat_id(self.user_id, recipient)
        ts = int(time.time() * 1000) if ts is None else ts
        seq = self.next_seq(chat) if seq is None else seq
        sig = self.sk.sign(P.message_bytes(self.user_id, recipient, chat, ts, seq, opus)).signature
        payload = opus
        if tamper == "flip":
            b = bytearray(opus)
            b[len(b) // 2] ^= 0x01
            payload = bytes(b)
        elif tamper == "truncate":
            payload = opus[: int(len(opus) * 0.6)]
        r = client.post("/api/messages", data={
            "sender_id": self.user_id, "recipient_id": recipient, "chat_id": chat, "timestamp_ms": str(ts),
            "seq": str(seq), "signature": P.b64e(sig), "bitrate": "24000", "tag": tag},
            files={"audio": ("m.opus", payload, "application/octet-stream")})
        assert r.status_code == 200, r.text
        return r.json()


def inbox_item(client, user, delivery_id):
    r = client.get(f"/api/inbox/{user}")
    assert r.status_code == 200, r.text
    items = [m for m in r.json()["messages"] if m["delivery_id"] == delivery_id]
    assert len(items) == 1
    return items[0]
