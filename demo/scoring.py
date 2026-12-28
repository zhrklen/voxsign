"""Server-side analysis: Opus decode, AASIST spoof risk, ECAPA embedding.

Models are loaded once (Scorer.load) and guarded by a lock, because the
FastAPI threadpool may call them from several threads. The stored Opus bytes
are never modified; decoding to 16 kHz PCM is for analysis only.
"""
import subprocess
import tempfile
import threading
from pathlib import Path

import numpy as np

from . import demo_config as C


class AudioError(ValueError):
    pass


def probe_codec(path):
    cmd = ["ffprobe", "-v", "error", "-select_streams", "a:0", "-show_entries",
           "stream=codec_name", "-of", "default=nw=1:nk=1", str(path)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout.strip() or None


def decode_bytes(data, tmp_dir, sr=C.voxsign_config.SAMPLE_RATE):
    """Decodes any ffmpeg-readable container (WebM/Ogg/MP4 with Opus) to mono float32."""
    Path(tmp_dir).mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=tmp_dir, suffix=".bin") as f:
        f.write(data)
        f.flush()
        codec = probe_codec(f.name)
        cmd = ["ffmpeg", "-v", "error", "-i", f.name, "-ac", "1", "-ar", str(sr), "-f", "f32le", "-"]
        r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0 or not r.stdout:
        raise AudioError("audio could not be decoded")
    x = np.frombuffer(r.stdout, dtype=np.float32).copy()
    if len(x) < C.MIN_AUDIO_SECONDS * sr:
        raise AudioError(f"audio shorter than {C.MIN_AUDIO_SECONDS} s")
    return x, codec


class Scorer:
    """Real models (AASIST + ECAPA-TDNN) from voxsign_models.py."""

    name = "models"

    def __init__(self):
        self._lock = threading.Lock()
        self.aasist = None
        self.ecapa = None

    def load(self):
        if self.aasist is not None:
            return  # already loaded (models are loaded once)
        from voxsign_models import AASISTDetector, ECAPAEmbedder
        self.aasist = AASISTDetector()
        self.ecapa = ECAPAEmbedder()

    def analyze(self, wav):
        """Returns (spoof_risk, embedding). spoof_risk = -(bona fide logit)."""
        with self._lock:
            bona = self.aasist.score(wav)
            emb = self.ecapa.embed(wav)
        return -float(bona), emb


class StubScorer:
    """Deterministic stand-in for tests and --stub-models: no model weights needed.

    Embedding: a fixed pseudo-random vector per 'voice' derived from coarse audio
    statistics, so the same file maps to the same embedding. spoof_risk can be
    forced via the 'spoof_risk' attribute (or a callable)."""

    name = "stub"

    def __init__(self, spoof_risk=-5.0):
        self.spoof_risk = spoof_risk
        self.embedding_override = None

    def load(self):
        pass

    def analyze(self, wav):
        if self.embedding_override is not None:
            emb = np.asarray(self.embedding_override, dtype=np.float64)
        else:
            seed = int(abs(float(np.mean(np.abs(wav)))) * 1e4) % (2 ** 32)
            emb = np.random.default_rng(seed).standard_normal(192)
        emb = emb / (np.linalg.norm(emb) + 1e-12)
        risk = self.spoof_risk(wav) if callable(self.spoof_risk) else self.spoof_risk
        return float(risk), emb
