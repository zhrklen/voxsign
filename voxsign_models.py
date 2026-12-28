"""Wrappers for the pretrained models: AASIST (deepfake detector) and ECAPA-TDNN (voiceprint).
No training here: the authors' published weights, on CPU."""
import json
import sys

import numpy as np
import torch

from config import AASIST_CONF, AASIST_DIR, AASIST_WEIGHTS, ECAPA_SAVEDIR, ECAPA_SOURCE

torch.set_num_threads(max(1, torch.get_num_threads()))
DEVICE = "cpu"


class AASISTDetector:
    """AASIST (Jung et al. 2022) with the ASVspoof2019 LA weights.
    score() is the bona fide logit: higher means genuine. Spoof risk = -score."""

    NB_SAMP = 64600  # ~4 s @16 kHz, the input length AASIST was trained with

    def __init__(self):
        sys.path.insert(0, str(AASIST_DIR))
        from models.AASIST import Model  # noqa: E402  (from the AASIST repository)
        sys.path.pop(0)
        conf = json.loads(AASIST_CONF.read_text())
        self.model = Model(conf["model_config"]).to(DEVICE)
        state = torch.load(AASIST_WEIGHTS, map_location=DEVICE)
        self.model.load_state_dict(state)
        self.model.eval()

    @classmethod
    def _fix_length(cls, x):
        # Same as the AASIST evaluation code: repeat short audio, crop long audio
        n = cls.NB_SAMP
        if len(x) >= n:
            return x[:n]
        reps = n // len(x) + 1
        return np.tile(x, reps)[:n]

    @torch.no_grad()
    def score(self, wav):
        x = torch.from_numpy(self._fix_length(wav)).float().unsqueeze(0).to(DEVICE)
        _, out = self.model(x)
        return float(out[0, 1])

    @torch.no_grad()
    def score_batch(self, wavs):
        x = torch.from_numpy(np.stack([self._fix_length(w) for w in wavs])).float().to(DEVICE)
        _, out = self.model(x)
        return out[:, 1].cpu().numpy()


class ECAPAEmbedder:
    """SpeechBrain ECAPA-TDNN (trained on VoxCeleb), 192-dimensional embedding."""

    def __init__(self):
        try:
            from speechbrain.inference.speaker import EncoderClassifier
        except ImportError:  # older versions
            from speechbrain.pretrained import EncoderClassifier
        self.model = EncoderClassifier.from_hparams(
            source=ECAPA_SOURCE, savedir=str(ECAPA_SAVEDIR), run_opts={"device": DEVICE})
        self.model.eval()

    @torch.no_grad()
    def embed(self, wav):
        x = torch.from_numpy(wav).float().unsqueeze(0)
        e = self.model.encode_batch(x).squeeze().cpu().numpy()
        return e / (np.linalg.norm(e) + 1e-12)
