"""Audio loading and Opus round-trip (encode, decode) helpers."""
import subprocess
import tempfile
from pathlib import Path

import numpy as np
import soundfile as sf

from config import SAMPLE_RATE


def load_audio(path, sr=SAMPLE_RATE):
    """Reads a file as mono float32; resamples with ffmpeg if the rate differs."""
    data, file_sr = sf.read(str(path), dtype="float32", always_2d=False)
    if data.ndim > 1:
        data = data.mean(axis=1)
    if file_sr != sr:
        data = _ffmpeg_decode(path, sr)
    return data


def _ffmpeg_decode(path, sr=SAMPLE_RATE):
    cmd = ["ffmpeg", "-v", "error", "-i", str(path), "-ac", "1", "-ar", str(sr),
           "-f", "f32le", "-"]
    raw = subprocess.run(cmd, check=True, capture_output=True).stdout
    return np.frombuffer(raw, dtype=np.float32).copy()


def opus_encode(in_path, out_path, bitrate):
    """Encodes audio to Opus in an Ogg container. bitrate: '24k' or '8k'.
    -application voip is the speech mode of Opus."""
    cmd = ["ffmpeg", "-v", "error", "-y", "-i", str(in_path), "-ac", "1",
           "-c:a", "libopus", "-b:a", bitrate, "-application", "voip", str(out_path)]
    subprocess.run(cmd, check=True)
    return out_path


def opus_roundtrip(in_path, bitrate, keep_path=None, sr=SAMPLE_RATE):
    """Encodes to Opus and decodes back to 16 kHz PCM (the model input).
    If keep_path is given, the .opus file is kept there."""
    if keep_path is not None:
        Path(keep_path).parent.mkdir(parents=True, exist_ok=True)
        opus_encode(in_path, keep_path, bitrate)
        return _ffmpeg_decode(keep_path, sr)
    with tempfile.NamedTemporaryFile(suffix=".opus") as tmp:
        opus_encode(in_path, tmp.name, bitrate)
        return _ffmpeg_decode(tmp.name, sr)


def get_condition_audio(in_path, bitrate, sr=SAMPLE_RATE):
    """Uncompressed reference if bitrate is None, otherwise an Opus round trip."""
    if bitrate is None:
        return load_audio(in_path, sr)
    return opus_roundtrip(in_path, bitrate, sr=sr)
