"""Demo settings. Paths, provisional thresholds, freshness window, limits.

Everything the demo stores lives under DEMO_DIR (default ~/voxsign_data/demo). Override with VOXSIGN_DEMO_DIR.
Exception: the permanent test records (EXPORT_DIR) go to results/demo_tests.
"""
import os
import sys
from pathlib import Path

DEMO_ROOT = Path(__file__).resolve().parent          # demo/
REPO_ROOT = DEMO_ROOT.parent                        # 
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import config as voxsign_config  # noqa: E402  (config.py, read-only)

DEMO_DIR = Path(os.environ.get("VOXSIGN_DEMO_DIR", voxsign_config.DATA_DIR / "demo"))
# Permanent test records (demo_tests.csv and audio/*.wav, see export.py). Only the real app
# uses it; "Reset demo" never deletes it. Override with VOXSIGN_DEMO_EXPORT_DIR.
EXPORT_DIR = Path(os.environ.get("VOXSIGN_DEMO_EXPORT_DIR")
                  or voxsign_config.RESULTS_DIR / "demo_tests").expanduser()
STATIC_DIR = DEMO_ROOT / "static"
THRESHOLDS_FILE = voxsign_config.RESULTS_DIR / "thresholds.json"

HOST = "127.0.0.1"
PORT = 8000

# Opus bit rates of the paper: normal mode and low bit rate mode.
BITRATES = {24000: "24k", 8000: "8k"}
DEFAULT_BITRATE = 24000

# Provisional thresholds, used ONLY when results/thresholds.json is missing
# or lacks a key. They are rough guesses, not EER points, and the UI marks them
# as "provisional".
#   hamming:            normalized Hamming distance to the sender's protected
#                       template; above -> voiceprint risk.
#   aasist_spoof_risk:  spoof risk = -(AASIST bona fide logit); above -> detector risk.
PROVISIONAL_THRESHOLDS = {
    "hamming": 0.40,
    "aasist_spoof_risk": 0.0,
}

# Freshness (decision rule step 1)
FRESHNESS_MAX_AGE_S = 300      # a message older than this is rejected
FRESHNESS_MAX_FUTURE_S = 60    # allowed clock skew into the future

# Limits
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MIN_AUDIO_SECONDS = 0.5
TEMPLATE_BITS = 192            # ECAPA-TDNN embedding size
