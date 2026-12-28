"""VoxSign shared settings.

Datasets and working files live outside the repository (default: ~/voxsign_data).
Set the VOXSIGN_DATA environment variable to change the location.
"""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent                       # repository root
DATA_DIR = Path(os.environ.get("VOXSIGN_DATA", Path.home() / "voxsign_data"))

# Datasets (downloaded separately)
LA_DIR = DATA_DIR / "LA"                                      # ASVspoof2019 LA (unzipped LA.zip)
ITW_DIR = DATA_DIR / "release_in_the_wild"                    # In-the-Wild

# Working files
WORK_DIR = DATA_DIR / "work"                                  # Opus files, embeddings, scores
RESULTS_DIR = ROOT / "results"                                # tables and figures

# Models
THIRD_PARTY = ROOT / "third_party"
AASIST_DIR = THIRD_PARTY / "aasist"
AASIST_CONF = AASIST_DIR / "config" / "AASIST.conf"
AASIST_WEIGHTS = AASIST_DIR / "models" / "weights" / "AASIST.pth"
ECAPA_SOURCE = "speechbrain/spkrec-ecapa-voxceleb"
ECAPA_SAVEDIR = DATA_DIR / "models" / "ecapa"

# Channel conditions
SAMPLE_RATE = 16000
CONDITIONS = {
    "ref": None,        # uncompressed reference
    "opus24": "24k",    # normal mode
    "opus8": "8k",      # low bit rate mode
}

SEED = 2026
