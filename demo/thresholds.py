"""Loads decision thresholds from results/thresholds.json (written by the
experiment pipeline), falling back to provisional values from demo_config.

The demo needs two thresholds, both in "risk" space (higher = more risky):
  hamming            normalized Hamming distance (0..1) to the protected template
  aasist_spoof_risk  -(AASIST bona fide logit)

Accepted forms in thresholds.json (value may be a number or a dict holding
"threshold" / "value" / "thr"):
  hamming / protected_hamming / hamming_protected / hamming_threshold -> used as is
      (a value above 1 is taken as a bit count and divided by 192)
  aasist_spoof_risk                                 -> used as is
  aasist                                            -> taken as a threshold on the
      bona fide logit (voxsign_models.AASISTDetector.score), so the spoof-risk
      threshold is its negative; a dict with "space": "spoof_risk" is used as is
  aasist_threshold                                  -> fallback if neither of the two
      above exists; bona fide logit threshold, so spoof-risk threshold = -value
  ecapa_cos                                         -> shown for information only
      (the demo uses the protected template, not raw cosine)
"""
import json

from . import demo_config as C


def _num(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v), {}
    if isinstance(v, dict):
        for k in ("threshold", "value", "thr"):
            if isinstance(v.get(k), (int, float)) and not isinstance(v.get(k), bool):
                return float(v[k]), v
    return None, {}


def load(path=None):
    path = C.THRESHOLDS_FILE if path is None else path
    out = {
        "hamming": {"value": C.PROVISIONAL_THRESHOLDS["hamming"], "provisional": True,
                    "source": "demo_config (provisional)"},
        "aasist_spoof_risk": {"value": C.PROVISIONAL_THRESHOLDS["aasist_spoof_risk"],
                              "provisional": True, "source": "demo_config (provisional)"},
        "info": {},
        "file": str(path),
        "file_found": False,
        "error": None,
    }
    try:
        raw = json.loads(path.read_text())
        out["file_found"] = True
    except FileNotFoundError:
        return out
    except Exception as e:  # noqa: BLE001  (bad file -> provisional values, error shown)
        out["error"] = f"could not read {path.name}: {e}"
        return out
    if not isinstance(raw, dict):
        out["error"] = "thresholds.json is not a JSON object"
        return out

    for key in ("hamming", "protected_hamming", "hamming_protected", "hamming_threshold"):
        if key in raw:
            v, _ = _num(raw[key])
            if v is not None:
                if v > 1:
                    v = v / C.TEMPLATE_BITS
                out["hamming"] = {"value": v, "provisional": False, "source": f"thresholds.json:{key}"}
                break

    if "aasist_spoof_risk" in raw:
        v, _ = _num(raw["aasist_spoof_risk"])
        if v is not None:
            out["aasist_spoof_risk"] = {"value": v, "provisional": False,
                                        "source": "thresholds.json:aasist_spoof_risk"}
    elif "aasist" in raw:
        v, meta = _num(raw["aasist"])
        if v is not None:
            if str(meta.get("space", "")).lower() in ("spoof_risk", "risk"):
                out["aasist_spoof_risk"] = {"value": v, "provisional": False,
                                            "source": "thresholds.json:aasist (spoof_risk)"}
            else:
                out["aasist_spoof_risk"] = {"value": -v, "provisional": False,
                                            "source": "thresholds.json:aasist (bona fide logit, negated)"}
    elif "aasist_threshold" in raw:
        # analysis_thresholds.py raw name: threshold on the bona fide logit
        v, _ = _num(raw["aasist_threshold"])
        if v is not None:
            out["aasist_spoof_risk"] = {"value": -v, "provisional": False,
                                        "source": "thresholds.json:aasist_threshold (bona fide logit, negated)"}

    if "ecapa_cos" in raw:
        v, _ = _num(raw["ecapa_cos"])
        out["info"]["ecapa_cos"] = v
    return out
