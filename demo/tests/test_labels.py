"""Four-label decision rule, badges and threshold loading, with stubbed scores
(no models and no dataset needed)."""
import json

import numpy as np
import pytest

from conftest import Device, inbox_item
from demo import thresholds as T
from demo.receiver import DANGEROUS, REJECTED, SAFE, SUSPICIOUS, decide_label


@pytest.mark.parametrize("ok,h,s,label", [
    (False, False, False, REJECTED), (False, True, True, REJECTED),
    (True, False, False, SAFE),
    (True, True, False, SUSPICIOUS), (True, False, True, SUSPICIOUS),
    (True, True, True, DANGEROUS),
])
def test_decide_label_truth_table(ok, h, s, label):
    assert decide_label(ok, h, s) == label


E = np.ones(192)


@pytest.mark.parametrize("same_voice,spoof_risk,label", [
    (True, -5.0, SAFE),          # Hamming 0 <= 0.4, spoof risk -5 <= -1
    (False, -5.0, SUSPICIOUS),   # voiceprint above only
    (True, 5.0, SUSPICIOUS),     # detector above only
    (False, 5.0, DANGEROUS),     # both above
])
def test_four_labels_via_api(stub_client_factory, stub_scorer, tone_opus, same_voice, spoof_risk, label):
    # thresholds.json in the pipeline's style: AASIST threshold on the bona fide logit
    c = stub_client_factory({"hamming": 0.4, "aasist": {"threshold": 1.0}, "ecapa_cos": 0.3})
    th = c.get("/api/status").json()["thresholds"]
    assert th["hamming"]["value"] == 0.4 and not th["hamming"]["provisional"]
    assert th["aasist_spoof_risk"]["value"] == -1.0

    stub_scorer.spoof_risk = -5.0
    stub_scorer.embedding_override = E
    alice, bob = Device("alice"), Device("bob")
    assert alice.enroll(c, tone_opus).status_code == 200
    assert bob.enroll(c, tone_opus).status_code == 200

    stub_scorer.embedding_override = E if same_voice else -E   # Hamming 0.0 or 1.0
    stub_scorer.spoof_risk = spoof_risk
    r = alice.send(c, "bob", tone_opus)
    m = inbox_item(c, "bob", r["delivery_id"])
    assert m["label"] == label
    assert m["risks"]["hamming"]["value"] == (0.0 if same_voice else 1.0)
    assert m["risks"]["spoof_risk"]["above"] == (spoof_risk > -1.0)


def test_flagged_account_badge(stub_client_factory, stub_scorer, tone_opus):
    c = stub_client_factory({"hamming": 0.4, "aasist_spoof_risk": 0.0})
    stub_scorer.embedding_override = E
    stub_scorer.spoof_risk = -3.0
    assert Device("bob").enroll(c, tone_opus).status_code == 200
    stub_scorer.spoof_risk = 3.0                    # enrollment sample looks spoofed
    mallory = Device("mallory")
    r = mallory.enroll(c, tone_opus)
    assert r.status_code == 200 and r.json()["flagged"] is True     # flagged, NOT rejected
    stub_scorer.spoof_risk = -3.0                   # the message itself passes the detector
    res = mallory.send(c, "bob", tone_opus)
    m = inbox_item(c, "bob", res["delivery_id"])
    assert "flagged_account" in m["badges"] and "first_contact" in m["badges"]
    assert m["label"] == SAFE      # S2b: the message itself can look safe; only the badges warn


def test_undecodable_audio_fails_closed(stub_client_factory, stub_scorer, tone_opus):
    c = stub_client_factory({"hamming": 0.4, "aasist_spoof_risk": 0.0})
    stub_scorer.embedding_override = E
    a, b = Device("alice"), Device("bob")
    a.enroll(c, tone_opus)
    b.enroll(c, tone_opus)
    res = a.send(c, "bob", b"not audio at all, but correctly signed")
    m = inbox_item(c, "bob", res["delivery_id"])
    assert m["checks"]["signature"]["ok"] and m["label"] == DANGEROUS
    assert m["risks"]["hamming"]["value"] is None


def test_threshold_loader_variants(tmp_path):
    missing = T.load(tmp_path / "nope.json")
    assert missing["hamming"]["provisional"] and missing["aasist_spoof_risk"]["provisional"]
    assert not missing["file_found"]

    p = tmp_path / "t.json"
    p.write_text(json.dumps({"hamming": 77, "aasist": {"threshold": 0.5, "space": "spoof_risk"}}))
    t = T.load(p)
    assert t["hamming"]["value"] == pytest.approx(77 / 192)
    assert t["aasist_spoof_risk"]["value"] == 0.5 and not t["aasist_spoof_risk"]["provisional"]

    p.write_text(json.dumps({"ecapa_cos": 0.3}))       # missing keys -> provisional fallback
    t = T.load(p)
    assert t["hamming"]["provisional"] and t["info"]["ecapa_cos"] == 0.3

    p.write_text("{broken")
    t = T.load(p)
    assert t["error"] and t["hamming"]["provisional"]
