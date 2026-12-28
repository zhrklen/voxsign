"""Adversarial / edge-case tests added by an independent QA pass (stub scorer, no models needed)."""
import json
import time

import numpy as np
import pytest

from conftest import Device, inbox_item
from demo import protocol as P
from demo import thresholds as T
from nacl.signing import SigningKey

E = np.ones(192)
TH = {"hamming": 0.4, "aasist_spoof_risk": 0.0}


@pytest.fixture
def env(stub_client_factory, stub_scorer, tone_opus):
    c = stub_client_factory(TH)
    stub_scorer.embedding_override = E
    stub_scorer.spoof_risk = -5.0
    return c, tone_opus


def _two(c, opus):
    a, b = Device("alice"), Device("bob")
    assert a.enroll(c, opus).status_code == 200
    assert b.enroll(c, opus).status_code == 200
    return a, b


def _post_msg(c, sender, recipient, chat, ts, seq, sig, opus):
    return c.post("/api/messages", data={
        "sender_id": sender, "recipient_id": recipient, "chat_id": chat, "timestamp_ms": str(ts),
        "seq": str(seq), "signature": P.b64e(sig)},
        files={"audio": ("m.opus", opus, "application/octet-stream")})


# ---------------------------------------------------------------- canonical encoding
def test_id_boundary_shift_all_splits():
    """Every way of moving the boundary between sender and recipient gives different bytes."""
    s = "abcdef"
    seen = set()
    for i in range(1, len(s)):
        seen.add(P.message_bytes(s[:i], s[i:], "x", 1, 1, b"o"))
    assert len(seen) == len(s) - 1


def test_boundary_between_chat_and_opus_and_ints():
    assert P.message_bytes("a", "b", "c", 1, 1, b"\x00") != P.message_bytes("a", "b", "c\x00", 1, 1, b"")
    # timestamp and seq cannot be swapped
    assert P.message_bytes("a", "b", "c", 1, 2, b"") != P.message_bytes("a", "b", "c", 2, 1, b"")


def test_same_key_two_accounts_signature_not_transferable(env):
    """An attacker registers the SAME public key under 'a' and 'ab' (and recipients 'bc'/'c').
    A signature made for a->bc must not validate as ab->c (id confusion)."""
    c, opus = env
    sk = SigningKey.generate()
    pub = bytes(sk.verify_key)
    for uid in ("a", "ab", "c", "bc"):
        ts = int(time.time() * 1000)
        sig = sk.sign(P.enrollment_bytes(uid, pub, ts, opus)).signature
        r = c.post("/api/enroll", data={"user_id": uid, "public_key": P.b64e(pub), "timestamp_ms": str(ts),
                                        "signature": P.b64e(sig)},
                   files={"audio": ("a", opus, "application/octet-stream")})
        assert r.status_code == 200, r.text
    ts = int(time.time() * 1000)
    sig = sk.sign(P.message_bytes("a", "bc", "dm:x", ts, 1, opus)).signature
    ok = _post_msg(c, "a", "bc", "dm:x", ts, 1, sig, opus).json()
    assert inbox_item(c, "bc", ok["delivery_id"])["label"] != "Rejected"
    bad = _post_msg(c, "ab", "c", "dm:x", ts, 1, sig, opus).json()
    m = inbox_item(c, "c", bad["delivery_id"])
    assert m["label"] == "Rejected" and "signature" in m["reasons"]


# ---------------------------------------------------------------- freshness
@pytest.mark.parametrize("delta_s,rejected", [
    (-10 * 60, True), (-299, False), (-301, True), (30, False), (61, True), (3600, True),
    (10 * 365 * 86400, True),
])
def test_timestamp_window(env, delta_s, rejected):
    c, opus = env
    a, b = _two(c, opus)
    ts = int(time.time() * 1000) + delta_s * 1000
    r = a.send(c, "bob", opus, ts=ts)
    m = inbox_item(c, "bob", r["delivery_id"])
    assert (m["label"] == "Rejected") == rejected, m["checks"]["timestamp"]
    if rejected:
        assert "timestamp" in m["reasons"]


def test_timestamp_zero_and_huge(env):
    c, opus = env
    a, _ = _two(c, opus)
    for ts in (0, 2 ** 63 - 1):
        r = a.send(c, "bob", opus, ts=ts)
        assert inbox_item(c, "bob", r["delivery_id"])["label"] == "Rejected"
    # out of range values are a 400, not a crash
    sig = a.sk.sign(b"x").signature
    assert _post_msg(c, "alice", "bob", "dm:alice:bob", 2 ** 63, 1, sig, opus).status_code == 400
    assert _post_msg(c, "alice", "bob", "dm:alice:bob", -1, 1, sig, opus).status_code == 400
    assert _post_msg(c, "alice", "bob", "dm:alice:bob", 1, -1, sig, opus).status_code == 400


# ---------------------------------------------------------------- sequence numbers
def test_sequence_equal_and_lower_rejected_gap_allowed(env):
    c, opus = env
    a, _ = _two(c, opus)
    m5 = inbox_item(c, "bob", a.send(c, "bob", opus, seq=5)["delivery_id"])
    assert m5["label"] != "Rejected"
    for seq in (5, 4, 1):
        m = inbox_item(c, "bob", a.send(c, "bob", opus, seq=seq)["delivery_id"])
        assert m["label"] == "Rejected" and m["reasons"] == ["sequence"], seq
    m9 = inbox_item(c, "bob", a.send(c, "bob", opus, seq=9)["delivery_id"])
    assert m9["label"] != "Rejected"


def test_sequence_is_per_chat(env):
    c, opus = env
    a, _ = _two(c, opus)
    assert inbox_item(c, "bob", a.send(c, "bob", opus, chat="g:one", seq=7)["delivery_id"])["label"] != "Rejected"
    assert inbox_item(c, "bob", a.send(c, "bob", opus, chat="g:two", seq=1)["delivery_id"])["label"] != "Rejected"


def test_rejected_message_does_not_advance_sequence_or_pin(env):
    c, opus = env
    a, _ = _two(c, opus)
    r = a.send(c, "bob", opus, seq=50, tamper="flip")         # bad signature, high seq
    assert inbox_item(c, "bob", r["delivery_id"])["label"] == "Rejected"
    r = a.send(c, "bob", opus, seq=1)                          # must still be accepted
    m = inbox_item(c, "bob", r["delivery_id"])
    assert m["label"] != "Rejected" and "first_contact" in m["badges"]   # not pinned by the rejected one


def test_replay_pending_before_original_is_read(env):
    """Replay delivered before the receiver polled: original ok, copy rejected (order by id)."""
    c, opus = env
    a, _ = _two(c, opus)
    r = a.send(c, "bob", opus)
    rr = c.post("/api/attack/replay", json={"delivery_id": r["delivery_id"]}).json()
    msgs = c.get("/api/inbox/bob").json()["messages"]
    by = {m["delivery_id"]: m for m in msgs}
    assert by[r["delivery_id"]]["label"] != "Rejected"
    assert by[rr["delivery_id"]]["label"] == "Rejected"


# ---------------------------------------------------------------- reset
def test_replay_after_reset(env):
    c, opus = env
    a, _ = _two(c, opus)
    r = a.send(c, "bob", opus)
    assert c.post("/api/reset").status_code == 200
    # the stored envelope is gone
    assert c.post("/api/attack/replay", json={"delivery_id": r["delivery_id"]}).status_code == 404
    assert c.get("/api/accounts").json() == []
    # the old key is gone from the directory: re-enrolled alice with a fresh key cannot validate old signature
    a2, b2 = _two(c, opus)
    ts = int(time.time() * 1000)
    old_sig = a.sk.sign(P.message_bytes("alice", "bob", "dm:alice:bob", ts, 1, opus)).signature
    rr = _post_msg(c, "alice", "bob", "dm:alice:bob", ts, 1, old_sig, opus).json()
    m = inbox_item(c, "bob", rr["delivery_id"])
    assert m["label"] == "Rejected" and m["reasons"] == ["signature"]
    # device state (pins, sequence) was wiped as well
    assert inbox_item(c, "bob", a2.send(c, "bob", opus)["delivery_id"])["badges"] == ["first_contact"]
    # log table is cleared but the reset itself is logged
    assert any(x["kind"] == "reset" for x in c.get("/api/log").json())


# ---------------------------------------------------------------- id validation
@pytest.mark.parametrize("bad", ["alice\n", "alice\r\n", "al ice", "Alice", "", "a" * 33, "al\x00ice", "аlice"])
def test_user_id_validation_strict(bad):
    assert not P.valid_user_id(bad), repr(bad)


@pytest.mark.parametrize("bad", ["dm:a:b\n", "DM:a:b", "", "x" * 65, "a b", "a/b", "<script>"])
def test_chat_id_validation_strict(bad):
    assert not P.valid_chat_id(bad), repr(bad)


def test_account_with_trailing_newline_rejected_by_api(env):
    c, opus = env
    r = Device("evil\n").enroll(c, opus)
    assert r.status_code == 400, r.text


# ---------------------------------------------------------------- API contract on rejected messages
def test_rejected_is_never_shown_and_shown_flag_matches_label(env):
    c, opus = env
    a, _ = _two(c, opus)
    a.send(c, "bob", opus, tamper="flip")
    a.send(c, "bob", opus, tamper="truncate")
    a.send(c, "bob", opus)
    msgs = c.get("/api/inbox/bob").json()["messages"]
    assert len(msgs) == 3
    for m in msgs:
        assert m["shown"] == (m["label"] != "Rejected")
        if not m["checks"]["signature"]["ok"]:
            assert m["label"] == "Rejected" and not m["shown"]
    # signature-invalid message must be Rejected even if both risk scores are low
    assert all(m["risks"]["hamming"]["above"] is False for m in msgs)


def test_unknown_sender_or_recipient(env):
    c, opus = env
    a, _ = _two(c, opus)
    sig = a.sk.sign(b"x").signature
    assert _post_msg(c, "alice", "nobody", "dm:a:b", 1, 1, sig, opus).status_code == 404
    assert _post_msg(c, "nobody", "bob", "dm:a:b", 1, 1, sig, opus).status_code == 404
    assert _post_msg(c, "alice", "bob", "dm:a:b", 1, 1, b"\x00" * 10, opus).status_code == 200  # forwarded, rejected later


def test_s2b_new_account_no_key_warning_but_first_contact(env, stub_scorer):
    c, opus = env
    a, b = _two(c, opus)
    inbox_item(c, "bob", a.send(c, "bob", opus)["delivery_id"])      # bob pins alice
    mal = Device("alice-new")
    assert mal.enroll(c, opus).status_code == 200
    m = inbox_item(c, "bob", mal.send(c, "bob", opus)["delivery_id"])
    assert m["label"] != "Rejected"
    assert m["key"]["pin_status"] == "first_contact" and "key_changed" not in m["badges"]
    assert "first_contact" in m["badges"]


# ---------------------------------------------------------------- thresholds
def test_pipeline_thresholds_file_format(tmp_path):
    """Format written by analysis_thresholds.py (both the raw and the demo-facing keys)."""
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"aasist_threshold": 0.7, "cosine_threshold": 0.3, "hamming_threshold": 0.31,
                             "hamming": 0.31, "aasist_spoof_risk": -0.7, "ecapa_cos": 0.3}))
    t = T.load(p)
    assert t["hamming"]["value"] == pytest.approx(0.31) and not t["hamming"]["provisional"]
    assert t["aasist_spoof_risk"]["value"] == pytest.approx(-0.7) and not t["aasist_spoof_risk"]["provisional"]
    assert t["info"]["ecapa_cos"] == 0.3


def test_legacy_threshold_names_are_read_or_flagged(tmp_path):
    """If only aasist_threshold / hamming_threshold exist, the loader should use them or at least
    mark the fallback as provisional (never silently treat provisional values as real)."""
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"aasist_threshold": 0.7, "hamming_threshold": 0.31}))
    t = T.load(p)
    used = (not t["aasist_spoof_risk"]["provisional"]) and t["aasist_spoof_risk"]["value"] == pytest.approx(-0.7)
    flagged = t["aasist_spoof_risk"]["provisional"] and t["hamming"]["provisional"]
    assert used or flagged
