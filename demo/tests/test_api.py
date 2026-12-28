"""End-to-end protocol tests with the real models (AASIST + ECAPA-TDNN) and
In-the-Wild audio: enrollment, valid message, S1, S3, S2a, freshness."""
import hashlib
import json
import time

from conftest import Device, inbox_item


def _setup(client, itw_opus, *names):
    devs = {}
    for i, n in enumerate(names):
        d = Device(n)
        opus = itw_opus["same"][0] if i == 0 else itw_opus["other"]
        r = d.enroll(client, opus)
        assert r.status_code == 200, r.text
        devs[n] = d
    return devs


def test_page_and_status(real_client):
    r = real_client.get("/")
    assert r.status_code == 200 and "VoxSign" in r.text
    assert real_client.get("/static/js/app.js").status_code == 200
    st = real_client.get("/api/status").json()
    assert st["scorer"] == "models"
    assert st["thresholds"]["hamming"]["provisional"] is True
    assert st["thresholds"]["aasist_spoof_risk"]["provisional"] is True


def test_enrollment(real_client, itw_opus):
    a = Device("alice")
    r = a.enroll(real_client, itw_opus["same"][0])
    assert r.status_code == 200, r.text
    acct = r.json()
    assert acct["user_id"] == "alice" and acct["has_template"] and acct["key_version"] == 1
    assert isinstance(acct["enroll_spoof_risk"], float)
    assert isinstance(acct["flagged"], bool)
    # duplicate account -> 409
    assert Device("alice").enroll(real_client, itw_opus["same"][0]).status_code == 409
    # bad proof of possession -> 400
    bad = Device("eve")
    bad.sk, other = Device("x").sk, bad.sk  # sign with a key that does not match public_key
    ts = int(time.time() * 1000)
    from demo import protocol as P
    sig = bad.sk.sign(P.enrollment_bytes("eve", bytes(other.verify_key), ts, itw_opus["other"])).signature
    r = real_client.post("/api/enroll", data={"user_id": "eve", "public_key": P.b64e(bytes(other.verify_key)),
                                             "timestamp_ms": str(ts), "signature": P.b64e(sig)},
                         files={"audio": ("a", itw_opus["other"], "application/octet-stream")})
    assert r.status_code == 400

    # storage invariants: only the protected template in the template DB, keys in the separate KMS file
    data_dir = __import__("pathlib").Path(real_client.get("/api/status").json()["data_dir"])
    tdb = json.loads((data_dir / "template_db" / "templates.json").read_text())
    kms = json.loads((data_dir / "kms" / "projection_keys.json").read_text())
    assert set(tdb["alice"]) == {"template", "key_version"}
    assert len(bytes.fromhex(tdb["alice"]["template"])) == 24          # 192 bits
    assert "key" not in tdb["alice"] and len(bytes.fromhex(kms["alice"]["key"])) == 32


def test_valid_message_not_rejected_and_bytes_unchanged(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    opus = itw_opus["same"][1]
    r = d["alice"].send(real_client, "bob", opus)
    assert r["platform_sig_ok"] is True
    assert r["hamming"] is not None and 0.0 <= r["hamming"] <= 1.0
    assert r["spoof_risk"] is not None
    m = inbox_item(real_client, "bob", r["delivery_id"])
    assert m["label"] != "Rejected" and m["shown"]
    assert all(c["ok"] for c in m["checks"].values())
    assert "first_contact" in m["badges"]
    assert m["signature_size"] == 64 and m["opus_size"] == len(opus)
    # stored and forwarded without re-encoding
    audio = real_client.get(f"/api/deliveries/{r['delivery_id']}/audio").content
    assert audio == opus and m["sha256"] == hashlib.sha256(opus).hexdigest()
    # second message: no longer first contact
    r2 = d["alice"].send(real_client, "bob", itw_opus["same"][2])
    m2 = inbox_item(real_client, "bob", r2["delivery_id"])
    assert m2["label"] != "Rejected" and "first_contact" not in m2["badges"]


def test_s1_replay_same_chat_rejected(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    r = d["alice"].send(real_client, "bob", itw_opus["same"][1])
    assert inbox_item(real_client, "bob", r["delivery_id"])["label"] != "Rejected"
    rr = real_client.post("/api/attack/replay", json={"delivery_id": r["delivery_id"]}).json()
    assert rr["kind"] == "replay-same-chat"
    m = inbox_item(real_client, "bob", rr["delivery_id"])
    assert m["label"] == "Rejected" and not m["shown"]
    assert m["checks"]["signature"]["ok"] is True          # signature itself is still valid
    assert m["reasons"] == ["sequence"]


def test_s1_old_message_rejected_by_timestamp(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    old = int(time.time() * 1000) - 10 * 60 * 1000
    r = d["alice"].send(real_client, "bob", itw_opus["same"][1], ts=old)
    m = inbox_item(real_client, "bob", r["delivery_id"])
    assert m["label"] == "Rejected" and "timestamp" in m["reasons"]


def test_s1_forward_other_recipient_rejected(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    Device("carol").enroll(real_client, itw_opus["same"][2])
    r = d["alice"].send(real_client, "bob", itw_opus["same"][1])
    rr = real_client.post("/api/attack/replay",
                          json={"delivery_id": r["delivery_id"], "recipient_id": "carol"}).json()
    assert rr["kind"] == "replay-other-recipient"
    m = inbox_item(real_client, "carol", rr["delivery_id"])
    assert m["label"] == "Rejected"
    assert "recipient_binding" in m["reasons"] and m["checks"]["signature"]["ok"]


def test_s1_forward_other_chat_rejected(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    r = d["alice"].send(real_client, "bob", itw_opus["same"][1])
    rr = real_client.post("/api/attack/replay",
                          json={"delivery_id": r["delivery_id"], "chat_id": "group:family"}).json()
    m = inbox_item(real_client, "bob", rr["delivery_id"])
    assert m["label"] == "Rejected" and m["reasons"] == ["chat_binding"]


def test_s3_tamper_rejected(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    for mode in ("flip", "truncate"):
        r = d["alice"].send(real_client, "bob", itw_opus["same"][1], tamper=mode, tag=f"S3-{mode}")
        assert r["platform_sig_ok"] is False
        m = inbox_item(real_client, "bob", r["delivery_id"])
        assert m["label"] == "Rejected", mode
        assert m["reasons"] == ["signature"], (mode, m["reasons"])   # freshness and binding are fine


def test_s2a_key_change_warning(real_client, itw_opus):
    d = _setup(real_client, itw_opus, "alice", "bob")
    r1 = d["alice"].send(real_client, "bob", itw_opus["same"][1])
    m1 = inbox_item(real_client, "bob", r1["delivery_id"])
    pinned_fp = m1["key"]["fingerprint"]

    attacker = Device("alice")                      # same account, new device / key
    assert attacker.rekey(real_client).status_code == 200
    assert real_client.get("/api/accounts").json()[0]["key_version"] == 2
    r2 = attacker.send(real_client, "bob", itw_opus["other"], tag="S2a")
    m2 = inbox_item(real_client, "bob", r2["delivery_id"])
    assert m2["checks"]["signature"]["ok"] and m2["label"] != "Rejected"
    assert m2["key"]["pin_status"] == "changed" and "key_changed" in m2["badges"]
    assert m2["key"]["pinned_fingerprint"] == pinned_fp != m2["key"]["fingerprint"]

    # the real Alice's old key no longer verifies against the directory
    r3 = d["alice"].send(real_client, "bob", itw_opus["same"][2])
    assert inbox_item(real_client, "bob", r3["delivery_id"])["reasons"] == ["signature"]

    # receiver accepts the new key -> no more warning
    assert real_client.post("/api/device/bob/accept_key", json={"sender_id": "alice"}).status_code == 200
    r4 = attacker.send(real_client, "bob", itw_opus["other"])
    m4 = inbox_item(real_client, "bob", r4["delivery_id"])
    assert m4["key"]["pin_status"] == "match" and "key_changed" not in m4["badges"]


def test_reset(real_client, itw_opus):
    _setup(real_client, itw_opus, "alice", "bob")
    e1 = real_client.get("/api/status").json()["epoch"]
    assert real_client.post("/api/reset").json()["ok"]
    assert real_client.get("/api/accounts").json() == []
    assert real_client.get("/api/status").json()["epoch"] != e1


def test_encode_testing_path(real_client, itw_opus):
    path = itw_opus["files"][0]
    with open(path, "rb") as f:
        r = real_client.post("/api/encode", data={"bitrate": "8000"}, files={"file": ("x.wav", f, "audio/wav")})
    assert r.status_code == 200 and r.content[:4] == b"OggS"
    with open(path, "rb") as f:
        assert real_client.post("/api/encode", data={"bitrate": "16000"},
                                files={"file": ("x.wav", f, "audio/wav")}).status_code == 400
