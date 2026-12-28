"""Permanent test records (export.py): CSV + WAV per delivery, always in a tmp folder."""
import csv
import io
import re
import subprocess
import sys
import threading
import wave
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import BASE_URL, REPO_ROOT, Device, inbox_item
from fastapi.testclient import TestClient

from demo import demo_config as C
from demo import export as E
from demo import server as srv

HEADER = ("no,time,sender,recipient,chat,scenario,delivery,label,reject_reason,badges,"
          "voiceprint_distance,spoof_risk,seconds,audio_file")


@pytest.fixture
def export_dir(tmp_path):
    return tmp_path / "results" / "demo_tests"


@pytest.fixture
def client(tmp_path, stub_scorer, export_dir):
    app = srv.create_app(data_dir=tmp_path / "demo", scorer=stub_scorer,
                         thresholds_path=tmp_path / "none.json", export_dir=export_dir)
    with TestClient(app, base_url=BASE_URL) as c:
        yield c


def _people(client, opus, *names):
    out = []
    for n in names:
        d = Device(n)
        assert d.enroll(client, opus).status_code == 200
        out.append(d)
    return out


def _rows(export_dir):
    raw = (export_dir / E.CSV_NAME).read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf" + HEADER.encode() + b"\r\n")
    assert raw.count(b"\xef\xbb\xbf") == 1 and raw.count(HEADER.encode()) == 1 and raw.endswith(b"\r\n")
    return list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline="")))


def _wavs(export_dir):
    return sorted(p.name for p in (export_dir / E.AUDIO_DIR).glob("*"))


def test_row_and_wav(client, export_dir, tone_opus):
    alice, _ = _people(client, tone_opus, "alice", "bob")
    did = alice.send(client, "bob", tone_opus)["delivery_id"]
    assert not export_dir.exists()                       # sent, but not delivered yet
    m = inbox_item(client, "bob", did)
    inbox_item(client, "bob", did)                       # polling again adds nothing
    (row,) = _rows(export_dir)
    assert re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d", row["time"])
    stamp = re.sub(r"[-:]", "", row["time"]).replace(" ", "_")
    assert row == {"no": str(did), "time": row["time"], "sender": "alice", "recipient": "bob",
                   "chat": m["chat"], "scenario": "normal", "delivery": "normal", "label": m["label"],
                   "reject_reason": "", "badges": ";".join(m["badges"]),
                   "voiceprint_distance": str(round(m["risks"]["hamming"]["value"], 3)),
                   "spoof_risk": "-5.0", "seconds": "2.0",
                   "audio_file": f"{stamp}_{did:03d}_alice_bob_normal.wav"}
    assert _wavs(export_dir) == [row["audio_file"]]
    with wave.open(str(export_dir / E.AUDIO_DIR / row["audio_file"])) as w:
        assert w.getnchannels() == 1
        assert w.getnframes() / w.getframerate() == pytest.approx(2.0, abs=0.1)


def test_rejected_replay_and_undecodable(client, export_dir, tone_opus):
    alice, _ = _people(client, tone_opus, "alice", "bob")
    did = alice.send(client, "bob", tone_opus)["delivery_id"]
    inbox_item(client, "bob", did)
    rid = client.post("/api/attack/replay", json={"delivery_id": did}).json()["delivery_id"]
    bad = alice.send(client, "bob", b"not audio at all" * 20, tag="S3-truncate")["delivery_id"]
    client.get("/api/inbox/bob")
    rows = {int(r["no"]): r for r in _rows(export_dir)}
    assert list(rows) == [did, rid, bad]
    assert (rows[rid]["delivery"], rows[rid]["label"], rows[rid]["reject_reason"]) == \
        ("replay-same-chat", "Rejected", "sequence")
    assert rows[rid]["audio_file"] != rows[did]["audio_file"]
    assert rows[bad]["audio_file"] == "(audio not decodable)" and rows[bad]["scenario"] == "S3-truncate"
    assert rows[bad]["voiceprint_distance"] == rows[bad]["spoof_risk"] == rows[bad]["seconds"] == ""
    assert _wavs(export_dir) == sorted([rows[did]["audio_file"], rows[rid]["audio_file"]])


def test_existing_records_survive_append_and_reset(client, export_dir, tone_opus):
    old_csv = b"\xef\xbb\xbf" + HEADER.encode() + b"\r\n19,2026-12-15 18:58:13,a,b,c,normal,normal,Safe,,,,,,x.wav\r\n"
    (export_dir / E.AUDIO_DIR).mkdir(parents=True)
    (export_dir / E.CSV_NAME).write_bytes(old_csv)
    (export_dir / E.AUDIO_DIR / "x.wav").write_bytes(b"old")
    for _ in range(2):  # the same delivery id twice, with a reset in between
        alice, _ = _people(client, tone_opus, "alice", "bob")
        assert alice.send(client, "bob", tone_opus)["delivery_id"] == 1
        client.get("/api/inbox/bob")
        before = (export_dir / E.CSV_NAME).read_bytes(), _wavs(export_dir)
        assert client.post("/api/reset").status_code == 200
        assert ((export_dir / E.CSV_NAME).read_bytes(), _wavs(export_dir)) == before
    assert before[0].startswith(old_csv)
    assert [r["no"] for r in _rows(export_dir)] == ["19", "1", "1"]
    assert len(before[1]) == 3 and (export_dir / E.AUDIO_DIR / "x.wav").read_bytes() == b"old"


def _fake(i=1, tag="normal"):
    return ({"id": i, "created_ms": 1_790_000_000_000},
            {"from": "a", "to": "b", "chat": "dm:a:b", "tag": tag, "kind": "normal", "label": "Safe",
             "reasons": [], "badges": [], "seconds": None,
             "risks": {"hamming": {"value": None}, "spoof_risk": {"value": None}}})


def test_name_clash_unsafe_tag_and_open_last_line(tmp_path, tone_opus):
    ex = E.DeliveryExporter(tmp_path)
    d, r = _fake(tag="../../x y")
    ex.export(d, r, tone_opus)
    first = {p.name: p.read_bytes() for p in (tmp_path / E.AUDIO_DIR).iterdir()}
    csv_file = tmp_path / E.CSV_NAME
    csv_file.write_bytes(csv_file.read_bytes()[:-2])     # an editor dropped the final newline
    ex.export(d, r, tone_opus)
    names = _wavs(tmp_path)
    assert len(names) == 2 and all(re.fullmatch(r"[\w-]+\.wav", n) for n in names)
    assert all((tmp_path / E.AUDIO_DIR / n).read_bytes() == b for n, b in first.items())
    assert {r["audio_file"] for r in _rows(tmp_path)} == set(names)


def test_concurrent_polling_writes_each_delivery_once(client, export_dir, tone_opus):
    alice, _ = _people(client, tone_opus, "alice", "bob")
    ids = [alice.send(client, "bob", tone_opus)["delivery_id"] for _ in range(4)]
    start = threading.Barrier(8)

    def poll(_):
        start.wait()
        return client.get("/api/inbox/bob").status_code

    with ThreadPoolExecutor(8) as pool:
        assert set(pool.map(poll, range(8))) == {200}
    rows = _rows(export_dir)
    assert sorted(int(r["no"]) for r in rows) == ids
    assert _wavs(export_dir) == sorted(r["audio_file"] for r in rows)


def test_parallel_appends_keep_rows_whole(tmp_path):
    ex = E.DeliveryExporter(tmp_path)
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: ex.export(*_fake(i), b"junk"), range(40)))
    assert sorted(int(r["no"]) for r in _rows(tmp_path)) == list(range(40))


def test_csv_failure_does_not_break_inbox(client, export_dir, tone_opus, caplog):
    (export_dir / E.CSV_NAME).mkdir(parents=True)        # a folder in place of the file: open() fails
    alice, _ = _people(client, tone_opus, "alice", "bob")
    did = alice.send(client, "bob", tone_opus)["delivery_id"]
    assert inbox_item(client, "bob", did)["label"] in ("Safe", "Suspicious", "Dangerous")
    assert "CSV row not saved" in caplog.text
    assert any(x["kind"] == "export_error" for x in client.get("/api/log").json())


def test_ffmpeg_failure_keeps_the_row(client, export_dir, tone_opus, monkeypatch, caplog):
    alice, _ = _people(client, tone_opus, "alice", "bob")
    did = alice.send(client, "bob", tone_opus)["delivery_id"]

    def broken(*a, **k):
        raise FileNotFoundError("ffmpeg")
    monkeypatch.setattr(E.subprocess, "run", broken)
    inbox_item(client, "bob", did)
    assert [r["audio_file"] for r in _rows(export_dir)] == [E.NO_AUDIO]
    assert "WAV not saved" in caplog.text


def test_failed_wav_write_leaves_no_partial_file(tmp_path, tone_opus, monkeypatch):
    class FullDisk(io.FileIO):
        def write(self, b):
            super().write(b[:100])
            raise OSError("No space left on device")

    real_open = open
    monkeypatch.setattr(E, "open", lambda p, m: FullDisk(p, m) if m == "xb" else real_open(p, m), raising=False)
    E.DeliveryExporter(tmp_path).export(*_fake(), tone_opus)
    assert _wavs(tmp_path) == []
    assert _rows(tmp_path)[0]["audio_file"] == E.NO_AUDIO


def test_disabled_by_default_and_with_stub_models(tmp_path, stub_scorer, monkeypatch):
    with TestClient(srv.create_app(data_dir=tmp_path / "d", scorer=stub_scorer), base_url=BASE_URL) as c:
        assert c.app.state.exporter is None
    seen = []
    monkeypatch.setattr(srv, "create_app", lambda **k: seen.append(k["export_dir"]))
    srv._make_app(stub=True)
    srv._make_app(stub=False)
    assert seen == [None, C.EXPORT_DIR]


@pytest.mark.parametrize("value", ["", "custom"])
def test_export_dir_env_var(tmp_path, value):
    want = tmp_path / value if value else REPO_ROOT / "results" / "demo_tests"
    r = subprocess.run([sys.executable, "-c", "from demo import demo_config as C; print(C.EXPORT_DIR)"],
                       cwd=REPO_ROOT, capture_output=True, text=True,
                       env={**__import__("os").environ, "VOXSIGN_DEMO_EXPORT_DIR": str(want) if value else ""})
    assert r.stdout.strip() == str(want), r.stderr
