"""VoxSign web demo server (FastAPI). Listens on 127.0.0.1 only.

Run (from ):
    python demo/server.py                 # real models (AASIST + ECAPA-TDNN)
    python demo/server.py --stub-models   # no models, fixed scores (UI testing)
    uvicorn demo.server:app --host 127.0.0.1 --port 8000
Then open http://127.0.0.1:8000
"""
import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path

if __package__ in (None, ""):
    # started as "python demo/server.py": make "demo" importable as a package
    _repo_root = Path(__file__).resolve().parent.parent
    sys.path[:] = [p for p in sys.path if Path(p or ".").resolve() != Path(__file__).resolve().parent]
    sys.path.insert(0, str(_repo_root))

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile  # noqa: E402
from fastapi.responses import FileResponse, JSONResponse, Response  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from pydantic import BaseModel  # noqa: E402

from demo import demo_config as C  # noqa: E402
from demo import protocol as P  # noqa: E402
from demo import thresholds as T  # noqa: E402
from demo.export import DeliveryExporter  # noqa: E402
from demo.kms import KMS  # noqa: E402
from demo.receiver import DeviceStore, process_delivery  # noqa: E402
from demo.scoring import AudioError, Scorer, StubScorer, decode_bytes  # noqa: E402
from demo.store import PlatformStore, now_ms  # noqa: E402
from demo.template_db import TemplateDB  # noqa: E402


class State:
    """All server-side state of one demo instance."""

    def __init__(self, data_dir, scorer, thresholds_path=None, clock=None):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.tmp = self.dir / "tmp"
        self.tmp.mkdir(exist_ok=True)
        self.platform = PlatformStore(self.dir / "platform.sqlite")
        self.devices = DeviceStore(self.dir / "devices.sqlite")
        self.kms = KMS(self.dir / "kms")
        self.templates = TemplateDB(self.dir / "template_db", self.kms)
        self.scorer = scorer
        self.thresholds_path = thresholds_path
        self.thresholds = T.load(thresholds_path)
        self.clock = clock or now_ms
        epoch_file = self.dir / "epoch.txt"
        if not epoch_file.exists():
            epoch_file.write_text(secrets.token_hex(8))
        self.epoch = epoch_file.read_text().strip()

    def reset(self):
        self.platform.reset()
        self.devices.reset()
        self.kms.reset()
        self.templates.reset()
        self.epoch = secrets.token_hex(8)
        (self.dir / "epoch.txt").write_text(self.epoch)
        self.thresholds = T.load(self.thresholds_path)
        self.platform.log("reset", "demo reset: all accounts, keys, templates, messages and device state deleted")


def _bad(msg, code=400):
    raise HTTPException(status_code=code, detail=msg)


def _b64_field(value, name, length=None):
    try:
        b = P.b64d(value)
    except Exception:  # noqa: BLE001
        _bad(f"{name}: not valid base64")
    if length is not None and len(b) != length:
        _bad(f"{name}: expected {length} bytes, got {len(b)}")
    return b


def _int_field(value, name):
    try:
        v = int(value)
    except (TypeError, ValueError):
        _bad(f"{name}: not an integer")
    if v < 0 or v >= 2 ** 63:
        _bad(f"{name}: out of range")
    return v


def _read_upload(f):
    data = f.file.read(C.MAX_UPLOAD_BYTES + 1)
    if len(data) > C.MAX_UPLOAD_BYTES:
        _bad("file too large", 413)
    if not data:
        _bad("empty file")
    return data


def _fresh(state, ts_ms):
    age = (state.clock() - ts_ms) / 1000.0
    return -C.FRESHNESS_MAX_FUTURE_S <= age <= C.FRESHNESS_MAX_AGE_S


def _public_account(state, a):
    return {
        "user_id": a["user_id"],
        "flagged": bool(a["flagged"]),
        "enroll_spoof_risk": a["enroll_spoof_risk"],
        "enroll_bitrate": a["enroll_bitrate"],
        "enroll_codec": a["enroll_codec"],
        "enroll_opus_size": a["enroll_opus_size"],
        "enroll_seconds": a["enroll_seconds"],
        "key_version": a["key_version"],
        "public_key_b64": P.b64e(a["public_key"]),
        "fingerprint": P.fingerprint(a["public_key"]),
        "has_template": state.templates.has(a["user_id"]),
    }


def _sniff_type(b):
    if b[:4] == b"OggS":
        return "audio/ogg"
    if b[:4] == b"\x1a\x45\xdf\xa3":
        return "audio/webm"
    if b[4:8] == b"ftyp":
        return "audio/mp4"
    return "application/octet-stream"


class ReplayRequest(BaseModel):
    delivery_id: int
    recipient_id: str | None = None
    chat_id: str | None = None


class AcceptKeyRequest(BaseModel):
    sender_id: str


def create_app(data_dir=None, scorer=None, thresholds_path=None, clock=None, export_dir=None):
    """export_dir: folder for the permanent test records (export.py); None = do not record."""
    data_dir = Path(data_dir) if data_dir else C.DEMO_DIR
    scorer = scorer if scorer is not None else Scorer()

    @asynccontextmanager
    async def lifespan(app):
        t = time.time()
        scorer.load()  # models loaded once at startup
        st = State(data_dir, scorer, thresholds_path, clock)
        app.state.s = st
        app.state.exporter = DeliveryExporter(
            export_dir, on_error=lambda text: st.platform.log("export_error", text)) if export_dir else None
        st.platform.log("startup", f"server started, scorer={scorer.name}, models loaded in "
                                   f"{time.time() - t:.1f} s, data dir={data_dir}")
        yield
        st.platform.close()
        st.devices.close()

    app = FastAPI(title="VoxSign demo", lifespan=lifespan)

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        """Local-only API: the Host header must name this server on the loopback address
        (blocks DNS rebinding), and a state-changing request that carries an Origin header
        must come from this same origin (blocks cross-site requests from other pages).
        The allowed port is the one the server socket is actually bound to."""
        port = (request.scope.get("server") or (None, None))[1]
        host = request.headers.get("host", "")
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if host not in allowed:
            return JSONResponse({"detail": "invalid Host header (local-only demo)"}, status_code=400)
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS") and origin is not None \
                and origin != f"http://{host}":
            return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
        response = await call_next(request)
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            # Always revalidate the page and its scripts: a stale cached app.js mixed with a
            # new index.html stops the app silently.
            response.headers["Cache-Control"] = "no-cache"
        return response

    def S():
        return app.state.s

    # ---------------- static frontend ----------------
    app.mount("/static", StaticFiles(directory=str(C.STATIC_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(C.STATIC_DIR / "index.html")

    # ---------------- status ----------------
    @app.get("/api/status")
    def status():
        s = S()
        return {
            "epoch": s.epoch,
            "scorer": s.scorer.name,
            "thresholds": s.thresholds,
            "freshness": {"max_age_s": C.FRESHNESS_MAX_AGE_S, "max_future_s": C.FRESHNESS_MAX_FUTURE_S},
            "bitrates": list(C.BITRATES),
            "default_bitrate": C.DEFAULT_BITRATE,
            "server_time_ms": s.clock(),
            "data_dir": str(s.dir),
        }

    @app.get("/api/accounts")
    def accounts():
        s = S()
        return [_public_account(s, a) for a in s.platform.accounts()]

    # ---------------- attack / testing path: file -> Opus ----------------
    @app.post("/api/encode")
    def encode(file: UploadFile = File(...), bitrate: int = Form(C.DEFAULT_BITRATE)):
        """ATTACK / TESTING PATH: converts an uploaded wav/flac to Opus (Ogg) with
        audio_utils.opus_encode. The browser then signs the returned bytes."""
        from audio_utils import opus_encode
        if bitrate not in C.BITRATES:
            _bad(f"bitrate must be one of {list(C.BITRATES)}")
        data = _read_upload(file)
        s = S()
        with tempfile.TemporaryDirectory(dir=s.tmp) as d:
            src = Path(d) / "in.bin"
            src.write_bytes(data)
            out = Path(d) / "out.opus"
            try:
                opus_encode(src, out, C.BITRATES[bitrate])
            except subprocess.CalledProcessError:
                _bad("ffmpeg could not read this file")
            opus = out.read_bytes()
        s.platform.log("encode", f"[testing path] {file.filename} -> Opus {bitrate // 1000} kbit/s, "
                                 f"{len(opus)} B", filename=file.filename)
        return Response(content=opus, media_type="audio/ogg")

    # ---------------- enrollment ----------------
    @app.post("/api/enroll")
    def enroll(user_id: str = Form(...), public_key: str = Form(...), timestamp_ms: str = Form(...),
               signature: str = Form(...), bitrate: int = Form(C.DEFAULT_BITRATE),
               source: str = Form("microphone"), audio: UploadFile = File(...)):
        s = S()
        if not P.valid_user_id(user_id):
            _bad("user_id: 1-32 chars of a-z 0-9 _ -")
        pub = _b64_field(public_key, "public_key", P.PUBLIC_KEY_BYTES)
        sig = _b64_field(signature, "signature", P.SIGNATURE_BYTES)
        ts = _int_field(timestamp_ms, "timestamp_ms")
        opus = _read_upload(audio)
        if s.platform.account(user_id):
            _bad(f"account '{user_id}' already exists (use rekey for a new key)", 409)
        if not _fresh(s, ts):
            _bad("enrollment timestamp outside the freshness window")
        if not P.verify(pub, P.enrollment_bytes(user_id, pub, ts, opus), sig):
            _bad("enrollment signature invalid (proof of key possession failed)")
        try:
            wav, codec = decode_bytes(opus, s.tmp)
        except AudioError as e:
            _bad(f"enrollment audio: {e}")
        spoof_risk, emb = s.scorer.analyze(wav)
        thr = s.thresholds["aasist_spoof_risk"]
        flagged = spoof_risk > thr["value"]
        seconds = len(wav) / C.voxsign_config.SAMPLE_RATE
        # Only the protected template is stored; the raw embedding and audio are dropped here.
        s.templates.enroll(user_id, emb)
        del emb, wav
        s.platform.create_account(user_id, pub, flagged, spoof_risk, bitrate, codec, len(opus), seconds)
        s.platform.log("enroll", f"account '{user_id}' created ({source}), key {P.fingerprint(pub)}, "
                                 f"enrollment spoof risk {spoof_risk:.2f} vs {thr['value']:.2f}"
                                 + (" -> FLAGGED (not rejected)" if flagged else ""),
                       user_id=user_id)
        a = [x for x in s.platform.accounts() if x["user_id"] == user_id][0]
        return _public_account(s, a)

    # ---------------- rekey (S2a: same account, new key) ----------------
    @app.post("/api/rekey")
    def rekey(user_id: str = Form(...), public_key: str = Form(...), timestamp_ms: str = Form(...),
              signature: str = Form(...), reason: str = Form("rekey")):
        """Registers a new public key for an existing account, as after a SIM swap or a
        reinstall. Only proof of possession of the NEW key is required (the platform's
        re-registration is out of scope, V2), which is exactly what S2a abuses."""
        s = S()
        if not s.platform.account(user_id):
            _bad("unknown account", 404)
        pub = _b64_field(public_key, "public_key", P.PUBLIC_KEY_BYTES)
        sig = _b64_field(signature, "signature", P.SIGNATURE_BYTES)
        ts = _int_field(timestamp_ms, "timestamp_ms")
        if not _fresh(s, ts):
            _bad("rekey timestamp outside the freshness window")
        if not P.verify(pub, P.rekey_bytes(user_id, pub, ts), sig):
            _bad("rekey signature invalid")
        v = s.platform.add_key(user_id, pub, reason[:32])
        s.platform.log("rekey", f"account '{user_id}' now has key v{v} {P.fingerprint(pub)} ({reason[:32]})",
                       user_id=user_id)
        return {"user_id": user_id, "key_version": v, "fingerprint": P.fingerprint(pub)}

    # ---------------- messages ----------------
    @app.post("/api/messages")
    def send_message(sender_id: str = Form(...), recipient_id: str = Form(...), chat_id: str = Form(...),
                     timestamp_ms: str = Form(...), seq: str = Form(...), signature: str = Form(...),
                     bitrate: int = Form(0), tag: str = Form("normal"), audio: UploadFile = File(...)):
        s = S()
        if not P.valid_user_id(sender_id) or not P.valid_user_id(recipient_id):
            _bad("bad sender_id / recipient_id")
        if not P.valid_chat_id(chat_id):
            _bad("bad chat_id")
        if not s.platform.account(recipient_id):
            _bad("unknown recipient", 404)
        if not s.platform.account(sender_id):
            _bad("unknown sender", 404)
        ts = _int_field(timestamp_ms, "timestamp_ms")
        sq = _int_field(seq, "seq")
        try:
            sig = P.b64d(signature)
        except Exception:  # noqa: BLE001
            _bad("signature: not valid base64")
        opus = _read_upload(audio)
        tag = (tag or "normal")[:40]

        # Platform-side PyNaCl check (informative: the platform forwards anyway so that
        # the receiver's own check can be demonstrated).
        key = s.platform.current_key(sender_id)
        platform_ok = P.verify(bytes(key["public_key"]),
                               P.message_bytes(sender_id, recipient_id, chat_id, ts, sq, opus), sig)

        # Risk scores on the server. The stored bytes stay untouched.
        spoof_risk = hamming = seconds = codec = err = None
        try:
            wav, codec = decode_bytes(opus, s.tmp)
            seconds = len(wav) / C.voxsign_config.SAMPLE_RATE
            spoof_risk, emb = s.scorer.analyze(wav)
            hamming = s.templates.compare(sender_id, emb)
            if hamming is None:
                err = "sender has no protected template"
            del emb, wav
        except AudioError as e:
            err = str(e)
        eid = s.platform.add_envelope(sender_id, recipient_id, chat_id, ts, sq, opus, sig, platform_ok,
                                      codec, bitrate or None, seconds, spoof_risk, hamming, err, tag)
        did = s.platform.add_delivery(eid, sender_id, recipient_id, chat_id, "normal")
        s.platform.log(
            "message", f"#{did} {sender_id} -> {recipient_id} [{chat_id}] seq {sq}, {len(opus)} B Opus, "
                       f"sig {len(sig)} B, platform sig check {'ok' if platform_ok else 'FAILED'}, "
                       f"hamming {hamming if hamming is None else round(hamming, 3)}, "
                       f"spoof risk {spoof_risk if spoof_risk is None else round(spoof_risk, 2)}"
                       + (f" ({err})" if err else "") + (f" [{tag}]" if tag != "normal" else ""),
            delivery_id=did)
        return {"envelope_id": eid, "delivery_id": did, "platform_sig_ok": platform_ok,
                "spoof_risk": spoof_risk, "hamming": hamming, "analysis_error": err,
                "opus_size": len(opus), "signature_size": len(sig)}

    @app.get("/api/inbox/{user_id}")
    def inbox(user_id: str):
        """Delivers pending messages to the user's (simulated) device, runs the receiver
        checks once per delivery, and returns all results (shown and rejected)."""
        s = S()
        if not s.platform.account(user_id):
            _bad("unknown account", 404)
        exporter = app.state.exporter
        done = []  # processed in this request, exported after the lock is released
        try:
            with s.platform.lock:
                for d in s.platform.pending_deliveries(user_id):
                    r = process_delivery(s.platform, s.devices, s.thresholds, d, s.clock())
                    s.platform.set_result(d["id"], r)
                    if exporter:
                        done.append((d, r, bytes(s.platform.envelope(d["envelope_id"])["opus"])))
                    if r["label"] == "Rejected":
                        s.platform.log("rejected", f"#{d['id']} to {user_id}: REJECTED ({', '.join(r['reasons'])})",
                                       delivery_id=d["id"])
                    else:
                        extra = f" [{', '.join(r['badges'])}]" if r["badges"] else ""
                        s.platform.log("delivered", f"#{d['id']} to {user_id}: {r['label']}{extra}",
                                       delivery_id=d["id"])
        finally:
            for item in done:
                exporter.export(*item)  # never raises
        return {"user_id": user_id, "messages": s.platform.results_for(user_id),
                "contacts": {k: P.fingerprint(v) for k, v in s.devices.contacts(user_id).items()}}

    @app.get("/api/deliveries")
    def deliveries():
        return S().platform.all_deliveries()

    @app.get("/api/deliveries/{delivery_id}/audio")
    def delivery_audio(delivery_id: int):
        s = S()
        d = s.platform.delivery(delivery_id)
        if not d:
            _bad("unknown delivery", 404)
        opus = bytes(s.platform.envelope(d["envelope_id"])["opus"])
        return Response(content=opus, media_type=_sniff_type(opus))

    # ---------------- S1: replay / forward an existing signed message ----------------
    @app.post("/api/attack/replay")
    def attack_replay(req: ReplayRequest):
        """S1 ATTACK: re-delivers a stored envelope byte-exact (same signature), to the same
        chat, to another chat, or to another recipient. Nothing is re-signed."""
        s = S()
        d = s.platform.delivery(req.delivery_id)
        if not d:
            _bad("unknown delivery", 404)
        env = s.platform.envelope(d["envelope_id"])
        to = req.recipient_id or d["routed_to"]
        chat = req.chat_id or d["routed_chat"]
        if not s.platform.account(to):
            _bad("unknown recipient", 404)
        if not P.valid_chat_id(chat):
            _bad("bad chat_id")
        if to != d["routed_to"]:
            kind = "replay-other-recipient"
        elif chat != d["routed_chat"]:
            kind = "replay-other-chat"
        else:
            kind = "replay-same-chat"
        did = s.platform.add_delivery(env["id"], d["routed_from"], to, chat, kind)
        s.platform.log("attack", f"S1 {kind}: message #{d['id']} (seq {env['seq']}) re-delivered as #{did} "
                                 f"to {to} [{chat}]", delivery_id=did)
        return {"delivery_id": did, "kind": kind}

    # ---------------- receiver device actions ----------------
    @app.post("/api/device/{user_id}/accept_key")
    def accept_key(user_id: str, req: AcceptKeyRequest):
        """Receiver accepts the sender's new key after a key-change warning (re-pin)."""
        s = S()
        key = s.platform.current_key(req.sender_id)
        if not key or not s.platform.account(user_id):
            _bad("unknown account", 404)
        s.devices.pin(user_id, req.sender_id, bytes(key["public_key"]), s.clock())
        s.platform.log("device", f"{user_id} accepted the new key of {req.sender_id} "
                                 f"({P.fingerprint(bytes(key['public_key']))})")
        return {"ok": True}

    # ---------------- log and reset ----------------
    @app.get("/api/log")
    def log(after: int = 0):
        return S().platform.logs(after)

    @app.post("/api/reset")
    def reset():
        s = S()
        s.reset()
        return {"ok": True, "epoch": s.epoch}

    return app


def _make_app(stub):
    """The real app. Stub scores are fake, so they are never recorded."""
    return create_app(scorer=StubScorer() if stub else Scorer(), export_dir=None if stub else C.EXPORT_DIR)


app = _make_app(stub=os.environ.get("VOXSIGN_DEMO_STUB_MODELS") == "1")


def main():
    ap = argparse.ArgumentParser(description="VoxSign web demo")
    ap.add_argument("--port", type=int, default=C.PORT)
    ap.add_argument("--stub-models", action="store_true",
                    help="do not load AASIST/ECAPA; use fixed stub scores (UI testing only)")
    args = ap.parse_args()
    import uvicorn
    target = _make_app(stub=args.stub_models)
    print(f"VoxSign demo: http://{C.HOST}:{args.port}  (data: {C.DEMO_DIR})")
    print("Test records: " + ("off (stub models)" if args.stub_models else str(C.EXPORT_DIR)))
    uvicorn.run(target, host=C.HOST, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
