"""Permanent record of the processed deliveries: one CSV row and one WAV per delivery.

Output folder (create_app's export_dir; the real app uses demo_config.EXPORT_DIR):
    demo_tests.csv      one row per delivery (Excel friendly: UTF-8 with BOM, CRLF)
    audio/*.wav        the message audio, decoded from the stored Opus bytes

The folder is append only: nothing here deletes or rewrites old records, and
"Reset demo" does not touch it. A failure never reaches the caller (the inbox
request); it is reported on the console and in the demo's server log.
"""
import csv
import io
import logging
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path

CSV_NAME = "demo_tests.csv"
AUDIO_DIR = "audio"
HEADER = ["no", "time", "sender", "recipient", "chat", "scenario", "delivery", "label", "reject_reason",
          "badges", "voiceprint_distance", "spoof_risk", "seconds", "audio_file"]
NO_AUDIO = "(audio not decodable)"
FFMPEG_TIMEOUT_S = 30

logger = logging.getLogger("voxsign.demo.export")


def _num(value, digits):
    return "" if value is None else str(round(float(value), digits))


def _safe(text):
    """The scenario tag is free text from the client: keep only file name safe characters."""
    return re.sub(r"[^A-Za-z0-9_-]+", "-", str(text)).strip("-") or "x"


def _csv_line(values):
    buf = io.StringIO()
    csv.writer(buf).writerow(values)  # default dialect ends the line with CRLF
    return buf.getvalue()


class DeliveryExporter:
    def __init__(self, export_dir, on_error=None):
        self.dir = Path(export_dir)
        self.on_error = on_error      # callable(text), e.g. the platform log
        self._lock = threading.Lock()  # one CSV writer at a time

    def export(self, delivery, result, opus):
        """Records one processed delivery. Never raises."""
        try:
            created = time.localtime(delivery["created_ms"] / 1000)
            audio = self._save_audio(delivery, result, created, opus)
        except Exception as e:  # noqa: BLE001
            # Keep the row even if the WAV could not be saved (disk full, ffmpeg missing).
            self._report(f"#{delivery['id']}: WAV not saved: {e!r}")
            audio = NO_AUDIO
        row = None
        try:
            row = self._row(delivery, result, audio)
            self._append(row)
        except Exception as e:  # noqa: BLE001
            self._report(f"#{delivery['id']}: CSV row not saved: {e!r}; row: {row}")

    # ---------- helpers ----------
    def _report(self, text):
        try:
            logger.error("test record export: %s", text)
            if self.on_error:
                self.on_error(text)
        except Exception:  # noqa: BLE001
            pass  # reporting must not break the request either

    def _row(self, d, r, audio):
        created = time.localtime(d["created_ms"] / 1000)
        return [d["id"], time.strftime("%Y-%m-%d %H:%M:%S", created), r["from"], r["to"], r["chat"],
                r["tag"], r["kind"], r["label"], ";".join(r["reasons"]), ";".join(r["badges"]),
                _num(r["risks"]["hamming"]["value"], 3), _num(r["risks"]["spoof_risk"]["value"], 2),
                _num(r["seconds"], 1), audio]

    def _save_audio(self, d, r, created, opus):
        """Saves the WAV and returns its file name, or NO_AUDIO if the bytes do not decode."""
        wav = self._decode(opus)
        if wav is None:
            return NO_AUDIO
        folder = self.dir / AUDIO_DIR
        folder.mkdir(parents=True, exist_ok=True)
        # Date and time first: delivery ids restart at 1 after "Reset demo".
        stem = "_".join([time.strftime("%Y%m%d_%H%M%S", created), f"{d['id']:03d}",
                         _safe(r["from"]), _safe(r["to"]), _safe(r["tag"])])
        n = 1
        while True:
            path = folder / (f"{stem}.wav" if n == 1 else f"{stem}_{n}.wav")
            try:
                f = open(path, "xb")  # exclusive: never overwrites an existing recording
                break
            except FileExistsError:
                n += 1
        try:
            with f:
                f.write(wav)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        return path.name

    @staticmethod
    def _decode(opus):
        """Stored bytes -> bytes of a mono WAV, or None if ffmpeg cannot decode them.
        Works in a temporary folder, so the export folder never holds a partial file."""
        with tempfile.TemporaryDirectory(prefix="voxsign_export_") as t:
            src, out = Path(t) / "in.bin", Path(t) / "out.wav"
            src.write_bytes(opus)
            r = subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-y", "-i", str(src), "-vn", "-ac", "1",
                                "-c:a", "pcm_s16le", str(out)],
                               capture_output=True, timeout=FFMPEG_TIMEOUT_S)
            if r.returncode != 0 or not out.exists():
                return None
            data = out.read_bytes()
        at = data.find(b"data")
        has_samples = at >= 0 and int.from_bytes(data[at + 4:at + 8], "little") > 0
        return data if has_samples else None

    def _append(self, row):
        path = self.dir / CSV_NAME
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            text = _csv_line(row)
            if not path.exists() or path.stat().st_size == 0:
                data = (_csv_line(HEADER) + text).encode("utf-8-sig")  # BOM only here
            else:
                data = text.encode("utf-8")
                with open(path, "rb") as f:
                    f.seek(-1, 2)
                    if f.read(1) not in (b"\n", b"\r"):  # last line left open by another editor
                        data = b"\r\n" + data
            with open(path, "ab") as f:
                f.write(data)
