"""Canonical encoding, Ed25519 verification and Python/JS (WebCrypto) parity."""
import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from nacl.signing import SigningKey

from demo import protocol as P


def test_canonical_message_layout():
    b = P.message_bytes("a", "bc", "dm:a:bc", 1, 2, b"\x00\xff")
    item = lambda x: struct.pack(">I", len(x)) + x  # noqa: E731
    expected = (item(b"VoxSign/msg/v1") + item(b"a") + item(b"bc") + item(b"dm:a:bc")
                + item(struct.pack(">Q", 1)) + item(struct.pack(">Q", 2)) + item(b"\x00\xff"))
    assert b == expected


def test_fields_cannot_shift():
    # length prefixes: moving a character from one id to the next changes the bytes
    assert P.message_bytes("ab", "c", "x", 1, 1, b"") != P.message_bytes("a", "bc", "x", 1, 1, b"")


def test_domain_separation():
    pub = bytes(32)
    assert P.enrollment_bytes("a", pub, 1, b"x") != P.rekey_bytes("a", pub, 1)


def test_verify_roundtrip_and_tamper():
    sk = SigningKey.generate()
    data = P.message_bytes("alice", "bob", "dm:alice:bob", 123, 1, b"opus-bytes")
    sig = sk.sign(data).signature
    assert P.verify(bytes(sk.verify_key), data, sig)
    bad = bytearray(data)
    bad[-1] ^= 1
    assert not P.verify(bytes(sk.verify_key), bytes(bad), sig)
    assert not P.verify(bytes(sk.verify_key), data, sig[:-1])
    assert len(sig) == P.SIGNATURE_BYTES == 64


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_js_python_parity(tmp_path):
    """The browser module static/js/protocol.js must build the same bytes, and a
    WebCrypto Ed25519 signature must verify with PyNaCl."""
    script = Path(__file__).with_name("js_parity.mjs")
    r = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    opus = bytes(range(256)) * 3
    py = P.message_bytes("alice", "bob", "dm:alice:bob", 1731600000123, 7, opus)
    assert bytes.fromhex(out["canonical_hex"]) == py
    pub = P.b64d(out["pub"])
    assert P.verify(pub, py, P.b64d(out["sig"]))
    assert out["fingerprint"] == P.fingerprint(pub)
    enr = P.enrollment_bytes("alice", pub, 1731600000123, opus)
    assert bytes.fromhex(out["enroll_hex"]) == enr
    assert P.verify(pub, enr, P.b64d(out["enroll_sig"]))
    assert bytes.fromhex(out["rekey_hex"]) == P.rekey_bytes("alice", pub, 1731600000123)
