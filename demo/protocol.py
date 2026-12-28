"""Canonical byte encoding of signed objects and Ed25519 verification (PyNaCl).

The browser (static/js/protocol.js) builds exactly the same bytes and signs
them with WebCrypto Ed25519. Encoding (all integers big-endian):

    canonical = item(DOMAIN) || item(f1) || item(f2) || ...
    item(x)   = u32(len(x)) || x

Strings are UTF-8. Integers (timestamp in ms, sequence number) are encoded as
8-byte unsigned big-endian values and then wrapped by item() like any other
field. Length prefixes make the encoding unambiguous (no field can "bleed"
into the next one) and the domain string separates the three object types.

  message:    DOMAIN="VoxSign/msg/v1",    sender_id, recipient_id, chat_id,
              u64(timestamp_ms), u64(seq), opus_bytes
  enrollment: DOMAIN="VoxSign/enroll/v1", user_id, public_key(32 B),
              u64(timestamp_ms), opus_bytes
  rekey:      DOMAIN="VoxSign/rekey/v1",  user_id, new_public_key(32 B),
              u64(timestamp_ms)

The opus_bytes are the complete file produced by the recorder (WebM or Ogg
container with Opus audio), exactly as stored and forwarded by the server.
"""
import base64
import hashlib
import re
import struct

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

MSG_DOMAIN = b"VoxSign/msg/v1"
ENROLL_DOMAIN = b"VoxSign/enroll/v1"
REKEY_DOMAIN = b"VoxSign/rekey/v1"

PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64

# Validated with fullmatch(): "$" alone would also accept a trailing newline ("alice\n").
USER_ID_RE = re.compile(r"[a-z0-9_-]{1,32}")
CHAT_ID_RE = re.compile(r"[a-z0-9_.:+-]{1,64}")


def _item(b):
    return struct.pack(">I", len(b)) + b


def _u64(n):
    if not (0 <= int(n) < 2 ** 64):
        raise ValueError("integer out of range")
    return struct.pack(">Q", int(n))


def message_bytes(sender_id, recipient_id, chat_id, timestamp_ms, seq, opus):
    parts = [MSG_DOMAIN, sender_id.encode(), recipient_id.encode(), chat_id.encode(),
             _u64(timestamp_ms), _u64(seq), bytes(opus)]
    return b"".join(_item(p) for p in parts)


def enrollment_bytes(user_id, public_key, timestamp_ms, opus):
    parts = [ENROLL_DOMAIN, user_id.encode(), bytes(public_key), _u64(timestamp_ms), bytes(opus)]
    return b"".join(_item(p) for p in parts)


def rekey_bytes(user_id, new_public_key, timestamp_ms):
    parts = [REKEY_DOMAIN, user_id.encode(), bytes(new_public_key), _u64(timestamp_ms)]
    return b"".join(_item(p) for p in parts)


def verify(public_key, data, signature):
    """True if signature is a valid Ed25519 signature of data under public_key."""
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        VerifyKey(bytes(public_key)).verify(bytes(data), bytes(signature))
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def fingerprint(public_key):
    """Short human-readable key fingerprint (first 8 bytes of SHA-256, hex, grouped)."""
    h = hashlib.sha256(bytes(public_key)).hexdigest()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


def b64d(s):
    return base64.b64decode(s, validate=True)


def b64e(b):
    return base64.b64encode(bytes(b)).decode()


def valid_user_id(u):
    return isinstance(u, str) and USER_ID_RE.fullmatch(u) is not None


def valid_chat_id(c):
    return isinstance(c, str) and CHAT_ID_RE.fullmatch(c) is not None


def default_chat_id(a, b):
    x, y = sorted([a, b])
    return f"dm:{x}:{y}"
