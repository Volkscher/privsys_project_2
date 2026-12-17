"""
envelope.py — Fixed-Length Opaque Message Envelope for Part 3 N-1 Defenses
==========================================================================
Produces fixed-size (128-character base64 = 96 raw bytes) opaque payloads
for honest client messages, mix-generated dummies, and heartbeat loop
messages so that an adversary inspecting JSON bodies cannot distinguish
cover or heartbeat traffic from real user messages by length or syntax.

Wire format inside the 96-byte payload:
    [16-byte nonce][64-byte XOR-stream ciphertext][16-byte HMAC-SHA256 tag]

Note: This is a lightweight educational authenticated-encryption envelope
built strictly from Python's standard library (hashlib/hmac) so no extra
packages are needed.
"""

import base64
import hashlib
import hmac
import json
import os
from typing import Optional

PAYLOAD_BYTES = 96
NONCE_LEN = 16
PT_LEN = 64
TAG_LEN = 16
B64_LEN = 128  # base64(96 bytes) == 128 ASCII characters

DEFAULT_DEMO_SECRET = "privsys-proj2-mix-demo-secret"
DEFAULT_HB_SECRET = "privsys-proj2-heartbeat-secret"


def _derive_keys(secret: str, context: str) -> tuple[bytes, bytes]:
    enc_key = hashlib.sha256(f"enc:{context}:{secret}".encode()).digest()
    mac_key = hashlib.sha256(f"mac:{context}:{secret}".encode()).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return b"".join(blocks)[:length]


def _seal(obj: dict, secret: str, context: str) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if len(raw) > PT_LEN - 2:
        raw = raw[: PT_LEN - 2]
    padded = len(raw).to_bytes(2, "big") + raw + os.urandom(PT_LEN - 2 - len(raw))

    enc_key, mac_key = _derive_keys(secret, context)
    nonce = os.urandom(NONCE_LEN)
    stream = _keystream(enc_key, nonce, PT_LEN)
    ct = bytes(a ^ b for a, b in zip(padded, stream))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()[:TAG_LEN]
    return base64.b64encode(nonce + ct + tag).decode("ascii")


def _unseal(b64_body: str, secret: str, context: str) -> Optional[dict]:
    if not isinstance(b64_body, str) or len(b64_body) != B64_LEN:
        return None
    try:
        blob = base64.b64decode(b64_body.encode("ascii"), validate=True)
    except Exception:
        return None
    if len(blob) != PAYLOAD_BYTES:
        return None

    nonce = blob[:NONCE_LEN]
    ct = blob[NONCE_LEN : NONCE_LEN + PT_LEN]
    tag = blob[NONCE_LEN + PT_LEN :]

    enc_key, mac_key = _derive_keys(secret, context)
    expected = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()[:TAG_LEN]
    if not hmac.compare_digest(tag, expected):
        return None

    stream = _keystream(enc_key, nonce, PT_LEN)
    padded = bytes(a ^ b for a, b in zip(ct, stream))
    length = int.from_bytes(padded[:2], "big")
    if length > PT_LEN - 2:
        return None
    try:
        return json.loads(padded[2 : 2 + length].decode("utf-8"))
    except Exception:
        return None


def seal_user_message(
    sender: str, recipient: str, body: str, secret: str = DEFAULT_DEMO_SECRET
) -> str:
    """Seal sender + plaintext body for `recipient` into a 128-char opaque string."""
    return _seal({"f": sender, "m": body}, secret, f"user:{recipient}")


def unseal_user_message(
    b64_body: str, recipient: str, secret: str = DEFAULT_DEMO_SECRET
) -> Optional[tuple[str, str]]:
    """Return (sender, plaintext_body) if `b64_body` is addressed to `recipient`, else None."""
    obj = _unseal(b64_body, secret, f"user:{recipient}")
    if obj is None or "f" not in obj or "m" not in obj:
        return None
    return str(obj["f"]), str(obj["m"])


def make_mix_dummy_body() -> str:
    """Generate a 128-char base64 random payload indistinguishable from sealed traffic."""
    return base64.b64encode(os.urandom(PAYLOAD_BYTES)).decode("ascii")


def seal_heartbeat(hb_id: str, seq: int, hb_secret: str = DEFAULT_HB_SECRET) -> str:
    """Seal a heartbeat loop token into the exact same 128-char opaque format."""
    return _seal({"hb": hb_id, "seq": seq}, hb_secret, "heartbeat")


def unseal_heartbeat(b64_body: str, hb_secret: str = DEFAULT_HB_SECRET) -> Optional[dict]:
    """Return {'hb': hb_id, 'seq': seq} if `b64_body` is a valid heartbeat, else None."""
    obj = _unseal(b64_body, hb_secret, "heartbeat")
    if obj is None or "hb" not in obj:
        return None
    return obj
