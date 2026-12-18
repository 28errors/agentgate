"""AES-256-GCM at rest for vault rows and the broker token cache."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

_KEYS = {}


def _aes():
    p = config.keys_dir() / "master.key"
    k = _KEYS.get(str(p))
    if k is not None:
        return k
    if not p.exists():
        p.write_bytes(os.urandom(32))
    k = AESGCM(p.read_bytes())
    _KEYS[str(p)] = k
    return k


def enc(text):
    nonce = os.urandom(12)
    ct = _aes().encrypt(nonce, text.encode(), None)
    return base64.b64encode(nonce + ct).decode()


def dec(blob):
    raw = base64.b64decode(blob.encode() if isinstance(blob, str) else blob)
    return _aes().decrypt(raw[:12], raw[12:], None).decode()
