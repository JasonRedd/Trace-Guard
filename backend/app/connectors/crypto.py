"""Seal connector secrets before they are stored.

Webhook secrets (API tokens in headers, webhook secrets) are sealed with the
standard library only: an HMAC-SHA256 keystream (counter mode) plus an
HMAC-SHA256 tag over the nonce and the ciphertext (encrypt-then-MAC).

The master key comes from ``CONNECTOR_SECRET_KEY`` (a passphrase, hashed to
32 bytes). When that variable is empty, a random key is created once in
``CONNECTOR_KEY_FILE`` (default ``backend/.connector.key``, mode 0600). Set
``CONNECTOR_SECRET_KEY`` in production so every API process shares the key.
The sealed value is never returned by the API or written to a log.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets

from .. import config

_PREFIX = "enc:v1:"
_NONCE_BYTES = 16
_TAG_BYTES = 32


def _master_key() -> bytes:
    raw = (config.CONNECTOR_SECRET_KEY or "").strip()
    if raw:
        return hashlib.sha256(raw.encode("utf-8")).digest()
    path = config.CONNECTOR_KEY_FILE
    try:
        with open(path, "rb") as handle:
            data = handle.read().strip()
        if len(data) >= 32:
            return data[:32]
    except FileNotFoundError:
        pass
    key = secrets.token_bytes(32)
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    return key


def _derived_keys() -> tuple[bytes, bytes]:
    master = _master_key()
    enc_key = hmac.new(master, b"traceguard-connector-enc", hashlib.sha256).digest()
    mac_key = hmac.new(master, b"traceguard-connector-mac", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(
            hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        )
        counter += 1
    return bytes(out[:length])


def is_sealed(value: object) -> bool:
    return isinstance(value, str) and value.startswith(_PREFIX)


def seal(plain: str) -> str:
    enc_key, mac_key = _derived_keys()
    data = plain.encode("utf-8")
    nonce = secrets.token_bytes(_NONCE_BYTES)
    cipher = bytes(a ^ b for a, b in zip(data, _keystream(enc_key, nonce, len(data))))
    tag = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(nonce + cipher + tag).decode("ascii")
    return _PREFIX + token


def unseal(token: str) -> str:
    if not is_sealed(token):
        raise ValueError("The stored secret is not sealed.")
    enc_key, mac_key = _derived_keys()
    raw = base64.urlsafe_b64decode(token[len(_PREFIX):].encode("ascii"))
    if len(raw) < _NONCE_BYTES + _TAG_BYTES:
        raise ValueError("The stored secret is too short.")
    nonce = raw[:_NONCE_BYTES]
    cipher = raw[_NONCE_BYTES:-_TAG_BYTES]
    tag = raw[-_TAG_BYTES:]
    expected = hmac.new(mac_key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("The stored secret could not be verified.")
    data = bytes(a ^ b for a, b in zip(cipher, _keystream(enc_key, nonce, len(cipher))))
    return data.decode("utf-8")
