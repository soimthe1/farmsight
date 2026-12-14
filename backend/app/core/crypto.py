"""Symmetric encryption for stored WinRM credentials.

The key is derived from the JWT secret so there is one secret to rotate, not
two. Rotating it invalidates stored credentials by design - they must be
re-entered, which is the correct behaviour when the master secret changes.
"""
from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from app.core.config import settings


def _key() -> bytes:
    digest = hashlib.sha256(settings.security.jwt_secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt(plaintext: str) -> str:
    return Fernet(_key()).encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(ciphertext: str) -> str:
    try:
        return Fernet(_key()).decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise ValueError(
            "Stored credential could not be decrypted. This usually means the "
            "JWT secret changed; re-enter the credential."
        ) from exc
