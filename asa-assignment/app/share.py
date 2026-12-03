"""Helpers for the Shared Report Link feature.

Design notes
------------
* Tokens come from ``secrets.token_urlsafe(32)``: 256 bits from the OS CSPRNG,
  so they cannot be guessed or enumerated.
* Only ``sha256(token)`` is persisted. The raw token exists once, in the API
  response to the owner. A stolen DB dump therefore yields no working links.
  A fast hash is fine here (unlike for passwords) because the input already
  has 256 bits of entropy, so there is nothing to brute-force.
* Expiry is enforced server-side on every read; nothing in the token itself is
  trusted.
"""

import hashlib
import secrets
from datetime import datetime, timedelta

from config import SHARE_LINK_TTL_HOURS

TOKEN_BYTES = 32


def generate_token() -> str:
    return secrets.token_urlsafe(TOKEN_BYTES)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def expiry_from_now() -> datetime:
    return datetime.utcnow() + timedelta(hours=SHARE_LINK_TTL_HOURS)


def is_expired(expires_at: datetime) -> bool:
    return datetime.utcnow() >= expires_at
