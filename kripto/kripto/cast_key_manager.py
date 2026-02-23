"""
Deterministic CAST-128 key derivation with built-in Avalanche Effect support.

Usage:
- get_main_key(password) -> PBKDF2-HMAC-SHA256 16-byte key
- get_ae_key(password)  -> flip 1 bit from main key (deterministic)
- flip_one_bit(key)     -> flip 1 bit on an existing key
- CastKeyManager        -> object-oriented helper for the same operations
"""

from dataclasses import dataclass
from typing import Tuple

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2

# Deterministic parameters (do not change unless you want to invalidate keys)
CAST_SALT = b"cast_gui_salt_2025"
PBKDF2_ITERS = 100_000
KEY_LEN_BYTES = 16  # 128-bit key for CAST-128
DEFAULT_BYTE_INDEX = 0  # flip the least significant bit of the first byte
DEFAULT_BIT_INDEX = 0


def _derive_key(password: str) -> bytes:
    """Derive a 16-byte key from password using PBKDF2-HMAC-SHA256."""
    if password is None:
        raise ValueError("Password must not be None.")
    return PBKDF2(
        password.encode("utf-8"),
        CAST_SALT,
        dkLen=KEY_LEN_BYTES,
        count=PBKDF2_ITERS,
        hmac_hash_module=SHA256,
    )


def flip_one_bit(key: bytes, byte_index: int = DEFAULT_BYTE_INDEX, bit_index: int = DEFAULT_BIT_INDEX) -> bytes:
    """
    Return a copy of `key` with exactly one bit flipped.

    - `byte_index` is modulo key length so any index is accepted.
    - `bit_index` must be in [0, 7], where 0 is the least significant bit.
    """
    if not key:
        raise ValueError("Key is empty; cannot flip a bit.")
    if not (0 <= bit_index <= 7):
        raise ValueError("bit_index must be between 0 and 7.")

    idx = byte_index % len(key)
    modified = bytearray(key)
    modified[idx] ^= 1 << bit_index
    return bytes(modified)


def get_main_key(password: str) -> bytes:
    """Public API: derive the main CAST-128 key from password."""
    return _derive_key(password)


def get_ae_key(password: str, byte_index: int = DEFAULT_BYTE_INDEX, bit_index: int = DEFAULT_BIT_INDEX) -> bytes:
    """
    Public API: derive the Avalanche Effect key from password.
    The AE key differs from the main key by exactly one flipped bit.
    """
    base_key = get_main_key(password)
    return flip_one_bit(base_key, byte_index=byte_index, bit_index=bit_index)


def get_key_pair(
    password: str,
    byte_index: int = DEFAULT_BYTE_INDEX,
    bit_index: int = DEFAULT_BIT_INDEX,
) -> Tuple[bytes, bytes]:
    """Return (main_key, ae_key) for convenience."""
    main_key = get_main_key(password)
    return main_key, flip_one_bit(main_key, byte_index=byte_index, bit_index=bit_index)


@dataclass(frozen=True)
class CastKeyPair:
    """Container for a main key and its 1-bit-different AE key."""

    main_key: bytes
    ae_key: bytes


class CastKeyManager:
    """
    Object-oriented helper to generate deterministic key pairs for CAST-128.

    Example:
    >>> manager = CastKeyManager()
    >>> keys = manager.generate("password123")
    >>> keys.main_key  # PBKDF2-HMAC-SHA256 key
    >>> keys.ae_key    # same key with 1 bit flipped
    """

    def __init__(self, byte_index: int = DEFAULT_BYTE_INDEX, bit_index: int = DEFAULT_BIT_INDEX):
        self.byte_index = byte_index
        self.bit_index = bit_index

    def derive_main_key(self, password: str) -> bytes:
        return get_main_key(password)

    def derive_ae_key(self, password: str) -> bytes:
        return get_ae_key(password, byte_index=self.byte_index, bit_index=self.bit_index)

    def derive_ae_from_key(self, base_key: bytes) -> bytes:
        return flip_one_bit(base_key, byte_index=self.byte_index, bit_index=self.bit_index)

    def generate(self, password: str) -> CastKeyPair:
        main_key = self.derive_main_key(password)
        ae_key = self.derive_ae_from_key(main_key)
        return CastKeyPair(main_key=main_key, ae_key=ae_key)


# --- Minimal integration helper for CAST-128 encryption/decryption (CBC) ---
def build_cast_cipher(password: str, iv: bytes, mode=None) -> "CAST":
    """
    Convenience factory: create a CAST cipher using the derived main key.
    Example:
        iv = b"12345678"  # 8-byte IV for CAST
        cipher = build_cast_cipher("my-pass", iv)
        enc = cipher.encrypt(pad8(b"secret"))
    """
    from Crypto.Cipher import CAST  # local import to avoid heavy dependency at import time

    mode = CAST.MODE_CBC if mode is None else mode
    if len(iv) != 8:
        raise ValueError("CAST-128 CBC requires an 8-byte IV.")
    key = get_main_key(password)
    return CAST.new(key, mode, iv)


def pad8(data: bytes) -> bytes:
    """PKCS#7 padding for CAST-128 (8-byte blocks)."""
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len]) * pad_len


def unpad8(data: bytes) -> bytes:
    """Remove PKCS#7 padding for CAST-128 (8-byte blocks)."""
    if not data:
        return data
    pad_len = data[-1]
    if 1 <= pad_len <= 8 and data.endswith(bytes([pad_len]) * pad_len):
        return data[:-pad_len]
    raise ValueError("Invalid padding.")

