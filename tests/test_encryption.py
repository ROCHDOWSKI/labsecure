"""Tests unitaires : encryption.py"""

from __future__ import annotations

import pytest

from labsecure.encryption import (
    AES_KEY_BYTES,
    NONCE_BYTES,
    decrypt,
    encrypt,
    generate_content_key,
    unwrap_key,
    wrap_key,
)
from labsecure.errors import DecryptionError, IntegrityError


def test_roundtrip_with_aad() -> None:
    key = generate_content_key()
    assert len(key) == AES_KEY_BYTES
    nonce, ct = encrypt(key, b"resultat confidentiel", b"en-tete")
    assert len(nonce) == NONCE_BYTES
    assert b"resultat" not in ct
    assert decrypt(key, nonce, ct, b"en-tete") == b"resultat confidentiel"


def test_nonce_and_ciphertext_change_each_time() -> None:
    key = generate_content_key()
    n1, c1 = encrypt(key, b"x", b"")
    n2, c2 = encrypt(key, b"x", b"")
    assert n1 != n2 and c1 != c2


def test_modified_ciphertext_rejected() -> None:
    key = generate_content_key()
    nonce, ct = encrypt(key, b"donnees", b"aad")
    tampered = bytes([ct[0] ^ 0x01]) + ct[1:]
    with pytest.raises(IntegrityError, match="GCM"):
        decrypt(key, nonce, tampered, b"aad")


def test_modified_aad_rejected() -> None:
    key = generate_content_key()
    nonce, ct = encrypt(key, b"donnees", b'{"filename":"a.json"}')
    with pytest.raises(IntegrityError):
        decrypt(key, nonce, ct, b'{"filename":"b.json"}')


def test_wrong_aes_key_rejected() -> None:
    nonce, ct = encrypt(generate_content_key(), b"donnees", b"")
    with pytest.raises(IntegrityError):
        decrypt(generate_content_key(), nonce, ct, b"")


def test_malformed_nonce_rejected() -> None:
    key = generate_content_key()
    _, ct = encrypt(key, b"donnees", b"")
    with pytest.raises(IntegrityError, match="mal formée"):
        decrypt(key, b"court", ct, b"")


def test_wrap_unwrap(world) -> None:
    key = generate_content_key()
    wrapped = wrap_key(world.medecin.public, key)
    assert len(wrapped) == 384
    assert unwrap_key(world.medecin.key, wrapped) == key


def test_unwrap_with_wrong_private_key(world) -> None:
    wrapped = wrap_key(world.medecin.public, generate_content_key())
    with pytest.raises(DecryptionError):
        unwrap_key(world.autre_medecin.key, wrapped)
