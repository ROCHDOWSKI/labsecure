"""Tests unitaires : signing.py (+ compatibilité OpenSSL)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from labsecure.errors import SignatureError
from labsecure.signing import (
    openssl_verify_command,
    sign_bytes,
    sign_file,
    verify_bytes,
    verify_file,
)


def test_sign_verify_bytes(world) -> None:
    sig = sign_bytes(world.lab.key, b"message")
    assert len(sig) == 384  # RSA-3072 -> 3072 bits = 384 octets
    verify_bytes(world.lab.public, b"message", sig)


def test_pss_is_probabilistic(world) -> None:
    assert sign_bytes(world.lab.key, b"m") != sign_bytes(world.lab.key, b"m")


def test_tampered_data_rejected(world) -> None:
    sig = sign_bytes(world.lab.key, b"glycemie 1.02")
    with pytest.raises(SignatureError):
        verify_bytes(world.lab.public, b"glycemie 2.10", sig)


def test_wrong_public_key_rejected(world) -> None:
    sig = sign_bytes(world.lab.key, b"message")
    with pytest.raises(SignatureError):
        verify_bytes(world.autre_labo.public, b"message", sig)


def test_truncated_signature_rejected(world) -> None:
    sig = sign_bytes(world.lab.key, b"message")
    with pytest.raises(SignatureError):
        verify_bytes(world.lab.public, b"message", sig[:-1])


def test_sign_file_is_raw_and_matches_bytes_api(world, document_file: Path) -> None:
    sig_path = sign_file(world.lab.key, document_file)
    assert sig_path.name == "resultat.json.sig"
    sig = sig_path.read_bytes()
    assert len(sig) == 384
    verify_file(world.lab.public, document_file)
    # La signature d'un fichier (pré-hachée par blocs) = signature des octets complets.
    verify_bytes(world.lab.public, document_file.read_bytes(), sig)


def test_verify_file_detects_modification(world, document_file: Path) -> None:
    sign_file(world.lab.key, document_file)
    document_file.write_bytes(document_file.read_bytes().replace(b"1.02", b"2.10"))
    with pytest.raises(SignatureError):
        verify_file(world.lab.public, document_file)


# --------------------------------------------------------------------------- OpenSSL
openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl absent")


@openssl
def test_openssl_verifies_our_signature(world, document_file: Path) -> None:
    sig_path = sign_file(world.lab.key, document_file)
    cmd = openssl_verify_command(world.lab.paths["public"], sig_path, document_file)
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "Verified OK" in result.stdout


@openssl
def test_openssl_rejects_modified_file(world, document_file: Path) -> None:
    sig_path = sign_file(world.lab.key, document_file)
    document_file.write_bytes(document_file.read_bytes().replace(b"1.02", b"2.10"))
    result = subprocess.run(
        openssl_verify_command(world.lab.paths["public"], sig_path, document_file), capture_output=True, text=True
    )
    assert result.returncode != 0
    assert "Verification failure" in result.stdout + result.stderr


@openssl
def test_openssl_with_public_key_extracted_from_certificate(world, document_file: Path, tmp_path: Path) -> None:
    pub = tmp_path / "pub_from_cert.pem"
    extract = subprocess.run(
        ["openssl", "x509", "-in", str(world.lab.paths["cert"]), "-pubkey", "-noout", "-out", str(pub)],
        capture_output=True,
        text=True,
    )
    assert extract.returncode == 0, extract.stderr
    sig_path = sign_file(world.lab.key, document_file)
    result = subprocess.run(openssl_verify_command(pub, sig_path, document_file), capture_output=True, text=True)
    assert result.returncode == 0 and "Verified OK" in result.stdout
