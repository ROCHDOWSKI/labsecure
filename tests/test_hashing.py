"""Tests unitaires : hashing.py"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from labsecure.errors import IntegrityError, LabSecError
from labsecure.hashing import (
    CHUNK_SIZE,
    bit_difference,
    digests_equal,
    read_sha256_file,
    sha256_bytes,
    sha256_file,
    verify_sha256_file,
    write_sha256_file,
)

ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"  # vecteur FIPS 180-2


def test_known_vector() -> None:
    assert sha256_bytes(b"abc") == ABC_SHA256


def test_file_hash_by_chunks_matches_bytes(tmp_path: Path) -> None:
    data = bytes(range(256)) * (CHUNK_SIZE // 64)  # plusieurs blocs
    path = tmp_path / "gros.bin"
    path.write_bytes(data)
    assert sha256_file(path) == sha256_bytes(data)


def test_digests_equal_constant_time_and_case() -> None:
    assert digests_equal(ABC_SHA256, ABC_SHA256.upper())
    assert not digests_equal(ABC_SHA256, "0" * 64)


def test_sha256_file_format_and_roundtrip(document_file: Path) -> None:
    sha_path = write_sha256_file(document_file)
    assert sha_path.name == "resultat.json.sha256"
    raw = sha_path.read_bytes()
    assert raw == f"{sha256_file(document_file)}  resultat.json\n".encode()  # format sha256sum, LF
    assert read_sha256_file(sha_path) == (sha256_file(document_file), "resultat.json")
    assert verify_sha256_file(sha_path) == sha256_file(document_file)


def test_verify_detects_modification(document_file: Path) -> None:
    sha_path = write_sha256_file(document_file)
    document_file.write_bytes(document_file.read_bytes().replace(b"1.02", b"2.10"))
    with pytest.raises(IntegrityError):
        verify_sha256_file(sha_path)


def test_binary_mode_star_prefix(tmp_path: Path) -> None:
    sha_path = tmp_path / "x.sha256"
    sha_path.write_text(f"{ABC_SHA256} *abc.txt\n")
    assert read_sha256_file(sha_path) == (ABC_SHA256, "abc.txt")


@pytest.mark.parametrize("content", ["", "pas-un-hash  fichier\n", "zz" * 32 + "  f\n", ABC_SHA256 + "\n"])
def test_invalid_sha256_file(tmp_path: Path, content: str) -> None:
    sha_path = tmp_path / "bad.sha256"
    sha_path.write_text(content)
    with pytest.raises(LabSecError):
        read_sha256_file(sha_path)


def test_bit_difference() -> None:
    assert bit_difference("00", "ff") == 8
    assert bit_difference(ABC_SHA256, ABC_SHA256) == 0


@pytest.mark.skipif(shutil.which("sha256sum") is None, reason="sha256sum absent")
def test_compatible_with_sha256sum(document_file: Path) -> None:
    write_sha256_file(document_file)
    result = subprocess.run(
        ["sha256sum", "-c", "resultat.json.sha256"], cwd=document_file.parent, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "OK" in result.stdout
