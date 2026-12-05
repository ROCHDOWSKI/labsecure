"""Tests unitaires : keys.py"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from labsecure.errors import LabSecError, TrustError
from labsecure.keys import (
    PASSPHRASE_ENV,
    RSA_KEY_SIZE,
    certificate_common_name,
    certificate_fingerprint,
    check_certificate,
    format_fingerprint,
    generate_identity,
    get_passphrase,
    load_private_key,
    load_public_key,
    normalize_fingerprint,
    public_key_fingerprint,
    save_private_key,
)


def test_key_size_and_files(world) -> None:
    assert world.lab.key.key_size == RSA_KEY_SIZE
    for path in world.lab.paths.values():
        assert path.exists()


def test_private_key_is_encrypted_on_disk(world) -> None:
    pem = world.lab.paths["private"].read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in pem
    assert world.passphrase.encode() not in pem


def test_wrong_passphrase_rejected(world) -> None:
    with pytest.raises(LabSecError, match="mot de passe"):
        load_private_key(world.lab.paths["private"], b"mauvais-mot-de-passe")


def test_load_with_env_passphrase(world) -> None:
    key = load_private_key(world.lab.paths["private"])  # LABSEC_PASSPHRASE défini par la fixture
    assert public_key_fingerprint(key.public_key()) == public_key_fingerprint(world.lab.public)


def test_passphrase_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(PASSPHRASE_ENV, "court")
    assert get_passphrase() == b"court"  # chargement : pas de longueur minimale
    with pytest.raises(LabSecError, match="trop court"):
        get_passphrase(confirm=True)  # création : 8 caractères minimum
    monkeypatch.setenv(PASSPHRASE_ENV, "")
    with pytest.raises(LabSecError):
        get_passphrase()


def test_passphrase_getpass_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(PASSPHRASE_ENV, raising=False)
    answers = iter(["secret-123", "autre-chose"])
    monkeypatch.setattr("labsecure.keys.getpass.getpass", lambda prompt="": next(answers))
    with pytest.raises(LabSecError, match="correspondent"):
        get_passphrase(confirm=True)


def test_public_key_from_cert_equals_public_pem(world) -> None:
    from_cert = load_public_key(world.lab.paths["cert"])
    assert public_key_fingerprint(from_cert) == public_key_fingerprint(world.lab.public)


def test_certificate_content_and_pinning(world) -> None:
    cert = world.lab.cert
    assert "FICTIF" in certificate_common_name(cert)
    fp = certificate_fingerprint(cert)
    assert len(fp) == 64
    check_certificate(cert)  # auto-signature + validité
    check_certificate(cert, fp)
    check_certificate(cert, format_fingerprint(fp))  # format AB:CD:.. accepté
    with pytest.raises(TrustError, match="INATTENDUE"):
        check_certificate(cert, certificate_fingerprint(world.autre_labo.cert))


def test_expired_certificate_rejected(world) -> None:
    future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=4000)
    with pytest.raises(TrustError, match="validité"):
        check_certificate(world.lab.cert, now=future)


def test_fingerprint_helpers() -> None:
    assert normalize_fingerprint("AB:cd ef") == "abcdef"
    assert format_fingerprint("abcdef") == "AB:CD:EF"


def test_generate_identity_refuses_overwrite_and_bad_name(world, tmp_path: Path) -> None:
    with pytest.raises(LabSecError, match="existent"):
        generate_identity("lab", world.keys_dir, world.passphrase.encode())
    with pytest.raises(LabSecError, match="invalide"):
        generate_identity("../evil", tmp_path, world.passphrase.encode())


def test_unencrypted_key_refused(world, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization

    clear = tmp_path / "clair.pem"
    clear.write_bytes(
        world.lab.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    with pytest.raises(LabSecError):
        load_private_key(clear, b"nimporte-quoi")


def test_save_private_key_roundtrip(world, tmp_path: Path) -> None:
    path = save_private_key(world.medecin.key, tmp_path / "k.pem", b"un-mot-de-passe")
    assert public_key_fingerprint(load_private_key(path, b"un-mot-de-passe").public_key()) == public_key_fingerprint(
        world.medecin.public
    )
