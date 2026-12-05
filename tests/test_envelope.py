"""Tests unitaires : envelope.py (scellement, ouverture, anti-rejeu)."""

from __future__ import annotations

import copy
import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from labsecure._common import b64d, b64e, canonical_json
from labsecure.encryption import encrypt, generate_content_key, wrap_key
from labsecure.envelope import (
    ALGORITHMS,
    ReplayDB,
    load_envelope,
    open_envelope,
    safe_filename,
    save_envelope,
    seal,
)
from labsecure.errors import (
    DecryptionError,
    IntegrityError,
    LabSecError,
    ReplayError,
    SignatureError,
    TrustError,
)
from labsecure.hashing import sha256_bytes
from labsecure.keys import certificate_fingerprint, public_key_fingerprint


def _seal(world, document: bytes) -> dict[str, Any]:
    return seal(document, "resultat.json", world.lab.key, world.lab.cert, world.medecin.public)


def forge(world, original: dict[str, Any], inner: dict[str, Any]) -> dict[str, Any]:
    """Attaquant : il connaît la clé PUBLIQUE du médecin, il peut donc fabriquer une enveloppe
    déchiffrable avec un contenu de son choix... mais il ne peut pas signer comme le labo."""
    env = copy.deepcopy(original)
    key = generate_content_key()
    nonce, ct = encrypt(key, canonical_json(inner), canonical_json(env["header"]))
    env.update(wrapped_key=b64e(wrap_key(world.medecin.public, key)), nonce=b64e(nonce), ciphertext=b64e(ct))
    return env


def test_structure_and_header(world, document: bytes) -> None:
    env = _seal(world, document)
    assert env["format"] == "labsec-envelope" and env["version"] == 1
    header = env["header"]
    uuid.UUID(header["doc_id"])
    assert header["created_at"].endswith("Z")
    assert header["filename"] == "resultat.json"
    assert header["algorithms"] == ALGORITHMS
    assert header["sender"]["cert_fingerprint"] == certificate_fingerprint(world.lab.cert)
    assert header["recipient"]["key_fingerprint"] == public_key_fingerprint(world.medecin.public)
    assert len(b64d(env["nonce"])) == 12
    # Confidentialité : ni le contenu ni la signature ne sont visibles dans l'enveloppe.
    text = json.dumps(env)
    assert "Glycemie" not in text and "PAT-FICTIF" not in text
    assert set(env) == {"format", "version", "header", "wrapped_key", "nonce", "ciphertext"}  # pas de signature en clair


def test_open_returns_identical_document(world, document: bytes) -> None:
    opened = open_envelope(_seal(world, document), world.medecin.key, world.lab.cert)
    assert opened.content == document
    assert opened.sha256 == sha256_bytes(document)
    assert opened.filename == "resultat.json"


def test_save_load_roundtrip(world, document: bytes, tmp_path: Path) -> None:
    path = save_envelope(_seal(world, document), tmp_path / "x.labsec")
    assert open_envelope(load_envelope(path), world.medecin.key, world.lab.cert).content == document


def test_header_modification_detected_by_gcm(world, document: bytes) -> None:
    env = _seal(world, document)
    env["header"]["filename"] = "autre.json"
    with pytest.raises(IntegrityError, match="GCM"):
        open_envelope(env, world.medecin.key, world.lab.cert)


def test_algorithm_downgrade_rejected(world, document: bytes) -> None:
    env = _seal(world, document)
    env["header"]["algorithms"]["chiffrement"] = "DES"
    with pytest.raises(IntegrityError, match="rétrogradation"):
        open_envelope(env, world.medecin.key, world.lab.cert)


def test_forged_envelope_with_recomputed_hash_fails_signature(world, document: bytes) -> None:
    env = _seal(world, document)
    inner = json.loads(_decrypt_inner(world, env))
    falsified = document.replace(b"1.02", b"2.10")
    inner.update(document=b64e(falsified), sha256=sha256_bytes(falsified))  # hash recalculé
    with pytest.raises(SignatureError):
        open_envelope(forge(world, env, inner), world.medecin.key, world.lab.cert)


def test_forged_envelope_with_old_hash_fails_integrity(world, document: bytes) -> None:
    env = _seal(world, document)
    inner = json.loads(_decrypt_inner(world, env))
    inner["document"] = b64e(document.replace(b"1.02", b"2.10"))  # hash NON recalculé
    with pytest.raises(IntegrityError, match="SHA-256"):
        open_envelope(forge(world, env, inner), world.medecin.key, world.lab.cert)


def _decrypt_inner(world, env: dict[str, Any]) -> bytes:
    from labsecure.encryption import decrypt, unwrap_key

    key = unwrap_key(world.medecin.key, b64d(env["wrapped_key"]))
    return decrypt(key, b64d(env["nonce"]), b64d(env["ciphertext"]), canonical_json(env["header"]))


def test_signature_does_not_sign_inner_only(world, document: bytes) -> None:
    """La signature couvre aussi l'en-tête : la recoller sous un autre doc_id échoue."""
    env = _seal(world, document)
    inner = json.loads(_decrypt_inner(world, env))
    env2 = copy.deepcopy(env)
    env2["header"]["doc_id"] = str(uuid.uuid4())  # nouvel en-tête (rejeu déguisé)
    with pytest.raises(SignatureError):
        open_envelope(forge(world, env2, inner), world.medecin.key, world.lab.cert)


def test_cert_pinning_in_open(world, document: bytes) -> None:
    env = _seal(world, document)
    open_envelope(env, world.medecin.key, world.lab.cert, expected_cert_fingerprint=certificate_fingerprint(world.lab.cert))
    with pytest.raises(TrustError):
        open_envelope(env, world.medecin.key, world.lab.cert, expected_cert_fingerprint="00" * 32)


def test_envelope_not_for_this_recipient(world, document: bytes) -> None:
    with pytest.raises(DecryptionError):
        open_envelope(_seal(world, document), world.autre_medecin.key, world.lab.cert)


def test_sender_key_and_cert_mismatch(world, document: bytes) -> None:
    with pytest.raises(LabSecError, match="ne correspond pas"):
        seal(document, "r.json", world.lab.key, world.autre_labo.cert, world.medecin.public)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e.pop("ciphertext"),
        lambda e: e.update(nonce="@@pas du base64@@"),
        lambda e: e.update(format="autre"),
        lambda e: e["header"].pop("doc_id"),
        lambda e: e["header"].update(doc_id="pas-un-uuid"),
        lambda e: e.update(header="texte"),
    ],
)
def test_malformed_envelope_rejected(world, document: bytes, mutate) -> None:
    env = _seal(world, document)
    mutate(env)
    with pytest.raises(IntegrityError):
        open_envelope(env, world.medecin.key, world.lab.cert)


def test_invalid_json_file(tmp_path: Path) -> None:
    bad = tmp_path / "bad.labsec"
    bad.write_text("{pas du json")
    with pytest.raises(IntegrityError):
        load_envelope(bad)


@pytest.mark.parametrize(
    "name,expected",
    [("../../etc/passwd", "passwd"), ("..\\..\\Windows\\x.json", "x.json"), ("..", "document"), ("ok.json", "ok.json")],
)
def test_safe_filename(name: str, expected: str) -> None:
    assert safe_filename(name) == expected


def test_replay_db(tmp_path: Path) -> None:
    db = ReplayDB(tmp_path / "replay.json")
    doc_id = str(uuid.uuid4())
    assert not db.contains(doc_id)
    db.check_and_register(doc_id)
    assert ReplayDB(tmp_path / "replay.json").contains(doc_id)  # persistant sur disque
    with pytest.raises(ReplayError):
        db.check_and_register(doc_id)


def test_replay_db_corrupted(tmp_path: Path) -> None:
    path = tmp_path / "replay.json"
    path.write_text("[]")
    with pytest.raises(LabSecError):
        ReplayDB(path).contains("x")


def test_invalid_document_does_not_consume_doc_id(world, document: bytes, tmp_path: Path) -> None:
    db = ReplayDB(tmp_path / "replay.json")
    env = _seal(world, document)
    with pytest.raises(DecryptionError):
        open_envelope(env, world.autre_medecin.key, world.lab.cert, replay_db=db)
    assert not db.contains(env["header"]["doc_id"])
    open_envelope(env, world.medecin.key, world.lab.cert, replay_db=db)
    assert db.contains(env["header"]["doc_id"])
