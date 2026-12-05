"""Scénarios du cahier des charges : T1 à T9."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from labsecure.audit import AuditLog, verify_audit_log
from labsecure.envelope import ReplayDB, open_envelope, seal
from labsecure.errors import (
    DecryptionError,
    IntegrityError,
    ReplayError,
    SignatureError,
    TrustError,
)
from labsecure.hashing import (
    bit_difference,
    sha256_bytes,
    sha256_file,
    verify_sha256_file,
    write_sha256_file,
)
from labsecure.signing import sign_file, verify_file


def _seal(world, document: bytes) -> dict:
    return seal(document, "resultat.json", world.lab.key, world.lab.cert, world.medecin.public)


def test_T1_nominal(world, document: bytes, tmp_path: Path) -> None:
    """T1 : seal -> open -> VALIDE, document identique."""
    opened = open_envelope(_seal(world, document), world.medecin.key, world.lab.cert,
                           replay_db=ReplayDB(tmp_path / "replay.json"))
    assert opened.content == document


def test_T2_value_modified(world, document_file: Path) -> None:
    """T2 : glycémie 1.02 -> 2.10 : empreinte différente ET signature invalide."""
    before = sha256_file(document_file)
    sha_path = write_sha256_file(document_file)
    sign_file(world.lab.key, document_file)

    document_file.write_bytes(document_file.read_bytes().replace(b"1.02", b"2.10"))

    assert sha256_file(document_file) != before
    with pytest.raises(IntegrityError):
        verify_sha256_file(sha_path)
    with pytest.raises(SignatureError):
        verify_file(world.lab.public, document_file)


def test_T3_ciphertext_byte_flipped(world, document: bytes) -> None:
    """T3 : un octet du chiffré modifié -> rejet par le tag GCM."""
    env = _seal(world, document)
    ct = bytearray(base64.b64decode(env["ciphertext"]))
    ct[len(ct) // 2] ^= 0x01
    env["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    with pytest.raises(IntegrityError, match="GCM"):
        open_envelope(env, world.medecin.key, world.lab.cert)


def test_T4_other_lab_certificate(world, document: bytes) -> None:
    """T4 : vérification avec le certificat d'un autre labo -> rejet."""
    with pytest.raises(TrustError):
        open_envelope(_seal(world, document), world.medecin.key, world.autre_labo.cert)


def test_T4b_envelope_signed_by_other_lab(world, document: bytes) -> None:
    """T4 (variante) : un autre labo envoie au médecin ; le médecin n'a confiance qu'en son labo."""
    env = seal(document, "resultat.json", world.autre_labo.key, world.autre_labo.cert, world.medecin.public)
    with pytest.raises(TrustError):
        open_envelope(env, world.medecin.key, world.lab.cert)


def test_T5_wrong_recipient_key(world, document: bytes) -> None:
    """T5 : mauvaise clé privée du destinataire -> échec du déchiffrement."""
    with pytest.raises(DecryptionError):
        open_envelope(_seal(world, document), world.autre_medecin.key, world.lab.cert)


def test_T6_attacker_recomputes_sha256(world, document_file: Path) -> None:
    """T6 : fichier modifié ET .sha256 recalculé : hash « OK » mais signature invalide."""
    sign_file(world.lab.key, document_file)
    document_file.write_bytes(document_file.read_bytes().replace(b"1.02", b"2.10"))
    sha_path = write_sha256_file(document_file)  # l'attaquant recalcule l'empreinte

    verify_sha256_file(sha_path)  # ne lève rien : le hash seul ne protège pas
    with pytest.raises(SignatureError):
        verify_file(world.lab.public, document_file)


def test_T7_avalanche_effect(document: bytes) -> None:
    """T7 : 1 caractère changé -> empreintes totalement différentes (~50 % des bits)."""
    h1 = sha256_bytes(document)
    h2 = sha256_bytes(document.replace(b"1.02", b"1.03"))
    assert h1 != h2
    diff = bit_difference(h1, h2)
    assert 80 <= diff <= 176  # ~128 bits sur 256 attendus
    differing_hex = sum(a != b for a, b in zip(h1, h2))
    assert differing_hex > 48  # la grande majorité des 64 caractères changent


def test_T8_replay(world, document: bytes, tmp_path: Path) -> None:
    """T8 : rejeu du même document -> rejeté."""
    env = _seal(world, document)
    db = ReplayDB(tmp_path / "replay.json")
    open_envelope(env, world.medecin.key, world.lab.cert, replay_db=db)
    with pytest.raises(ReplayError):
        open_envelope(env, world.medecin.key, world.lab.cert, replay_db=db)


def test_T9_audit_log_tampered(tmp_path: Path) -> None:
    """T9 : journal d'audit modifié -> falsification détectée."""
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("seal", {"doc_id": "d1"})
    log.append("open_refused", {"doc_id": "d1", "reason": "SignatureError"})
    log.append("open", {"doc_id": "d2", "result": "ok"})
    assert verify_audit_log(log.path) == 3

    lines = log.path.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["details"]["reason"] = "aucune"  # l'attaquant efface la trace de son attaque
    lines[1] = json.dumps(entry, sort_keys=True)
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(IntegrityError, match="FALSIFIÉ"):
        verify_audit_log(log.path)
