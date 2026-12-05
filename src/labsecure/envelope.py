"""Enveloppe sécurisée .labsec (laboratoire -> médecin) et anti-rejeu.

Format (JSON) :
{
  "format": "labsec-envelope", "version": 1,
  "header": {                       <- en clair mais authentifié (AAD de GCM) et signé
      "doc_id": UUID, "created_at": UTC, "filename": ...,
      "algorithms": {...},
      "sender":    {"name": CN du labo, "cert_fingerprint": SHA-256 du certificat},
      "recipient": {"key_fingerprint": SHA-256 de la clé publique du médecin}
  },
  "wrapped_key": clé AES chiffrée RSA-OAEP (base64),
  "nonce": 96 bits (base64),
  "ciphertext": AES-256-GCM( {document, sha256, signature} ) (base64)
}

Sign-then-encrypt : la signature et l'empreinte sont DANS le chiffré (un observateur ne
voit même pas qui a signé quoi). La signature couvre l'en-tête canonique + l'empreinte :
    signature = RSA-PSS( JSON_canonique({"header": header, "sha256": empreinte}) )
"""

from __future__ import annotations

import hmac
import json
import os
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from ._common import b64d, b64e, canonical_json, utc_now_iso
from .encryption import decrypt, encrypt, generate_content_key, unwrap_key, wrap_key
from .errors import DecryptionError, IntegrityError, LabSecError, ReplayError, TrustError
from .hashing import digests_equal, sha256_bytes
from .keys import (
    certificate_common_name,
    certificate_fingerprint,
    check_certificate,
    public_key_fingerprint,
)
from .signing import sign_bytes, verify_bytes

FORMAT_NAME = "labsec-envelope"
FORMAT_VERSION = 1
ALGORITHMS: dict[str, str] = {
    "chiffrement": "AES-256-GCM",
    "echange_cle": "RSA-OAEP-SHA256",
    "empreinte": "SHA-256",
    "signature": "RSA-PSS-SHA256",
}


# --------------------------------------------------------------------------- outils
def safe_filename(name: str) -> str:
    """Ne garde que le nom de base : empêche un en-tête '../../x' d'écrire hors du dossier."""
    base = PureWindowsPath(PurePosixPath(str(name)).name).name
    return base if base not in ("", ".", "..") else "document"


def signed_payload(header: dict[str, Any], digest_hex: str) -> bytes:
    """Octets réellement signés : en-tête canonique + empreinte SHA-256 du document."""
    return canonical_json({"header": header, "sha256": digest_hex})


@dataclass(frozen=True)
class OpenedDocument:
    """Résultat d'une ouverture réussie (tous les contrôles sont passés)."""

    header: dict[str, Any]
    content: bytes
    sha256: str

    @property
    def doc_id(self) -> str:
        return str(self.header["doc_id"])

    @property
    def filename(self) -> str:
        return safe_filename(self.header["filename"])


# --------------------------------------------------------------------------- anti-rejeu
class ReplayDB:
    """Base locale (JSON) des doc_id déjà reçus par le médecin."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise LabSecError(f"Base anti-rejeu illisible : {self.path}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("seen"), dict):
            raise LabSecError(f"Base anti-rejeu au format invalide : {self.path}")
        return data["seen"]

    def _save(self, seen: dict[str, str]) -> None:
        # Écriture atomique : fichier temporaire puis remplacement.
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps({"seen": seen}, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def contains(self, doc_id: str) -> bool:
        return doc_id in self._load()

    def check_and_register(self, doc_id: str) -> None:
        """Lève ReplayError si doc_id est déjà connu, sinon l'enregistre."""
        seen = self._load()
        if doc_id in seen:
            raise ReplayError(f"Document {doc_id} déjà reçu le {seen[doc_id]} : REJEU refusé.")
        seen[doc_id] = utc_now_iso()
        self._save(seen)


# --------------------------------------------------------------------------- scellement (labo)
def build_header(
    filename: str,
    sender_cert: x509.Certificate,
    recipient_public_key: rsa.RSAPublicKey,
    doc_id: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    return {
        "doc_id": doc_id or str(uuid.uuid4()),
        "created_at": created_at or utc_now_iso(),
        "filename": safe_filename(filename),
        "algorithms": dict(ALGORITHMS),
        "sender": {
            "name": certificate_common_name(sender_cert),
            "cert_fingerprint": certificate_fingerprint(sender_cert),
        },
        "recipient": {"key_fingerprint": public_key_fingerprint(recipient_public_key)},
    }


def seal(
    document: bytes,
    filename: str,
    sender_key: rsa.RSAPrivateKey,
    sender_cert: x509.Certificate,
    recipient_public_key: rsa.RSAPublicKey,
    *,
    doc_id: str | None = None,
    created_at: str | None = None,
) -> dict[str, Any]:
    """Labo : empreinte -> signature -> chiffrement AES-GCM -> enveloppement RSA-OAEP."""
    # Cohérence : le certificat doit correspondre à la clé privée utilisée pour signer.
    if public_key_fingerprint(sender_cert.public_key()) != public_key_fingerprint(sender_key.public_key()):
        raise LabSecError("Le certificat de l'émetteur ne correspond pas à sa clé privée.")

    header = build_header(filename, sender_cert, recipient_public_key, doc_id, created_at)

    # 1) Empreinte SHA-256 du document   2) Signature de (en-tête + empreinte)
    digest = sha256_bytes(document)
    signature = sign_bytes(sender_key, signed_payload(header, digest))

    # 3) Sign-then-encrypt : document + empreinte + signature sont chiffrés ensemble
    inner = canonical_json({"document": b64e(document), "sha256": digest, "signature": b64e(signature)})
    content_key = generate_content_key()
    nonce, ciphertext = encrypt(content_key, inner, aad=canonical_json(header))

    # 4) La clé AES est chiffrée pour le seul médecin
    wrapped = wrap_key(recipient_public_key, content_key)

    return {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "header": header,
        "wrapped_key": b64e(wrapped),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }


def save_envelope(envelope: dict[str, Any], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def load_envelope(path: str | Path) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise IntegrityError(f"Enveloppe illisible (JSON invalide) : {path}") from exc
    if not isinstance(data, dict):
        raise IntegrityError("Enveloppe mal formée.")
    return data


# --------------------------------------------------------------------------- ouverture (médecin)
def _validate_header(header: Any) -> dict[str, Any]:
    """Contrôle de structure de l'en-tête (refuse aussi un changement d'algorithmes)."""
    if not isinstance(header, dict):
        raise IntegrityError("En-tête absent ou mal formé.")
    try:
        uuid.UUID(str(header["doc_id"]))
        str(header["created_at"]), str(header["filename"])
        sender_fp = header["sender"]["cert_fingerprint"]
        recipient_fp = header["recipient"]["key_fingerprint"]
    except (KeyError, TypeError, ValueError) as exc:
        raise IntegrityError("En-tête incomplet ou invalide.") from exc
    if not isinstance(sender_fp, str) or not isinstance(recipient_fp, str):
        raise IntegrityError("Empreintes de l'en-tête invalides.")
    if header.get("algorithms") != ALGORITHMS:
        raise IntegrityError("Algorithmes non supportés dans l'en-tête (tentative de rétrogradation ?).")
    return header


def open_envelope(
    envelope: dict[str, Any],
    recipient_key: rsa.RSAPrivateKey,
    trusted_sender_cert: x509.Certificate,
    *,
    expected_cert_fingerprint: str | None = None,
    replay_db: ReplayDB | None = None,
) -> OpenedDocument:
    """Médecin : confiance -> déchiffrement -> empreinte -> signature -> anti-rejeu.

    Chaque étape lève une exception dédiée ; le document n'est rendu que si TOUT est valide.
    """
    if envelope.get("format") != FORMAT_NAME or envelope.get("version") != FORMAT_VERSION:
        raise IntegrityError("Format ou version d'enveloppe non reconnu.")
    header = _validate_header(envelope.get("header"))
    wrapped = b64d(envelope.get("wrapped_key"), "clé enveloppée")
    nonce = b64d(envelope.get("nonce"), "nonce")
    ciphertext = b64d(envelope.get("ciphertext"), "chiffré")

    # 1) Confiance : certificat valide, épinglé, et c'est bien l'émetteur annoncé.
    check_certificate(trusted_sender_cert, expected_cert_fingerprint)
    if not hmac.compare_digest(
        str(header["sender"]["cert_fingerprint"]).encode(), certificate_fingerprint(trusted_sender_cert).encode()
    ):
        raise TrustError(
            "L'enveloppe provient d'un autre émetteur que le laboratoire de confiance "
            f"(annoncé : {header['sender'].get('name', '?')})."
        )

    # 2) Destinataire : l'enveloppe est-elle pour moi ? puis récupération de la clé AES.
    if header["recipient"]["key_fingerprint"] != public_key_fingerprint(recipient_key.public_key()):
        raise DecryptionError("Cette enveloppe n'est pas destinée à cette clé privée : déchiffrement impossible.")
    content_key = unwrap_key(recipient_key, wrapped)

    # 3) Déchiffrement authentifié (le tag GCM couvre le chiffré ET l'en-tête en AAD).
    inner_bytes = decrypt(content_key, nonce, ciphertext, aad=canonical_json(header))
    try:
        inner = json.loads(inner_bytes.decode("utf-8"))
        declared_digest = str(inner["sha256"])
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise IntegrityError("Contenu déchiffré mal formé.") from exc
    document = b64d(inner.get("document"), "document")
    signature = b64d(inner.get("signature"), "signature")

    # 4) Empreinte : on recalcule le SHA-256 et on compare à temps constant.
    actual_digest = sha256_bytes(document)
    if not digests_equal(actual_digest, declared_digest):
        raise IntegrityError("Empreinte SHA-256 différente : le document a été MODIFIÉ.")

    # 5) Signature du laboratoire sur (en-tête + empreinte).
    verify_bytes(trusted_sender_cert.public_key(), signed_payload(header, actual_digest), signature)

    # 6) Anti-rejeu : en dernier, pour qu'un document invalide ne « consomme » pas son doc_id.
    if replay_db is not None:
        replay_db.check_and_register(str(header["doc_id"]))

    return OpenedDocument(header=header, content=document, sha256=actual_digest)
