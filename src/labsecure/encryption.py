"""Chiffrement hybride : AES-256-GCM pour les données + RSA-OAEP pour la clé AES.

Pourquoi hybride ?  RSA ne chiffre que de petits messages et il est lent ; AES est rapide.
  1. on tire une clé AES-256 aléatoire (clé de contenu, à usage unique) ;
  2. on chiffre le document en AES-256-GCM (confidentialité + intégrité grâce au tag) ;
  3. on chiffre (« enveloppe ») cette clé AES avec la clé PUBLIQUE du médecin (RSA-OAEP-SHA256).
Seul le médecin, avec sa clé PRIVÉE, peut récupérer la clé AES puis le document.

L'en-tête de l'enveloppe est passé en AAD (données associées authentifiées) :
il reste lisible mais toute modification fait échouer le tag GCM.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import DecryptionError, IntegrityError

AES_KEY_BITS = 256
AES_KEY_BYTES = AES_KEY_BITS // 8
NONCE_BYTES = 12  # 96 bits, taille recommandée pour GCM
TAG_BYTES = 16


def generate_content_key() -> bytes:
    """Clé AES-256 aléatoire (générateur cryptographique du système)."""
    return AESGCM.generate_key(bit_length=AES_KEY_BITS)


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Chiffre en AES-256-GCM. Renvoie (nonce, chiffré||tag). Nonce aléatoire unique."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Déchiffre et AUTHENTIFIE (tag GCM). Lève IntegrityError si chiffré/en-tête modifiés."""
    if len(nonce) != NONCE_BYTES or len(ciphertext) < TAG_BYTES:
        raise IntegrityError("Enveloppe mal formée : nonce ou chiffré de taille incorrecte.")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise IntegrityError(
            "Tag GCM invalide : le chiffré ou l'en-tête de l'enveloppe a été MODIFIÉ."
        ) from exc


def _oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def wrap_key(recipient_public_key: rsa.RSAPublicKey, content_key: bytes) -> bytes:
    """Chiffre la clé AES avec la clé publique du destinataire (RSA-OAEP-SHA256)."""
    return recipient_public_key.encrypt(content_key, _oaep())


def unwrap_key(recipient_private_key: rsa.RSAPrivateKey, wrapped_key: bytes) -> bytes:
    """Récupère la clé AES avec la clé privée du destinataire. Lève DecryptionError sinon."""
    try:
        key = recipient_private_key.decrypt(wrapped_key, _oaep())
    except ValueError as exc:
        raise DecryptionError(
            "Échec du déchiffrement de la clé AES : cette clé privée n'est pas celle du destinataire."
        ) from exc
    if len(key) != AES_KEY_BYTES:
        raise DecryptionError("Clé de contenu de taille inattendue.")
    return key
