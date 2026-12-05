"""Signature numérique RSA-PSS + SHA-256.

* Le laboratoire signe avec sa clé PRIVÉE ; tout le monde vérifie avec sa clé PUBLIQUE.
* Padding PSS (probabiliste, recommandé) avec MGF1-SHA256 et un sel de 32 octets.
* Le fichier .sig contient la signature BRUTE (384 octets pour RSA-3072), vérifiable avec :

    openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \\
        -sigopt rsa_mgf1_md:sha256 -verify lab_public.pem \\
        -signature resultat.json.sig resultat.json
"""

from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from .errors import SignatureError
from .hashing import sha256_file

PSS_SALT_LENGTH = 32  # = taille de SHA-256 ; fixé pour une vérification OpenSSL déterministe


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_LENGTH)


def sign_bytes(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """Signe des octets (SHA-256 calculé en interne)."""
    return private_key.sign(data, _pss(), hashes.SHA256())


def verify_bytes(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> None:
    """Vérifie une signature ; lève SignatureError si elle est invalide."""
    try:
        public_key.verify(signature, data, _pss(), hashes.SHA256())
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError(
            "Signature INVALIDE : le document a été modifié ou n'a pas été signé par cette clé."
        ) from exc


def sign_digest(private_key: rsa.RSAPrivateKey, digest: bytes) -> bytes:
    """Signe une empreinte SHA-256 déjà calculée (résultat identique à sign_bytes)."""
    return private_key.sign(digest, _pss(), utils.Prehashed(hashes.SHA256()))


def verify_digest(public_key: rsa.RSAPublicKey, digest: bytes, signature: bytes) -> None:
    try:
        public_key.verify(signature, digest, _pss(), utils.Prehashed(hashes.SHA256()))
    except (InvalidSignature, ValueError) as exc:
        raise SignatureError(
            "Signature INVALIDE : le document a été modifié ou n'a pas été signé par cette clé."
        ) from exc


def default_sig_path(path: str | Path) -> Path:
    path = Path(path)
    return path.with_name(path.name + ".sig")


def sign_file(private_key: rsa.RSAPrivateKey, path: str | Path, sig_path: str | Path | None = None) -> Path:
    """Signe un fichier (haché par blocs) et écrit la signature brute dans <fichier>.sig."""
    digest = bytes.fromhex(sha256_file(path))
    sig_path = Path(sig_path) if sig_path else default_sig_path(path)
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    sig_path.write_bytes(sign_digest(private_key, digest))
    return sig_path


def verify_file(public_key: rsa.RSAPublicKey, path: str | Path, sig_path: str | Path | None = None) -> None:
    """Vérifie la signature brute d'un fichier ; lève SignatureError si invalide."""
    sig_path = Path(sig_path) if sig_path else default_sig_path(path)
    digest = bytes.fromhex(sha256_file(path))
    verify_digest(public_key, digest, Path(sig_path).read_bytes())


def openssl_verify_command(public_key_path: str | Path, sig_path: str | Path, file_path: str | Path) -> list[str]:
    """Commande OpenSSL équivalente pour vérifier la signature de façon indépendante."""
    return [
        "openssl", "dgst", "-sha256",
        "-sigopt", "rsa_padding_mode:pss",
        "-sigopt", f"rsa_pss_saltlen:{PSS_SALT_LENGTH}",
        "-sigopt", "rsa_mgf1_md:sha256",
        "-verify", str(public_key_path),
        "-signature", str(sig_path),
        str(file_path),
    ]
