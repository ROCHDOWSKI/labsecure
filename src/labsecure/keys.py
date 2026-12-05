"""Gestion des clés RSA-3072 et du certificat X.509 auto-signé.

* Clé privée : PEM PKCS#8 chiffré par mot de passe (jamais stockée en clair).
* Mot de passe : variable d'environnement LABSEC_PASSPHRASE, sinon saisie masquée (getpass).
* Certificat : X.509 auto-signé (identité du laboratoire). Comme il n'y a pas d'autorité
  de certification, la confiance repose sur l'EMPREINTE du certificat, transmise au
  médecin par un canal sûr (épinglage / "pinning").
"""

from __future__ import annotations

import datetime as dt
import getpass
import hashlib
import hmac
import os
import re
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .errors import LabSecError, TrustError

RSA_KEY_SIZE = 3072
PUBLIC_EXPONENT = 65537
PASSPHRASE_ENV = "LABSEC_PASSPHRASE"
MIN_PASSPHRASE_LEN = 8
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

# Noms communs (CN) par défaut — identités 100 % FICTIVES.
DEFAULT_COMMON_NAMES = {
    "lab": "Laboratoire FICTIF BioCarthage - Tunis",
    "medecin": "Dr Medecin FICTIF",
}


# --------------------------------------------------------------------------- mot de passe
def get_passphrase(confirm: bool = False) -> bytes:
    """Renvoie le mot de passe des clés privées (env LABSEC_PASSPHRASE, sinon getpass).

    confirm=True (création de clé) : double saisie et longueur minimale imposée.
    """
    value = os.environ.get(PASSPHRASE_ENV)
    if value is None:
        value = getpass.getpass("Mot de passe de la clé privée : ")
        if confirm and getpass.getpass("Confirmez le mot de passe : ") != value:
            raise LabSecError("Les deux mots de passe ne correspondent pas.")
    if not value:
        raise LabSecError("Mot de passe vide refusé.")
    if confirm and len(value) < MIN_PASSPHRASE_LEN:
        raise LabSecError(f"Mot de passe trop court (minimum {MIN_PASSPHRASE_LEN} caractères).")
    return value.encode("utf-8")


# --------------------------------------------------------------------------- clés RSA
def generate_private_key() -> rsa.RSAPrivateKey:
    """Génère une paire de clés RSA-3072 (niveau de sécurité ~128 bits)."""
    return rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=RSA_KEY_SIZE)


def _write_private_file(path: Path, data: bytes) -> None:
    """Écrit un fichier secret avec des droits restreints (0600 sous Linux)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def save_private_key(key: rsa.RSAPrivateKey, path: str | Path, passphrase: bytes) -> Path:
    """Enregistre la clé privée en PEM PKCS#8 CHIFFRÉ par le mot de passe."""
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    path = Path(path)
    _write_private_file(path, pem)
    return path


def load_private_key(path: str | Path, passphrase: bytes | None = None) -> rsa.RSAPrivateKey:
    """Charge une clé privée chiffrée. Une clé non chiffrée est refusée."""
    data = Path(path).read_bytes()
    if passphrase is None:
        passphrase = get_passphrase()
    try:
        key = serialization.load_pem_private_key(data, password=passphrase)
    except (ValueError, TypeError) as exc:
        raise LabSecError(
            f"Impossible de charger la clé privée {path} : mot de passe incorrect, "
            "fichier invalide ou clé non chiffrée."
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < RSA_KEY_SIZE:
        raise LabSecError(f"{path} n'est pas une clé RSA d'au moins {RSA_KEY_SIZE} bits.")
    return key


def save_public_key(public_key: rsa.RSAPublicKey, path: str | Path) -> Path:
    """Enregistre une clé publique (PEM SubjectPublicKeyInfo, lisible par OpenSSL)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return path


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    """Charge une clé publique RSA depuis un PEM de clé publique OU un certificat."""
    data = Path(path).read_bytes()
    try:
        if b"BEGIN CERTIFICATE" in data:
            key = x509.load_pem_x509_certificate(data).public_key()
        else:
            key = serialization.load_pem_public_key(data)
    except ValueError as exc:
        raise LabSecError(f"Clé publique ou certificat illisible : {path}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise LabSecError(f"{path} ne contient pas une clé publique RSA.")
    return key


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """Empreinte SHA-256 (hex) de la clé publique (encodage DER SubjectPublicKeyInfo)."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


# --------------------------------------------------------------------------- certificat X.509
def create_self_signed_certificate(
    key: rsa.RSAPrivateKey,
    common_name: str,
    organization: str = "Organisation FICTIVE (projet ISTMT)",
    days: int = 365,
) -> x509.Certificate:
    """Crée un certificat X.509 auto-signé (sujet = émetteur) valable `days` jours."""
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TN"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Tunis"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,  # non-répudiation
                key_encipherment=True,  # RSA-OAEP (clé du médecin)
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    return builder.sign(key, hashes.SHA256())


def save_certificate(cert: x509.Certificate, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def load_certificate(path: str | Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(Path(path).read_bytes())
    except ValueError as exc:
        raise LabSecError(f"Certificat illisible : {path}") from exc


def certificate_fingerprint(cert: x509.Certificate) -> str:
    """Empreinte SHA-256 du certificat (hex minuscule, sans ':')."""
    return cert.fingerprint(hashes.SHA256()).hex()


def normalize_fingerprint(fp: str) -> str:
    """Accepte 'AB:CD:..', 'ab cd ..' ou 'abcd..' et renvoie l'hex minuscule compact."""
    return re.sub(r"[\s:]", "", fp).lower()


def format_fingerprint(fp: str) -> str:
    """Affichage façon OpenSSL : AB:CD:EF:..."""
    fp = normalize_fingerprint(fp).upper()
    return ":".join(fp[i : i + 2] for i in range(0, len(fp), 2))


def certificate_common_name(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else "(sans CN)"


def check_certificate(
    cert: x509.Certificate,
    expected_fingerprint: str | None = None,
    now: dt.datetime | None = None,
) -> None:
    """Contrôle de confiance du certificat de l'émetteur. Lève TrustError en cas d'échec.

    1. l'auto-signature du certificat est valide (il n'a pas été bricolé) ;
    2. il est dans sa période de validité ;
    3. (optionnel) son empreinte est exactement celle attendue (épinglage).
    """
    try:
        cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise TrustError("Certificat invalide : l'auto-signature ne se vérifie pas.") from exc

    now = now or dt.datetime.now(dt.timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise TrustError(
            f"Certificat hors période de validité "
            f"({cert.not_valid_before_utc:%Y-%m-%d} -> {cert.not_valid_after_utc:%Y-%m-%d})."
        )

    if expected_fingerprint is not None:
        actual = certificate_fingerprint(cert)
        expected = normalize_fingerprint(expected_fingerprint)
        if not hmac.compare_digest(actual.encode(), expected.encode()):
            raise TrustError(
                "Empreinte du certificat INATTENDUE : ce n'est pas le laboratoire de confiance.\n"
                f"  attendue : {format_fingerprint(expected)}\n  reçue    : {format_fingerprint(actual)}"
            )


# --------------------------------------------------------------------------- identité complète
def identity_paths(name: str, out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    return {
        "private": out / f"{name}_private.pem",
        "public": out / f"{name}_public.pem",
        "cert": out / f"{name}_cert.pem",
    }


def generate_identity(
    name: str,
    out_dir: str | Path,
    passphrase: bytes,
    common_name: str | None = None,
    days: int = 365,
    overwrite: bool = False,
) -> dict[str, Path]:
    """Génère clé privée chiffrée + clé publique + certificat auto-signé pour `name`."""
    if not NAME_PATTERN.match(name):
        raise LabSecError("Nom d'identité invalide (lettres minuscules, chiffres, '_' ou '-').")
    paths = identity_paths(name, out_dir)
    if not overwrite and any(p.exists() for p in paths.values()):
        raise LabSecError(f"Des clés '{name}' existent déjà dans {out_dir} (utilisez --force pour remplacer).")

    key = generate_private_key()
    cert = create_self_signed_certificate(key, common_name or DEFAULT_COMMON_NAMES.get(name, name), days=days)
    save_private_key(key, paths["private"], passphrase)
    save_public_key(key.public_key(), paths["public"])
    save_certificate(cert, paths["cert"])
    return paths
