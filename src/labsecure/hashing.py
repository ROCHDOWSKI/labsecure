"""Empreintes SHA-256.

* Calcul par blocs (64 Kio) : fonctionne aussi pour de gros fichiers sans tout charger en mémoire.
* Comparaison à temps constant (hmac.compare_digest) : pas de fuite d'information par le temps.
* Fichier .sha256 au format de `sha256sum` : "<empreinte>  <nom du fichier>".
  Vérifiable sous Linux / Git Bash avec :  sha256sum -c resultat.json.sha256
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

from .errors import IntegrityError, LabSecError

CHUNK_SIZE = 64 * 1024  # taille des blocs lus (64 Kio)
HEX_DIGITS = set("0123456789abcdef")


def sha256_bytes(data: bytes) -> str:
    """Empreinte SHA-256 (hexadécimal, 64 caractères) d'une suite d'octets."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Empreinte SHA-256 d'un fichier, calculée bloc par bloc."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def digests_equal(a: str, b: str) -> bool:
    """Compare deux empreintes hexadécimales à temps constant (insensible à la casse)."""
    return hmac.compare_digest(a.strip().lower().encode("utf-8"), b.strip().lower().encode("utf-8"))


def write_sha256_file(path: str | Path, sha_path: str | Path | None = None) -> Path:
    """Écrit <fichier>.sha256 au format sha256sum (fin de ligne LF) et renvoie son chemin."""
    path = Path(path)
    sha_path = Path(sha_path) if sha_path else path.with_name(path.name + ".sha256")
    digest = sha256_file(path)
    sha_path.parent.mkdir(parents=True, exist_ok=True)
    with open(sha_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  {path.name}\n")  # deux espaces = mode texte de sha256sum
    return sha_path


def read_sha256_file(sha_path: str | Path) -> tuple[str, str]:
    """Lit un fichier .sha256 et renvoie (empreinte, nom du fichier)."""
    lines = [ln for ln in Path(sha_path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        raise LabSecError(f"Fichier d'empreinte vide : {sha_path}")
    parts = lines[0].split(maxsplit=1)
    if len(parts) != 2 or len(parts[0]) != 64 or not set(parts[0].lower()) <= HEX_DIGITS:
        raise LabSecError(f"Format .sha256 invalide : {sha_path}")
    # sha256sum préfixe le nom par '*' en mode binaire : on l'enlève.
    return parts[0].lower(), parts[1].strip().lstrip("*")


def verify_sha256_file(sha_path: str | Path, target: str | Path | None = None) -> str:
    """Vérifie un fichier contre son .sha256. Lève IntegrityError si l'empreinte diffère.

    Par défaut, le fichier vérifié est celui nommé dans le .sha256, dans le même dossier.
    Renvoie l'empreinte calculée.
    """
    expected, name = read_sha256_file(sha_path)
    target_path = Path(target) if target else Path(sha_path).with_name(name)
    actual = sha256_file(target_path)
    if not digests_equal(actual, expected):
        raise IntegrityError(
            f"Empreinte SHA-256 différente pour {target_path.name} : le fichier a été MODIFIÉ.\n"
            f"  attendue : {expected}\n  calculée : {actual}"
        )
    return actual


def bit_difference(hex_a: str, hex_b: str) -> int:
    """Nombre de bits différents entre deux empreintes (sert à montrer l'effet avalanche)."""
    return bin(int(hex_a, 16) ^ int(hex_b, 16)).count("1")
