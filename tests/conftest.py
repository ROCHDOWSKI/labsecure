"""Fixtures partagées : identités RSA générées UNE fois par session (RSA-3072 est lent).

Le mot de passe de test est aléatoire et passé par la variable LABSEC_PASSPHRASE :
aucun secret n'est écrit en dur.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from labsecure.keys import (
    PASSPHRASE_ENV,
    generate_identity,
    load_certificate,
    load_private_key,
    load_public_key,
)
from labsecure.sample import sample_bytes


@dataclass
class Identity:
    name: str
    paths: dict[str, Path]
    key: rsa.RSAPrivateKey
    public: rsa.RSAPublicKey
    cert: x509.Certificate


@dataclass
class World:
    keys_dir: Path
    passphrase: str
    lab: Identity
    medecin: Identity
    autre_labo: Identity
    autre_medecin: Identity


@pytest.fixture(scope="session")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    passphrase = secrets.token_urlsafe(18)
    old = os.environ.get(PASSPHRASE_ENV)
    os.environ[PASSPHRASE_ENV] = passphrase
    keys_dir = tmp_path_factory.mktemp("keys")

    def make(name: str, cn: str | None = None) -> Identity:
        paths = generate_identity(name, keys_dir, passphrase.encode(), common_name=cn)
        return Identity(
            name=name,
            paths=paths,
            key=load_private_key(paths["private"], passphrase.encode()),
            public=load_public_key(paths["public"]),
            cert=load_certificate(paths["cert"]),
        )

    yield World(
        keys_dir=keys_dir,
        passphrase=passphrase,
        lab=make("lab"),
        medecin=make("medecin"),
        autre_labo=make("autre_labo", "Laboratoire FICTIF Concurrent"),
        autre_medecin=make("autre_medecin", "Dr Autre FICTIF"),
    )
    if old is None:
        os.environ.pop(PASSPHRASE_ENV, None)
    else:
        os.environ[PASSPHRASE_ENV] = old


@pytest.fixture
def document() -> bytes:
    """Le résultat d'analyses fictif (octets)."""
    return sample_bytes()


@pytest.fixture
def document_file(tmp_path: Path, document: bytes) -> Path:
    path = tmp_path / "resultat.json"
    path.write_bytes(document)
    return path
