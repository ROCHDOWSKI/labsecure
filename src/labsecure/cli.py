"""Interface en ligne de commande `labsec`.

Codes de sortie : 0 = OK, 2 = échec de sécurité (altération, signature, confiance, rejeu...),
                  1 = autre erreur (fichier manquant, mauvais mot de passe, usage...).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Callable, NoReturn, Sequence

from . import __version__
from .audit import AuditLog, verify_audit_log
from .envelope import ReplayDB, load_envelope, open_envelope, save_envelope, seal
from .errors import (
    DecryptionError,
    IntegrityError,
    LabSecError,
    ReplayError,
    SecurityError,
    SignatureError,
    TrustError,
)
from .hashing import sha256_file, verify_sha256_file, write_sha256_file
from .keys import (
    certificate_common_name,
    certificate_fingerprint,
    check_certificate,
    format_fingerprint,
    generate_identity,
    get_passphrase,
    load_certificate,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
)
from .sample import write_sample
from .signing import openssl_verify_command, sign_file, verify_file

EXIT_OK, EXIT_ERROR, EXIT_SECURITY = 0, 1, 2

DEFAULT_AUDIT = Path("logs") / "audit.jsonl"
DEFAULT_REPLAY_DB = Path("logs") / "replay_db.json"


# --------------------------------------------------------------------------- affichage couleur
def _use_color() -> bool:
    return not os.environ.get("NO_COLOR") and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def green(text: str) -> str:
    return _c("1;32", text)


def red(text: str) -> str:
    return _c("1;31", text)


def yellow(text: str) -> str:
    return _c("33", text)


def bold(text: str) -> str:
    return _c("1", text)


def ok(message: str) -> None:
    print(f"{green('[VALIDE]')} {message}")


def info(message: str) -> None:
    print(f"  {message}")


# Libellé affiché pour chaque type d'échec de sécurité.
FAILURE_LABELS: dict[type[SecurityError], str] = {
    IntegrityError: "MODIFIÉ",
    SignatureError: "INVALIDE",
    DecryptionError: "DÉCHIFFREMENT IMPOSSIBLE",
    TrustError: "NON FIABLE",
    ReplayError: "REJEU",
}


def failure_label(exc: SecurityError) -> str:
    for cls, label in FAILURE_LABELS.items():
        if isinstance(exc, cls):
            return label
    return "INVALIDE"


def _setup_console() -> None:
    """Active les couleurs ANSI sous Windows et évite les erreurs d'encodage."""
    if os.name == "nt":
        os.system("")  # active le traitement des séquences ANSI dans la console Windows
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


# --------------------------------------------------------------------------- audit
def _audit(args: argparse.Namespace) -> AuditLog | None:
    return None if getattr(args, "no_audit", True) else AuditLog(args.audit)


def _log(audit: AuditLog | None, event: str, details: dict[str, Any]) -> None:
    if audit is not None:
        audit.append(event, details)


# --------------------------------------------------------------------------- commandes
def cmd_sample(args: argparse.Namespace) -> int:
    path = write_sample(args.output)
    ok(f"Résultat d'analyses FICTIF généré : {path}")
    info(f"SHA-256 : {sha256_file(path)}")
    return EXIT_OK


def cmd_keygen(args: argparse.Namespace) -> int:
    passphrase = get_passphrase(confirm=True)
    print(f"Génération d'une paire RSA-3072 pour « {args.name} »...")
    paths = generate_identity(args.name, args.dir, passphrase, common_name=args.cn, days=args.days, overwrite=args.force)
    cert = load_certificate(paths["cert"])
    pub = load_public_key(paths["public"])
    ok(f"Identité « {args.name} » créée ({certificate_common_name(cert)})")
    info(f"Clé privée (PEM chiffré)  : {paths['private']}")
    info(f"Clé publique              : {paths['public']}")
    info(f"Certificat X.509          : {paths['cert']}")
    info(f"Empreinte certificat      : {format_fingerprint(certificate_fingerprint(cert))}")
    info(f"Empreinte clé publique    : {public_key_fingerprint(pub)}")
    info(yellow("Transmettez l'empreinte du certificat au destinataire par un canal sûr (téléphone, en main propre)."))
    return EXIT_OK


def cmd_hash(args: argparse.Namespace) -> int:
    if args.check:
        digest = verify_sha256_file(args.check, args.file)
        ok(f"Empreinte SHA-256 conforme : {digest}")
        return EXIT_OK
    if not args.file:
        raise LabSecError("Indiquez un fichier, ou --check FICHIER.sha256.")
    digest = sha256_file(args.file)
    print(f"{digest}  {Path(args.file).name}")
    if args.write:
        info(f"Empreinte écrite dans {write_sha256_file(args.file)}")
    return EXIT_OK


def cmd_sign(args: argparse.Namespace) -> int:
    key = load_private_key(args.key)
    sig_path = sign_file(key, args.file, args.output)
    ok(f"Fichier signé (RSA-PSS-SHA256) : {sig_path}")
    info(f"SHA-256 signé : {sha256_file(args.file)}")
    _log(_audit(args), "sign", {"file": Path(args.file).name, "sha256": sha256_file(args.file)})
    return EXIT_OK


def cmd_verify_sig(args: argparse.Namespace) -> int:
    audit = _audit(args)
    sig = args.sig or Path(str(args.file) + ".sig")
    signer = "clé publique fournie"
    try:
        if args.cert_fp:
            check_certificate(load_certificate(args.cert), args.cert_fp)
        public_key = load_public_key(args.cert)
        if b"BEGIN CERTIFICATE" in Path(args.cert).read_bytes():
            signer = certificate_common_name(load_certificate(args.cert))
        verify_file(public_key, args.file, sig)
    except SecurityError as exc:
        _log(audit, "verify_sig", {"file": Path(args.file).name, "result": "refused", "reason": type(exc).__name__})
        raise
    ok(f"Signature valide : document authentique et non modifié (signé par : {signer}).")
    _log(audit, "verify_sig", {"file": Path(args.file).name, "result": "ok", "sha256": sha256_file(args.file)})
    if args.show_openssl:
        info("Vérification indépendante possible avec :")
        info(" ".join(openssl_verify_command("<cle_publique.pem>", sig, args.file)))
    return EXIT_OK


def cmd_seal(args: argparse.Namespace) -> int:
    src = Path(args.file)
    sender_key = load_private_key(args.sender_key)
    sender_cert = load_certificate(args.sender_cert)
    recipient_pub = load_public_key(args.recipient)
    envelope = seal(src.read_bytes(), src.name, sender_key, sender_cert, recipient_pub)
    out = Path(args.output) if args.output else Path("out") / f"{src.stem}.labsec"
    save_envelope(envelope, out)
    header = envelope["header"]
    ok(f"Enveloppe scellée : {out}")
    info(f"doc_id        : {header['doc_id']}")
    info(f"horodatage    : {header['created_at']}")
    info(f"émetteur      : {header['sender']['name']}")
    info(f"destinataire  : clé {header['recipient']['key_fingerprint'][:16]}...")
    info("algorithmes   : " + ", ".join(header["algorithms"].values()))
    _log(_audit(args), "seal", {"doc_id": header["doc_id"], "file": src.name, "envelope": out.name})
    return EXIT_OK


def cmd_open(args: argparse.Namespace) -> int:
    audit = _audit(args)
    envelope_name = Path(args.envelope).name
    try:
        recipient_key = load_private_key(args.recipient_key)
        lab_cert = load_certificate(args.lab_cert)
        envelope = load_envelope(args.envelope)
        replay_db = None if args.no_replay_check else ReplayDB(args.replay_db)
        opened = open_envelope(
            envelope, recipient_key, lab_cert, expected_cert_fingerprint=args.cert_fp, replay_db=replay_db
        )
    except SecurityError as exc:
        _log(audit, "open_refused", {"envelope": envelope_name, "reason": type(exc).__name__})
        raise
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / opened.filename
    out_file.write_bytes(opened.content)

    ok("Document reçu et vérifié.")
    info(f"Certificat du labo   : OK ({format_fingerprint(certificate_fingerprint(lab_cert))[:23]}...)")
    info("Déchiffrement        : OK (RSA-OAEP + AES-256-GCM, tag authentique)")
    info(f"Empreinte SHA-256    : OK ({opened.sha256})")
    info(f"Signature RSA-PSS    : OK (signé par {opened.header['sender']['name']})")
    info("Anti-rejeu           : " + ("non vérifié (--no-replay-check)" if args.no_replay_check else "OK (premier envoi)"))
    info(f"doc_id / horodatage  : {opened.doc_id} / {opened.header['created_at']}")
    info(f"Document enregistré  : {out_file}")
    _log(audit, "open", {"doc_id": opened.doc_id, "envelope": envelope_name, "sha256": opened.sha256, "result": "ok"})
    return EXIT_OK


def cmd_audit_verify(args: argparse.Namespace) -> int:
    count = verify_audit_log(args.log)
    ok(f"Journal d'audit intègre : {count} entrée(s), chaîne de hachage intacte.")
    return EXIT_OK


# --------------------------------------------------------------------------- analyseur
class _Parser(argparse.ArgumentParser):
    """argparse quitte avec le code 2 sur erreur d'usage ; on réserve 2 à la sécurité."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: erreur : {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="labsec",
        description="Protection des résultats de laboratoire (chiffrement, SHA-256, signature). Données FICTIVES.",
        epilog="Codes de sortie : 0 = OK, 2 = échec de sécurité, 1 = autre erreur. "
        "Mot de passe des clés : variable LABSEC_PASSPHRASE ou saisie masquée.",
    )
    parser.add_argument("--version", action="version", version=f"labsec {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMANDE")

    audit_opts = _Parser(add_help=False)
    audit_opts.add_argument("--audit", type=Path, default=DEFAULT_AUDIT, help=f"journal d'audit (défaut : {DEFAULT_AUDIT})")
    audit_opts.add_argument("--no-audit", action="store_true", help="ne pas écrire dans le journal d'audit")

    def add(name: str, func: Callable[[argparse.Namespace], int], help_text: str, parents: list[Any] | None = None) -> Any:
        p = sub.add_parser(name, help=help_text, description=help_text, parents=parents or [])
        p.set_defaults(func=func)
        return p

    p = add("sample", cmd_sample, "générer un résultat d'analyses FICTIF (JSON)")
    p.add_argument("-o", "--output", type=Path, default=Path("out") / "resultat.json")

    p = add("keygen", cmd_keygen, "générer clé RSA-3072 (PEM chiffré) + certificat X.509 auto-signé")
    p.add_argument("--name", required=True, help="nom de l'identité : lab ou medecin (ou autre_labo...)")
    p.add_argument("--dir", type=Path, default=Path("keys"), help="dossier des clés (défaut : keys)")
    p.add_argument("--cn", help="nom commun (CN) du certificat")
    p.add_argument("--days", type=int, default=365, help="durée de validité du certificat (jours)")
    p.add_argument("--force", action="store_true", help="remplacer des clés existantes")

    p = add("hash", cmd_hash, "calculer / écrire / vérifier une empreinte SHA-256 (format sha256sum)")
    p.add_argument("file", nargs="?", type=Path)
    p.add_argument("--write", action="store_true", help="écrire FICHIER.sha256")
    p.add_argument("--check", type=Path, metavar="FICHIER.sha256", help="vérifier un fichier .sha256")

    p = add("sign", cmd_sign, "signer un fichier (RSA-PSS-SHA256, signature brute .sig)", [audit_opts])
    p.add_argument("file", type=Path)
    p.add_argument("--key", type=Path, default=Path("keys") / "lab_private.pem")
    p.add_argument("-o", "--output", type=Path, help="fichier .sig (défaut : FICHIER.sig)")

    p = add("verify-sig", cmd_verify_sig, "vérifier la signature .sig d'un fichier", [audit_opts])
    p.add_argument("file", type=Path)
    p.add_argument("--sig", type=Path, help="fichier .sig (défaut : FICHIER.sig)")
    p.add_argument("--cert", type=Path, default=Path("keys") / "lab_cert.pem", help="certificat ou clé publique du signataire")
    p.add_argument("--cert-fp", help="empreinte SHA-256 attendue du certificat (épinglage)")
    p.add_argument("--show-openssl", action="store_true", help="afficher la commande OpenSSL équivalente")

    p = add("seal", cmd_seal, "LABO -> MÉDECIN : signer, chiffrer et produire une enveloppe .labsec", [audit_opts])
    p.add_argument("file", type=Path)
    p.add_argument("--sender-key", type=Path, default=Path("keys") / "lab_private.pem")
    p.add_argument("--sender-cert", type=Path, default=Path("keys") / "lab_cert.pem")
    p.add_argument("--recipient", type=Path, default=Path("keys") / "medecin_public.pem", help="clé publique ou certificat du médecin")
    p.add_argument("-o", "--output", type=Path, help="enveloppe produite (défaut : out/<nom>.labsec)")

    p = add("open", cmd_open, "MÉDECIN : vérifier et déchiffrer une enveloppe .labsec", [audit_opts])
    p.add_argument("envelope", type=Path)
    p.add_argument("--recipient-key", type=Path, default=Path("keys") / "medecin_private.pem")
    p.add_argument("--lab-cert", type=Path, default=Path("keys") / "lab_cert.pem", help="certificat de confiance du labo")
    p.add_argument("--cert-fp", help="empreinte SHA-256 attendue du certificat du labo (épinglage)")
    p.add_argument("--replay-db", type=Path, default=DEFAULT_REPLAY_DB, help=f"base anti-rejeu (défaut : {DEFAULT_REPLAY_DB})")
    p.add_argument("--no-replay-check", action="store_true", help="désactiver l'anti-rejeu (déconseillé)")
    p.add_argument("-d", "--output-dir", type=Path, default=Path("out") / "recu")

    p = add("audit-verify", cmd_audit_verify, "vérifier que le journal d'audit n'a pas été falsifié")
    p.add_argument("log", nargs="?", type=Path, default=DEFAULT_AUDIT)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _setup_console()
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except SecurityError as exc:
        print(f"{red('[' + failure_label(exc) + ']')} {red(str(exc))}")
        return EXIT_SECURITY
    except (LabSecError, OSError, ValueError) as exc:
        print(f"{red('Erreur :')} {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("\nInterrompu.", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
