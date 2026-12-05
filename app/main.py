"""Interface graphique labsecure (NiceGUI) — soutenance du Projet 2, ISTMT.

Lancement :  python app/main.py        (ouvre http://localhost:8080)

Direction visuelle « moniteur de paillasse » : le parcours du résultat d'analyses est
tracé comme un signal d'oscilloscope, étape par étape.

Principe : AUCUNE logique cryptographique ici. L'interface appelle app/services.py, qui
appelle uniquement les fonctions du package labsecure. Toutes les données sont FICTIVES.
Le mot de passe des clés est saisi dans la page, gardé en mémoire et jamais écrit sur disque.
"""

from __future__ import annotations

import asyncio
import functools
import html
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))
import services as sv  # noqa: E402  (ajoute aussi src/ au chemin d'import)

from labsecure.errors import LabSecError  # noqa: E402
from nicegui import app, run, ui  # noqa: E402

THEME_CSS = APP_DIR / "theme.css"
FONTS = (
    '<link rel="preconnect" href="https://fonts.googleapis.com">'
    '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>'
    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Chakra+Petch:wght@400;600;700'
    '&family=IBM+Plex+Sans:wght@400;500&family=JetBrains+Mono:wght@400;600&display=swap">'
)
# Secondes entre deux étapes du tracé (le temps de voir chaque étape s'allumer) ; 0 dans les tests.
STEP_DELAY = float(os.environ.get("LABSEC_STEP_DELAY", "0.5"))

# Étapes du pipeline et forme de leur impulsion sur le tracé (viewBox 0 0 200 100).
STEPS = ["Fichier", "SHA-256", "Signature", "Chiffrement", "Transfert", "Vérification"]
PULSES = [
    "M0 62 H70 L80 30 L90 80 L100 52 L108 62 H200",
    "M0 62 H60 L72 18 L86 92 L98 44 L108 62 H200",
    "M0 62 H66 L78 24 L92 88 L104 48 L112 62 H200",
    "M0 62 H58 L70 14 L84 96 L96 40 L106 62 H200",
    "M0 62 H64 L76 26 L90 86 L102 50 L110 62 H200",
    "M0 62 H56 L68 8 L82 98 L94 36 L106 62 H200",
]
FLAT = "M0 62 H200"

ATTACKS = [
    ("T2", "Glycémie modifiée"),
    ("T3", "Un octet du chiffré inversé"),
    ("T4", "Faux laboratoire"),
    ("T5", "Mauvaise clé privée"),
    ("T6", "Empreinte recalculée"),
    ("T7", "Effet avalanche"),
    ("T8", "Rejeu d'une enveloppe"),
]

EVENT_LABELS = {
    "keygen": "Clés générées",
    "seal": "Document scellé",
    "open": "Document ouvert",
    "open_refused": "Ouverture refusée",
    "attack_simulation": "Attaque simulée",
}

ICON_OK = (
    '<svg viewBox="0 0 120 132" aria-hidden="true">'
    '<path d="M60 4 10 22v36c0 32 21 56 50 70 29-14 50-38 50-70V22Z" fill="rgba(70,255,122,.10)" '
    'stroke="#46ff7a" stroke-width="4"/>'
    '<path class="ecg" pathLength="100" d="M22 70 H44 L52 46 L62 94 L70 60 L76 70 H98" fill="none" '
    'stroke="#46ff7a" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
ICON_KO = (
    '<svg viewBox="0 0 120 132" aria-hidden="true">'
    '<path d="M60 6 6 120h108Z" fill="rgba(255,59,85,.10)" stroke="#ff3b55" stroke-width="4" '
    'stroke-linejoin="round"/>'
    '<path class="ecg" pathLength="100" d="M18 92 H40 L48 70 L54 92 H102" fill="none" stroke="#ff3b55" '
    'stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
    '<path d="M60 40 V62" stroke="#ff3b55" stroke-width="6" stroke-linecap="round"/></svg>'
)

log = logging.getLogger("labsecure.ui")
LIVE_WORKSPACES: dict[Path, sv.Workspace] = {}  # nettoyés à l'arrêt du serveur


# --------------------------------------------------------------------------- outils d'affichage
def esc(value: Any) -> str:
    """Échappement HTML : une donnée (même importée) ne peut pas injecter de balisage."""
    return html.escape(str(value))


def segment_svg(index: int) -> str:
    return (
        '<svg viewBox="0 0 200 100" preserveAspectRatio="none" aria-hidden="true">'
        f'<path class="base" d="{FLAT}"/>'
        f'<path class="trace" d="{PULSES[index]}"/>'
        f'<path class="flat" d="{FLAT}"/></svg>'
    )


def short_hash(digest: str) -> str:
    return f"{digest[:10]}…{digest[-6:]}"


def ms(seconds: float) -> str:
    return f"{seconds * 1000:.1f} ms".replace(".", ",")


def octets(n: int) -> str:
    return f"{n:,} octets".replace(",", " ")


def hash_diff_html(digest: str, other: str, side: str) -> str:
    """Empreinte où les caractères différents de l'autre empreinte sont surlignés."""
    chars = [
        f'<span class="d">{esc(c)}</span>' if i < len(other) and c != other[i] else esc(c)
        for i, c in enumerate(digest)
    ]
    return f'<div class="hash {side}">{"".join(chars)}</div>'


def headline(verdict: sv.Verdict) -> str:
    if verdict.ok:
        return "INTÈGRE & AUTHENTIQUE"
    return {
        "MODIFIÉ": "DOCUMENT ALTÉRÉ",
        "INVALIDE": "DOCUMENT ALTÉRÉ",
        "NON FIABLE": "ÉMETTEUR NON FIABLE",
        "REJEU": "REJEU DÉTECTÉ",
    }.get(verdict.title, verdict.title)


def friendly_error(exc: Exception) -> str:
    if isinstance(exc, (LabSecError, OSError, ValueError, KeyError)):
        return str(exc) or type(exc).__name__
    return f"Opération impossible ({type(exc).__name__}). Réessayez ou réinitialisez la session."


# --------------------------------------------------------------------------- état d'une page
@dataclass
class Column:
    root: ui.element
    value: ui.label
    meta: ui.label


@dataclass
class PageState:
    ws: sv.Workspace | None = None
    result: dict[str, Any] | None = None
    sealed: sv.SealOutcome | None = None
    last_verdict: sv.Verdict | None = None
    audit_verdict: sv.Verdict | None = None
    busy: bool = False
    columns: list[Column] = field(default_factory=list)
    checks: list[ui.label] = field(default_factory=list)


class LabSecPage:
    """Construit la page et réagit aux actions (une instance par onglet de navigateur)."""

    def __init__(self) -> None:
        self.s = PageState()
        self.build()

    # ------------------------------------------------------------------ garde-fous
    def guarded(self, func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        """Exécute une action : une seule à la fois, et jamais de traceback à l'écran.

        functools.wraps conserve la signature de func : NiceGUI ne transmet l'argument
        d'événement qu'aux actions qui l'attendent (import_envelope).
        """

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            if self.s.busy:
                self.notify("Une opération est déjà en cours.", "warning")
                return None
            self.s.busy = True
            try:
                return await func(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001 - présentation propre de TOUTE erreur
                log.debug("action refusée", exc_info=True)
                self.notify(friendly_error(exc), "negative")
                return None
            finally:
                self.s.busy = False

        return wrapper

    def notify(self, message: str, kind: str = "info") -> None:
        with self.root:
            ui.notify(message, type=kind, position="top", multi_line=True, timeout=5000)

    def need_session(self) -> sv.Workspace:
        if self.s.ws is None:
            raise LabSecError("Démarrez d'abord une session : saisissez le mot de passe des clés en haut de page.")
        return self.s.ws

    async def ensure_ready(self, *names: str) -> sv.Workspace:
        """Session active + clés demandées + résultat fictif (générés au besoin)."""
        ws = self.need_session()
        missing = [n for n in (names or ("lab", "medecin")) if not ws.has_identity(n)]
        if missing:
            self.notify("Génération des clés RSA-3072 (laboratoire et médecin)…")
            for name in missing:
                await run.io_bound(ws.create_identity, name)
            self.refresh_session()
        if self.s.result is None:
            self.s.result = sv.new_result()
        return ws

    # ------------------------------------------------------------------ construction
    def build(self) -> None:
        ui.add_head_html(FONTS)
        ui.add_css(THEME_CSS.read_text(encoding="utf-8"))
        ui.dark_mode(True)
        ui.page_title("LabSecure — moniteur de transmission")

        with ui.element("div").classes("shell") as self.root:
            self.build_header()
            self.build_pipeline()
            self.build_attacks()
            self.build_audit()
            ui.label(
                "Données 100 % fictives, environnement simulé, projet pédagogique ISTMT. "
                "AES-256-GCM, RSA-OAEP, SHA-256, RSA-PSS, certificats X.509."
            ).classes("foot")
        self.build_verdict_dialog()

    def build_header(self) -> None:
        with ui.element("header").classes("topbar"):
            with ui.element("div"):
                ui.label("LABSEC/MON").classes("brand").props('role="heading" aria-level="1"')
                ui.label("Canal 01 : résultat d'analyses, laboratoire → médecin").classes("brand-sub")
            with ui.element("div").classes("session") as self.session_box:
                pass
        self.refresh_session()

    def refresh_session(self) -> None:
        self.session_box.clear()
        with self.session_box:
            live = self.s.ws is not None
            with ui.element("div").classes("rec live" if live else "rec").props('role="status"'):
                ui.element("i").classes("rec-dot")
                ui.label("acquisition en cours" if live else "session inactive")
            if not live:
                pw = ui.input("Mot de passe des clés", password=True, password_toggle_button=True) \
                    .props('outlined dense autocomplete="new-password"').mark("password")
                pw.on("keydown.enter", lambda: self.start_session(pw.value))
                ui.button("Démarrer la session", color=None, on_click=lambda: self.start_session(pw.value)) \
                    .props("unelevated no-caps").classes("btn btn-prim").mark("start")
            else:
                ws = self.s.ws
                assert ws is not None
                if ws.has_identity("lab"):
                    lab = ws.identity_info("lab")
                    ui.html(
                        f'<div class="ident"><b>{esc(lab["Nom commun (CN)"])}</b><br>'
                        f'certificat {esc(lab["Empreinte du certificat (SHA-256)"][:23])}…</div>',
                        sanitize=False,
                    )
                ui.button("Réinitialiser", color=None, on_click=self.reset_session) \
                    .props("unelevated no-caps").classes("btn btn-sec").mark("reset")

    def build_pipeline(self) -> None:
        with ui.element("section").classes("sec").props('aria-labelledby="t-pipe"'):
            with ui.element("div").classes("sec-head"):
                ui.label("Transmission du résultat").classes("sec-title").props('id="t-pipe" role="heading" aria-level="2"')
                ui.label(
                    "Chaque étape s'allume quand le package labsecure l'a réellement exécutée, "
                    "avec la valeur produite et la durée mesurée."
                ).classes("sec-note")
            with ui.element("div").classes("scope").props('role="list" aria-label="Étapes de la transmission"'):
                for index, name in enumerate(STEPS):
                    with ui.element("div").classes("col").props('role="listitem"') as col:
                        ui.html(segment_svg(index), sanitize=False).classes("seg")
                        with ui.element("div").classes("mod"):
                            with ui.element("div").classes("mod-head"):
                                ui.label(name).classes("mod-name")
                                ui.label(f"{index + 1:02d}").classes("mod-idx")
                            value = ui.label("—").classes("mod-val")
                            meta = ui.label("en attente").classes("mod-meta")
                    self.s.columns.append(Column(col, value, meta))
            with ui.element("div").classes("checks").props('aria-label="Contrôles effectués par le médecin"'):
                for name in sv.OPEN_STEPS:
                    self.s.checks.append(ui.label(name).classes("chk"))
            with ui.element("div").classes("actions"):
                ui.button("Transmettre le résultat", color=None, on_click=self.guarded(self.transmit)) \
                    .props("unelevated no-caps").classes("btn btn-prim").mark("transmit")
                upload = ui.upload(on_upload=self.guarded(self.import_envelope), auto_upload=True,
                                   max_file_size=5_000_000, max_files=1) \
                    .props('accept=".labsec,.json" flat hide-upload-btn').classes("hidden")
                ui.button("Vérifier une enveloppe reçue", color=None,
                          on_click=lambda: upload.run_method("pickFiles")) \
                    .props("unelevated no-caps").classes("btn btn-sec")
                ui.label("Fichier .labsec produit par le laboratoire ou par la ligne de commande.").classes("hint")
            self.vline = ui.element("div").classes("vline").props('role="status" aria-live="polite"')
            self.vline.set_visibility(False)

    def build_attacks(self) -> None:
        with ui.element("section").classes("sec").props('aria-labelledby="t-atk"'):
            with ui.element("div").classes("sec-head"):
                ui.label("Mode attaque").classes("sec-title").props('id="t-atk" role="heading" aria-level="2"')
                ui.label("Choisissez une attaque : l'interface montre l'avant, l'après et le contrôle qui l'arrête.") \
                    .classes("sec-note")
            self.atk_buttons: dict[str, ui.element] = {}
            with ui.element("div").classes("atk-grid"):
                for code, name in ATTACKS:
                    with ui.element("button").classes("atk").props(f'type="button" aria-label="{code} : {name}"') \
                            .mark(code) as btn:
                        ui.label(code).classes("atk-code")
                        ui.label(name).classes("atk-name")
                    btn.on("click", self.guarded(functools.partial(self.run_attack, code)))
                    self.atk_buttons[code] = btn
            self.atk_out = ui.element("div").props('aria-live="polite"')

    def build_audit(self) -> None:
        with ui.element("section").classes("sec").props('aria-labelledby="t-audit"'):
            with ui.element("div").classes("sec-head"):
                ui.label("Journal d'audit").classes("sec-title").props('id="t-audit" role="heading" aria-level="2"')
                ui.label("Chaque entrée contient le hash de la précédente : modifier une ligne casse la chaîne.") \
                    .classes("sec-note")
            with ui.element("div").classes("actions").style("margin: 0 0 14px"):
                ui.button("Vérifier la chaîne", color=None, on_click=self.guarded(self.verify_audit)) \
                    .props("unelevated no-caps").classes("btn btn-sec").mark("audit-verify")
                ui.button("Falsifier une ligne (T9)", color=None, on_click=self.guarded(self.tamper_audit)) \
                    .props("unelevated no-caps").classes("btn btn-danger").mark("audit-tamper")
            self.audit_box = ui.element("div")
        self.refresh_audit()

    def build_verdict_dialog(self) -> None:
        with ui.dialog().props("maximized transition-show=fade transition-hide=fade").classes("vf-dialog") as dialog:
            self.vf = ui.element("div").classes("vf").props('role="alertdialog" aria-modal="true"')
        self.dialog = dialog

    # ------------------------------------------------------------------ session
    def start_session(self, passphrase: str | None) -> None:
        try:
            ws = sv.Workspace.create(passphrase or "")
        except LabSecError as exc:
            self.notify(str(exc), "negative")
            return
        LIVE_WORKSPACES[ws.root] = ws
        self.s.ws = ws
        self.refresh_session()
        self.refresh_audit()
        self.notify("Session démarrée : dossier de travail temporaire créé.", "positive")

    async def reset_session(self) -> None:
        if self.s.busy:
            self.notify("Une opération est déjà en cours.", "warning")
            return
        cleanup(self.s.ws)
        columns, checks = self.s.columns, self.s.checks
        self.s = PageState(columns=columns, checks=checks)
        self.reset_pipeline()
        self.vline.set_visibility(False)
        self.atk_out.clear()
        for btn in self.atk_buttons.values():
            btn.classes(remove="sel")
        self.refresh_session()
        self.refresh_audit()
        self.notify("Session réinitialisée : clés et fichiers temporaires supprimés.")

    # ------------------------------------------------------------------ pipeline
    def reset_pipeline(self) -> None:
        for col in self.s.columns:
            col.root.classes(remove="on ok fail")
            col.value.set_text("—")
            col.meta.set_text("en attente")
        for chk in self.s.checks:
            chk.classes(remove="ok fail skip")

    async def light(self, index: int, value: str, meta: str, state: str = "on") -> None:
        col = self.s.columns[index]
        col.value.set_text(value)
        col.meta.set_text(meta)
        col.root.classes(add="on" if state != "fail" else "fail")
        if state == "ok":
            col.root.classes(add="ok")
        await asyncio.sleep(STEP_DELAY)

    def show_checks(self, verdict: sv.Verdict) -> None:
        states = dict(verdict.steps)
        for chk, name in zip(self.s.checks, sv.OPEN_STEPS):
            chk.classes(remove="ok fail skip")
            if name in states:
                chk.classes(add=states[name])

    async def transmit(self) -> None:
        ws = await self.ensure_ready()
        assert self.s.result is not None
        self.reset_pipeline()
        self.vline.set_visibility(False)
        await asyncio.sleep(0.15)

        document = sv.document_bytes(self.s.result)
        await self.light(0, "resultat.json", f"{octets(len(document))} · JSON UTF-8")

        start = time.perf_counter()
        digest = sv.sha256_bytes(document)
        await self.light(1, short_hash(digest), f"calculée en {ms(time.perf_counter() - start)}")

        start = time.perf_counter()
        sealed = await run.io_bound(sv.seal_document, ws, document)
        sealing = time.perf_counter() - start
        self.s.sealed = sealed
        signature_bytes = ws.public("lab").key_size // 8
        await self.light(2, f"RSA-PSS · {signature_bytes} octets", "en-tête + empreinte signés")
        await self.light(3, f"AES-256-GCM · {octets(sealed.ciphertext_bytes)}",
                         f"clé RSA-OAEP {sealed.wrapped_key_bytes} o · scellé en {ms(sealing)}")

        start = time.perf_counter()
        data = sealed.path.read_bytes()
        envelope = sv.parse_envelope_bytes(ws, data, sealed.path.name)
        await self.light(4, sealed.path.name, f"{octets(len(data))} · relu en {ms(time.perf_counter() - start)}")

        await self.verify(envelope, sealed.path.name, "Transmission laboratoire → médecin")

    async def verify(self, envelope: dict[str, Any], label: str, context: str) -> None:
        ws = self.need_session()
        start = time.perf_counter()
        outcome = await run.io_bound(functools.partial(sv.open_document, ws, envelope, label=label))
        elapsed = ms(time.perf_counter() - start)
        verdict = outcome.verdict
        self.show_checks(verdict)
        passed = sum(1 for _, s in verdict.steps if s == "ok")
        if verdict.ok:
            await self.light(5, f"{passed}/{len(sv.OPEN_STEPS)} contrôles", f"vérifié en {elapsed}", "ok")
        else:
            await self.light(5, f"échec : {verdict.title}", f"contrôle {passed + 1}/{len(sv.OPEN_STEPS)}", "fail")
        self.s.last_verdict = verdict
        self.show_vline(verdict)
        self.refresh_audit()
        self.show_verdict(verdict, context)

    async def import_envelope(self, event: Any) -> None:
        ws = await self.ensure_ready()
        data = await event.file.read()
        name = Path(str(event.file.name)).name
        envelope = sv.parse_envelope_bytes(ws, data, name)
        self.reset_pipeline()
        await self.light(4, name, f"{octets(len(data))} · importé")
        await self.verify(envelope, name, f"Enveloppe importée : {name}")
        event.sender.reset()

    def show_vline(self, verdict: sv.Verdict) -> None:
        self.vline.clear()
        self.vline.classes(remove="ok ko", add="ok" if verdict.ok else "ko")
        with self.vline:
            ui.label(headline(verdict)).classes("vline-t")
            ui.label(verdict.reason).classes("vline-r")
        self.vline.set_visibility(True)

    # ------------------------------------------------------------------ verdict plein écran
    def show_verdict(self, verdict: sv.Verdict, context: str) -> None:
        self.vf.clear()
        self.vf.classes(remove="ok ko", add="ok" if verdict.ok else "ko")
        with self.vf:
            ui.html(ICON_OK if verdict.ok else ICON_KO, sanitize=False).classes("vf-icon")
            ui.label(headline(verdict)).classes("vf-title").mark("verdict-title")
            ui.label(verdict.reason).classes("vf-reason")
            if verdict.mechanism:
                mechanism = verdict.mechanism if verdict.ok else f"Détecté par : {verdict.mechanism}"
                ui.label(mechanism).classes("vf-mech")
            with ui.element("div").classes("vf-tags"):
                ui.label(verdict.title).classes("tag")
                if verdict.exception:
                    ui.label(verdict.exception).classes("tag")
            ui.label(context).classes("vf-ctx")
            ui.button("Fermer", color=None, on_click=self.dialog.close).props("unelevated no-caps autofocus") \
                .classes("btn btn-sec").mark("verdict-close")
        self.dialog.open()

    # ------------------------------------------------------------------ attaques
    async def run_attack(self, code: str) -> None:
        names = ("lab", "medecin")
        ws = await self.ensure_ready(*names)
        result = self.s.result
        assert result is not None
        for c, btn in self.atk_buttons.items():
            btn.classes(remove="sel") if c != code else btn.classes(add="sel")

        if code == "T7":
            self.render_avalanche(sv.avalanche(sv.document_bytes(result)))
            return
        if code in ("T3", "T5") and self.s.sealed is None:
            self.s.sealed = await run.io_bound(sv.seal_document, ws, sv.document_bytes(result))
        runners: dict[str, Callable[[], sv.AttackResult]] = {
            "T2": lambda: sv.attack_t2(ws, result),
            "T3": lambda: sv.attack_t3(ws, self.s.sealed.envelope),  # type: ignore[union-attr]
            "T4": lambda: sv.attack_t4(ws, result),
            "T5": lambda: sv.attack_t5(ws, self.s.sealed.envelope),  # type: ignore[union-attr]
            "T6": lambda: sv.attack_t6(ws, result),
            "T8": lambda: sv.attack_t8(ws, result),
        }
        outcome = await run.io_bound(runners[code])
        self.render_attack(outcome)
        self.refresh_audit()
        failing = [v for _, v in outcome.checks if not v.ok]
        if failing:
            self.show_verdict(failing[-1], f"{outcome.code} : {outcome.title}")

    def render_attack(self, r: sv.AttackResult) -> None:
        self.atk_out.clear()
        with self.atk_out, ui.element("div").classes("atk-out"):
            ui.label(f"{r.code} · {r.title}").classes("atk-title")
            ui.label(r.explanation).classes("atk-expl")
            with ui.element("div").classes("ba"):
                self.render_side("Avant", r.before, r.after, "before")
                self.render_side("Après l'attaque", r.after, r.before, "after")
            with ui.element("div").classes("res"):
                for label, verdict in r.checks:
                    self.render_check(label, verdict)
            if r.blocked:
                ui.label("Attaque bloquée : le document n'est pas accepté.").classes("outcome blocked")
            else:
                ui.label("Attaque NON bloquée.").classes("outcome passed")

    @staticmethod
    def render_side(title: str, values: dict[str, str], other: dict[str, str], side: str) -> None:
        other_hashes = [v for k, v in other.items() if "SHA-256" in k]
        with ui.element("div").classes(f"ba-col {side}"):
            ui.label(title).classes("ba-h")
            for key, value in values.items():
                with ui.element("div").classes("kv"):
                    ui.label(key).classes("kv-k")
                    if "SHA-256" in key and other_hashes:
                        ui.html(hash_diff_html(value, other_hashes[0], side), sanitize=False)
                    else:
                        ui.label(value).classes("kv-v")

    def render_check(self, label: str, verdict: sv.Verdict) -> None:
        state = "ok" if verdict.ok else "ko"
        with ui.element("div").classes(f"res-row {state}"):
            ui.label(label).classes("res-label")
            ui.label(verdict.title).classes(f"badge {state}")
            with ui.element("div"):
                ui.label(verdict.reason).classes("res-reason")
                if verdict.mechanism:
                    ui.label(verdict.mechanism).classes("res-mech")
                if verdict.steps:
                    with ui.element("div").classes("checks"):
                        for name, step in verdict.steps:
                            ui.label(name).classes(f"chk {step}")

    def render_avalanche(self, a: sv.Avalanche) -> None:
        self.atk_out.clear()
        with self.atk_out, ui.element("div").classes("atk-out"):
            ui.label("T7 · Effet avalanche du SHA-256").classes("atk-title")
            ui.label(
                "Un seul caractère du résultat change (glycémie 1.02 → 1.03). "
                "L'empreinte change presque entièrement : impossible de « retoucher » un document sans que ça se voie."
            ).classes("atk-expl")
            with ui.element("div").classes("ba"):
                with ui.element("div").classes("ba-col before"):
                    ui.label("Avant : glycémie 1.02").classes("ba-h")
                    ui.html(hash_diff_html(a.original, a.modified, "before"), sanitize=False)
                with ui.element("div").classes("ba-col after"):
                    ui.label("Après : glycémie 1.03").classes("ba-h")
                    ui.html(hash_diff_html(a.modified, a.original, "after"), sanitize=False)
            changed = set(a.positions)
            cells = "".join('<i class="d"></i>' if i in changed else "<i></i>" for i in range(64))
            ui.html(f'<div class="strip" aria-hidden="true">{cells}</div>', sanitize=False)
            with ui.element("div").classes("aval-stats"):
                for number, text in (
                    (f"{a.bits}/256", f"bits différents ({a.bits / 256:.0%})"),
                    (f"{a.hex_chars}/64", "caractères hexadécimaux différents"),
                    ("1", "caractère modifié dans le document"),
                ):
                    with ui.element("div"):
                        ui.label(number).classes("stat-n")
                        ui.label(text).classes("stat-l")

    # ------------------------------------------------------------------ journal d'audit
    def refresh_audit(self) -> None:
        self.audit_box.clear()
        with self.audit_box:
            if self.s.audit_verdict is not None:
                v = self.s.audit_verdict
                ui.label(v.reason) \
                    .classes(f"audit-v {'ok' if v.ok else 'ko'}").props('role="status"')
            entries = sv.audit_entries(self.s.ws) if self.s.ws is not None else []
            if not entries:
                ui.label("Aucune opération enregistrée. Transmettez un résultat pour remplir le journal.") \
                    .classes("tl-empty")
                return
            with ui.element("ol").classes("tl").props('aria-label="Entrées du journal, de la plus récente à la plus ancienne"'):
                for entry in reversed(entries):
                    event = str(entry["Opération"])
                    kind = "ko" if event in ("open_refused", "LIGNE ILLISIBLE") else \
                        "sim" if event == "attack_simulation" else ""
                    stamp = str(entry["Horodatage (UTC)"] or "")
                    with ui.element("li").classes(f"tl-item {kind}"):
                        ui.label(stamp[11:19] or "—").classes("tl-time")
                        ui.label(f"#{entry['#']} {EVENT_LABELS.get(event, event)}").classes("tl-ev")
                        ui.label(self.details_text(entry["Détails"])).classes("tl-det")
                        if entry["Hash"]:
                            ui.label(f"{entry['Hash précédent']} → {entry['Hash']}").classes("tl-hash")

    @staticmethod
    def details_text(raw: str) -> str:
        try:
            details = json.loads(raw)
        except (TypeError, json.JSONDecodeError):
            return str(raw)
        if not isinstance(details, dict):
            return str(raw)
        return "  ".join(f"{k}={str(v)[:36]}" for k, v in details.items()) or "—"

    async def verify_audit(self) -> None:
        ws = self.need_session()
        self.s.audit_verdict = sv.check_audit(ws)
        self.refresh_audit()
        if not self.s.audit_verdict.ok:
            self.show_verdict(self.s.audit_verdict, "Journal d'audit")

    async def tamper_audit(self) -> None:
        ws = self.need_session()
        message = sv.tamper_audit(ws)
        self.s.audit_verdict = None
        self.refresh_audit()
        self.notify(message + " Cliquez sur « Vérifier la chaîne ».", "warning")


# --------------------------------------------------------------------------- application
def cleanup(ws: sv.Workspace | None) -> None:
    if ws is not None:
        ws.cleanup()
        LIVE_WORKSPACES.pop(ws.root, None)


@ui.page("/")
def index() -> None:
    page = LabSecPage()
    ui.context.client.on_delete(lambda: cleanup(page.s.ws))


@app.on_shutdown
def _cleanup_all() -> None:
    for ws in list(LIVE_WORKSPACES.values()):
        cleanup(ws)


if __name__ in {"__main__", "__mp_main__"}:
    ui.run(
        title="LabSecure — moniteur de transmission",
        port=8080,
        dark=True,
        reload=False,
        show="--no-browser" not in sys.argv,  # python app/main.py --no-browser : pas d'ouverture auto
        show_welcome_message=True,
        favicon="🧬",
    )
