"""Test de bout en bout de l'interface NiceGUI (sans navigateur), via nicegui.testing.

Vérifie que la page se construit, que les erreurs s'affichent proprement (sans traceback)
et que le parcours complet fonctionne :
session -> transmission (VALIDE) -> attaques T2..T8 -> journal (vérifier, falsifier) -> réinitialisation.
"""

from __future__ import annotations

import asyncio
import secrets
from pathlib import Path

import pytest

pytest.importorskip("nicegui", reason="nicegui non installé (extra [ui])")
from nicegui.testing import User, user_simulation  # noqa: E402

APP = Path(__file__).resolve().parents[1] / "app" / "main.py"
WAIT = 400  # tentatives de 0,1 s : la génération des clés RSA-3072 peut prendre quelques secondes


@pytest.fixture(autouse=True)
def no_animation_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABSEC_STEP_DELAY", "0")


def simulate(scenario) -> None:
    async def runner() -> None:
        async with user_simulation(main_file=APP) as user:
            await user.open("/")
            await scenario(user)

    asyncio.run(runner())


async def start(user: User) -> None:
    user.find(marker="password").type(secrets.token_urlsafe(12))
    user.find(marker="start").click()
    await user.should_see("acquisition en cours")


def test_page_builds_without_session() -> None:
    async def scenario(user: User) -> None:
        await user.should_see("LABSEC/MON")
        await user.should_see("Transmission du résultat")
        await user.should_see("Mode attaque")
        await user.should_see("Journal d'audit")
        await user.should_see("session inactive")

    simulate(scenario)


def test_errors_are_clean_messages() -> None:
    async def scenario(user: User) -> None:
        user.find(marker="password").type("court")
        user.find(marker="start").click()
        await user.should_see("session inactive")
        assert user.notify.contains("trop court")
        user.find(marker="transmit").click()  # sans session : message, pas d'exception
        for _ in range(20):
            if user.notify.contains("Démarrez d'abord une session"):
                break
            await asyncio.sleep(0.05)
        assert user.notify.contains("Démarrez d'abord une session")
        assert not any("Traceback" in m for m in user.notify.messages)

    simulate(scenario)


def test_full_flow() -> None:
    async def scenario(user: User) -> None:
        await start(user)
        user.find(marker="transmit").click()
        await user.should_see("INTÈGRE & AUTHENTIQUE", retries=WAIT)
        await user.should_see("7/7 contrôles")
        await user.should_see("Document scellé")  # journal d'audit (timeline)

        expected = {
            "T2": "DOCUMENT ALTÉRÉ",
            "T3": "DOCUMENT ALTÉRÉ",
            "T4": "ÉMETTEUR NON FIABLE",
            "T5": "DÉCHIFFREMENT IMPOSSIBLE",
            "T6": "DOCUMENT ALTÉRÉ",
            "T8": "REJEU DÉTECTÉ",
        }
        for code, headline in expected.items():
            user.find(marker=code).click()
            await user.should_see(f"{code} · ", retries=WAIT)
            await user.should_see(headline, retries=WAIT)
            await user.should_see("Attaque bloquée : le document n'est pas accepté.")

        user.find(marker="T7").click()
        await user.should_see("T7 · Effet avalanche du SHA-256", retries=WAIT)
        await user.should_see("caractères hexadécimaux différents")

        user.find(marker="audit-verify").click()
        await user.should_see("chaîne de hachage intacte", retries=WAIT)
        user.find(marker="audit-tamper").click()
        await user.should_not_see("chaîne de hachage intacte", retries=WAIT)
        user.find(marker="audit-verify").click()
        await user.should_see("FALSIFIÉ", retries=WAIT)
        assert not any("Traceback" in m for m in user.notify.messages)

        user.find(marker="reset").click()
        await user.should_see("session inactive", retries=WAIT)

    simulate(scenario)

