"""Régénère les captures d'écran du README (docs/*.png) — outil de développement.

Prérequis (non inclus dans les dépendances du projet) :
    pip install playwright          # utilise Microsoft Edge déjà installé (channel="msedge")
    python app/main.py              # dans un autre terminal (port 8080)

Puis :  python scripts/capture_screenshots.py [--url http://localhost:8080]
Le mot de passe de démonstration est tiré au hasard (jamais en dur).
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

DOCS = Path(__file__).resolve().parents[1] / "docs"
TIMEOUT = 60_000


def shot(page: Page, name: str, full_page: bool = False) -> None:
    page.mouse.move(2, 2)  # pas d'effet de survol parasite sur la capture
    page.wait_for_timeout(300)
    path = DOCS / name
    page.screenshot(path=str(path), full_page=full_page)
    print(f"capture : {path}")


def close_verdict(page: Page) -> None:
    page.get_by_role("button", name="Fermer").click()
    page.wait_for_timeout(600)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://localhost:8080")
    args = parser.parse_args()
    DOCS.mkdir(exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, color_scheme="dark")
        page.goto(args.url)
        page.wait_for_timeout(1500)  # polices
        page.locator('input[type="password"]').fill(secrets.token_urlsafe(12))
        page.get_by_role("button", name="Démarrer la session").click()
        page.get_by_text("acquisition en cours").wait_for(timeout=TIMEOUT)

        page.get_by_role("button", name="Transmettre le résultat").click()
        page.get_by_text("INTÈGRE & AUTHENTIQUE").first.wait_for(timeout=TIMEOUT)
        page.wait_for_timeout(1500)
        shot(page, "02_verdict_valide.png")
        close_verdict(page)
        shot(page, "01_transmission.png")

        page.get_by_role("button", name="T2 : Glycémie modifiée").click()
        page.get_by_text("DOCUMENT ALTÉRÉ").first.wait_for(timeout=TIMEOUT)
        page.wait_for_timeout(1200)
        shot(page, "03_alerte_t2.png")
        close_verdict(page)
        page.locator(".atk-out").evaluate("e => e.scrollIntoView({block: 'start'})")
        page.wait_for_timeout(400)
        shot(page, "04_attaque_t2.png")

        page.get_by_role("button", name="T7 : Effet avalanche").click()
        page.get_by_text("T7 · Effet avalanche du SHA-256").wait_for(timeout=TIMEOUT)
        page.locator(".atk-out").evaluate("e => e.scrollIntoView({block: 'start'})")
        page.wait_for_timeout(500)
        shot(page, "05_avalanche_t7.png")

        page.get_by_role("button", name="Vérifier la chaîne").click()
        page.get_by_text("Journal d'audit", exact=True).evaluate("e => e.scrollIntoView({block: 'start'})")
        page.wait_for_timeout(500)
        shot(page, "06_journal.png")

        page.get_by_role("button", name="Réinitialiser").click()  # supprime le dossier temporaire
        page.wait_for_timeout(500)
        browser.close()


if __name__ == "__main__":
    main()
