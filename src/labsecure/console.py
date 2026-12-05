"""Affichage terminal : Rich si disponible (panneaux, tableaux, spinners), sinon texte ANSI.

`rich` est une dépendance OPTIONNELLE (extra [ui]) : sans elle, la CLI fonctionne à
l'identique avec un affichage plus simple. Variable LABSEC_PLAIN=1 : force le mode texte.

Toutes les données dynamiques passent par rich.text.Text (jamais interprétées comme du
balisage Rich) : un nom de fichier contenant « [red] » ne peut pas modifier l'affichage.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from typing import Iterator, Sequence, TextIO

try:  # dépendance optionnelle
    from rich import box
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    HAS_RICH = True
except ImportError:  # pragma: no cover - dépend de l'environnement
    HAS_RICH = False

Details = Sequence[tuple[str, str]]

OK_STYLE = "bold green"
FAIL_STYLE = "bold red"
ACCENT = "bold cyan"


def use_rich() -> bool:
    return HAS_RICH and not os.environ.get("LABSEC_PLAIN")


def _isatty(stream: TextIO) -> bool:
    return hasattr(stream, "isatty") and stream.isatty()


def _console(stderr: bool = False) -> "Console":
    """Console Rich liée au flux COURANT (compatible avec la capture de pytest)."""
    stream = sys.stderr if stderr else sys.stdout
    return Console(file=stream, highlight=False, width=None if _isatty(stream) else 110)


# --------------------------------------------------------------------------- repli texte (ANSI)
def _ansi(code: str, text: str, stream: TextIO | None = None) -> str:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") or not _isatty(stream):
        return text
    return f"\033[{code}m{text}\033[0m"


def green(text: str) -> str:
    return _ansi("1;32", text)


def red(text: str) -> str:
    return _ansi("1;31", text)


def yellow(text: str) -> str:
    return _ansi("33", text)


def bold(text: str) -> str:
    return _ansi("1", text)


# --------------------------------------------------------------------------- verdicts
def _details_grid(details: Details) -> "Table":
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style=ACCENT, no_wrap=True)
    grid.add_column(overflow="fold")
    for key, value in details:
        grid.add_row(Text(key), Text(value))
    return grid


def ok(title: str, details: Details = (), note: str | None = None) -> None:
    """Verdict positif : panneau VERT « VALIDE »."""
    if use_rich():
        parts: list[object] = [Text(title, style=OK_STYLE)]
        if details:
            parts.append(_details_grid(details))
        if note:
            parts.append(Text(note, style="yellow"))
        _console().print(
            Panel(Group(*parts), title=Text(" VALIDE ", style="bold black on green"),
                  title_align="left", border_style="green", box=box.ROUNDED)
        )
        return
    print(f"{green('[VALIDE]')} {title}")
    for key, value in details:
        print(f"  {key:<22}: {value}")
    if note:
        print(f"  {yellow(note)}")


def fail(label: str, message: str) -> None:
    """Verdict négatif : panneau ROUGE (MODIFIÉ, INVALIDE, NON FIABLE, REJEU...)."""
    if use_rich():
        _console().print(
            Panel(Text(message, style="red"), title=Text(f" {label} ", style="bold white on red"),
                  title_align="left", border_style="red", box=box.HEAVY)
        )
        return
    print(f"{red('[' + label + ']')} {red(message)}")


def error(message: str) -> None:
    """Erreur non liée à la sécurité (fichier absent, usage...) sur stderr."""
    if use_rich():
        _console(stderr=True).print(Text("Erreur : ", style=FAIL_STYLE) + Text(message))
        return
    print(f"{_ansi('1;31', 'Erreur :', sys.stderr)} {message}", file=sys.stderr)


def text(message: str, style: str | None = None) -> None:
    """Ligne simple (style Rich : 'yellow', 'bold red', ...)."""
    if use_rich():
        _console().print(Text(message, style=style or ""))
        return
    color = {"yellow": yellow, "bold red": red, "red": red, "green": green, "bold green": green, "bold": bold}
    print(color.get(style or "", str)(message))


@contextmanager
def spinner(message: str) -> Iterator[None]:
    """Indicateur d'activité pendant une opération longue (ex. génération RSA)."""
    if use_rich() and _isatty(sys.stdout):
        with _console().status(Text(message, style=ACCENT), spinner="dots"):
            yield
        return
    text(message)
    yield


# --------------------------------------------------------------------------- démo / soutenance
def heading(code: str, title: str, explanation: str) -> None:
    if use_rich():
        con = _console()
        con.print()
        con.rule(Text(f" {code} — {title} ", style="bold cyan"), style="cyan")
        con.print(Text(explanation, style="italic yellow"))
        return
    print("\n" + bold("=" * 78))
    print(bold(f" {code} — {title}"))
    print(bold("=" * 78))
    print(yellow(f" {explanation}"))


def command(cmd: str) -> None:
    """Affiche la commande exécutée, façon invite de terminal."""
    if use_rich():
        _console().print(Text("$ ", style="bold green") + Text(cmd, style="bold"))
        return
    print(bold(f"$ {cmd}"))


def expectation(code: int, expected: int) -> bool:
    good = code == expected
    if use_rich():
        t = Text(f"  -> code de sortie {code} (attendu {expected}) : ", style="dim")
        t.append("conforme" if good else "NON CONFORME", style=OK_STYLE if good else FAIL_STYLE)
        _console().print(t)
    else:
        verdict = green("conforme") if good else red("NON CONFORME")
        print(f"  -> code de sortie {code} (attendu {expected}) : {verdict}")
    return good


def highlight_diff(a: str, b: str) -> None:
    """Deux empreintes l'une sous l'autre, caractères différents surlignés (effet avalanche)."""
    if use_rich():
        line_b = Text()
        for x, y in zip(a, b):
            line_b.append(y, style="bold black on red" if x != y else "green")
        con = _console()
        con.print(Text("  avant : ", style="dim") + Text(a, style="green"))
        con.print(Text("  après : ", style="dim") + line_b)
        return
    print(f"  avant : {a}")
    print(f"  après : {b}")
    print("          " + red("".join("^" if x != y else " " for x, y in zip(a, b))))


def summary(rows: Sequence[tuple[str, str, bool]]) -> None:
    """Tableau récapitulatif des scénarios T1..T9."""
    passed = sum(1 for *_, good in rows if good)
    total = len(rows)
    if use_rich():
        table = Table(title="Bilan des scénarios", box=box.ROUNDED, header_style=ACCENT, title_style="bold")
        table.add_column("Test", no_wrap=True)
        table.add_column("Scénario")
        table.add_column("Résultat", justify="center", no_wrap=True)
        for code, label, good in rows:
            table.add_row(Text(code, style="bold"), Text(label),
                          Text("CONFORME" if good else "ÉCHEC", style=OK_STYLE if good else FAIL_STYLE))
        con = _console()
        con.print()
        con.print(table)
        style = OK_STYLE if passed == total else FAIL_STYLE
        con.print(Panel(Text(f"{passed}/{total} scénarios conformes", style=style, justify="center"),
                        border_style="green" if passed == total else "red", box=box.DOUBLE))
        return
    print("\n" + bold("=" * 78) + "\n" + bold(" BILAN") + "\n" + bold("=" * 78))
    for code, label, good in rows:
        print(f" {green('[OK]   ') if good else red('[ÉCHEC]')} {code:<6} {label}")
    print((green if passed == total else red)(f"\n {passed}/{total} scénarios conformes."))
