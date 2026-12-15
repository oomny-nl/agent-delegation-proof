"""Fictieve gegevens van gemeente Lindevoort: medewerkers, rollen, caseload en doelen.

De uitgever toetst hier wat een medewerker zelf mag: een agent kan nooit meer krijgen dan de
medewerker kan geven.
"""

from __future__ import annotations

from dataclasses import dataclass

ORGANIZATION = "Municipality of Lindevoort (fictional)"
VCT = "https://oomny.nl/vct/agent_delegation/v1"


@dataclass(frozen=True)
class Caseworker:
    """Een medewerker van de gemeente."""

    id: str
    name: str
    role: str
    department: str
    caseload: tuple[str, ...]


CASEWORKERS: dict[str, Caseworker] = {
    "sanne": Caseworker(
        "sanne", "Sanne de Vries", "case_manager", "Werk en Inkomen", ("2026-0142", "2026-0143")
    ),
    "bram": Caseworker(
        "bram", "Bram Jansen", "intake", "Werk en Inkomen", ("2026-0142", "2026-0143", "2026-0157")
    ),
    "kees": Caseworker("kees", "Kees Mulder", "functioneel beheerder", "Informatievoorziening", ()),
}

# Welke acties bij het inkomensregister een rol mag mandateren. Niemand mag `inkomen:corrigeren`
# aan een agent geven: dat is een eigen handeling van een mens.
ROLE_ACTIONS: dict[str, frozenset[str]] = {
    "case_manager": frozenset({"income:read"}),
    "intake": frozenset(),
    "functioneel beheerder": frozenset(),
}
ADMINISTRATORS = frozenset({"kees"})
PURPOSES = frozenset({"living-expenses-application", "reassessment"})
MAX_VALIDITY_S = 3600


def may_grant(
    caseworker: Caseworker, purpose: str, actions: list[str], cases: list[str]
) -> str | None:
    """Reden waarom deze medewerker dit mandaat niet kan verlenen, of None als het mag."""
    if purpose not in PURPOSES:
        return f"doel {purpose!r} is onbekend"
    if not actions or not cases:
        return "een mandaat heeft minstens één actie en één dossier"
    allowed = ROLE_ACTIONS.get(caseworker.role, frozenset())
    outside_role = sorted(set(actions) - allowed)
    if outside_role:
        return f"role {caseworker.role} cannot delegate: {', '.join(outside_role)}"
    outside_caseload = sorted(set(cases) - set(caseworker.caseload))
    if outside_caseload:
        return f"niet in de caseload van {caseworker.name}: {', '.join(outside_caseload)}"
    return None
