"""Fictieve gegevens van het Landelijk Inkomensregister (LIR).

Een dossiernummer is gemeentelijk: hetzelfde nummer bij twee gemeenten is een ander dossier. Het
register zoekt daarom op (gemeente, dossiernummer), met de gemeente zoals de vertrouwenslijst haar
noemt bij de geverifieerde `iss`.
"""

from __future__ import annotations

from dataclasses import dataclass

VERIFIER_NAME = "Landelijk Inkomensregister (fictief)"
LINDEVOORT = "Municipality of Lindevoort (fictional)"
ELSWEERD = "Municipality of Elsweerd (fictional)"

INCOMES: dict[tuple[str, str], dict[str, object]] = {
    (LINDEVOORT, "2026-0142"): {
        "case_id": "2026-0142",
        "period": "2026-07 t/m 2026-09",
        "source": "payroll_return",
        "gross_per_month": 1430.00,
        "employer": "Schoonmaakbedrijf Helder B.V.",
    },
    (LINDEVOORT, "2026-0143"): {
        "case_id": "2026-0143",
        "period": "2026-07 t/m 2026-09",
        "source": "payroll_return",
        "gross_per_month": 0.00,
        "employer": None,
    },
    (LINDEVOORT, "2026-0157"): {
        "case_id": "2026-0157",
        "period": "2026-07 t/m 2026-09",
        "source": "payroll_return",
        "gross_per_month": 2875.00,
        "employer": "Transportgroep Van Dijk",
    },
    (ELSWEERD, "2026-0142"): {
        "case_id": "2026-0142",
        "period": "2026-07 t/m 2026-09",
        "source": "uitkering",
        "gross_per_month": 1210.00,
        "employer": None,
    },
}


def income(municipality: str, case_id: str) -> dict[str, object] | None:
    """Inkomensgegevens bij een gemeentelijk dossier, of None als het register het niet kent."""
    return INCOMES.get((municipality, case_id))


@dataclass(frozen=True)
class ToolPolicy:
    """Vereiste actie van een tool en de doelen die het register daarvoor accepteert."""

    action: str
    purposes: frozenset[str]

    @property
    def meta(self) -> dict[str, object]:
        """Voor `tools/list`, zodat de houder weet welke claims hij bekend moet maken."""
        return {"action": self.action, "purposes": sorted(self.purposes)}


TOOL_POLICY: dict[str, ToolPolicy] = {
    "request_income": ToolPolicy(
        "income:read", frozenset({"living-expenses-application", "reassessment"})
    ),
    "submit_correction": ToolPolicy("income:correct", frozenset()),
}
