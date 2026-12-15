"""Vertrouwenslijst van de verifier: welke uitgevers en credentialtypen hij accepteert.

Een lokaal beheerd JSON-bestand. In productie is dit een vertrouwensregister met eigen governance.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Issuer:
    """Een vertrouwde uitgever."""

    iss: str
    name: str
    vct: frozenset[str]

    @property
    def host(self) -> str:
        """Hostnaam van de uitgever."""
        return urlsplit(self.iss).hostname or ""


class TrustList:
    """Vertrouwde uitgevers op `iss`; `iss` en naam zijn elk uniek.

    De naam is de organisatie waaronder de verifier gegevens zoekt (een gemeentelijk dossiernummer
    hoort bij één gemeente); twee uitgevers met dezelfde naam zouden elkaars dossiers delen.
    """

    def __init__(self, issuers: list[Issuer]) -> None:
        for field_name in ("iss", "name"):
            values = [getattr(u, field_name) for u in issuers]
            duplicate = sorted({w for w in values if values.count(w) > 1})
            if duplicate:
                raise ValueError(
                    f"vertrouwenslijst: {field_name} komt meer dan eens voor: {duplicate}"
                )
        self._per_iss = {u.iss: u for u in issuers}

    @classmethod
    def load(cls, path: Path) -> TrustList:
        """Lees `[{"iss": …, "naam": …, "vct": […]}, …]`."""
        content = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(content, list):
            raise ValueError(f"{path}: verwacht een lijst van uitgevers")
        issuers = []
        for item in content:
            iss = str(item["iss"]).rstrip("/")
            if urlsplit(iss).scheme not in ("http", "https") or not urlsplit(iss).hostname:
                raise ValueError(f"{path}: iss {iss!r} is geen http(s)-URL")
            issuers.append(Issuer(iss, str(item.get("name", iss)), frozenset(item["vct"])))
        return cls(issuers)

    def issuer(self, iss: str) -> Issuer | None:
        """De vertrouwde uitgever bij deze `iss`, of None."""
        return self._per_iss.get(iss)

    @property
    def hosts(self) -> frozenset[str]:
        """Hostnamen van alle vertrouwde uitgevers (voor de adrescontrole in Compose)."""
        return frozenset(u.host for u in self._per_iss.values())
