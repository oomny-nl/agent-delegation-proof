"""Lokaal gegenereerde geheimen van de uitgever: uitgeverssleutel en wachtwoorden.

Alles wordt bij de eerste start in de datamap aangemaakt; niets staat in git. De demo leest de
wachtwoorden uit dezelfde map (alleen-lezen volume) om de medewerkers te spelen.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

from delegation_proof.issuer.case_data import CASEWORKERS
from delegation_proof.keys import KeyPair, create_protected, read_protected


def issuer_key(data_directory: Path) -> KeyPair:
    """Laad de uitgeverssleutel of maak hem bij de eerste start.

    Na het aanmaken wordt altijd van schijf gelezen, zodat twee gelijktijdige starts dezelfde
    sleutel gebruiken.
    """
    path = data_directory / "issuer.jwk"
    if not path.exists():
        KeyPair.new(kid=f"lindevoort-{secrets.token_hex(4)}").save(path)
    return KeyPair.load(path)


def passwords(data_directory: Path) -> dict[str, str]:
    """Wachtwoorden van de medewerkers; bij de eerste start willekeurig gegenereerd."""
    path = data_directory / "passwords.json"
    if not path.exists():
        new = {name: secrets.token_urlsafe(24) for name in CASEWORKERS}
        create_protected(path, json.dumps(new))
    return json.loads(read_protected(path))
