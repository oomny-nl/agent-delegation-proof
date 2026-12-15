"""Auditlog als hashketen in JSONL, voor uitgever en verifier.

Elk record krijgt een volgnummer, een tijdstempel, de hash van het vorige record en zijn eigen
hash. Wijzigen, weglaten of invoegen van een record breekt de keten. Tamper-evident, niet
tamper-proof: wie het bestand kan herschrijven, kan de keten herberekenen. In productie hoort het
log in WORM-opslag.

Events uit een transactionele outbox (de uitgever) dragen hun outboxnummer in `uitgaand`. Het log
schrijft elk nummer hooguit één keer, ook als een eerdere poging na het schrijven maar vóór het
opruimen van de outbox afbrak. Zo'n event draagt zijn eigen `tijd` (het moment van de mutatie);
`geschreven` is het moment waarop het in het log kwam.

Een append telt pas als de regel volledig en met `fsync` op schijf staat. Mislukt hij halverwege
(vol volume, I/O-error), dan zet het log het bestand terug op de lengte van vóór de poging. Na
elke mislukte append, ook een fout bij het sluiten, leidt de volgende append nummer en kop opnieuw
af uit het bestand. Een onvolledige laatste regel na een crash midden in een append is nooit
bevestigd; het log verwijdert hem bij de start of bij dat herstel. De outbox schrijft zo'n event
daarna opnieuw; een event dat wel volledig in het log staat, schrijft hij niet nog eens.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64

log = logging.getLogger(__name__)


def now_iso() -> str:
    """Huidige tijd als ISO 8601 in UTC, op milliseconden."""
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def chain_hash(previous: str, record: dict[str, Any]) -> str:
    """Hash van een record (zonder `hash`), gekoppeld aan de vorige hash."""
    content = {k: v for k, v in record.items() if k != "hash"}
    canon = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((previous + canon).encode()).hexdigest()


class Auditlog:
    """Append-only JSONL-log met hashketen.

    Aanname: één schrijvend proces en één `Auditlog`-object per bestand. De lock en de
    teller zijn per object; twee objecten of processen op hetzelfde bestand breken de keten.
    """

    def __init__(self, path: Path, organization: str) -> None:
        self.path = path
        self.organization = organization
        self._slot = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        self._reload()

    def _reload(self) -> None:
        """Verwijder een onvolledige laatste regel en lees de kop van de keten uit het bestand."""
        with self.path.open("rb+") as f:
            content = f.read()
            end = content.rfind(b"\n") + 1
            if end < len(content):
                log.warning(
                    "auditlog %s: onvolledige laatste regel (%d bytes) verwijderd; "
                    "die append is nooit bevestigd",
                    self.path,
                    len(content) - end,
                )
                f.truncate(end)
            f.flush()
            os.fsync(f.fileno())
        records = read(self.path)
        last = records[-1:] or [{"number": 0, "hash": GENESIS}]
        self._number = int(last[0]["number"])
        self._head = str(last[0]["hash"])
        self._outgoing = max((int(r.get("outgoing", 0)) for r in records), default=0)
        self._recovery_required = False

    def write(self, **fields: Any) -> dict[str, Any]:
        """Voeg een record toe en geef het volledige record terug."""
        with self._slot:
            return self._add_to(fields)

    def write_outgoing(self, number: int, fields: dict[str, Any]) -> dict[str, Any] | None:
        """Schrijf outboxevent `nr`, of niets (None) als het al in het log staat.

        Outboxnummers stijgen (SQLite `AUTOINCREMENT`) en worden in volgorde geschreven.
        """
        with self._slot:
            if self._recovery_required:
                self._reload()
            if number <= self._outgoing:
                return None
            record = self._add_to({**fields, "written": now_iso(), "outgoing": number})
            self._outgoing = number
            return record

    def _add_to(self, fields: dict[str, Any]) -> dict[str, Any]:
        if self._recovery_required:
            self._reload()
        record: dict[str, Any] = {
            "number": self._number + 1,
            "timestamp": now_iso(),
            "organization": self.organization,
            **fields,
            "previous": self._head,
        }
        record["hash"] = chain_hash(self._head, record)
        rule = (json.dumps(record, ensure_ascii=False) + "\n").encode()
        try:
            with self.path.open("ab") as f:
                begin = f.tell()
                try:
                    f.write(rule)
                    f.flush()
                    os.fsync(f.fileno())
                except BaseException as error:
                    self._zet_back(f, begin, error)
                    raise
        except BaseException:
            # Ook een fout bij het openen of sluiten: of de regel er staat, weet alleen het bestand.
            self._recovery_required = True
            raise
        self._number, self._head = record["number"], record["hash"]
        return record

    @staticmethod
    def _zet_back(f: Any, begin: int, error: BaseException) -> None:
        """Zet het bestand terug op `begin` na een mislukte append.

        Lukt ook dat niet, dan verwijdert de volgende append de halve regel (zie `_reload`).
        """
        try:
            f.truncate(begin)
            f.flush()
            os.fsync(f.fileno())
        except OSError as second:
            error.add_note(f"terugzetten van het auditlog mislukte ook: {second}")


def read(path: Path) -> list[dict[str, Any]]:
    """Lees alle records uit een JSONL-log."""
    if not path.exists():
        return []
    return [json.loads(rule) for rule in path.read_text(encoding="utf-8").splitlines() if rule]


def verify(records: list[dict[str, Any]]) -> tuple[bool, str]:
    """Controleer de keten: volgnummers, koppeling en hashes."""
    previous = GENESIS
    for expected_number, record in enumerate(records, start=1):
        if record.get("number") != expected_number:
            return False, f"record {expected_number} ontbreekt of staat verkeerd"
        if record.get("previous") != previous:
            return False, f"record {expected_number} wijst niet naar het vorige record"
        if record.get("hash") != chain_hash(previous, record):
            return False, f"record {expected_number} is gewijzigd"
        previous = str(record["hash"])
    return True, "intact"
