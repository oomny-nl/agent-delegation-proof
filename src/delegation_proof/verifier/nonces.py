"""Nonces van de verifier: uitgeven en eenmalig verbruiken, ook bij gelijktijdige verzoeken."""

from __future__ import annotations

import contextlib
import secrets
import sqlite3
import time
from collections.abc import Generator
from pathlib import Path

NONCE_VALID_S = 60


class Nonces:
    """SQLite-tabel met nonces; verbruik gebeurt in één `BEGIN IMMEDIATE`-transactie."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS nonces"
                " (value TEXT PRIMARY KEY, expires INTEGER NOT NULL)"
            )

    @contextlib.contextmanager
    def _db(self) -> Generator[sqlite3.Connection]:
        """Een verbinding die na het blok altijd sluit (sqlite3 zelf sluit niet bij `with`)."""
        db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        try:
            yield db
        finally:
            db.close()

    def new(self) -> str:
        """Geef een nieuwe nonce uit (60 seconden geldig)."""
        value = secrets.token_urlsafe(24)
        now = int(time.time())
        with self._db() as db:
            db.execute("DELETE FROM nonces WHERE expires < ?", (now,))
            db.execute("INSERT INTO nonces VALUES (?, ?)", (value, now + NONCE_VALID_S))
        return value

    def consumption(self, value: str) -> bool:
        """Verbruik een nonce; True als hij bestond en niet verlopen was. Nooit twee keer True."""
        now = int(time.time())
        with self._db() as db:
            # Een fout vóór COMMIT (ook in COMMIT zelf) sluit de verbinding zonder commit:
            # SQLite draait de transactie dan terug en de nonce blijft onverbruikt.
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT expires FROM nonces WHERE value = ?", (value,)).fetchone()
            db.execute("DELETE FROM nonces WHERE value = ?", (value,))
            db.execute("COMMIT")
        return row is not None and row[0] >= now
