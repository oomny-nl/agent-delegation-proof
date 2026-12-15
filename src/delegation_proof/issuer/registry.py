"""Mandaatregister van de uitgever (SQLite): verzoeken, mandaten, blokkadelijst en statuslijst.

Elke toestandsovergang gebeurt in één `BEGIN IMMEDIATE`-transactie, zodat gelijktijdige verzoeken
(twee keer ophalen, toestemming na noodstop) nooit allebei slagen. Het auditevent van een overgang
gaat in dezelfde transactie naar de tabel `audit_outgoing` (transactionele outbox): een uitgifte,
ophaling, intrekking of noodstop bestaat dus nooit zonder haar auditevent. De dienst schrijft de
outbox daarna in volgorde naar de hashketen (`Service.process_outgoing`).
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from delegation_proof.audit import now_iso
from delegation_proof.status_list import REVOKED, VALID, StatusList

POSITIONS = 1 << 16
REQUEST_VALID_S = 600

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    caseworker TEXT NOT NULL,
    agent_jwk TEXT NOT NULL,
    jkt TEXT NOT NULL,
    purpose TEXT NOT NULL,
    actions TEXT NOT NULL,
    cases TEXT NOT NULL,
    status TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    delegation_id TEXT,
    credential TEXT
);
CREATE TABLE IF NOT EXISTS delegations (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    caseworker TEXT NOT NULL,
    jkt TEXT NOT NULL,
    idx INTEGER NOT NULL UNIQUE,
    iat INTEGER NOT NULL,
    exp INTEGER NOT NULL,
    status TEXT NOT NULL,
    changed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS block (jkt TEXT PRIMARY KEY, timestamp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS status_list (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    content BLOB NOT NULL,
    token TEXT,
    signed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_outgoing (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fields TEXT NOT NULL
);
"""


class RegistryError(Exception):
    """Een toestandsovergang die niet mag; `status` is de HTTP-status voor de API.

    Attributes:
        vastleggen: True als de weigering zelf een overgang is (een verlopen verzoek wordt
            `verlopen`, een geblokkeerde sleutel maakt het verzoek `geweigerd`). De transactie
            commit dan de overgang en haar auditevent voordat de fout de aanroeper bereikt.
    """

    def __init__(self, reason: str, status: int = 409, *, record: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status
        self.record = record


@dataclass(frozen=True)
class PendingRequest:
    """Een mandaatverzoek zoals opgeslagen."""

    id: str
    caseworker: str
    agent_jwk: dict[str, Any]
    jkt: str
    purpose: str
    actions: list[str]
    cases: list[str]
    status: str
    created: int
    expires: int
    delegation_id: str | None
    credential: str | None

    @classmethod
    def out_row(cls, row: sqlite3.Row) -> PendingRequest:
        """Bouw uit een databaserij."""
        return cls(
            row["id"],
            row["caseworker"],
            json.loads(row["agent_jwk"]),
            row["jkt"],
            row["purpose"],
            json.loads(row["actions"]),
            json.loads(row["cases"]),
            row["status"],
            row["created"],
            row["expires"],
            row["delegation_id"],
            row["credential"],
        )

    def public(self) -> dict[str, Any]:
        """Inhoud voor het toestemmingsscherm en de API (zonder credential).

        Een ingediend of goedgekeurd verzoek voorbij `verloopt` heet hier `verlopen`, ook als
        niemand het daarna nog aanraakte (de opslag legt die overgang pas bij een poging vast).
        """
        status = self.status
        if status in ("submitted", "approved") and self.expires < int(time.time()):
            status = "expired"
        return {
            "id": self.id,
            "caseworker": self.caseworker,
            "agent_jkt": self.jkt,
            "purpose": self.purpose,
            "actions": self.actions,
            "cases": self.cases,
            "status": status,
            "expires": self.expires,
            "delegation_id": self.delegation_id,
        }


class Registry:
    """Het register. Elke methode opent een eigen verbinding; schrijvers nemen `BEGIN IMMEDIATE`."""

    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript(SCHEMA)
            if db.execute("SELECT 1 FROM status_list").fetchone() is None:
                db.execute(
                    "INSERT INTO status_list (id, content, token, signed) VALUES (1, ?, NULL, 0)",
                    (bytes(StatusList.empty(POSITIONS).content),),
                )

    @contextmanager
    def _db(self) -> Generator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    @contextmanager
    def _transaction(self) -> Generator[sqlite3.Connection]:
        """`BEGIN IMMEDIATE` tot `COMMIT`; bij een fout `ROLLBACK`, behalve `vastleggen`."""
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
            except RegistryError as error:
                db.execute("COMMIT" if error.record else "ROLLBACK")
                raise
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")

    @staticmethod
    def _record_fixed(db: sqlite3.Connection, **fields: Any) -> None:
        """Zet een auditevent in de outbox, binnen de lopende transactie, met de tijd van nu."""
        db.execute(
            "INSERT INTO audit_outgoing (fields) VALUES (?)",
            (json.dumps({"timestamp": now_iso(), **fields}, ensure_ascii=False),),
        )

    def outgoing(self) -> list[tuple[int, dict[str, Any]]]:
        """Vastgelegde auditevents die nog niet in het JSONL-log staan, in volgorde."""
        with self._db() as db:
            rows = db.execute("SELECT id, fields FROM audit_outgoing ORDER BY id").fetchall()
        return [(int(r["id"]), json.loads(r["fields"])) for r in rows]

    def remove_outgoing(self, number: int) -> None:
        """Verwijder een event uit de outbox nadat het in het JSONL-log staat."""
        with self._db() as db:
            db.execute("DELETE FROM audit_outgoing WHERE id = ?", (number,))

    # Verzoeken ---------------------------------------------------------------------------------

    def new_request(self, fields: dict[str, Any], jkt: str) -> PendingRequest:
        """Sla een verzoek op; weigert een geblokkeerde sleutel."""
        now = int(time.time())
        request_id = f"v-{secrets.token_urlsafe(16)}"
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM block WHERE jkt = ?", (jkt,)).fetchone():
                raise RegistryError("blocked_key", 403)
            db.execute(
                "INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,NULL,NULL)",
                (
                    request_id,
                    fields["caseworker"],
                    json.dumps(fields["agent_jwk"]),
                    jkt,
                    fields["purpose"],
                    json.dumps(fields["actions"]),
                    json.dumps(fields["cases"]),
                    "submitted",
                    now,
                    now + REQUEST_VALID_S,
                ),
            )
            self._record_fixed(
                db,
                event="request",
                request=request_id,
                caseworker=fields["caseworker"],
                jkt=jkt,
            )
        return self.request(request_id)

    def request(self, request_id: str) -> PendingRequest:
        """Lees een verzoek."""
        with self._db() as db:
            row = db.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
        if row is None:
            raise RegistryError("request_unknown", 404)
        return PendingRequest.out_row(row)

    def deny(self, request_id: str, caseworker: str, reason: str | None = None) -> PendingRequest:
        """De medewerker zegt nee, of (met `reden`) kan het gevraagde niet verlenen."""
        with self._transaction() as db:
            v = self._submitted(db, request_id, caseworker)
            db.execute("UPDATE requests SET status = 'denied' WHERE id = ?", (v.id,))
            if reason is None:
                self._record_fixed(db, event="consent_denied", request=v.id, caseworker=caseworker)
            else:
                self._record_fixed(
                    db,
                    event="consent_impossible",
                    request=v.id,
                    caseworker=caseworker,
                    reason=reason,
                )
        return self.request(request_id)

    def approve_correct(
        self, request_id: str, caseworker: str, create_credential: Any
    ) -> PendingRequest:
        """Keur goed: kies een vrije index, teken de credential, leg het mandaat vast.

        Args:
            request_id: Het verzoek.
            medewerker: Wie goedkeurt; moet de medewerker uit het verzoek zijn.
            create_credential: `(verzoek, delegation_id, idx) -> (credential, iat, exp)`.
        """
        with self._transaction() as db:
            v = self._submitted(db, request_id, caseworker)
            if db.execute("SELECT 1 FROM block WHERE jkt = ?", (v.jkt,)).fetchone():
                db.execute("UPDATE requests SET status = 'denied' WHERE id = ?", (v.id,))
                self._record_fixed(
                    db,
                    event="consent_denied",
                    request=v.id,
                    caseworker=caseworker,
                    reason="blocked_key",
                )
                raise RegistryError("blocked_key", 403, record=True)
            idx = self._free_idx(db)
            delegation_id = f"m-{secrets.token_urlsafe(9)}"
            credential, iat, exp = create_credential(v, delegation_id, idx)
            db.execute(
                "INSERT INTO delegations VALUES (?,?,?,?,?,?,?,'active',?)",
                (delegation_id, v.id, v.caseworker, v.jkt, idx, iat, exp, iat),
            )
            db.execute(
                "UPDATE requests SET status = 'approved', delegation_id = ?, credential = ? "
                "WHERE id = ?",
                (delegation_id, credential, v.id),
            )
            self._record_fixed(
                db,
                event="issued",
                request=v.id,
                delegation=delegation_id,
                caseworker=caseworker,
                jkt=v.jkt,
                purpose=v.purpose,
                actions=v.actions,
                cases=v.cases,
                validity_s=exp - iat,
            )
        return self.request(request_id)

    def fetch_op(self, request_id: str, jkt: str) -> str:
        """Eenmalige ophaling van de credential door de sleutel uit het verzoek.

        Een goedgekeurd verzoek dat niet binnen de verzoektermijn is opgehaald, vervalt: de
        opgeslagen credential wordt gewist en de ophaling geweigerd (410).
        """
        with self._transaction() as db:
            row = db.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
            if row is None:
                raise RegistryError("request_unknown", 404)
            v = PendingRequest.out_row(row)
            if v.jkt != jkt:
                raise RegistryError("key_belongs_not_at_request", 403)
            if v.status != "approved" or v.credential is None:
                raise RegistryError(f"request_not_ophaalbaar:{v.status}", 409)
            if db.execute("SELECT 1 FROM block WHERE jkt = ?", (jkt,)).fetchone():
                raise RegistryError("blocked_key", 403)
            expired = v.expires < int(time.time())
            db.execute(
                "UPDATE requests SET status = ?, credential = NULL WHERE id = ?",
                ("expired" if expired else "fetched", v.id),
            )
            if expired:
                self._record_fixed(db, event="fetch_denied", request=v.id, reason="request_expired")
                raise RegistryError("request_expired", 410, record=True)
            self._record_fixed(
                db, event="fetched", request=v.id, delegation=v.delegation_id, jkt=v.jkt
            )
        return v.credential

    def _submitted(
        self, db: sqlite3.Connection, request_id: str, caseworker: str
    ) -> PendingRequest:
        row = db.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
        if row is None:
            raise RegistryError("request_unknown", 404)
        v = PendingRequest.out_row(row)
        if v.caseworker != caseworker:
            raise RegistryError("request_belongs_at_other_caseworker", 403)
        if v.status != "submitted":
            raise RegistryError(f"request_al_afgehandeld:{v.status}", 409)
        if v.expires < int(time.time()):
            db.execute("UPDATE requests SET status = 'expired' WHERE id = ?", (v.id,))
            self._record_fixed(
                db,
                event="consent_denied",
                request=v.id,
                caseworker=caseworker,
                reason="request_expired",
            )
            raise RegistryError("request_expired", 410, record=True)
        return v

    @staticmethod
    def _free_idx(db: sqlite3.Connection) -> int:
        for _ in range(100):
            idx = secrets.randbelow(POSITIONS)
            if db.execute("SELECT 1 FROM delegations WHERE idx = ?", (idx,)).fetchone() is None:
                return idx
        raise RegistryError("no_free_index", 503)

    # Mandaten ----------------------------------------------------------------------------------

    def delegations(self, caseworker: str | None = None) -> list[dict[str, Any]]:
        """Mandaten, eventueel van één medewerker.

        `status` is `actief`, `ingetrokken` of `verlopen`: een actief mandaat waarvan `exp`
        voorbij is (RFC 7519 §4.1.4), heet verlopen. De statuslijst kent alleen ingetrokken.
        """
        now = int(time.time())
        with self._db() as db:
            if caseworker is None:
                rows = db.execute("SELECT * FROM delegations ORDER BY iat").fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM delegations WHERE caseworker = ? ORDER BY iat", (caseworker,)
                ).fetchall()
        delegations = [dict(r) for r in rows]
        for m in delegations:
            if m["status"] == "active" and m["exp"] <= now:
                m["status"] = "expired"
        return delegations

    def revoke(
        self, delegation_id: str, caseworker: str | None, reason: str | None = None
    ) -> dict[str, Any]:
        """Zet het mandaat op ingetrokken en de bit op INVALID; `medewerker` None is beheer."""
        with self._transaction() as db:
            row = db.execute("SELECT * FROM delegations WHERE id = ?", (delegation_id,)).fetchone()
            if row is None:
                raise RegistryError("delegation_unknown", 404)
            if caseworker is not None and row["caseworker"] != caseworker:
                raise RegistryError("delegation_belongs_at_other_caseworker", 403)
            if row["status"] != "active":
                raise RegistryError("delegation_al_revoked", 409)
            self._zet_revoked(db, [row["idx"]], [delegation_id])
            fields = {"reason": reason} if reason else {}
            self._record_fixed(
                db,
                event="revoked",
                delegation=delegation_id,
                caseworker=caseworker,
                idx=row["idx"],
                **fields,
            )
            return dict(
                db.execute("SELECT * FROM delegations WHERE id = ?", (delegation_id,)).fetchone()
            )

    def emergency_stop(self, jkt: str, administrator: str) -> list[str]:
        """Blokkeer een agentsleutel en trek alle actieve mandaten op die sleutel in."""
        now = int(time.time())
        with self._transaction() as db:
            db.execute("INSERT OR REPLACE INTO block (jkt, timestamp) VALUES (?, ?)", (jkt, now))
            rows = db.execute(
                "SELECT id, idx FROM delegations WHERE jkt = ? AND status = 'active'", (jkt,)
            ).fetchall()
            db.execute(
                "UPDATE requests SET status = 'denied' WHERE jkt = ? "
                "AND status IN ('ingediend', 'goedgekeurd')",
                (jkt,),
            )
            revoked = [r["id"] for r in rows]
            self._zet_revoked(db, [r["idx"] for r in rows], revoked)
            self._record_fixed(
                db,
                event="emergency_stop",
                administrator=administrator,
                jkt=jkt,
                delegations=revoked,
            )
            return revoked

    def _zet_revoked(self, db: sqlite3.Connection, idxs: list[int], ids: list[str]) -> None:
        now = int(time.time())
        entries = StatusList(
            1, bytearray(db.execute("SELECT content FROM status_list").fetchone()[0])
        )
        for idx in idxs:
            entries.zet(idx, REVOKED)
        db.execute(
            "UPDATE status_list SET content = ?, token = NULL WHERE id = 1",
            (bytes(entries.content),),
        )
        for delegation_id in ids:
            db.execute(
                "UPDATE delegations SET status = 'revoked', changed = ? WHERE id = ?",
                (now, delegation_id),
            )

    def blocked(self) -> list[str]:
        """Geblokkeerde thumbprints."""
        with self._db() as db:
            return [r["jkt"] for r in db.execute("SELECT jkt FROM block")]

    # Statuslijst -------------------------------------------------------------------------------

    def status_list(self) -> StatusList:
        """De huidige lijst."""
        with self._db() as db:
            return StatusList(
                1, bytearray(db.execute("SELECT content FROM status_list").fetchone()[0])
            )

    def status_of(self, idx: int) -> int:
        """Statuswaarde op een index (VALID of REVOKED)."""
        return self.status_list().read(idx)

    def status_token(self, create_token: Any, max_age_s: int) -> str:
        """Het getekende Status List Token; opnieuw getekend als het ouder is dan `max_age_s`.

        `iat` is altijd de echte tijd van ondertekening (Token Status List §5.1), zodat `exp`
        nooit verder weg ligt dan `valid_s`. Twee tokens met dezelfde `iat` hebben altijd
        dezelfde inhoud: is de lijst gewijzigd in de seconde waarin al getekend is, dan wacht deze
        aanroep (buiten de transactie) tot de volgende seconde. Een verifier herkent zo een ouder
        token aan een kleinere `iat`. Loopt de klok meer dan een seconde terug ten opzichte van de
        laatste ondertekening, dan weigert het register (`clock_runs_behind`, 503) in plaats van
        een token te tekenen dat ouder lijkt dan zijn voorganger.

        Args:
            create_token: `(lijst, iat) -> token`.
            max_age_s: Leeftijd waarna een nieuw token wordt getekend (de `ttl`).

        Raises:
            RegisterFout: `clock_runs_behind` als de klok achter de laatste ondertekening ligt,
                `status_list_bezet` als de lijst vijf seconden achter elkaar in de seconde van de
                laatste ondertekening opnieuw wijzigde.
        """
        for _ in range(5):
            token, wait_until = self._sign_status(create_token, max_age_s)
            if token is not None:
                return token
            wait = wait_until - time.time()
            if wait > 1:
                raise RegistryError("clock_runs_behind", 503)
            time.sleep(max(0.0, wait))
        raise RegistryError("status_list_bezet", 503)

    def _sign_status(self, create_token: Any, max_age_s: int) -> tuple[str | None, int]:
        """(token, 0), of (None, moment) als pas vanaf `moment` getekend mag worden."""
        now = int(time.time())
        with self._transaction() as db:
            row = db.execute("SELECT content, token, signed FROM status_list").fetchone()
            if row["token"] is not None and row["signed"] + max_age_s > now:
                return row["token"], 0
            if row["signed"] >= now:
                return None, row["signed"] + 1
            token = create_token(StatusList(1, bytearray(row["content"])), now)
            db.execute("UPDATE status_list SET token = ?, signed = ? WHERE id = 1", (token, now))
            return token, 0


__all__ = ["REVOKED", "VALID", "PendingRequest", "Registry", "RegistryError"]
