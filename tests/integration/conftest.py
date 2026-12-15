"""Fixtures voor integratietests tegen de echte compose-keten (uitgever en inkomensregister).

Omgeving: `ISSUER_ISS`, `VERIFIER_AUD`, `ISSUER_DATA` (met `wachtwoorden.json` en het auditlog
van de uitgever), `VERIFIER_DATA` (auditlog van het register) en `STATUS_LIST_TTL`.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
import pytest

from delegation_proof.audit import read
from delegation_proof.demo import Portal
from delegation_proof.holder.wallet import Wallet
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import Disclosure

MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


@dataclass(frozen=True)
class Environment:
    """Adressen en datamappen van de keten."""

    issuer: str
    verifier: str
    issuer_data: Path
    verifier_data: Path
    status_ttl: int

    @property
    def passwords(self) -> dict[str, str]:
        """Wachtwoorden van de fictieve medewerkers, door de uitgever bij de start gegenereerd."""
        return json.loads((self.issuer_data / "passwords.json").read_text())

    def portal(self, name: str = "sanne") -> Portal:
        """Portaal van een medewerker bij de uitgever."""
        return Portal(self.issuer, name, self.passwords[name])

    def audit(self, organization: str) -> list[dict[str, Any]]:
        """Auditrecords van `uitgever` of `register`."""
        map_ = self.issuer_data if organization == "issuer" else self.verifier_data
        return read(map_ / "audit.jsonl")


@pytest.fixture(scope="session")
def environment() -> Environment:
    return Environment(
        os.environ.get("ISSUER_ISS", "http://issuer:8000"),
        os.environ.get("VERIFIER_AUD", "http://income-registry:8000"),
        Path(os.environ.get("ISSUER_DATA", "/data-issuer")),
        Path(os.environ.get("VERIFIER_DATA", "/data-verifier")),
        int(os.environ.get("STATUS_LIST_TTL", "5")),
    )


@dataclass
class Delegation:
    """Een agent met een uitgegeven mandaat."""

    agent: Wallet
    delegation_id: str
    caseworker: str


Grantor = Callable[..., Delegation]


@pytest.fixture
def wallets() -> Iterator[ExitStack]:
    """Sluit na de test elke portemonnee die erin is gezet (`enter_context`)."""
    with ExitStack() as stack:
        yield stack


@pytest.fixture
def grant(environment: Environment, wallets: ExitStack) -> Grantor:
    """Fabriek: agent vraagt, medewerker zegt ja, agent haalt op."""

    def create(
        cases: list[str] | None = None,
        name: str = "sanne",
        purpose: str = "living-expenses-application",
        agent: Wallet | None = None,
    ) -> Delegation:
        agent = agent or wallets.enter_context(
            Wallet(KeyPair.new("test-agent"), environment.issuer)
        )
        request_id = agent.question_delegation(
            name, purpose, ["income:read"], cases or ["2026-0142"]
        )
        reply = environment.portal(name).decide(request_id, "ja", 300)
        assert reply.status_code == 200, reply.text
        agent.fetch_op(request_id)
        return Delegation(agent, reply.json()["delegation_id"], name)

    return create


def nonce(environment: Environment) -> str:
    """Verse nonce van het register."""
    reply = httpx2.post(f"{environment.verifier}/nonces", timeout=10)
    reply.raise_for_status()
    return str(reply.json()["nonce"])


def presentation(
    environment: Environment, agent: Wallet, case_id: str, action: str = "income:read"
) -> str:
    """Presentatie met doel, één actie en één dossier, voor het register, met verse nonce."""
    selected: list[Disclosure] = agent.disclosures_before(action, case_id, True)
    return agent.presentation(environment.verifier, nonce(environment), selected)


@dataclass(frozen=True)
class Outcome:
    """Antwoord van het register op een `tools/call`."""

    status: int
    reason: str
    content: dict[str, Any]


def call(
    environment: Environment, presentation_: str | None, case_id: str, tool: str = "request_income"
) -> Outcome:
    """Stuur één `tools/call` rechtstreeks naar het register (stateless MCP over HTTP)."""
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {"case_id": case_id}},
    }
    headers = dict(MCP_HEADERS)
    if presentation_ is not None:
        headers["Authorization"] = f"Delegation {presentation_}"
    reply = httpx2.post(f"{environment.verifier}/mcp", json=body, headers=headers, timeout=10)
    challenge = reply.headers.get("www-authenticate", "")
    reason = challenge.split('error="', 1)[1].split('"', 1)[0] if 'error="' in challenge else ""
    content = (
        reply.json() if reply.headers.get("content-type", "").startswith("application/json") else {}
    )
    return Outcome(reply.status_code, reason, content)


def income(outcome: Outcome) -> dict[str, Any]:
    """Het inkomen uit een geslaagd MCP-antwoord."""
    assert outcome.status == 200, outcome
    result = outcome.content["result"]
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


def until_denial(perform_call: Callable[[], Outcome], revoked_op: float, ttl: int) -> Outcome:
    """Roep aan tot het register weigert en bewaak de grens van de statuscache.

    De verifier gebruikt een statuslijst hoogstens `ttl` seconden na het begin van de download;
    een download van vóór de intrekking begon dus vóór `revoked_op`. Een aanroep die eerder
    dan `ttl` seconden na de intrekking begint, mag nog slagen; een latere niet meer.
    """
    while True:
        begin = time.time()
        outcome = perform_call()
        if outcome.status != 200:
            return outcome
        elapsed = begin - revoked_op
        assert elapsed < ttl, f"{elapsed:.2f} s na de intrekking toegestaan (ttl {ttl} s)"
        time.sleep(0.25)
