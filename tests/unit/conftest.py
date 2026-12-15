"""Gedeelde fixtures: een in-process uitgever (FastAPI) en een agent met sleutel."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx2
import pytest
from starlette.testclient import TestClient

from delegation_proof.holder.wallet import TYP_PROOF
from delegation_proof.issuer.app import Service, Settings, create_app
from delegation_proof.keys import KeyPair
from delegation_proof.status_list import TokenPolicy

ISS = "http://localhost:8000"


@pytest.fixture
def issuer(tmp_path: Path) -> Service:
    """Uitgever met eigen datamap; ttl 1 s zodat statustests snel zijn."""
    return Service(Settings(ISS, tmp_path / "issuer", TokenPolicy(1, 60)))


@pytest.fixture
def issuer_client(issuer: Service) -> TestClient:
    """Synchrone testclient op de uitgever."""
    return TestClient(create_app(issuer))


@pytest.fixture
def issuer_transport(issuer: Service) -> httpx2.ASGITransport:
    """ASGI-transport voor de asynchrone verifier-bronnen."""
    return httpx2.ASGITransport(app=create_app(issuer))


def login(issuer: Service, name: str) -> tuple[str, str]:
    """HTTP Basic-gegevens van een medewerker."""
    return name, issuer.passwords[name]


def proof(key: KeyPair, request_id: str, iss: str = ISS, **extra: Any) -> str:
    """Bewijs van sleutelbezit voor het ophalen."""
    claims = {"aud": iss, "nonce": request_id, "iat": int(time.time()), **extra}
    return key.sign({"typ": TYP_PROOF}, claims)


def grant(
    client: TestClient,
    issuer: Service,
    key: KeyPair,
    cases: list[str] | None = None,
    **fields: Any,
) -> tuple[str, str]:
    """Volledige uitgifte: verzoek, toestemming, ophalen. Geeft (credential, delegation_id)."""
    body = {
        "agent_jwk": key.public_jwk,
        "caseworker": fields.get("caseworker", "sanne"),
        "purpose": fields.get("purpose", "living-expenses-application"),
        "actions": fields.get("actions", ["income:read"]),
        "cases": cases or ["2026-0142"],
    }
    v = client.post("/delegation_requests", json=body)
    assert v.status_code == 201, v.text
    request_id = v.json()["id"]
    t = client.post(
        f"/delegation_requests/{request_id}/consent",
        json={"decision": "ja", "validity_s": fields.get("validity_s", 600)},
        auth=login(issuer, body["caseworker"]),
    )
    assert t.status_code == 200, t.text
    c = client.post(
        f"/delegation_requests/{request_id}/credential", json={"proof": proof(key, request_id)}
    )
    assert c.status_code == 200, c.text
    return c.json()["credential"], t.json()["delegation_id"]


def audit(issuer: Service) -> list[dict[str, Any]]:
    """Auditrecords van de uitgever."""
    path = issuer.cfg.data_directory / "audit.jsonl"
    return [json.loads(r) for r in path.read_text().splitlines()] if path.exists() else []


class FullVolume:
    """Bestandsgrens die bij `ab` eerst `deel` bytes schrijft en dan `OSError(28)` geeft.

    Met `truncate_fails` mislukt ook het terugzetten. Met `deel=None` slaagt het schrijven
    volledig; `close_fails` geeft dan na het sluiten `OSError(5)`. Alleen appends op `pad`
    worden geraakt.
    """

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        path: Path,
        part: int | None,
        truncate_fails: bool = False,
        close_fails: bool = False,
    ) -> None:
        self.path, self.part, self.active = path, part, True
        self.truncate_fails, self.close_fails = truncate_fails, close_fails
        real = Path.open

        def open_(p: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            f = real(p, mode, *args, **kwargs)
            return _Half(f, self) if self.active and mode == "ab" and p == self.path else f

        monkeypatch.setattr(Path, "open", open_)


class _Half:
    def __init__(self, f: Any, boundary: FullVolume) -> None:
        self.f, self.boundary = f, boundary

    def __enter__(self) -> _Half:
        return self

    def __exit__(self, *_: object) -> None:
        self.f.close()
        if self.boundary.close_fails:
            raise OSError(5, "Input/output error")

    def write(self, data: bytes) -> int:
        if self.boundary.part is None:
            return self.f.write(data)
        self.f.write(data[: self.boundary.part])
        self.f.flush()
        raise OSError(28, "No space left on device")

    def truncate(self, length: int) -> int:
        if self.boundary.truncate_fails:
            raise OSError(5, "Input/output error")
        return self.f.truncate(length)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.f, name)
