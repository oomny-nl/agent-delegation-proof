"""De Mandaatpoort: allowlist, challenge, bodygrens en auditrecords."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from delegation_proof.audit import Auditlog, read
from delegation_proof.verifier.gateway import (
    MAX_BODY,
    BackgroundJob,
    DelegationGateway,
    GatewaySettings,
    parse_rpc,
)
from delegation_proof.verifier.verification import Admission, Denial, Verification

NONCE_URL = "http://income-registry:8000/nonces"


class _Verification:
    def __init__(self, denial: Denial | None = None) -> None:
        self.denial = denial
        self.seen: list[tuple[str, str, str | None]] = []

    async def verify(self, presentation: str, tool: str, case_id: str | None) -> Admission:
        self.seen.append((presentation, tool, case_id))
        if self.denial:
            raise self.denial
        return Admission(
            "iss",
            "L",
            "m-1",
            "jkt",
            "purpose",
            "income:read",
            case_id or "",
            ["purpose"],
            "fresh",
            "n",
        )


def _app(tmp_path: Path, verification: _Verification) -> tuple[TestClient, Path]:
    async def mcp(request: Any) -> JSONResponse:
        admission = request.scope["state"]["admission"]
        return JSONResponse({"admission": admission.jti if admission else None})

    within = Starlette(routes=[Route("/mcp", mcp, methods=["POST", "GET"])])
    path = tmp_path / "audit.jsonl"
    cfg = GatewaySettings(cast(Verification, verification), Auditlog(path, "lir"), NONCE_URL)
    return TestClient(DelegationGateway(within, cfg)), path


def _call(tool: str = "request_income", case_id: str | None = "2026-0142") -> dict[str, Any]:
    arguments = {"case_id": case_id} if case_id else {}
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


def test_allowlist_without_presentation(tmp_path: Path) -> None:
    client, path = _app(tmp_path, _Verification())
    for method in ("initialize", "tools/list", "ping", "server/discover"):
        reply = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method})
        assert reply.status_code == 200, method
        assert reply.json() == {"admission": None}
    for method in ("resources/list", "prompts/get", "tools/call/x"):
        reply = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method})
        assert reply.status_code == 403, method
        assert reply.json()["error"] == "method_not_allowed"
    assert client.post("/mcp", content=b"[]").status_code == 403
    assert client.post("/mcp", content=b"geen json").status_code == 403
    assert client.get("/mcp").status_code == 403
    assert [r["method"] for r in read(path) if r.get("method")] == [
        "resources/list",
        "prompts/get",
        "tools/call/x",
        "GET",
    ]


def test_tools_call_without_presentation(tmp_path: Path) -> None:
    client, path = _app(tmp_path, _Verification())
    reply = client.post("/mcp", json=_call())
    assert reply.status_code == 401
    head = reply.headers["www-authenticate"]
    assert head.startswith('Delegation error="presentation_missing"')
    assert f'nonce_url="{NONCE_URL}"' in head
    other = client.post("/mcp", json=_call(), headers={"Authorization": "Bearer x"})
    assert other.status_code == 401
    assert read(path)[-1]["reason"] == "presentation_missing"


def test_tools_call_allowed_and_audit(tmp_path: Path) -> None:
    verification = _Verification()
    client, path = _app(tmp_path, verification)
    reply = client.post("/mcp", json=_call(), headers={"Authorization": "Delegation a~b~c"})
    assert reply.status_code == 200
    assert reply.json() == {"admission": "m-1"}
    assert verification.seen == [("a~b~c", "request_income", "2026-0142")]
    record = read(path)[-1]
    assert record["event"] == "allowed"
    assert record["tool"] == "request_income"
    assert record["case_id"] == "2026-0142"
    assert record["jti"] == "m-1"
    assert "nonce" not in record
    assert "a~b~c" not in json.dumps(record)


def test_denial_returns_status_and_reason(tmp_path: Path) -> None:
    denial = Denial("case_outside_delegation", 403, "2026-0157", confirmed={"jti": "m-9"})
    client, path = _app(tmp_path, _Verification(denial))
    reply = client.post(
        "/mcp", json=_call(case_id="2026-0157"), headers={"Authorization": "Delegation p"}
    )
    assert reply.status_code == 403
    assert 'error="case_outside_delegation"' in reply.headers["www-authenticate"]
    record = read(path)[-1]
    assert (record["event"], record["reason"], record["jti"]) == (
        "denied",
        "case_outside_delegation",
        "m-9",
    )


def test_body_too_large_and_presentation_too_large(tmp_path: Path) -> None:
    verification = _Verification()
    client, path = _app(tmp_path, verification)
    assert client.post("/mcp", content=b"x" * (MAX_BODY + 1)).status_code == 413
    record = read(path)[-1]
    assert (record["event"], record["reason"], record["boundary"]) == (
        "denied",
        "request_too_large",
        MAX_BODY,
    )
    assert "xxxx" not in json.dumps(record)
    lang = client.post("/mcp", json=_call(), headers={"Authorization": "Delegation " + "a" * 20000})
    assert lang.status_code == 401
    assert 'error="presentation_too_large"' in lang.headers["www-authenticate"]
    assert read(path)[-1]["reason"] == "presentation_too_large"
    assert verification.seen == []


@pytest.mark.parametrize(
    "headers",
    [
        [("Authorization", b"Delegation a~b\xff~c")],
        [("Authorization", "Delegation a~b~c"), ("Authorization", "Delegation d~e~f")],
    ],
    ids=["outside-ascii", "two-headers"],
)
def test_malformed_authorization_header_is_one_audited_denial(
    tmp_path: Path, headers: list[tuple[str, Any]]
) -> None:
    """Geen serverfout en geen verificatie: 401 `presentation_invalid` met een auditrecord."""
    verification = _Verification()
    client, path = _app(tmp_path, verification)
    reply = client.post("/mcp", json=_call(), headers=headers)
    assert reply.status_code == 401
    assert 'error="presentation_invalid"' in reply.headers["www-authenticate"]
    record = read(path)[-1]
    assert (record["event"], record["reason"], record["tool"]) == (
        "denied",
        "presentation_invalid",
        "request_income",
    )
    assert verification.seen == []


def test_close_stops_the_background_job_and_close_the_connections(tmp_path: Path) -> None:
    happened: list[str] = []

    async def work() -> None:
        happened.append("work")

    async def close() -> None:
        happened.append("close")

    within = Starlette(routes=[])
    cfg = GatewaySettings(
        cast(Verification, _Verification()),
        Auditlog(tmp_path / "audit.jsonl", "lir"),
        NONCE_URL,
        BackgroundJob(work, 3600),
        close=close,
    )
    gateway = DelegationGateway(within, cfg)
    with TestClient(gateway):
        task = gateway._task
        assert task is not None
        assert not task.done()
        assert happened == []
    assert task.cancelled()
    assert gateway._task is None
    assert happened == ["close"]


def test_other_paths_free(tmp_path: Path) -> None:
    client, _ = _app(tmp_path, _Verification())
    assert (
        client.get("/health").status_code == 404
    )  # de binnenste app kent het pad niet; de poort laat door


def test_parse_rpc() -> None:
    assert parse_rpc(b"{") == (None, None, None)
    assert parse_rpc(b'{"method": 1}') == (None, None, None)
    assert parse_rpc(b'{"method": "ping"}') == ("ping", None, None)
    assert parse_rpc(b'{"method": "tools/call"}') == ("tools/call", "(invalid)", None)
    assert parse_rpc(
        b'{"method": "tools/call", "params": {"name": "t", "arguments": {"dossier": 5}}}'
    ) == ("tools/call", "t", None)
    assert parse_rpc(json.dumps(_call()).encode()) == (
        "tools/call",
        "request_income",
        "2026-0142",
    )


class _BrokenVerification(_Verification):
    async def verify(self, presentation: str, tool: str, case_id: str | None) -> Admission:
        raise KeyError("status_list")


def test_error_in_the_verification_is_one_denial(tmp_path: Path) -> None:
    """Een programmeerfout of onverwachte invoer laat nooit door: 401, gelogd en geauditeerd."""
    client, path = _app(tmp_path, _BrokenVerification())
    reply = client.post("/mcp", json=_call(), headers={"Authorization": "Delegation x~y~z"})
    assert reply.status_code == 401
    assert 'error="verification_failed"' in reply.headers["www-authenticate"]
    records = read(path)
    assert records[-1]["event"] == "denied"
    assert records[-1]["reason"] == "verification_failed"


def test_unconfirmed_fields_become_marked(tmp_path: Path) -> None:
    """Velden uit een nog niet geverifieerde presentatie staan als `onbevestigd` in de audit."""
    denial = Denial("untrusted_issuer", 401, iss="http://elsweerd:8000", jti="m-x")
    client, path = _app(tmp_path, _Verification(denial))
    client.post("/mcp", json=_call(), headers={"Authorization": "Delegation x~y~z"})
    record = read(path)[-1]
    assert record["iss"] == "http://elsweerd:8000"
    assert record["unconfirmed"] == ["iss", "jti"]
    client, path = _app(tmp_path / "b", _Verification(Denial("presentation_invalid")))
    client.post("/mcp", json=_call(), headers={"Authorization": "Delegation x~y~z"})
    assert "unconfirmed" not in read(path)[-1]
    # Na de handtekening van de uitgever: (iss, jti) bevestigd, niet als onbevestigd gemarkeerd.
    confirmed = {"iss": "http://issuer:8000", "jti": "m-1", "jkt": "abc"}
    denial = Denial("case_outside_delegation", 403, confirmed=confirmed)
    client, path = _app(tmp_path / "c", _Verification(denial))
    client.post("/mcp", json=_call(), headers={"Authorization": "Delegation x~y~z"})
    record = read(path)[-1]
    assert (record["iss"], record["jti"], record["jkt"]) == ("http://issuer:8000", "m-1", "abc")
    assert "unconfirmed" not in record
