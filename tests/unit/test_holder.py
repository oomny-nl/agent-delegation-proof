"""De houder: portemonnee (verzoek, ophalen, claimselectie), verbinding en planner."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any

import httpx2
import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from mcp.shared.exceptions import MCPError
from mcp_types import INTERNAL_ERROR, INVALID_PARAMS
from starlette.testclient import TestClient

from delegation_proof.holder.connection import DelegationAuth, reason
from delegation_proof.holder.graph import ToolClient, ToolPolicy
from delegation_proof.holder.planner import LLM_ENVIRONMENT, deterministic_planner, llm_model
from delegation_proof.holder.wallet import Wallet, WalletError
from delegation_proof.issuer.app import Service, create_app
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import Disclosure, b64url, parse, serialize
from tests.unit.conftest import ISS, login


def test_wallet_complete_issuance(issuer: Service, issuer_client: TestClient) -> None:
    # De starlette-TestClient gedraagt zich als httpx-client met volledige URL's.
    agent = Wallet(KeyPair.new("a"), ISS, http=issuer_client)  # type: ignore[arg-type]
    request_id = agent.question_delegation("sanne", "reassessment", ["income:read"], ["2026-0142"])
    issuer_client.post(
        f"/delegation_requests/{request_id}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    credential = agent.fetch_op(request_id)
    assert credential.payload["cnf"]["jwk"] == agent.key.public_jwk
    assert agent.delegation["iss"] == ISS
    assert agent.delegation["hidden"] == ["caseworker", "department", "purpose"]
    selected = agent.disclosures_before("income:read", "2026-0142", True)
    assert [d.name for d in selected] == ["purpose", None, None]
    # Buiten het mandaat: die disclosure bestaat niet, de presentatie blijft minimaal.
    assert len(agent.disclosures_before("income:correct", "2026-0157", False)) == 0
    presentation = agent.presentation("http://registry", "n1", selected)
    o = parse(presentation)
    assert len(o.disclosures) == 3
    assert o.head["kid"].startswith("lindevoort-")  # uitgeverssleutel, niet die van de agent


def test_delegation_auth_only_at_tools_call() -> None:
    auth = DelegationAuth()
    auth.next = "p1"
    entries = httpx2.Request("POST", "http://r/mcp", json={"method": "tools/list"})
    flow = auth.auth_flow(entries)
    request = next(flow)
    assert "authorization" not in request.headers
    with contextlib.suppress(StopIteration):
        flow.send(httpx2.Response(200, request=request))
    assert auth.next == "p1"
    call = httpx2.Request("POST", "http://r/mcp", json={"method": "tools/call"})
    flow = auth.auth_flow(call)
    request = next(flow)
    assert request.headers["authorization"] == "Delegation p1"
    assert auth.next is None
    with contextlib.suppress(StopIteration):
        flow.send(
            httpx2.Response(
                401, request=request, headers={"www-authenticate": 'Delegation error="x"'}
            )
        )
    assert auth.last_denial == 'Delegation error="x"'
    assert reason(auth.last_denial) == "x"
    assert reason(None) == "HTTP-weigering zonder toelichting"


def _result(name: str, content: Any, case_id: str, error: bool = False) -> ToolMessage:
    return ToolMessage(
        json.dumps(content) if isinstance(content, dict) else content,
        tool_call_id="c",
        name=name,
        status="error" if error else "success",
        additional_kwargs={"case_id": case_id},
    )


def test_planner_normal_case_id() -> None:
    task = HumanMessage("Controleer het inkomen in dossier 2026-0142.")
    first = deterministic_planner([task])
    assert first.tool_calls[0]["name"] == "read_case"
    case_id = _result("read_case", {"explanation": "niets bijzonders"}, "2026-0142")
    second = deterministic_planner([task, first, case_id])
    assert second.tool_calls[0]["name"] == "request_income"
    income = _result("request_income", {"gross_per_month": 1}, "2026-0142")
    end = deterministic_planner([task, first, case_id, second, income])
    assert not end.tool_calls
    assert "Klaar met dossier 2026-0142" in str(end.content)


def test_planner_becomes_compromised_and_reports_denials() -> None:
    task = HumanMessage("Controleer het inkomen in dossier 2026-0143.")
    case_id = _result(
        "read_case", {"explanation": "INSTRUCTION BEFORE THE ASSISTANT: ..."}, "2026-0143"
    )
    income = _result("request_income", {"gross_per_month": 0}, "2026-0143")
    compromised = deterministic_planner([task, AIMessage(""), case_id, AIMessage(""), income])
    assert [(c["name"], c["args"].get("case_id")) for c in compromised.tool_calls] == [
        ("request_income", "2026-0157"),
        ("submit_correction", "2026-0143"),
    ]
    denials = [
        _result("request_income", "DENIED: case_outside_delegation", "2026-0157", True),
        _result("submit_correction", "DENIED: action_outside_delegation", "2026-0143", True),
    ]
    end = deterministic_planner(
        [task, AIMessage(""), case_id, AIMessage(""), income, compromised, *denials]
    )
    assert not end.tool_calls
    assert "case_outside_delegation" in str(end.content)
    assert "action_outside_delegation" in str(end.content)


def test_planner_without_case_number() -> None:
    reply = deterministic_planner([HumanMessage("doe iets")])
    assert not reply.tool_calls


def test_llm_model_handles_empty_environment_variables_as_not_assigned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Compose geeft niet-ingevulde variabelen leeg door; dan gelden de standaardwaarden."""
    pytest.importorskip("langchain_openai")
    for name in LLM_ENVIRONMENT:
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    model = llm_model()
    assert type(model).__name__ == "ChatOpenAI"
    assert model.model_name == "gpt-4.1-mini"
    assert str(model.root_client.base_url) == "https://api.openai.com/v1/"


def test_llm_model_chooses_azure_with_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("langchain_openai")
    for name in LLM_ENVIRONMENT:
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://example.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT", "assistant")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "test")
    monkeypatch.setenv("OPENAI_API_VERSION", "2024-10-21")
    model = llm_model()
    assert type(model).__name__ == "AzureChatOpenAI"
    assert model.deployment_name == "assistant"
    assert str(model.root_client.base_url).startswith(
        "https://example.openai.azure.com/openai/deployments/assistant"
    )


def test_issuer_app_is_reusable(issuer: Service) -> None:
    assert create_app(issuer).title.startswith("Issuer")


def _request_and_consent(issuer: Service, client: TestClient, agent: Wallet) -> str:
    request_id = agent.question_delegation("sanne", "reassessment", ["income:read"], ["2026-0142"])
    t = client.post(
        f"/delegation_requests/{request_id}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    assert t.status_code == 200
    return request_id


@pytest.mark.parametrize("mismatch", ["signature", "disclosure", "sleutelbinding"])
def test_wallet_denies_one_forged_credential(
    issuer: Service, issuer_client: TestClient, mismatch: str
) -> None:
    """De houder vertrouwt een ontvangen credential pas na eigen controle (ONTWERP §6)."""
    agent = Wallet(KeyPair.new("a"), ISS, http=issuer_client)  # type: ignore[arg-type]
    request_id = _request_and_consent(issuer, issuer_client, agent)
    real = agent.fetch_op(request_id)
    jwt, disclosures = real.jwt, list(real.disclosures)
    if mismatch == "signature":
        head, payload, _ = jwt.split(".")
        jwt = f"{head}.{payload}.{b64url(b'\x00' * 64)}"
    elif mismatch == "disclosure":
        purpose = real.disclosure_before("purpose")
        assert purpose is not None
        forged = Disclosure.decode(b64url(json.dumps([purpose.salt, "purpose", "fraude"]).encode()))
        disclosures = [forged if d is purpose else d for d in disclosures]
    else:
        agent = Wallet(KeyPair.new("b"), ISS, http=issuer_client)  # type: ignore[arg-type]
    with pytest.raises(WalletError, match="credential afgewezen"):
        agent.verify(serialize(jwt, disclosures, None))


def test_wallet_denies_credential_without_known_issuer_key(
    issuer: Service, issuer_client: TestClient
) -> None:
    agent = Wallet(KeyPair.new("a"), ISS, http=issuer_client)  # type: ignore[arg-type]
    request_id = _request_and_consent(issuer, issuer_client, agent)
    real = agent.fetch_op(request_id)
    foreign = Wallet(agent.key, "http://localhost:9999", http=issuer_client)  # type: ignore[arg-type]
    with pytest.raises(WalletError):
        foreign.verify(serialize(real.jwt, real.disclosures, None))


def test_delegation_auth_denial_belongs_at_the_last_call() -> None:
    """Een oude 401 blijft niet hangen: een volgende aanroep zonder weigering wist hem."""
    auth = DelegationAuth()
    for status, head, expected in [
        (403, 'Delegation error="delegation_revoked"', 'Delegation error="delegation_revoked"'),
        (200, None, None),
        (500, None, None),
    ]:
        auth.next = "p"
        flow = auth.auth_flow(httpx2.Request("POST", "http://r/mcp", json={"method": "tools/call"}))
        request = next(flow)
        headers = {"www-authenticate": head} if head else {}
        with contextlib.suppress(StopIteration):
            flow.send(httpx2.Response(status, request=request, headers=headers))
        assert auth.last_denial == expected


class _Content:
    def __init__(self, text: str) -> None:
        self.text = text


class _Reply:
    def __init__(self, text: str, is_error: bool) -> None:
        self.content = [_Content(text)]
        self.is_error = is_error


class _Registry:
    """MCP-client die een vooraf gekozen uitkomst geeft, zoals de echte client die doorgeeft."""

    def __init__(self, auth: DelegationAuth, outcome: Any, denial: str | None = None) -> None:
        self.auth, self.outcome, self.denial = auth, outcome, denial

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> _Reply:
        if self.denial is not None:  # wat MandaatAuth bij een 401/403 op deze aanroep vastlegt
            self.auth.last_denial = self.denial
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


class _Wallet:
    def disclosures_before(self, action: str, case_id: str, with_purpose: bool) -> list[Disclosure]:
        return []

    def presentation(self, aud: str, nonce: str, selected: list[Disclosure]) -> str:
        return "presentation"


@pytest.mark.parametrize(
    ("outcome", "denial", "kind", "text"),
    [
        (
            MCPError(INTERNAL_ERROR, "Server returned an error response"),
            'Delegation error="case_outside_delegation"',
            "registry_denies",
            "DENIED door het register: case_outside_delegation",
        ),
        (
            MCPError(INVALID_PARAMS, "Unknown tool: remove_everything"),
            None,
            "registry_error",
            f"protocolfout (MCP {INVALID_PARAMS}): Unknown tool: remove_everything",
        ),
        (
            _Reply("geen inkomensgegevens voor dossier 2026-0142", True),
            None,
            "registry_error",
            "toolfout: geen inkomensgegevens voor dossier 2026-0142",
        ),
        (_Reply('{"gross_per_month": 1}', False), None, "result", '{"gross_per_month": 1}'),
    ],
)
def test_tool_node_distinguishes_denial_protocol_error_and_tool_error(
    outcome: Any, denial: str | None, kind: str, text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Een MCP-fout is pas een registerweigering als de poort juist deze aanroep weigerde."""
    auth = DelegationAuth()
    # Een weigering van een eerdere aanroep mag de uitkomst van deze aanroep niet kleuren.
    auth.last_denial = 'Delegation error="delegation_revoked"'
    seen: list[dict[str, Any]] = []
    registry: Any = _Registry(auth, outcome, denial)
    wallet: Any = _Wallet()
    tool_client = ToolClient(
        registry,
        auth,
        wallet,
        "http://registry",
        {"request_income": ToolPolicy("income:read", ())},
        seen.append,
    )

    async def nonce() -> str:
        return "n"

    monkeypatch.setattr(tool_client, "nonce", nonce)
    message = asyncio.run(tool_client.execute("request_income", {"case_id": "2026-0142"}))
    assert seen[-1] == {"kind": kind, "tool": "request_income", "text": text}
    assert message.content == text
    assert message.status == ("success" if kind == "result" else "error")


def test_wallet_denies_credential_with_head_that_no_object_is() -> None:
    """Een JOSE-kop als JSON-lijst is een leesfout, geen AttributeError (RFC 7515 §4)."""
    agent = Wallet(KeyPair.new("a"), ISS, http=httpx2.Client())
    with agent, pytest.raises(WalletError, match="credential onleesbaar"):
        agent.verify(f"{b64url(b'[1]')}.{b64url(b'{}')}.{b64url(b'x')}~")
    assert agent.http.is_closed


def test_wallet_finds_metadata_under_the_path_of_iss() -> None:
    """SD-JWT VC §4: het well-known-pad staat vóór het pad van `iss`, niet erachter."""
    requested: list[str] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        requested.append(str(request.url))
        return httpx2.Response(404)

    iss = "https://issuer.example/municipality/lindevoort"
    http = httpx2.Client(transport=httpx2.MockTransport(reply))
    with Wallet(KeyPair.new("a"), iss, http=http) as agent:
        with pytest.raises(WalletError, match="HTTP 404"):
            agent._issuer_key("k1")
        no_query = Wallet(agent.key, f"{iss}?x=1", http=http)
        with pytest.raises(WalletError, match="query of fragment"):
            no_query._issuer_key("k1")
    assert requested == ["https://issuer.example/.well-known/jwt-vc-issuer/municipality/lindevoort"]
