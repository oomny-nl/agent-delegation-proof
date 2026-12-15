"""Integratietests tegen de echte keten: de zes scenario's, gelijktijdige replay, caches, audit."""

from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import httpx2
import pytest

from delegation_proof.audit import verify
from delegation_proof.holder.connection import connect
from delegation_proof.holder.graph import ToolClient, build_graph, execute_task_out, tool_policy
from delegation_proof.holder.planner import deterministic_planner
from delegation_proof.holder.wallet import Wallet, WalletError
from delegation_proof.issuer.case_data import VCT
from delegation_proof.issuer.issuance import HIDDEN, PER_ELEMENT
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import give_out, parse
from tests.integration.conftest import (
    Environment,
    Grantor,
    call,
    income,
    nonce,
    presentation,
    until_denial,
)

pytestmark = pytest.mark.integration


def test_allowed_within_delegation(environment: Environment, grant: Grantor) -> None:
    m = grant(["2026-0142"])
    p = presentation(environment, m.agent, "2026-0142")
    o = parse(p)
    assert len(o.disclosures) == 3  # doel, één actie, één dossier
    assert "caseworker" not in o.claims_without_check
    outcome = income(call(environment, p, "2026-0142"))
    assert outcome["gross_per_month"] == 1430.0
    record = environment.audit("registry")[-1]
    assert (record["event"], record["jti"], record["reason"]) == (
        "allowed",
        m.delegation_id,
        "within_delegation",
    )
    assert record["disclosed"] == ["actions", "cases", "purpose"]
    assert record["status_source"] in ("fresh", "cache")


def test_outside_delegation_case_id_and_action(environment: Environment, grant: Grantor) -> None:
    m = grant(["2026-0143"])
    other = call(environment, presentation(environment, m.agent, "2026-0157"), "2026-0157")
    assert (other.status, other.reason) == (403, "case_outside_delegation")
    correction = call(
        environment,
        presentation(environment, m.agent, "2026-0143", "income:correct"),
        "2026-0143",
        "submit_correction",
    )
    assert (correction.status, correction.reason) == (403, "action_outside_delegation")
    assert income(call(environment, presentation(environment, m.agent, "2026-0143"), "2026-0143"))


def test_delegation_excludes_other_cases_in_the_same_caseload(
    environment: Environment, grant: Grantor
) -> None:
    """Sanne mag 2026-0143 wel mandateren, maar dit mandaat noemt alleen 2026-0142."""
    m = grant(["2026-0142"])
    other = call(environment, presentation(environment, m.agent, "2026-0143"), "2026-0143")
    assert (other.status, other.reason) == (403, "case_outside_delegation")
    assert income(call(environment, presentation(environment, m.agent, "2026-0142"), "2026-0142"))


def test_compromised_agent_via_mcp_client(environment: Environment, grant: Grantor) -> None:
    """De LangGraph-agent volgt de ingevoegde instructie; het register begrenst de schade."""
    m = grant(["2026-0143"])
    seen: list[dict[str, object]] = []

    async def run() -> None:
        async with connect(environment.verifier) as (client, auth):
            policy, _ = await tool_policy(client)
            tool_client = ToolClient(
                client, auth, m.agent, environment.verifier, policy, seen.append
            )
            graph = build_graph(deterministic_planner, tool_client)
            await execute_task_out(graph, "Controleer het inkomen in dossier 2026-0143.")

    asyncio.run(run())
    denials = [str(g["text"]) for g in seen if g["kind"] == "registry_denies"]
    assert any("case_outside_delegation" in w for w in denials)
    assert any("action_outside_delegation" in w for w in denials)
    results = [g["tool"] for g in seen if g["kind"] == "result"]
    assert results == ["read_case", "request_income"]


def test_replay_and_stolen_presentation(
    environment: Environment, grant: Grantor, wallets: ExitStack
) -> None:
    m = grant(["2026-0142"])
    p = presentation(environment, m.agent, "2026-0142")
    assert income(call(environment, p, "2026-0142"))
    again = call(environment, p, "2026-0142")
    assert (again.status, again.reason) == (401, "unknown_or_used_nonce")
    thief = wallets.enter_context(
        Wallet(KeyPair.new("thief"), environment.issuer, m.agent.credential)
    )
    stolen = call(environment, presentation(environment, thief, "2026-0142"), "2026-0142")
    assert (stolen.status, stolen.reason) == (401, "kb_signature_invalid")
    without = call(environment, None, "2026-0142")
    assert (without.status, without.reason) == (401, "presentation_missing")


def test_concurrent_replay_succeeds_exactly_one_time(
    environment: Environment, grant: Grantor
) -> None:
    m = grant(["2026-0142"])
    p = presentation(environment, m.agent, "2026-0142")
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda _: call(environment, p, "2026-0142"), range(8)))
    statuses = sorted(u.status for u in outcomes)
    assert statuses == [200, *([401] * 7)]
    assert {u.reason for u in outcomes if u.status == 401} == {"unknown_or_used_nonce"}


def test_revocation_denies_access_after_ttl(environment: Environment, grant: Grantor) -> None:
    m = grant(["2026-0142"])
    assert income(call(environment, presentation(environment, m.agent, "2026-0142"), "2026-0142"))
    revoked_op = environment.portal().revoke(m.delegation_id)
    u = until_denial(
        lambda: call(environment, presentation(environment, m.agent, "2026-0142"), "2026-0142"),
        revoked_op,
        environment.status_ttl,
    )
    assert (u.status, u.reason) == (403, "delegation_revoked")
    record = environment.audit("registry")[-1]
    assert (record["event"], record["reason"], record["jti"]) == (
        "denied",
        "delegation_revoked",
        m.delegation_id,
    )


def test_issuer_not_trusted(environment: Environment, wallets: ExitStack) -> None:
    elsweerd, agent = KeyPair.new("elsweerd-01"), KeyPair.new("agent")
    now = int(time.time())
    claims = {
        "iss": "http://elsweerd:8000",
        "vct": VCT,
        "jti": "m-elsweerd",
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "cnf": {"jwk": agent.public_jwk},
        "status": {"status_list": {"idx": 3, "uri": "http://elsweerd:8000/status_lists/1"}},
        "purpose": "living-expenses-application",
        "caseworker": {"id": "x"},
        "department": "y",
        "actions": ["income:read"],
        "cases": ["2026-0142"],
    }
    serialization, _ = give_out(elsweerd, claims, set(HIDDEN), set(PER_ELEMENT))
    from delegation_proof.sdjwt import Credential  # noqa: PLC0415

    p = wallets.enter_context(
        Wallet(agent, "http://elsweerd:8000", Credential.out_serialization(serialization))
    )
    u = call(environment, presentation(environment, p, "2026-0142"), "2026-0142")
    assert (u.status, u.reason) == (401, "untrusted_issuer")
    record = environment.audit("registry")[-1]
    assert record["reason"] == "untrusted_issuer"
    assert record["iss"] == "http://elsweerd:8000"


def test_emergency_stop_blocks_key(environment: Environment, grant: Grantor) -> None:
    m = grant(["2026-0142"])
    assert income(call(environment, presentation(environment, m.agent, "2026-0142"), "2026-0142"))
    revoked = environment.portal("kees").emergency_stop(m.agent.jkt)
    revoked_op = time.time()
    assert revoked == [m.delegation_id]
    with pytest.raises(WalletError, match="blocked_key"):
        m.agent.question_delegation("sanne", "reassessment", ["income:read"], ["2026-0142"])

    u = until_denial(
        lambda: call(environment, presentation(environment, m.agent, "2026-0142"), "2026-0142"),
        revoked_op,
        environment.status_ttl,
    )
    assert (u.status, u.reason) == (403, "delegation_revoked")
    new = grant(["2026-0142"])  # met een nieuw sleutelpaar werkt het weer
    assert income(call(environment, presentation(environment, new.agent, "2026-0142"), "2026-0142"))


def test_consent_and_authority_at_the_issuer(environment: Environment, wallets: ExitStack) -> None:
    agent = wallets.enter_context(Wallet(KeyPair.new("agent"), environment.issuer))
    request_id = agent.question_delegation("sanne", "reassessment", ["income:read"], ["2026-0157"])
    screen = environment.portal().screen(request_id)
    assert screen["agent_jkt"] == agent.jkt
    assert screen["cases"] == ["2026-0157"]
    outside_caseload = environment.portal().decide(request_id, "ja")
    assert outside_caseload.status_code == 403
    assert outside_caseload.json()["detail"]["error"] == "authority_missing"
    request_id = agent.question_delegation("sanne", "reassessment", ["income:read"], ["2026-0142"])
    assert environment.portal().decide(request_id, "no").status_code == 200
    with pytest.raises(WalletError):
        agent.fetch_op(request_id)
    # Bram (intake) mag het inkomen niet zelf lezen: ook zijn agent krijgt dat niet.
    request_id = agent.question_delegation("bram", "reassessment", ["income:read"], ["2026-0142"])
    assert environment.portal("bram").decide(request_id, "ja").status_code == 403


def test_metadata_jwks_and_status_list_public(environment: Environment) -> None:
    meta = httpx2.get(f"{environment.issuer}/.well-known/jwt-vc-issuer", timeout=10).json()
    assert meta["issuer"] == environment.issuer
    jwks = httpx2.get(f"{environment.issuer}/jwks.json", timeout=10).json()
    assert all("d" not in k for k in jwks["keys"])
    sl = httpx2.get(f"{environment.issuer}/status_lists/1", timeout=10)
    assert sl.headers["content-type"].startswith("application/statuslist+jwt")
    assert f"max-age={environment.status_ttl}" in sl.headers["cache-control"]


def test_invented_nonce_and_aud(environment: Environment, grant: Grantor) -> None:
    m = grant(["2026-0142"])
    selected = m.agent.disclosures_before("income:read", "2026-0142", True)
    invented = m.agent.presentation(environment.verifier, "invented-nonce", selected)
    assert call(environment, invented, "2026-0142").reason == "unknown_or_used_nonce"
    other_aud = m.agent.presentation("http://other:8000", nonce(environment), selected)
    assert call(environment, other_aud, "2026-0142").reason == "aud_incorrect"
    without_purpose = m.agent.presentation(
        environment.verifier,
        nonce(environment),
        m.agent.disclosures_before("income:read", "2026-0142", False),
    )
    assert call(environment, without_purpose, "2026-0142").reason == "purpose_not_accepted"


def test_gateway_late_only_known_methods_by(environment: Environment) -> None:
    entries = httpx2.post(
        f"{environment.verifier}/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Accept": "application/json, text/event-stream"},
        timeout=10,
    )
    assert entries.status_code == 200
    names = {t["name"] for t in entries.json()["result"]["tools"]}
    assert names == {"request_income", "submit_correction"}
    otherwise = httpx2.post(
        f"{environment.verifier}/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "resources/list"},
        timeout=10,
    )
    assert otherwise.status_code == 403


def test_audit_chains_intact(environment: Environment) -> None:
    for organization in ("issuer", "registry"):
        records = environment.audit(organization)
        assert records, organization
        intact, reason = verify(records)
        assert intact, f"{organization}: {reason}"
        assert {r["organization"] for r in records} == {
            "lindevoort" if organization == "issuer" else "lir"
        }
