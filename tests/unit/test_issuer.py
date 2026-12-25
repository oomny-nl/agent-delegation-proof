"""De uitgever: metadata, verzoek, toestemming, ophalen met proof, intrekking en noodstop."""

from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from delegation_proof.audit import verify
from delegation_proof.issuer import registry
from delegation_proof.issuer.app import Service, Settings, create_app
from delegation_proof.issuer.case_data import VCT
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import Credential, b64url
from delegation_proof.status_list import MEDIA_TYPE, REVOKED, TokenPolicy, read_token
from tests.unit.conftest import ISS, FullVolume, audit, grant, login, proof


def test_metadata_and_jwks(issuer_client: TestClient, issuer: Service) -> None:
    meta = issuer_client.get("/.well-known/jwt-vc-issuer").json()
    assert meta["issuer"] == ISS
    jwks = issuer_client.get("/jwks.json").json()
    assert [k["kid"] for k in jwks["keys"]] == [issuer.issuance.key.kid]
    assert "d" not in jwks["keys"][0]


def test_status_list_token_and_cache_control(issuer_client: TestClient, issuer: Service) -> None:
    reply = issuer_client.get("/status_lists/1")
    assert reply.headers["content-type"].startswith(MEDIA_TYPE)
    assert reply.headers["cache-control"] == "max-age=1"
    token = read_token(reply.text, issuer.issuance.key.key, f"{ISS}/status_lists/1")
    assert token.ttl == 1


def test_complete_issuance_with_hidden_claims(issuer_client: TestClient, issuer: Service) -> None:
    key = KeyPair.new("agent")
    serialization, delegation_id = grant(issuer_client, issuer, key)
    c = Credential.out_serialization(serialization)
    assert c.payload["iss"] == ISS
    assert c.payload["vct"] == VCT
    assert c.payload["jti"] == delegation_id
    assert c.payload["cnf"]["jwk"] == key.public_jwk
    assert set(c.hidden_names) == {"purpose", "caseworker", "department"}
    assert c.disclosure_before("actions", "income:read") is not None
    assert c.disclosure_before("cases", "2026-0142") is not None
    assert "caseworker" not in c.payload
    events = [r["event"] for r in audit(issuer)]
    assert events == ["request", "issued", "fetched"]


def test_consent_screen_only_own_request(issuer_client: TestClient, issuer: Service) -> None:
    key = KeyPair.new()
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0143"],
        },
    ).json()
    screen = issuer_client.get(f"/delegation_requests/{v['id']}", auth=login(issuer, "sanne"))
    assert screen.status_code == 200
    assert screen.json()["agent_jkt"] == key.jkt
    other = issuer_client.get(f"/delegation_requests/{v['id']}", auth=login(issuer, "bram"))
    assert other.status_code == 403
    error = issuer_client.get(f"/delegation_requests/{v['id']}", auth=("sanne", "error"))
    assert error.status_code == 401


def test_no_op_the_screen(issuer_client: TestClient, issuer: Service) -> None:
    key = KeyPair.new()
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0143"],
        },
    ).json()
    no = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "no", "validity_s": 600},
        auth=login(issuer, "sanne"),
    )
    assert no.status_code == 200
    assert no.json()["status"] == "denied"
    c = issuer_client.post(
        f"/delegation_requests/{v['id']}/credential", json={"proof": proof(key, v["id"])}
    )
    assert c.status_code != 200


def test_authority_of_the_caseworker_limits_the_delegation(
    issuer_client: TestClient, issuer: Service
) -> None:
    key = KeyPair.new()
    cases = [
        ({"caseworker": "bram", "actions": ["income:read"], "cases": ["2026-0157"]}, "role"),
        (
            {"caseworker": "sanne", "actions": ["income:correct"], "cases": ["2026-0142"]},
            "role",
        ),
        (
            {"caseworker": "sanne", "actions": ["income:read"], "cases": ["2026-0157"]},
            "caseload",
        ),
        ({"caseworker": "sanne", "actions": ["income:read"], "cases": []}, "minstens"),
    ]
    for fields, fragment in cases:
        v = issuer_client.post(
            "/delegation_requests",
            json={"agent_jwk": key.public_jwk, "purpose": "reassessment", **fields},
        ).json()
        t = issuer_client.post(
            f"/delegation_requests/{v['id']}/consent",
            json={"decision": "ja", "validity_s": 600},
            auth=login(issuer, str(fields["caseworker"])),
        )
        assert t.status_code == 403, fields
        assert t.json()["detail"]["error"] == "authority_missing"
        assert fragment in t.json()["detail"]["reason"]


def test_validity_bounded(issuer_client: TestClient, issuer: Service) -> None:
    key = KeyPair.new()
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    ).json()
    t = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 86400},
        auth=login(issuer, "sanne"),
    )
    assert t.status_code == 422


def test_proof_checks(issuer_client: TestClient, issuer: Service) -> None:
    key, other = KeyPair.new("a"), KeyPair.new("b")
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    ).json()
    issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 600},
        auth=login(issuer, "sanne"),
    )
    url = f"/delegation_requests/{v['id']}/credential"
    cases = {
        "proof_signature_invalid": proof(other, v["id"]),
        "proof_aud_of_nonce_incorrect": proof(key, "v-otherwise"),
        "proof_expired": proof(key, v["id"], iat=int(time.time()) - 600),
        "proof_typ_of_alg_incorrect": key.sign({"typ": "JWT"}, {"aud": ISS, "nonce": v["id"]}),
    }
    for reason, p in cases.items():
        reply = issuer_client.post(url, json={"proof": p})
        assert reply.status_code == 401, reason
        assert reply.json()["detail"]["error"] == reason
    correct = issuer_client.post(url, json={"proof": proof(key, v["id"])})
    assert correct.status_code == 200
    # Eenmalig ophalen: een tweede keer is er geen credential meer.
    again = issuer_client.post(url, json={"proof": proof(key, v["id"])})
    assert again.status_code != 200


def test_revoke_zet_the_bit(issuer_client: TestClient, issuer: Service) -> None:
    key = KeyPair.new()
    serialization, delegation_id = grant(issuer_client, issuer, key)
    idx = Credential.out_serialization(serialization).payload["status"]["status_list"]["idx"]
    assert issuer.registry.status_of(idx) == 0
    other = issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "bram"))
    assert other.status_code == 403
    gone = issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
    assert gone.status_code == 200
    assert issuer.registry.status_of(idx) == REVOKED
    revoked = [r for r in audit(issuer) if r["event"] == "revoked"]
    assert [(r["delegation"], r["caseworker"]) for r in revoked] == [(delegation_id, "sanne")]
    again = issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
    assert again.status_code in (404, 409)
    sl = issuer_client.get("/status_lists/1")
    token = read_token(sl.text, issuer.issuance.key.key, f"{ISS}/status_lists/1")
    assert token.entries.read(idx) == REVOKED


class _Clock:
    """Een stilstaande klok die alleen verspringt als iemand slaapt (of de test hem verzet)."""

    def __init__(self, now: float) -> None:
        self.now = now
        self.slept = 0.0

    def time(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.now += seconds


def test_status_token_iat_is_the_real_timestamp_also_at_revocation_in_same_second(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Een intrekking in de seconde van de vorige ondertekening wacht op de volgende seconde."""
    clock = _Clock(1_800_000_000.0)
    monkeypatch.setattr(time, "time", clock.time)
    monkeypatch.setattr(time, "sleep", clock.sleep)
    uri, key = f"{ISS}/status_lists/1", issuer.issuance.key.key
    _, delegation_id = grant(issuer_client, issuer, KeyPair.new())
    first_text = issuer_client.get("/status_lists/1").text
    first = read_token(first_text, key, uri)
    assert first.iat == 1_800_000_000
    assert issuer_client.get("/status_lists/1").text == first_text  # ongewijzigd: zelfde token
    issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
    second = read_token(issuer_client.get("/status_lists/1").text, key, uri)
    assert second.iat == 1_800_000_001 == clock.now
    assert second.exp == second.iat + issuer.cfg.policy.valid_s
    assert second.entries.content != first.entries.content


def test_status_token_runs_at_one_sequence_revocations_not_before_op_the_clock(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Twintig intrekkingen met elk een ophaling: `iat` stijgt, maar nooit voorbij de klok."""
    clock = _Clock(1_800_000_000.0)
    monkeypatch.setattr(time, "time", clock.time)
    monkeypatch.setattr(time, "sleep", clock.sleep)
    uri, key = f"{ISS}/status_lists/1", issuer.issuance.key.key
    delegations = [grant(issuer_client, issuer, KeyPair.new())[1] for _ in range(20)]
    previous = read_token(issuer_client.get("/status_lists/1").text, key, uri).iat
    for delegation_id in delegations:
        issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
        token = read_token(issuer_client.get("/status_lists/1").text, key, uri)
        assert previous < token.iat <= clock.now
        assert token.exp - clock.now <= issuer.cfg.policy.valid_s
        previous = token.iat
    assert clock.slept <= 20


def test_status_token_denies_as_the_clock_decreases(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock(1_800_000_000.0)
    monkeypatch.setattr(time, "time", clock.time)
    monkeypatch.setattr(time, "sleep", clock.sleep)
    _, delegation_id = grant(issuer_client, issuer, KeyPair.new())
    issuer_client.get("/status_lists/1")
    issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
    clock.now -= 5
    reply = issuer_client.get("/status_lists/1")
    assert reply.status_code == 503
    assert reply.json()["detail"]["error"] == "clock_runs_behind"
    assert clock.slept == 0
    clock.now += 6
    assert issuer_client.get("/status_lists/1").status_code == 200


def test_emergency_stop_blocks_key_and_revokes_in(
    issuer_client: TestClient, issuer: Service
) -> None:
    key = KeyPair.new()
    serialization, delegation_id = grant(issuer_client, issuer, key)
    idx = Credential.out_serialization(serialization).payload["status"]["status_list"]["idx"]
    no = issuer_client.post("/emergency_stop", json={"jkt": key.jkt}, auth=login(issuer, "sanne"))
    assert no.status_code == 403
    stop = issuer_client.post("/emergency_stop", json={"jkt": key.jkt}, auth=login(issuer, "kees"))
    assert stop.status_code == 200
    assert stop.json()["revoked"] == [delegation_id]
    assert issuer.registry.status_of(idx) == REVOKED
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    )
    assert v.status_code == 403
    assert v.json()["detail"]["error"] == "blocked_key"
    assert audit(issuer)[-1]["event"] == "request_denied"
    all = issuer_client.get("/delegations/all", auth=login(issuer, "kees")).json()
    assert all[0]["status"] == "revoked"
    admin = issuer_client.get("/audit", auth=login(issuer, "kees"))
    assert json.dumps(admin.json()).count('"emergency_stop"') == 1
    emergency_stop = [r for r in audit(issuer) if r["event"] == "emergency_stop"]
    assert [(r["administrator"], r["jkt"]) for r in emergency_stop] == [("kees", key.jkt)]


def test_emergency_stop_denies_open_requests_of_that_key_only(
    issuer_client: TestClient, issuer: Service
) -> None:
    blocked, other = KeyPair.new(), KeyPair.new()

    def ask(key: KeyPair) -> str:
        reply = issuer_client.post(
            "/delegation_requests",
            json={
                "agent_jwk": key.public_jwk,
                "caseworker": "sanne",
                "purpose": "reassessment",
                "actions": ["income:read"],
                "cases": ["2026-0142"],
            },
        )
        return str(reply.json()["id"])

    submitted, approved, untouched = ask(blocked), ask(blocked), ask(other)
    issuer_client.post(
        f"/delegation_requests/{approved}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    assert issuer.registry.request(approved).status == "approved"
    stop = issuer_client.post(
        "/emergency_stop", json={"jkt": blocked.jkt}, auth=login(issuer, "kees")
    )
    assert stop.status_code == 200
    assert issuer.registry.request(submitted).status == "denied"
    assert issuer.registry.request(approved).status == "denied"
    assert issuer.registry.request(untouched).status == "submitted"


def test_agent_jwk_must_public_and_p256_are(issuer_client: TestClient) -> None:
    private = KeyPair.new().key.as_dict(private=True)
    reply = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": private,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    )
    assert reply.status_code == 400


def test_fetch_after_the_request_window_becomes_denied(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Een goedgekeurd verzoek dat niet binnen de termijn is opgehaald, vervalt (410)."""
    key = KeyPair.new()
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    ).json()
    t = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    assert t.status_code == 200
    real_timestamp = time.time
    monkeypatch.setattr(
        registry.time, "time", lambda: real_timestamp() + registry.REQUEST_VALID_S + 1
    )
    c = issuer_client.post(
        f"/delegation_requests/{v['id']}/credential", json={"proof": proof(key, v["id"])}
    )
    assert c.status_code == 410
    assert c.json()["detail"]["error"] == "request_expired"
    assert issuer.registry.request(v["id"]).credential is None


def test_consent_by_other_caseworker_becomes_denied(
    issuer_client: TestClient, issuer: Service
) -> None:
    key = KeyPair.new()
    v = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    ).json()
    other = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "bram"),
    )
    assert other.status_code == 403
    assert other.json()["detail"]["error"] == "request_belongs_at_other_caseworker"
    assert issuer.registry.request(v["id"]).status == "submitted"


def _request(client: TestClient, key: KeyPair, **fields: object) -> dict[str, object]:
    body = {
        "agent_jwk": key.public_jwk,
        "caseworker": "sanne",
        "purpose": "reassessment",
        "actions": ["income:read"],
        "cases": ["2026-0142"],
        **fields,
    }
    reply = client.post("/delegation_requests", json=body)
    assert reply.status_code == 201, reply.text
    return reply.json()


def test_issuance_and_audit_event_are_atomic_at_outage_of_the_log(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Valt het JSONL-log uit, dan blijft het event in de outbox en volgt het later, één keer."""
    key = KeyPair.new()
    v = _request(issuer_client, key)

    def full_volume(number: int, fields: dict[str, object]) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(issuer.audit, "write_outgoing", full_volume)
    t = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    assert t.status_code == 200  # de goedkeuring is gecommit, samen met haar auditevent
    assert [e["event"] for _, e in issuer.registry.outgoing()] == ["issued"]
    assert "issued" not in [r["event"] for r in audit(issuer)]
    monkeypatch.undo()
    c = issuer_client.post(
        f"/delegation_requests/{v['id']}/credential", json={"proof": proof(key, str(v["id"]))}
    )
    assert c.status_code == 200
    records = audit(issuer)
    assert [r["event"] for r in records] == ["request", "issued", "fetched"]
    assert [r["outgoing"] for r in records] == [1, 2, 3]
    assert records[1]["delegation"] == t.json()["delegation_id"]
    assert verify(records) == (True, "intact")
    assert issuer.registry.outgoing() == []


def test_half_written_audit_entry_goes_not_lost_and_breaks_the_restart_not(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vol volume midden in een append: terugzetten, event in de outbox, later één keer."""
    key = KeyPair.new()
    v = _request(issuer_client, key)
    boundary = FullVolume(monkeypatch, issuer.audit.path, part=20)
    t = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    assert t.status_code == 200
    assert [e["event"] for _, e in issuer.registry.outgoing()] == ["issued"]
    assert [r["event"] for r in audit(issuer)] == ["request"]  # geen halve regel
    boundary.active = False
    c = issuer_client.post(
        f"/delegation_requests/{v['id']}/credential", json={"proof": proof(key, str(v["id"]))}
    )
    assert c.status_code == 200
    restart = Service(issuer.cfg)
    create_app(restart)
    records = audit(restart)
    assert [r["event"] for r in records] == ["request", "issued", "fetched"]
    assert verify(records) == (True, "intact")
    assert restart.registry.outgoing() == []


def test_delayed_delivery_retains_the_event_time(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`tijd` is het moment van de mutatie (in de outbox), `geschreven` dat van de aflevering."""
    key = KeyPair.new()
    v = _request(issuer_client, key)
    mutation = "2000-01-01T00:00:00.000+00:00"
    monkeypatch.setattr(registry, "now_iso", lambda: mutation)
    boundary = FullVolume(monkeypatch, issuer.audit.path, part=0)
    issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja", "validity_s": 300},
        auth=login(issuer, "sanne"),
    )
    assert [e["timestamp"] for _, e in issuer.registry.outgoing()] == [mutation]
    boundary.active = False
    issuer.process_outgoing(strict=True)
    issued = audit(issuer)[1]
    assert issued["event"] == "issued"
    assert issued["timestamp"] == mutation
    assert issued["written"] > mutation
    assert verify(audit(issuer)) == (True, "intact")


def test_restart_after_write_but_before_cleanup_returns_no_duplicate_record(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = KeyPair.new()
    monkeypatch.setattr(issuer.registry, "remove_outgoing", lambda number: None)  # crash
    _request(issuer_client, key)
    assert [e["event"] for _, e in issuer.registry.outgoing()] == ["request"]
    assert [r["event"] for r in audit(issuer)] == ["request"]
    restart = Service(issuer.cfg)
    create_app(restart)
    assert restart.registry.outgoing() == []
    records = audit(restart)
    assert [r["event"] for r in records] == ["request"]
    assert verify(records) == (True, "intact")


def test_one_rolled_back_transition_late_no_audit_event_behind(
    issuer_client: TestClient, issuer: Service
) -> None:
    key = KeyPair.new()
    issuer_client.post("/emergency_stop", json={"jkt": key.jkt}, auth=login(issuer, "kees"))
    blocked = issuer_client.post(
        "/delegation_requests",
        json={
            "agent_jwk": key.public_jwk,
            "caseworker": "sanne",
            "purpose": "reassessment",
            "actions": ["income:read"],
            "cases": ["2026-0142"],
        },
    )
    assert blocked.status_code == 403
    assert issuer.registry.outgoing() == []
    records = audit(issuer)
    assert [(r["event"], r.get("reason")) for r in records] == [
        ("emergency_stop", None),
        ("request_denied", "blocked_key"),
    ]
    assert "outgoing" not in records[1]


def test_create_app_builds_registry_and_audit_before_the_first_request(tmp_path: Path) -> None:
    """`cached_property` is niet threadveilig: de onderdelen bestaan vóór de eerste aanvraag."""
    service = Service(Settings(ISS, tmp_path / "u", TokenPolicy(1, 60)))
    client = TestClient(create_app(service))
    assert {"registry", "audit", "issuance", "passwords"} <= set(vars(service))
    keys = [KeyPair.new() for _ in range(16)]
    with ThreadPoolExecutor(8) as pool:
        for reply in pool.map(
            lambda s: client.post(
                "/delegation_requests",
                json={
                    "agent_jwk": s.public_jwk,
                    "caseworker": "sanne",
                    "purpose": "reassessment",
                    "actions": ["income:read"],
                    "cases": ["2026-0142"],
                },
            ),
            keys,
        ):
            assert reply.status_code == 201
    records = audit(service)
    assert [r["number"] for r in records] == list(range(1, 17))
    assert verify(records) == (True, "intact")


def test_repeated_consent_after_authorization_denial_returns_409_with_audit(
    issuer_client: TestClient, issuer: Service
) -> None:
    v = _request(issuer_client, KeyPair.new(), caseworker="bram")
    url = f"/delegation_requests/{v['id']}/consent"
    first = issuer_client.post(url, json={"decision": "ja"}, auth=login(issuer, "bram"))
    assert first.status_code == 403
    assert first.json()["detail"]["error"] == "authority_missing"
    second = issuer_client.post(url, json={"decision": "ja"}, auth=login(issuer, "bram"))
    assert second.status_code == 409
    assert second.json()["detail"]["error"] == "request_al_afgehandeld:denied"
    _, impossible, repeated = audit(issuer)
    assert impossible["event"] == "consent_impossible"
    assert "role intake" in impossible["reason"]
    assert (repeated["event"], repeated["reason"]) == (
        "consent_denied",
        "request_al_afgehandeld:denied",
    )


def test_expired_request_becomes_recorded_and_audited(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    v = _request(issuer_client, KeyPair.new())
    real_timestamp = time.time
    monkeypatch.setattr(time, "time", lambda: real_timestamp() + registry.REQUEST_VALID_S + 1)
    screen = issuer_client.get(f"/delegation_requests/{v['id']}", auth=login(issuer, "sanne"))
    assert screen.json()["status"] == "expired"  # weergave, nog niet opgeslagen
    assert issuer.registry.request(str(v["id"])).status == "submitted"
    t = issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja"},
        auth=login(issuer, "sanne"),
    )
    assert t.status_code == 410
    assert issuer.registry.request(str(v["id"])).status == "expired"
    last = audit(issuer)[-1]
    assert (last["event"], last["reason"], last["request"]) == (
        "consent_denied",
        "request_expired",
        v["id"],
    )


def test_delegation_past_exp_named_expired(
    issuer_client: TestClient, issuer: Service, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, delegation_id = grant(issuer_client, issuer, KeyPair.new(), validity_s=60)
    own = issuer_client.get("/delegations", auth=login(issuer, "sanne")).json()
    assert [(m["id"], m["status"]) for m in own] == [(delegation_id, "active")]
    real_timestamp = time.time
    monkeypatch.setattr(time, "time", lambda: real_timestamp() + 61)
    own = issuer_client.get("/delegations", auth=login(issuer, "sanne")).json()
    assert [(m["id"], m["status"]) for m in own] == [(delegation_id, "expired")]


@pytest.mark.parametrize("head", [["alg"], "ES256", 7, None])
def test_proof_with_jose_head_that_no_object_is_returns_401_with_audit(
    issuer_client: TestClient, issuer: Service, head: object
) -> None:
    key = KeyPair.new()
    v = _request(issuer_client, key)
    issuer_client.post(
        f"/delegation_requests/{v['id']}/consent",
        json={"decision": "ja"},
        auth=login(issuer, "sanne"),
    )
    correct = proof(key, str(v["id"]))
    malformed = ".".join([b64url(json.dumps(head).encode()), *correct.split(".")[1:]])
    reply = issuer_client.post(
        f"/delegation_requests/{v['id']}/credential", json={"proof": malformed}
    )
    assert reply.status_code == 401
    assert reply.json()["detail"]["error"] == "proof_signature_invalid"
    last = audit(issuer)[-1]
    assert (last["event"], last["reason"]) == (
        "fetch_denied",
        "proof_signature_invalid",
    )
