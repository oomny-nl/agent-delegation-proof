"""De verifier: bronnen (metadata, JWKS, statuslijst, cache) en de verificatiestappen."""

from __future__ import annotations

import asyncio
import json
import math
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx2
import pytest
from starlette.testclient import TestClient

from delegation_proof.holder.wallet import Wallet
from delegation_proof.issuer.app import Service
from delegation_proof.issuer.case_data import VCT
from delegation_proof.issuer.issuance import HIDDEN, PER_ELEMENT
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import Credential, give_out, present
from delegation_proof.status_list import StatusList, TokenPolicy, create_token
from delegation_proof.verifier import case_data, sources
from delegation_proof.verifier.case_data import income
from delegation_proof.verifier.nonces import Nonces
from delegation_proof.verifier.sources import Fetcher, KeySource, SourceError, StatusSource
from delegation_proof.verifier.trust_list import Issuer, TrustList
from delegation_proof.verifier.verification import Denial, Verification
from tests.unit.conftest import ISS, grant, login

AUD = "http://income-registry:8000"
LINDEVOORT = Issuer(ISS, "Lindevoort", frozenset({VCT}))


def _verification(tmp_path: Path, transport: httpx2.AsyncBaseTransport) -> Verification:
    fetcher = Fetcher(True, frozenset({"localhost"}), httpx2.AsyncClient(transport=transport))
    key_source = KeySource(fetcher)
    return Verification(
        AUD,
        TrustList([LINDEVOORT]),
        key_source,
        StatusSource(fetcher, key_source),
        Nonces(tmp_path / "nonces.db"),
    )


def _agent(client: TestClient, issuer: Service, cases: list[str] | None = None) -> Wallet:
    key = KeyPair.new("agent")
    serialization, _ = grant(client, issuer, key, cases)
    return Wallet(key, ISS, Credential.out_serialization(serialization))


def _present(v: Verification, agent: Wallet, case_id: str, with_purpose: bool = True) -> str:
    selected = agent.disclosures_before("income:read", case_id, with_purpose)
    return agent.presentation(AUD, v.nonces.new(), selected)


def _idx(agent: Wallet) -> int:
    assert agent.credential is not None
    return int(agent.credential.payload["status"]["status_list"]["idx"])


def _loop(coro: Any) -> Any:
    return asyncio.run(coro)


def test_allowed_within_delegation(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    admission = _loop(v.verify(_present(v, agent, "2026-0142"), "request_income", "2026-0142"))
    assert admission.iss == ISS
    assert admission.issuer == "Lindevoort"
    assert admission.jkt == agent.jkt
    assert admission.action == "income:read"
    assert admission.purpose == "living-expenses-application"
    assert admission.status_source == "fresh"
    # Bekendgemaakte lijstelementen tellen onder de naam van hun lijstclaim.
    assert admission.disclosed == ["actions", "cases", "purpose"]


def _denial(
    v: Verification,
    presentation: str,
    tool: str = "request_income",
    case_id: str | None = "2026-0142",
) -> Denial:
    with pytest.raises(Denial) as info:
        _loop(v.verify(presentation, tool, case_id))
    return info.value


def test_scope_and_purpose(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    assert agent.credential is not None
    jti = agent.credential.payload["jti"]
    w = _denial(v, _present(v, agent, "2026-0157"), case_id="2026-0157")
    assert (w.reason, w.status) == ("case_outside_delegation", 403)
    span = [w]
    w = _denial(v, _present(v, agent, "2026-0142"), tool="submit_correction")
    assert (w.reason, w.status) == ("action_outside_delegation", 403)
    span.append(w)
    w = _denial(v, _present(v, agent, "2026-0142", with_purpose=False))
    assert w.reason == "purpose_not_accepted"
    span.append(w)
    # Bij een bereikweigering is de credential geverifieerd: (iss, jti) staan bevestigd in de audit,
    # met de bekendgemaakte claimnamen, de statusbron en de actie die de tool vraagt.
    # Een dossier buiten het mandaat kan de agent niet bekendmaken; zonder doel ontbreekt `doel`.
    expected = [
        (["actions", "purpose"], "fresh", "income:read"),
        (["actions", "cases", "purpose"], "cache", "income:correct"),
        (["actions", "cases"], "cache", "income:read"),
    ]
    for w, (known, source, action) in zip(span, expected, strict=True):
        assert w.confirmed == {
            "iss": ISS,
            "jti": jti,
            "jkt": agent.jkt,
            "disclosed": known,
            "status_source": source,
            "action": action,
        }, w.reason
        assert w.unconfirmed == {}
    w = _denial(v, _present(v, agent, "2026-0142"), tool="unknown")
    assert w.reason == "tool_unknown"
    w = _denial(v, _present(v, agent, "2026-0142"), case_id=None)
    assert w.reason == "case_id_missing"


def test_nonce_single_use_and_aud(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    presentation = _present(v, agent, "2026-0142")
    _loop(v.verify(presentation, "request_income", "2026-0142"))
    assert _denial(v, presentation).reason == "unknown_or_used_nonce"
    unknown = agent.presentation(
        AUD, "invented", agent.disclosures_before("income:read", "2026-0142", True)
    )
    assert _denial(v, unknown).reason == "unknown_or_used_nonce"
    other_aud = agent.presentation(
        "http://other:8000",
        v.nonces.new(),
        agent.disclosures_before("income:read", "2026-0142", True),
    )
    assert _denial(v, other_aud).reason == "aud_incorrect"


def _itself_signed(v: Verification, issuer: Service, agent: KeyPair, **claims: Any) -> str:
    """Presentatie van een door de echte uitgeverssleutel getekende credential met eigen claims."""
    now = int(time.time())
    payload = {
        "iss": ISS,
        "vct": VCT,
        "jti": "m-itself",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "cnf": {"jwk": agent.public_jwk},
        "status": {"status_list": {"idx": 0, "uri": f"{ISS}/status_lists/1"}},
        "purpose": "living-expenses-application",
        "actions": ["income:read"],
        "cases": ["2026-0142"],
    }
    for name, value in claims.items():
        if value is _GONE:
            payload.pop(name)
        else:
            payload[name] = value
    jwt = issuer.issuance.key.sign({"typ": "dc+sd-jwt"}, payload)
    return present(Credential(jwt, [], payload), [], agent, AUD, v.nonces.new())


_GONE = object()


@pytest.mark.parametrize(
    ("claims", "fields"),
    [
        ({"jti": _GONE}, "jti"),
        ({"jti": ""}, "jti"),
        ({"jti": 7}, "jti"),
        ({"iat": _GONE}, "iat"),
        ({"iat": "now"}, "iat"),
        ({"iat": True}, "iat"),
        ({"nbf": _GONE}, "nbf"),
        ({"actions": "income:read"}, "actions"),
        ({"actions": [["income:read"]]}, "actions"),
        ({"cases": _GONE}, "cases"),
        ({"cases": [2026]}, "cases"),
        ({"purpose": ["living-expenses-application"]}, "purpose"),
        ({"jti": None, "actions": {}}, "jti, actions"),
    ],
)
def test_credential_outside_the_profile_becomes_after_the_signature_denied(
    tmp_path: Path,
    issuer: Service,
    issuer_transport: Any,
    claims: dict[str, Any],
    fields: str,
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = KeyPair.new("agent")
    w = _denial(v, _itself_signed(v, issuer, agent, **claims))
    assert (w.reason, w.status) == ("profile_invalid", 401)
    assert w.detail == f"ontbreekt of verkeerd type: {fields}"
    assert (w.confirmed["iss"], w.confirmed["jkt"]) == (ISS, agent.jkt)
    # Alleen een jti die een string is, komt als bevestigd in het auditrecord.
    jti = claims.get("jti", "m-itself")
    assert w.confirmed.get("jti") == (jti if isinstance(jti, str) else None)


def test_credential_within_the_profile_becomes_admitted(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    """Positieve controle op `_itself_signed`: zonder afwijking slaagt alles tot de statuslijst."""
    v = _verification(tmp_path, issuer_transport)
    _agent(issuer_client, issuer)
    agent = KeyPair.new("agent")
    admission = _loop(v.verify(_itself_signed(v, issuer, agent), "request_income", "2026-0142"))
    assert (admission.jti, admission.jkt) == ("m-itself", agent.jkt)


def test_key_binding_with_other_key(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    thief = Wallet(KeyPair.new("thief"), ISS, agent.credential)
    w = _denial(v, _present(v, thief, "2026-0142"))
    assert w.reason == "kb_signature_invalid"
    assert w.unconfirmed["iss"] == ISS


def test_reject_untrusted_issuer_without_network(tmp_path: Path) -> None:
    def no_network(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError(f"onverwacht netwerkverkeer naar {request.url}")

    v = _verification(tmp_path, httpx2.MockTransport(no_network))
    elsweerd, agent = KeyPair.new("elsweerd"), KeyPair.new("agent")
    now = int(time.time())
    claims = {
        "iss": "http://elsweerd:8000",
        "vct": VCT,
        "jti": "m-1",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "cnf": {"jwk": agent.public_jwk},
        "status": {"status_list": {"idx": 1, "uri": "http://elsweerd:8000/status_lists/1"}},
        "purpose": "reassessment",
        "caseworker": {"id": "x"},
        "department": "y",
        "actions": ["income:read"],
        "cases": ["2026-0142"],
    }
    serialization, _ = give_out(elsweerd, claims, set(HIDDEN), set(PER_ELEMENT))
    p = Wallet(agent, "http://elsweerd:8000", Credential.out_serialization(serialization))
    w = _denial(v, _present(v, p, "2026-0142"))
    assert w.reason == "untrusted_issuer"
    assert (w.confirmed, w.unconfirmed) == ({}, {"iss": "http://elsweerd:8000"})
    # Zelfde uitgever, maar een onbekend credentialtype.
    v2 = _verification(tmp_path / "2", httpx2.MockTransport(no_network))
    v2.trust_list = TrustList([Issuer("http://elsweerd:8000", "E", frozenset({"x"}))])
    assert _denial(v2, _present(v2, p, "2026-0142")).reason == "vct_not_allowed"


def test_revoked_via_status_list_after_refresh(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    key = KeyPair.new("agent")
    serialization, delegation_id = grant(issuer_client, issuer, key)
    agent = Wallet(key, ISS, Credential.out_serialization(serialization))
    _loop(v.verify(_present(v, agent, "2026-0142"), "request_income", "2026-0142"))
    issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
    # Binnen de ttl (1 s) nog uit de cache toegestaan; daarna geweigerd.
    t = _loop(v.verify(_present(v, agent, "2026-0142"), "request_income", "2026-0142"))
    assert t.status_source == "cache"
    time.sleep(1.1)
    w = _denial(v, _present(v, agent, "2026-0142"))
    assert (w.reason, w.status) == ("delegation_revoked", 403)
    assert w.confirmed["jti"] == delegation_id
    assert w.unconfirmed == {}


def test_status_cache_bridges_network_error_but_not_invalid_token(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    uri = f"{ISS}/status_lists/1"
    idx = _idx(agent)
    _loop(v.status_source.refresh(uri, LINDEVOORT))
    time.sleep(1.1)
    # Netwerkfout: overbrugging tot exp.
    gone = httpx2.MockTransport(lambda r: (_ for _ in ()).throw(httpx2.ConnectError("gone")))
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=gone)  # type: ignore[arg-type]
    outcome = _loop(v.status_source.status(uri, idx, LINDEVOORT))
    assert outcome.source == "cache-stale"
    # Ongeldig token: cache onbruikbaar, ook bij een latere netwerkfout.
    garbage = httpx2.MockTransport(
        lambda r: httpx2.Response(
            200, text="a.b.c", headers={"content-type": "application/statuslist+jwt"}
        )
    )
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=garbage)  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(v.status_source.refresh(uri, LINDEVOORT))
    assert info.value.class_name == "invalid"
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=gone)  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(v.status_source.status(uri, idx, LINDEVOORT))
    assert info.value.reason == "status_unknown"
    assert _denial(v, _present(v, agent, "2026-0142")).reason == "status_unknown"
    # Een geldige verversing herstelt de cache.
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=issuer_transport)
    assert _loop(v.status_source.status(uri, idx, LINDEVOORT)).source == "fresh"


def test_status_unknown_when_offline_without_cache(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    uri = f"{ISS}/status_lists/1"
    idx = _idx(agent)
    gone = httpx2.MockTransport(lambda r: httpx2.Response(503))
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=gone)  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(v.status_source.status(uri, idx, LINDEVOORT))
    assert (info.value.reason, info.value.class_name) == ("status_unknown", "network")


def test_metadata_issuer_must_match(tmp_path: Path) -> None:
    def reply(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"issuer": "http://other:8000", "jwks": {"keys": []}})

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(reply))
    )  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(KeySource(fetcher).key(LINDEVOORT, "kid"))
    assert info.value.reason == "issuer_metadata_incorrect"


def test_jwks_via_jwks_uri_and_unknown_kid_bounded(tmp_path: Path) -> None:
    key = KeyPair.new("k1")
    counter = {"meta": 0}

    def reply(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            counter["meta"] += 1
            return httpx2.Response(200, json={"issuer": ISS, "jwks_uri": f"{ISS}/jwks.json"})
        return httpx2.Response(
            200, json={"keys": [key.jwks_member]}, headers={"cache-control": "max-age=1000"}
        )

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(reply))
    )  # type: ignore[arg-type]
    source = KeySource(fetcher)
    assert _loop(source.key(LINDEVOORT, "k1")).thumbprint() == key.jkt
    with pytest.raises(SourceError):
        _loop(source.key(LINDEVOORT, "k2"))
    assert (
        counter["meta"] == 1
    )  # net opgehaald: een onbekende kid dwingt geen nieuwe ophaalactie af
    source._caches[ISS].last_attempt = 0
    with pytest.raises(SourceError):
        _loop(source.key(LINDEVOORT, "k2"))
    assert counter["meta"] == 2  # na 10 s wel opnieuw opgehaald
    with pytest.raises(SourceError):
        _loop(source.key(LINDEVOORT, "k3"))
    assert counter["meta"] == 2  # en daarna weer begrensd


def test_url_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sources.socket, "getaddrinfo", lambda host, *_a: [(0, 0, 0, "", ("10.0.0.5", 0))]
    )
    empty = httpx2.MockTransport(lambda r: httpx2.Response(200, json={}))
    fetcher = Fetcher(True, frozenset({"issuer"}), httpx2.AsyncClient(transport=empty))  # type: ignore[arg-type]
    fetcher.verify_url("http://issuer:8000/jwks.json", "http://issuer:8000")
    _loop(fetcher.fetch("http://issuer:8000/jwks.json", "http://issuer:8000", "application/json"))
    for url, iss, reason in [
        ("http://other:8000/jwks.json", "http://issuer:8000", "url_other_origin"),
        ("http://issuer:9000/jwks.json", "http://issuer:8000", "url_other_origin"),
        ("ftp://issuer:8000/x", "http://issuer:8000", "url_schema_invalid"),
    ]:
        with pytest.raises(SourceError) as info:
            fetcher.verify_url(url, iss)
        assert info.value.reason == reason
    strict = Fetcher(False, frozenset({"issuer"}), httpx2.AsyncClient(transport=empty))  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        strict.verify_url("http://issuer:8000/jwks.json", "http://issuer:8000")
    assert info.value.reason == "url_schema_invalid"
    # De adrescontrole gebeurt bij het ophalen, na naamresolutie.
    with pytest.raises(SourceError) as info:
        _loop(strict.fetch("https://issuer:8000/jwks.json", "https://issuer:8000", "*/*"))
    assert (info.value.reason, info.value.class_name) == ("address_not_allowed", "invalid")
    # Privé-adres van een host die niet op de lijst staat: ook met STA_HTTP_TOE geweigerd.
    separate = Fetcher(True, frozenset(), httpx2.AsyncClient(transport=empty))  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(separate.fetch("http://issuer:8000/x", "http://issuer:8000", "*/*"))
    assert info.value.reason == "address_not_allowed"


def test_unknown_host_is_network_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(host: str, *_a: object, **_k: object) -> list[object]:
        raise sources.socket.gaierror(8, f"{host}: nodename nor servname provided")

    monkeypatch.setattr(sources.socket, "getaddrinfo", fail)
    fetcher = Fetcher(True, frozenset({"issuer"}))
    with pytest.raises(SourceError) as info:
        _loop(fetcher.fetch("http://issuer:8000/x", "http://issuer:8000", "*/*"))
    assert (info.value.reason, info.value.class_name) == ("address_unknown", "network")


def test_slow_source_falls_within_the_time_limit_af(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "TIMEOUT_S", 0.05)

    async def slow(request: httpx2.Request) -> httpx2.Response:
        await asyncio.sleep(0.5)
        return httpx2.Response(200, json={})

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(slow))
    )  # type: ignore[arg-type]
    begin = time.monotonic()
    with pytest.raises(SourceError) as info:
        _loop(fetcher.fetch(f"{ISS}/x", ISS, "*/*"))
    assert (info.value.reason, info.value.class_name) == ("network_error", "network")
    assert time.monotonic() - begin < 0.4


def test_address_public_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sources.socket, "getaddrinfo", lambda host, *_a: [(0, 0, 0, "", ("93.184.216.34", 0))]
    )
    assert sources._address_allowed("example.nl", False, frozenset())
    # Link-local (cloudmetadata), shared address space en andere niet-publieke adressen: nooit.
    never = ("169.254.169.254", "100.64.0.1", "fe80::1", "0.1.2.3", "192.0.0.8")
    for address in (*never, "224.0.0.1", "239.1.2.3", "ff02::1", "ff0e::1"):
        monkeypatch.setattr(
            sources.socket,
            "getaddrinfo",
            lambda host, *_a, address=address: [(0, 0, 0, "", (address, 0))],
        )
        assert not sources._address_allowed("meta", True, frozenset({"meta"})), address
        assert not sources._address_allowed("meta", False, frozenset({"meta"})), address
    # RFC 1918 en loopback alleen in de demomodus én voor een host op de vertrouwenslijst.
    monkeypatch.setattr(
        sources.socket, "getaddrinfo", lambda host, *_a: [(0, 0, 0, "", ("127.0.0.1", 0))]
    )
    assert sources._address_allowed("issuer", True, frozenset({"issuer"}))
    assert not sources._address_allowed("issuer", True, frozenset({"other"}))
    assert not sources._address_allowed("issuer", False, frozenset({"issuer"}))


def test_reply_too_large(tmp_path: Path) -> None:
    large = httpx2.MockTransport(
        lambda r: httpx2.Response(200, content=b"x" * (sources.MAX_REPLY + 1))
    )
    fetcher = Fetcher(True, frozenset({"localhost"}), httpx2.AsyncClient(transport=large))  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(fetcher.fetch(f"{ISS}/jwks.json", ISS, "application/json"))
    assert info.value.reason == "reply_too_large"


def test_trust_list_load(tmp_path: Path) -> None:
    path = tmp_path / "entries.json"
    path.write_text('[{"iss": "http://issuer:8000/", "naam": "L", "vct": ["a"]}]')
    entries = TrustList.load(path)
    assert entries.issuer("http://issuer:8000") is not None
    assert entries.hosts == frozenset({"issuer"})
    path.write_text('[{"iss": "uitgever", "vct": []}]')
    with pytest.raises(ValueError, match="http"):
        TrustList.load(path)


@pytest.mark.parametrize(
    ("second", "field_name"),
    [
        ({"iss": "http://elsweerd:8000", "name": "L"}, "name"),
        ({"iss": "http://issuer:8000/", "name": "E"}, "iss"),
    ],
)
def test_trust_list_denies_duplicate_iss_of_name(
    tmp_path: Path, second: dict[str, str], field_name: str
) -> None:
    path = tmp_path / "entries.json"
    first = {"iss": "http://issuer:8000", "name": "L", "vct": ["a"]}
    path.write_text(json.dumps([first, {**second, "vct": ["a"]}]))
    with pytest.raises(ValueError, match=f"{field_name} komt meer dan eens voor"):
        TrustList.load(path)


def test_same_case_number_at_two_municipalities_is_one_other_case_id() -> None:
    lindevoort = income(case_data.LINDEVOORT, "2026-0142")
    elsweerd = income(case_data.ELSWEERD, "2026-0142")
    assert lindevoort is not None
    assert elsweerd is not None
    assert lindevoort != elsweerd
    assert income(case_data.ELSWEERD, "2026-0157") is None
    # De meegeleverde vertrouwenslijst noemt de gemeente zoals het register haar kent.
    entries = TrustList.load(Path(__file__).parents[2] / "trust_list.json")
    issuer = entries.issuer("http://issuer:8000")
    assert issuer is not None
    assert income(issuer.name, "2026-0142") == lindevoort


def test_nonces_close_each_connection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[sqlite3.Connection] = []
    original = sqlite3.connect

    def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        opened.append(original(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr(sqlite3, "connect", connect)
    nonces = Nonces(tmp_path / "n.db")
    assert nonces.consumption(nonces.new())
    assert len(opened) == 3
    for db in opened:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            db.execute("SELECT 1")


def test_nonces_single_use(tmp_path: Path) -> None:
    nonces = Nonces(tmp_path / "n.db")
    n = nonces.new()
    assert nonces.consumption(n)
    assert not nonces.consumption(n)
    assert not nonces.consumption("unknown")


def test_cachehit_checks_origin(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    """Een credential van uitgever B mag niet naar de gecachete lijst van uitgever A wijzen."""
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    uri = f"{ISS}/status_lists/1"
    _loop(v.status_source.refresh(uri, LINDEVOORT))
    other = Issuer("http://elsweerd:8000", "E", frozenset({VCT}))
    with pytest.raises(SourceError) as info:
        _loop(v.status_source.status(uri, _idx(agent), other))
    assert info.value.reason == "url_other_origin"


def test_nonce_expires(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    nonces = Nonces(tmp_path / "n.db")
    n = nonces.new()
    real_timestamp = time.time
    monkeypatch.setattr("delegation_proof.verifier.nonces.time.time", lambda: real_timestamp() + 61)
    assert not nonces.consumption(n)


def _jwks_fetcher(reply: Any, counter: dict[str, int]) -> Fetcher:
    def handler(request: httpx2.Request) -> httpx2.Response:
        counter[request.url.path] = counter.get(request.url.path, 0) + 1
        return reply(request)

    return Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    )  # type: ignore[arg-type]


def test_jwks_cold_start_fetches_once_op_at_concurrent_applications() -> None:
    key = KeyPair.new("k1")
    counter: dict[str, int] = {}

    async def slow(request: httpx2.Request) -> httpx2.Response:
        await asyncio.sleep(0.05)
        return httpx2.Response(200, json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}})

    source = KeySource(_jwks_fetcher(slow, counter))

    async def eight() -> list[Any]:
        return await asyncio.gather(*(source.key(LINDEVOORT, "k1") for _ in range(8)))

    outcomes = _loop(eight())
    assert all(s.thumbprint() == key.jkt for s in outcomes)
    assert counter["/.well-known/jwt-vc-issuer"] == 1


def test_jwks_failed_attempts_become_bounded_and_no_store_becomes_not_saved() -> None:
    key = KeyPair.new("k1")
    counter: dict[str, int] = {}
    state = {"broken": True}

    def reply(request: httpx2.Request) -> httpx2.Response:
        if state["broken"]:
            return httpx2.Response(503)
        return httpx2.Response(
            200,
            json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}},
            headers={"cache-control": "no-store"},
        )

    source = KeySource(_jwks_fetcher(reply, counter))
    for _ in range(5):
        with pytest.raises(SourceError):
            _loop(source.key(LINDEVOORT, "k1"))
    assert counter["/.well-known/jwt-vc-issuer"] == 1  # zonder cache toch hoogstens eens per 10 s
    source._caches[ISS].last_attempt = 0
    state["broken"] = False
    assert _loop(source.key(LINDEVOORT, "k1")).thumbprint() == key.jkt
    assert counter["/.well-known/jwt-vc-issuer"] == 2
    # `no-store` op inline jwks: alleen voor die ene aanvraag; niets bewaard voor de volgende.
    assert source._caches[ISS].keys == {}
    with pytest.raises(SourceError) as info:
        _loop(source.key(LINDEVOORT, "k1"))
    assert (info.value.reason, info.value.class_name) == ("jwks_not_beschikbaar", "network")
    assert counter["/.well-known/jwt-vc-issuer"] == 2


def test_metadata_with_jwks_and_jwks_uri_of_without_json_is_incorrect() -> None:
    key = KeyPair.new("k1")
    both = {"issuer": ISS, "jwks": {"keys": [key.jwks_member]}, "jwks_uri": f"{ISS}/jwks.json"}
    source = KeySource(_jwks_fetcher(lambda r: httpx2.Response(200, json=both), {}))
    with pytest.raises(SourceError) as info:
        _loop(source.key(LINDEVOORT, "k1"))
    assert info.value.reason == "issuer_metadata_incorrect"
    source = KeySource(_jwks_fetcher(lambda r: httpx2.Response(200, text="<html>"), {}))
    with pytest.raises(SourceError) as info:
        _loop(source.key(LINDEVOORT, "k1"))
    assert info.value.reason == "issuer_metadata_incorrect"

    def jwks_garbage(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(200, json={"issuer": ISS, "jwks_uri": f"{ISS}/jwks.json"})
        return httpx2.Response(200, text="niet json")

    source = KeySource(_jwks_fetcher(jwks_garbage, {}))
    with pytest.raises(SourceError) as info:
        _loop(source.key(LINDEVOORT, "k1"))
    assert info.value.reason == "jwks_invalid"


def test_too_large_status_response_creates_the_cache_unusable(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    v = _verification(tmp_path, issuer_transport)
    agent = _agent(issuer_client, issuer)
    uri = f"{ISS}/status_lists/1"
    idx = _idx(agent)
    _loop(v.status_source.refresh(uri, LINDEVOORT))
    time.sleep(1.1)
    large = httpx2.MockTransport(
        lambda r: httpx2.Response(
            200,
            content=b"x" * (sources.MAX_REPLY + 1),
            headers={"content-type": "application/statuslist+jwt"},
        )
    )
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=large)  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(v.status_source.status(uri, idx, LINDEVOORT))
    assert (info.value.reason, info.value.class_name) == ("status_unknown", "invalid")
    gone = httpx2.MockTransport(lambda r: (_ for _ in ()).throw(httpx2.ConnectError("gone")))
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=gone)  # type: ignore[arg-type]
    with pytest.raises(SourceError) as info:
        _loop(v.status_source.status(uri, idx, LINDEVOORT))
    assert info.value.reason == "status_unknown"  # geen overbrugging na een ongeldig antwoord


def test_older_status_token_overwrites_newer_not(
    tmp_path: Path, issuer_client: TestClient, issuer: Service, issuer_transport: Any
) -> None:
    """Een vertraagde, oudere download vervangt een al gecachet nieuwer token niet."""
    v = _verification(tmp_path, issuer_transport)
    key = KeyPair.new("agent")
    serialization, delegation_id = grant(issuer_client, issuer, key)
    agent = Wallet(key, ISS, Credential.out_serialization(serialization))
    uri = f"{ISS}/status_lists/1"
    idx = _idx(agent)
    old_text = issuer_client.get(uri).text  # token vóór de intrekking (bit 0)
    time.sleep(1.1)
    issuer_client.delete(f"/delegations/{delegation_id}", auth=login(issuer, "sanne"))
    assert _loop(v.status_source.status(uri, idx, LINDEVOORT)).value == 1
    cache = v.status_source._caches[(ISS, uri)]
    assert cache.token is not None
    new_iat = cache.token.iat
    # Nu komt (alsnog) het oudere token binnen: de cache houdt het nieuwere, de bit blijft 1.
    cache.fetched = 0
    old = httpx2.MockTransport(
        lambda r: httpx2.Response(
            200, text=old_text, headers={"content-type": "application/statuslist+jwt"}
        )
    )
    v.status_source.fetcher.client = httpx2.AsyncClient(transport=old)  # type: ignore[arg-type]
    outcome = _loop(v.status_source.status(uri, idx, LINDEVOORT))
    # Het oudere token bevestigt de cache niet: geen `vers`, maar overbrugging tot exp.
    assert (outcome.value, outcome.source) == (1, "cache-stale")
    assert cache.token.iat == new_iat
    assert cache.fetched == 0


def test_concurrent_status_refreshes_fetch_once_op(
    tmp_path: Path, issuer_client: TestClient, issuer: Service
) -> None:
    counter = {"n": 0}
    entries_token = issuer_client.get(f"{ISS}/status_lists/1").text
    jwks = issuer_client.get(f"{ISS}/jwks.json").json()

    async def reply(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(200, json={"issuer": ISS, "jwks": jwks})
        counter["n"] += 1
        await asyncio.sleep(0.05)
        return httpx2.Response(
            200, text=entries_token, headers={"content-type": "application/statuslist+jwt"}
        )

    v = _verification(tmp_path, httpx2.MockTransport(reply))
    uri = f"{ISS}/status_lists/1"

    async def eight() -> None:
        await asyncio.gather(*(v.status_source.refresh(uri, LINDEVOORT) for _ in range(8)))

    _loop(eight())
    assert counter["n"] == 1


class _Clock:
    """Instelbare `time.time` voor bron- en statuslijstcode."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, now: float) -> None:
        self.now = now
        monkeypatch.setattr(time, "time", lambda: self.now)


STATUS_URI = f"{ISS}/status_lists/1"
STATUS_HEAD = {"content-type": "application/statuslist+jwt"}


def _status_token(key: KeyPair, bit: int, iat: int, exp: int, ttl: int = 5) -> str:
    entries = StatusList.empty(16)
    entries.zet(3, bit)
    return create_token(key, STATUS_URI, entries, TokenPolicy(ttl, exp - iat), now=iat)


def _status_source(key: KeyPair, current: dict[str, str]) -> StatusSource:
    """Statusbron waarvan de uitgever `huidig["token"]` serveert; JWKS lang gecachet.

    Met `huidig["age"]` stuurt het antwoord die `Age`-header mee, zoals een HTTP-cache.
    """

    def reply(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(
                200,
                json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}},
                headers={"cache-control": "max-age=100000"},
            )
        head = {**STATUS_HEAD, **({"age": current["age"]} if "age" in current else {})}
        return httpx2.Response(200, text=current["token"], headers=head)

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(reply))
    )  # type: ignore[arg-type]
    return StatusSource(fetcher, KeySource(fetcher))


def _status_error(source: StatusSource) -> SourceError:
    with pytest.raises(SourceError) as info:
        _loop(source.status(STATUS_URI, 3, LINDEVOORT))
    return info.value


def test_older_token_runs_one_revocation_not_back_also_not_after_one_invalid_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    current = {"token": _status_token(key, 1, iat=950, exp=2000)}
    source = _status_source(key, current)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 1
    current["token"] = "a.b.c"  # ongeldig antwoord: cache onbruikbaar
    clock.now = 1006
    assert _status_error(source).class_name == "invalid"
    # Een geldig getekend maar ouder token met bit 0 herstelt de cache niet.
    current["token"] = _status_token(key, 0, iat=900, exp=2000)
    assert _status_error(source).reason == "status_unknown"
    cache = source._caches[(ISS, STATUS_URI)]
    assert cache.token is not None
    assert cache.token.iat == 950
    assert cache.unusable
    # Pas een nieuwer token maakt de cache weer bruikbaar.
    current["token"] = _status_token(key, 1, iat=1006, exp=2000)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(1, "fresh")


def test_conflicting_token_with_same_iat_creates_the_cache_unusable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    current = {"token": _status_token(key, 1, iat=1000, exp=2000)}
    source = _status_source(key, current)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 1
    # Hetzelfde token opnieuw (zelfde iat, zelfde lijst) bevestigt de cache gewoon.
    clock.now = 1006
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(1, "fresh")
    # Zelfde iat, andere lijst (bit 1 → 0): geweigerd, en daarna geen overbrugging.
    current["token"] = _status_token(key, 0, iat=1000, exp=2000)
    clock.now = 1012
    error = _status_error(source)
    assert (error.reason, error.class_name) == ("status_unknown", "invalid")
    assert "status_token_conflicting" in str(error)
    # Ook het oorspronkelijke token (zelfde iat) herstelt de cache niet; alleen een nieuwer.
    current["token"] = _status_token(key, 1, iat=1000, exp=2000)
    assert _status_error(source).reason == "status_unknown"
    current["token"] = _status_token(key, 1, iat=1012, exp=2000)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 1


def test_older_token_confirms_one_expired_cache_not(monkeypatch: pytest.MonkeyPatch) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    current = {"token": _status_token(key, 1, iat=950, exp=1010, ttl=1)}
    source = _status_source(key, current)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 1
    current["token"] = _status_token(key, 0, iat=900, exp=2000)
    # ttl om, exp niet: het oudere token telt als mislukte verversing, overbrugging tot exp.
    clock.now = 1005
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(1, "cache-stale")
    assert source._caches[(ISS, STATUS_URI)].fetched == 1000
    # exp van het gecachete token voorbij: geen uitkomst uit het verlopen token, en zeker geen
    # `vers` met de bit uit het oudere token.
    clock.now = 1010
    assert _status_error(source).reason == "status_unknown"


def test_jwks_expired_key_remains_after_failed_refresh_unusable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("k1")
    counter: dict[str, int] = {}
    state = {"broken": False}
    clock = _Clock(monkeypatch, 1000)

    def reply(request: httpx2.Request) -> httpx2.Response:
        if state["broken"]:
            return httpx2.Response(503)
        return httpx2.Response(
            200,
            json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}},
            headers={"cache-control": "max-age=5"},
        )

    source = KeySource(_jwks_fetcher(reply, counter))
    assert _loop(source.key(LINDEVOORT, "k1")).thumbprint() == key.jkt
    clock.now = 1004
    assert _loop(source.key(LINDEVOORT, "k1")).thumbprint() == key.jkt  # uit de cache
    state["broken"] = True
    # Elke 11 s een mislukte verversing, steeds gevolgd door een aanvraag een seconde later: de
    # verlopen sleutel komt nooit terug, ook niet doordat de downloadrem de poging begrenst.
    for attempt in (1011, 1022):
        clock.now = attempt
        with pytest.raises(SourceError) as info:
            _loop(source.key(LINDEVOORT, "k1"))
        assert (info.value.reason, info.value.class_name) == ("http_status", "network")
        clock.now = attempt + 1
        with pytest.raises(SourceError) as info:
            _loop(source.key(LINDEVOORT, "k1"))
        assert (info.value.reason, info.value.class_name) == ("jwks_not_beschikbaar", "network")
    assert counter["/.well-known/jwt-vc-issuer"] == 3  # 1000, 1011, 1022: één per 10 s


def _b64(data: bytes) -> str:
    import base64  # noqa: PLC0415

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.mark.parametrize(
    "reply",
    [
        f"{_b64(b'["alg"]')}.{_b64(b'{}')}.c2ln",  # JOSE-kop is een lijst
        f"{_b64(b'7')}.{_b64(b'{}')}.c2ln",  # JOSE-kop is een getal
        "no-jws",
    ],
)
def test_malformed_status_response_creates_the_cache_unusable(
    monkeypatch: pytest.MonkeyPatch, reply: str
) -> None:
    """Ook een kop die geen JSON-object is: daarna geen cachehit en geen overbrugging meer."""
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    current = {"token": _status_token(key, 0, iat=1000, exp=2000)}
    source = _status_source(key, current)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 0
    current["token"] = reply
    clock.now = 1001  # cache nog bruikbaar: de achtergrondtaak ververst
    _loop(source.refresh_everything())
    assert source._caches[(ISS, STATUS_URI)].unusable
    assert _status_error(source).reason == "status_unknown"  # geen cachehit
    gone = httpx2.MockTransport(lambda r: (_ for _ in ()).throw(httpx2.ConnectError("gone")))
    source.fetcher.client = httpx2.AsyncClient(transport=gone)  # type: ignore[arg-type]
    assert _status_error(source).reason == "status_unknown"  # geen overbrugging


def test_unexpected_error_at_process_creates_the_cache_unusable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    source = _status_source(key, {"token": _status_token(key, 0, iat=1000, exp=2000)})
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 0

    def broken(*_: Any) -> None:
        raise RuntimeError("onvoorzien")

    monkeypatch.setattr(sources, "read_token", broken)
    clock.now = 1001
    with pytest.raises(SourceError) as info:
        _loop(source.refresh(STATUS_URI, LINDEVOORT))
    assert (info.value.reason, info.value.class_name) == ("statusverwerking_failed", "invalid")
    assert _status_error(source).reason == "status_unknown"


def test_status_cache_is_per_issuer_also_op_same_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Uitgever B mag niet de gecachete lijst van uitgever A (zelfde URI) gebruiken.

    Dekt ook de metadata-URL voor een uitgever met pad: `/.well-known/jwt-vc-issuer/<pad>`.
    """
    _Clock(monkeypatch, 1000)
    a = Issuer(f"{ISS}/a", "A", frozenset({VCT}))
    b = Issuer(f"{ISS}/b", "B", frozenset({VCT}))
    keys = {"a": KeyPair.new("ka"), "b": KeyPair.new("kb")}
    uri = f"{a.iss}/status_lists/1"
    entries = StatusList.empty(16)
    token = create_token(keys["a"], uri, entries, TokenPolicy(5, 1000), now=1000)
    paths: list[str] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        paths.append(request.url.path)
        for name, key in keys.items():
            if request.url.path == f"/.well-known/jwt-vc-issuer/{name}":
                jwks = {"keys": [key.jwks_member]}
                return httpx2.Response(200, json={"issuer": f"{ISS}/{name}", "jwks": jwks})
        return httpx2.Response(
            200, text=token, headers={"content-type": "application/statuslist+jwt"}
        )

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(reply))
    )  # type: ignore[arg-type]
    source = StatusSource(fetcher, KeySource(fetcher))
    assert _loop(source.status(uri, 3, a)) == sources.StatusResult(0, "fresh")
    with pytest.raises(SourceError) as info:
        _loop(source.status(uri, 3, b))  # geen cachehit: opnieuw opgehaald, sleutel van B past niet
    assert info.value.reason == "status_unknown"
    assert "kid_unknown" in str(info.value)
    assert paths.count("/a/status_lists/1") == 2
    assert "/.well-known/jwt-vc-issuer/b" in paths


def test_failed_refresh_becomes_shared_by_who_waited(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    source = _status_source(key, {"token": _status_token(key, 0, iat=1000, exp=2000)})
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)).value == 0
    counter = {"n": 0}

    async def slow_and_gone(request: httpx2.Request) -> httpx2.Response:
        counter["n"] += 1
        await asyncio.sleep(0.05)
        raise httpx2.ConnectError("gone")

    source.fetcher.client = httpx2.AsyncClient(transport=httpx2.MockTransport(slow_and_gone))  # type: ignore[arg-type]
    clock.now = 1006  # ttl om: elke aanvraag wil verversen

    async def eight() -> list[Any]:
        return await asyncio.gather(*(source.status(STATUS_URI, 3, LINDEVOORT) for _ in range(8)))

    outcomes = _loop(eight())
    assert counter["n"] == 1
    assert outcomes == [sources.StatusResult(0, "cache-stale")] * 8


def _delayed_status_source(
    key: KeyPair, clock: _Clock, deliver: Any
) -> tuple[StatusSource, dict[str, Any]]:
    """Statusbron achter `lever(teller)` → (token, Age); de eerste statusdownload wacht.

    Die eerste download meldt zich via `stand["onderweg"]` en levert pas na `stand["door"]`,
    waarna de klok op `stand["aankomst"]` staat. Latere downloads zijn direct.
    """
    state: dict[str, Any] = {"n": 0, "onderweg": asyncio.Event(), "by": asyncio.Event()}

    async def reply(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(
                200,
                json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}},
                headers={"cache-control": "max-age=100000"},
            )
        state["n"] += 1
        token, age = deliver(state["n"])
        if state["n"] == 1:
            state["onderweg"].set()
            await state["by"].wait()
            clock.now = state["arrival"]
        head = {**STATUS_HEAD, "cache-control": "max-age=5", "age": age}
        return httpx2.Response(200, text=token, headers=head)

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(reply))
    )  # type: ignore[arg-type]
    return StatusSource(fetcher, KeySource(fetcher)), state


async def _during_download(
    source: StatusSource, state: dict[str, Any], clock: _Clock, later: float, count: int
) -> list[sources.StatusResult]:
    """Eén aanroep start de download; `aantal` aanroepen beginnen op `later` en wachten erop."""
    first = asyncio.create_task(source.status(STATUS_URI, 3, LINDEVOORT))
    await state["onderweg"].wait()
    clock.now = later
    pending = [asyncio.create_task(source.status(STATUS_URI, 3, LINDEVOORT)) for _ in range(count)]
    for _ in range(5):
        await asyncio.sleep(0)  # elke wachtende staat nu bij het slot, met zijn aanvraagtijd
    state["by"].set()
    return list(await asyncio.gather(first, *pending))


def test_later_waiter_refreshes_stale_download(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Een cache zonder grace sloeg de oude lijst op om 999,9; de intrekking volgt op T = 1000.

    Aanroep A begint om 1004,8 en krijgt het nog verse antwoord met `Age: 4`, dat om 1005,2
    aankomt en dan te oud is. Aanroep B begint precies op T + ttl = 1005,0 en wacht op die
    download. A begon vóór T + ttl en mag overbruggen; B moet de intrekking zien. Voorheen deelde
    B de uitkomst van A en werd hij toegelaten.
    """
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1004.8)
    old = _status_token(key, 0, iat=999, exp=1059)
    new = _status_token(key, 1, iat=1000, exp=1060)
    cache: dict[str, Any] = {"timestamp": 999.9, "token": old}

    def deliver(_: int) -> tuple[str, str]:
        if clock.now - cache["timestamp"] >= 5:  # niet meer vers voor de cache: naar de uitgever
            cache.update(timestamp=clock.now, token=new)
        return cache["token"], str(math.floor(clock.now - cache["timestamp"]))

    source, state = _delayed_status_source(key, clock, deliver)
    state["arrival"] = 1005.2
    a, b = _loop(_during_download(source, state, clock, 1005.0, 1))
    assert a == sources.StatusResult(0, "cache-stale")
    assert b == sources.StatusResult(1, "fresh")
    assert state["n"] == 2


def test_too_old_reply_costs_per_group_waiters_at_most_one_extra_download(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Een cache die steeds te oud levert (grace): wie later aanvroeg, haalt één keer zelf op.

    De eerste wachtende haalt opnieuw op; de anderen vroegen vóór het begin van die tweede
    download aan en delen de uitkomst. Zo blijven het twee downloads, niet één per aanroep.
    """
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    token = _status_token(key, 0, iat=990, exp=2000)
    source, state = _delayed_status_source(key, clock, lambda _: (token, "9"))
    state["arrival"] = 1000.2
    outcomes = _loop(_during_download(source, state, clock, 1000.1, 7))
    assert outcomes == [sources.StatusResult(0, "cache-stale")] * 8
    assert state["n"] == 2


def test_fetched_is_the_begin_of_the_download(monkeypatch: pytest.MonkeyPatch) -> None:
    """De cacheduur telt vanaf het begin van de download: een trage download verlengt niets."""
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    token = _status_token(key, 0, iat=1000, exp=2000)
    jwks = {"keys": [key.jwks_member]}

    def reply(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(
                200, json={"issuer": ISS, "jwks": jwks}, headers={"cache-control": "max-age=999"}
            )
        clock.now += 3  # de download duurt drie seconden
        return httpx2.Response(
            200, text=token, headers={"content-type": "application/statuslist+jwt"}
        )

    fetcher = Fetcher(
        True, frozenset({"localhost"}), httpx2.AsyncClient(transport=httpx2.MockTransport(reply))
    )  # type: ignore[arg-type]
    source = StatusSource(fetcher, KeySource(fetcher))
    _loop(source.refresh(STATUS_URI, LINDEVOORT))
    cache = source._caches[(ISS, STATUS_URI)]
    assert cache.fetched == 1000
    clock.now = 1005  # ttl (5) na het begin van de download: niet meer bruikbaar
    assert not source._usable(cache, clock.now)


def test_compressed_reply_becomes_once_decoded() -> None:
    import gzip  # noqa: PLC0415

    key = KeyPair.new("k1")
    meta = json.dumps({"issuer": ISS, "jwks": {"keys": [key.jwks_member]}}).encode()
    requested: list[str | None] = []

    def reply(request: httpx2.Request) -> httpx2.Response:
        requested.append(request.headers.get("accept-encoding"))
        return httpx2.Response(
            200,
            content=gzip.compress(meta),
            headers={"content-encoding": "gzip", "content-type": "application/json"},
        )

    source = KeySource(_jwks_fetcher(reply, {}))
    assert _loop(source.key(LINDEVOORT, "k1")).thumbprint() == key.jkt
    assert requested == ["identity"]


def test_compressed_reply_falls_under_the_boundary_after_decompression() -> None:
    import gzip  # noqa: PLC0415

    bom = gzip.compress(b" " * (sources.MAX_REPLY + 1))
    assert len(bom) < sources.MAX_REPLY
    fetcher = _jwks_fetcher(
        lambda r: httpx2.Response(200, content=bom, headers={"content-encoding": "gzip"}), {}
    )
    with pytest.raises(SourceError) as info:
        _loop(fetcher.fetch(f"{ISS}/x", ISS, "application/json"))
    assert info.value.reason == "reply_too_large"


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({}, 300),
        ({"cache-control": "max-age=60"}, 60),
        ({"cache-control": "max-age=999999"}, 300),
        ({"cache-control": "no-store"}, 0),
        ({"cache-control": "No-Store"}, 0),
        ({"cache-control": "public, NO-CACHE"}, 0),
        ({"cache-control": 'no-cache="set-cookie"'}, 0),
        ({"cache-control": 'max-age="1"'}, 1),
        ({"cache-control": "MAX-AGE=7"}, 7),
        ({"cache-control": "max-age=60", "age": "0"}, 59),  # Age in hele seconden: plus 1
        ({"cache-control": "max-age=60", "age": "49"}, 10),
        ({"cache-control": "max-age=60", "age": "59"}, 0),
        ({"cache-control": "max-age=60", "age": "70"}, 0),
        ({"cache-control": "max-age=60", "age": "x"}, 0),
        ({"cache-control": "max-age=60", "age": "5, 6"}, 0),  # twee Age-headers
        ({"cache-control": "max-age=999999", "age": "100"}, 199),
        ({"age": "290"}, 9),  # zonder max-age telt de ouderdom ook
        ({"age": "400"}, 0),
        ({"age": "x"}, 0),
        ({"cache-control": "max-age=abc"}, 0),
        ({"cache-control": "max-age=²".encode()}, 0),
        ({"cache-control": "max-age=-1"}, 0),
        ({"cache-control": "max-age=5, max-age=10"}, 0),
        ({"cache-control": "max-age=" + "9" * 5000}, 300),
    ],
)
def test_cache_duration_follows_rfc_9111(headers: dict[str, Any], expected: int) -> None:
    reply = httpx2.Response(200, headers=headers)
    assert sources._cache_duration(reply, sources.JWKS_CACHE_S) == expected


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ([], 0),  # geen cache ertussen
        ([("age", "0")], 1),  # afgerond naar beneden: tot een seconde oud
        ([("age", "4")], 5),
        ([("age", "x")], None),
        ([("age", "-1")], None),
        ([("age", "5"), ("age", "6")], None),  # eigen beleid, strenger dan RFC 9111 §5.1
    ],
)
def test_age_counts_the_rounding_second_along(
    headers: list[tuple[str, str]], expected: int | None
) -> None:
    reply = httpx2.Response(200, headers=headers)
    assert sources._age(reply) == expected
    if expected is None:
        assert sources._cache_duration(reply, sources.JWKS_CACHE_S) == 0


@pytest.mark.parametrize(
    ("saved_op", "first"),
    [(999.95, 1000.5), (999.95, 1002.9), (999.5, 1003.4), (999.05, 1001.0), (999.0, 1003.0)],
)
def test_http_cache_cannot_extend_revocation_window(
    monkeypatch: pytest.MonkeyPatch, saved_op: float, first: float
) -> None:
    """Een gedeelde HTTP-cache (RFC 9111 §4) bewaarde de lijst vlak voor de intrekking op T = 1000.

    De cache levert dat oude antwoord met `Age` in hele seconden, naar beneden afgerond zoals
    Varnish, en haalt pas na `max-age` opnieuw op (geen grace). De verifier vraagt vanaf `eerste`
    elke 0,05 s. Elke aanroep vanaf T + ttl (1005) moet de intrekking zien. Zonder `Age` gold de
    oude lijst tot ruim na 1005; met `Age` zonder de afrondingsseconde bij (999.95, 1000.5) nog
    tot 1005.5.
    """
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, first)
    after_revocation = _status_token(key, 1, iat=1000, exp=1060)
    cache: dict[str, Any] = {
        "timestamp": saved_op,
        "token": _status_token(key, 0, iat=999, exp=1059),
    }

    def http_cache(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(
                200,
                json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}},
                headers={"cache-control": "max-age=100000"},
            )
        if clock.now - cache["timestamp"] >= 5:  # niet meer vers voor de cache: naar de uitgever
            cache.update(timestamp=clock.now, token=after_revocation)
        head = {**STATUS_HEAD, "cache-control": "max-age=5"}
        age = str(math.floor(clock.now - cache["timestamp"]))
        return httpx2.Response(200, text=cache["token"], headers={**head, "age": age})

    fetcher = Fetcher(
        True,
        frozenset({"localhost"}),
        httpx2.AsyncClient(transport=httpx2.MockTransport(http_cache)),
    )  # type: ignore[arg-type]
    source = StatusSource(fetcher, KeySource(fetcher))
    outcomes: list[tuple[float, sources.StatusResult]] = []
    for tick in range(round(first * 20), 1012 * 20 + 1):
        clock.now = tick / 20
        outcomes.append((clock.now, _loop(source.status(STATUS_URI, 3, LINDEVOORT))))
    assert any(t == 1005 for t, _ in outcomes)  # ook een aanroep precies op T + ttl
    assert [(t, u) for t, u in outcomes if t >= 1005 and u.value != 1] == []
    assert any(u.value == 0 for _, u in outcomes)  # de oude lijst is echt geleverd


def test_too_old_reply_saves_the_revocation_but_counts_never_as_fresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 995)
    current = {"token": _status_token(key, 0, iat=990, exp=2000)}
    source = _status_source(key, current)
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(0, "fresh")
    # Nieuwer token met de intrekking, maar via een cache al 6 s oud (ttl 5).
    current.update(token=_status_token(key, 1, iat=1000, exp=2000), age="6")
    clock.now = 1001
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(1, "cache-stale")
    cache = source._caches[(ISS, STATUS_URI)]
    assert cache.token is not None
    assert cache.token.iat == 1000
    assert cache.last_error is not None
    assert cache.last_error.reason == "status_response_stale"
    # Pas een vers antwoord (zonder ouderdom) geeft weer `vers`.
    del current["age"]
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(1, "fresh")


@pytest.mark.parametrize("age", ["x", "-1", "5, 6"])
def test_invalid_age_counts_as_stale(monkeypatch: pytest.MonkeyPatch, age: str) -> None:
    key = KeyPair.new("u1")
    _Clock(monkeypatch, 1000)
    source = _status_source(key, {"token": _status_token(key, 1, iat=1000, exp=2000), "age": age})
    assert _loop(source.status(STATUS_URI, 3, LINDEVOORT)) == sources.StatusResult(1, "cache-stale")


def test_same_token_with_more_age_shortens_the_cache_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("u1")
    clock = _Clock(monkeypatch, 1000)
    current = {"token": _status_token(key, 0, iat=1000, exp=2000)}
    source = _status_source(key, current)
    _loop(source.refresh(STATUS_URI, LINDEVOORT))
    current["age"] = "4"  # achtergrondverversing krijgt hetzelfde token uit een cache
    clock.now = 1002
    _loop(source.refresh(STATUS_URI, LINDEVOORT))
    assert source._caches[(ISS, STATUS_URI)].fetched == 1000


def _jwks_source(clock: _Clock, head: dict[str, str], duration: float = 0.0) -> KeySource:
    key = KeyPair.new("k1")

    def reply(request: httpx2.Request) -> httpx2.Response:
        clock.now += duration
        return httpx2.Response(
            200, json={"issuer": ISS, "jwks": {"keys": [key.jwks_member]}}, headers=head
        )

    return KeySource(_jwks_fetcher(reply, {}))


def test_jwks_boundary_counts_age_and_transport_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """RFC 9111 §4.2.3: begin van de aanvraag plus levensduur min `Age` en de afrondingsseconde."""
    clock = _Clock(monkeypatch, 1000)
    source = _jwks_source(clock, {"cache-control": "max-age=10", "age": "2"}, duration=3)
    _loop(source.key(LINDEVOORT, "k1"))
    assert source._caches[ISS].valid_until == 1007


def test_jwks_that_at_arrival_al_expired_is_becomes_not_saved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _Clock(monkeypatch, 1000)
    source = _jwks_source(clock, {"cache-control": "max-age=1"}, duration=4)
    _loop(source.key(LINDEVOORT, "k1"))  # deze aanvraag mag de sleutel gebruiken
    assert (source._caches[ISS].keys, source._caches[ISS].valid_until) == ({}, 0.0)
    clock.now = 1004.5
    with pytest.raises(SourceError) as info:
        _loop(source.key(LINDEVOORT, "k1"))
    assert info.value.reason == "jwks_not_beschikbaar"


def test_jwks_uri_applies_until_the_shortest_of_metadata_and_jwks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = KeyPair.new("k1")
    _Clock(monkeypatch, 1000)

    def reply(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("jwt-vc-issuer"):
            return httpx2.Response(
                200,
                json={"issuer": ISS, "jwks_uri": f"{ISS}/jwks.json"},
                headers={"cache-control": "max-age=5"},
            )
        return httpx2.Response(
            200, json={"keys": [key.jwks_member]}, headers={"cache-control": "max-age=1000"}
        )

    source = KeySource(_jwks_fetcher(reply, {}))
    _loop(source.key(LINDEVOORT, "k1"))
    assert source._caches[ISS].valid_until == 1005
