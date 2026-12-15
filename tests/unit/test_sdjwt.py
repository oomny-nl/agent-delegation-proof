"""SD-JWT: testvectoren uit RFC 9901 en alle weigeringen uit §7.1."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from delegation_proof import sdjwt
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import (
    Credential,
    Disclosure,
    SdJwtError,
    b64url,
    digest,
    give_out,
    parse,
    present,
    serialize,
    verify,
)

AUD = "https://income-registry.test"


def test_testvector_disclosure_out_rfc_9901() -> None:
    encoded = "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
    assert digest(encoded) == "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"
    d = Disclosure.decode(encoded)
    assert (d.salt, d.name, d.value) == ("_26bc4LT-ac6q2KI6cBW5es", "family_name", "Möbius")
    # De ontvangen tekst (met spaties in de JSON) blijft leidend voor de digest.
    assert d.encoded == encoded
    assert d.digest == "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0"


def test_testvector_array_element_out_rfc_9901() -> None:
    encoded = "WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0"
    d = Disclosure.decode(encoded)
    assert d.name is None
    assert d.value == "FR"
    assert d.digest == "w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs"


@pytest.fixture
def issuer() -> KeyPair:
    return KeyPair.new("u1")


@pytest.fixture
def agent() -> KeyPair:
    return KeyPair.new()


def claims_before(agent: KeyPair, now: int) -> dict[str, Any]:
    return {
        "iss": "http://issuer:8000",
        "vct": "https://oomny.nl/vct/agent_delegation/v1",
        "jti": "m-1",
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "cnf": {"jwk": agent.public_jwk},
        "status": {"status_list": {"idx": 7, "uri": "http://issuer:8000/status_lists/1"}},
        "purpose": "living-expenses-application",
        "caseworker": {"id": "sanne", "name": "Sanne de Vries"},
        "department": "Werk en Inkomen",
        "actions": ["income:read"],
        "cases": ["2026-0142", "2026-0143"],
    }


HIDDEN = {"purpose", "caseworker", "department"}
PER_ELEMENT = {"actions", "cases"}


@pytest.fixture
def credential(issuer: KeyPair, agent: KeyPair) -> Credential:
    now = int(time.time())
    issuance, _ = give_out(issuer, claims_before(agent, now), HIDDEN, PER_ELEMENT)
    return Credential.out_serialization(issuance)


def choose(credential: Credential, case_id: str = "2026-0142") -> list[Disclosure]:
    selected = [
        credential.disclosure_before("purpose"),
        credential.disclosure_before("actions", "income:read"),
        credential.disclosure_before("cases", case_id),
    ]
    assert all(selected)
    return [d for d in selected if d is not None]


def test_issuance_hides_values_and_shows_structure(credential: Credential) -> None:
    payload = credential.payload
    assert "purpose" not in payload
    assert "caseworker" not in payload
    assert len(payload["_sd"]) == 5  # drie claims + twee decoys
    assert payload["_sd"] == sorted(payload["_sd"])
    assert [set(e) for e in payload["cases"]] == [{"..."}, {"..."}]
    assert payload["_sd_alg"] == "sha-256"
    assert credential.hidden_names == ["caseworker", "department", "purpose"]
    assert len(credential.disclosures) == 6
    assert all(len(sdjwt.b64url_decode(d.salt)) == 16 for d in credential.disclosures)


def test_presentation_becomes_verified_with_only_selected_claims(
    credential: Credential, issuer: KeyPair, agent: KeyPair
) -> None:
    pres = present(credential, choose(credential), agent, AUD, "n-1")
    outcome = verify(parse(pres), issuer.key, AUD)
    assert outcome.nonce == "n-1"
    assert outcome.jkt == agent.jkt
    # Een bekendgemaakt lijstelement telt onder de naam van zijn lijstclaim, zonder herhaling.
    assert outcome.disclosed == ["actions", "cases", "purpose"]
    assert outcome.claims["purpose"] == "living-expenses-application"
    assert outcome.claims["actions"] == ["income:read"]
    assert outcome.claims["cases"] == ["2026-0142"]
    assert "caseworker" not in outcome.claims
    assert "_sd" not in outcome.claims
    assert "_sd_alg" not in outcome.claims


def test_parse_shows_iss_and_vct_without_check(credential: Credential, agent: KeyPair) -> None:
    pres = present(credential, [], agent, AUD, "n-1")
    o = parse(pres)
    assert o.iss == "http://issuer:8000"
    assert o.vct == "https://oomny.nl/vct/agent_delegation/v1"
    assert o.head["kid"] == "u1"
    assert o.head["typ"] == "dc+sd-jwt"


def test_issuance_format_with_kb_becomes_denied(credential: Credential, agent: KeyPair) -> None:
    pres = present(credential, [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError, match="credential_invalid"):
        Credential.out_serialization(pres)


def reason(error: pytest.ExceptionInfo[SdJwtError]) -> str:
    return error.value.reason


def test_presentation_without_kb_becomes_denied(credential: Credential) -> None:
    with pytest.raises(SdJwtError) as error:
        parse(serialize(credential.jwt, credential.disclosures, None))
    assert reason(error) == "kb_missing"


def test_too_large_presentation_becomes_denied(credential: Credential, agent: KeyPair) -> None:
    pres = present(credential, [], agent, AUD, "n-1") + "x" * sdjwt.MAX_PRESENTATION
    with pytest.raises(SdJwtError) as error:
        parse(pres)
    assert reason(error) == "presentation_too_large"


def test_wrong_issuer_key(credential: Credential, agent: KeyPair) -> None:
    pres = present(credential, choose(credential), agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), KeyPair.new("u2").key, AUD)
    assert reason(error) == "signature_invalid"


def test_wrong_typ_op_issuer_jwt(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    claims = claims_before(agent, now) | {"_sd_alg": "sha-256"}
    jwt = issuer.sign({"typ": "JWT"}, claims)
    pres = present(Credential(jwt, [], claims), [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "typ_incorrect"


def test_alg_none_becomes_denied(credential: Credential, agent: KeyPair, issuer: KeyPair) -> None:
    head = b64url(json.dumps({"alg": "none", "typ": "dc+sd-jwt"}).encode())
    payload = credential.jwt.split(".")[1]
    jwt = f"{head}.{payload}."
    pres = present(Credential(jwt, [], {}), [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "alg_incorrect"


def test_kb_with_other_key(credential: Credential, issuer: KeyPair) -> None:
    pres = present(credential, choose(credential), KeyPair.new(), AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "kb_signature_invalid"


def test_kb_with_wrong_aud(credential: Credential, issuer: KeyPair, agent: KeyPair) -> None:
    pres = present(credential, choose(credential), agent, "https://other.test", "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "aud_incorrect"


def test_kb_aud_as_entries_becomes_denied(
    credential: Credential, issuer: KeyPair, agent: KeyPair
) -> None:
    kb = agent.sign(
        {"typ": "kb+jwt"},
        {
            "iat": int(time.time()),
            "aud": [AUD],
            "nonce": "n",
            "sd_hash": sdjwt.sd_hash(credential.jwt, []),
        },
    )
    with pytest.raises(SdJwtError) as error:
        verify(parse(serialize(credential.jwt, [], kb)), issuer.key, AUD)
    assert reason(error) == "aud_incorrect"


def test_kb_too_old(credential: Credential, issuer: KeyPair, agent: KeyPair) -> None:
    pres = present(credential, choose(credential), agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD, now=int(time.time()) + 120)
    assert reason(error) == "kb_expired"


def test_kb_typ_incorrect(credential: Credential, issuer: KeyPair, agent: KeyPair) -> None:
    kb = agent.sign(
        {"typ": "JWT"},
        {
            "iat": int(time.time()),
            "aud": AUD,
            "nonce": "n",
            "sd_hash": sdjwt.sd_hash(credential.jwt, []),
        },
    )
    with pytest.raises(SdJwtError) as error:
        verify(parse(serialize(credential.jwt, [], kb)), issuer.key, AUD)
    assert reason(error) == "kb_typ_incorrect"


def test_kb_without_nonce(credential: Credential, issuer: KeyPair, agent: KeyPair) -> None:
    kb = agent.sign(
        {"typ": "kb+jwt"},
        {"iat": int(time.time()), "aud": AUD, "sd_hash": sdjwt.sd_hash(credential.jwt, [])},
    )
    with pytest.raises(SdJwtError) as error:
        verify(parse(serialize(credential.jwt, [], kb)), issuer.key, AUD)
    assert reason(error) == "nonce_missing"


def test_disclosure_added_after_signing_breaks_sd_hash(
    credential: Credential, issuer: KeyPair, agent: KeyPair
) -> None:
    selected = choose(credential)
    pres = present(credential, selected, agent, AUD, "n-1")
    extra = credential.disclosure_before("cases", "2026-0143")
    assert extra is not None
    jwt, *_, kb = pres.split("~")
    tampered = serialize(jwt, [*selected, extra], kb)
    with pytest.raises(SdJwtError) as error:
        verify(parse(tampered), issuer.key, AUD)
    assert reason(error) == "sd_hash_incorrect"


def test_disclosure_omitted_after_sign_breaks_sd_hash(
    credential: Credential, issuer: KeyPair, agent: KeyPair
) -> None:
    selected = choose(credential)
    pres = present(credential, selected, agent, AUD, "n-1")
    jwt, *_, kb = pres.split("~")
    with pytest.raises(SdJwtError) as error:
        verify(parse(serialize(jwt, selected[:-1], kb)), issuer.key, AUD)
    assert reason(error) == "sd_hash_incorrect"


def test_disclosure_of_other_credential(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    a, _ = give_out(issuer, claims_before(agent, now), HIDDEN, PER_ELEMENT)
    b, _ = give_out(issuer, claims_before(agent, now) | {"jti": "m-2"}, HIDDEN, PER_ELEMENT)
    ca, cb = Credential.out_serialization(a), Credential.out_serialization(b)
    foreign = cb.disclosure_before("purpose")
    assert foreign is not None
    pres = present(ca, [foreign], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "disclosure_unknown"


def test_duplicate_disclosure(credential: Credential, issuer: KeyPair, agent: KeyPair) -> None:
    purpose = credential.disclosure_before("purpose")
    assert purpose is not None
    pres = present(credential, [purpose, purpose], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "disclosure_duplicate"


def sign_with_payload(issuer: KeyPair, payload: dict[str, Any]) -> str:
    return issuer.sign({"typ": "dc+sd-jwt"}, payload)


def test_duplicate_digest_without_disclosure(issuer: KeyPair, agent: KeyPair) -> None:
    """RFC 9901 §7.1: een digest die twee keer voorkomt is ongeldig, ook zonder disclosure."""
    now = int(time.time())
    decoy = digest(b64url(b"x" * 16))
    payload = claims_before(agent, now) | {"_sd_alg": "sha-256", "_sd": [decoy, decoy]}
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [], payload), [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "digest_duplicate"


def test_disclosure_with_vc_claim_name_becomes_denied(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    d = Disclosure.new("exp", now + 999999)
    payload = claims_before(agent, now) | {"_sd_alg": "sha-256", "_sd": [d.digest]}
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [d], payload), [d], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "claim_name_invalid"


def test_disclosure_with_existing_claim_name_becomes_denied(
    issuer: KeyPair, agent: KeyPair
) -> None:
    now = int(time.time())
    d = Disclosure.new("purpose", "other-purpose")
    payload = claims_before(agent, now) | {"_sd_alg": "sha-256", "_sd": [d.digest]}
    for name in {"caseworker", "department"} | PER_ELEMENT:
        payload.pop(name)
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [d], payload), [d], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "claim_name_invalid"


def test_array_disclosure_in_sd_becomes_denied(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    d = Disclosure.new(None, "separate")
    payload = claims_before(agent, now) | {"_sd_alg": "sha-256", "_sd": [d.digest]}
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [d], payload), [d], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "disclosure_invalid"


def test_invalid_disclosure_text(credential: Credential, agent: KeyPair) -> None:
    pres = present(credential, [], agent, AUD, "n-1")
    jwt, kb = pres.split("~")
    with pytest.raises(SdJwtError) as error:
        parse("~".join([jwt, b64url(b'{"geen": "lijst"}'), kb]))
    assert reason(error) == "disclosure_invalid"


def test_expired_credential(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    claims = claims_before(agent, now - 7200)
    issuance, _ = give_out(issuer, claims, HIDDEN, PER_ELEMENT)
    c = Credential.out_serialization(issuance)
    pres = present(c, choose(c), agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "credential_expired"


def test_still_not_valid_credential(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    issuance, _ = give_out(issuer, claims_before(agent, now + 600), HIDDEN, PER_ELEMENT)
    c = Credential.out_serialization(issuance)
    pres = present(c, [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "credential_still_not_valid"


def test_clock_skew_of_thirty_seconds(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    issuance, _ = give_out(issuer, claims_before(agent, now + 20), HIDDEN, PER_ELEMENT)
    c = Credential.out_serialization(issuance)
    pres = present(c, [], agent, AUD, "n-1")
    assert verify(parse(pres), issuer.key, AUD).claims["jti"] == "m-1"


def test_cnf_missing(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    claims = claims_before(agent, now)
    claims.pop("cnf")
    issuance, _ = give_out(issuer, claims, HIDDEN, PER_ELEMENT)
    c = Credential.out_serialization(issuance)
    pres = present(c, [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "cnf_missing"


def test_status_idx_must_not_negative_whole_number_are(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    claims = claims_before(agent, now)
    claims["status"]["status_list"]["idx"] = -1
    issuance, _ = give_out(issuer, claims, HIDDEN, PER_ELEMENT)
    c = Credential.out_serialization(issuance)
    pres = present(c, [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "status_invalid"


def test_sd_alg_otherwise_then_sha256(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    payload = claims_before(agent, now) | {"_sd_alg": "sha-512"}
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [], payload), [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "sd_alg_incorrect"


def test_disclosure_before_unknown_element_is_none(credential: Credential) -> None:
    assert credential.disclosure_before("cases", "2026-9999") is None
    assert credential.disclosure_before("actions", "income:correct") is None
    assert credential.disclosure_before("exists_not") is None


def test_reject_selective_subclaim_in_protected_claim(issuer: KeyPair, agent: KeyPair) -> None:
    """SD-JWT VC §2.2.2.3: ook subclaims van cnf en status mogen niet selectief zijn."""
    now = int(time.time())
    d = Disclosure.new("idx", 7)
    payload = claims_before(agent, now) | {"_sd_alg": "sha-256"}
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    payload["status"] = {
        "status_list": {"uri": "http://issuer:8000/status_lists/1", "_sd": [d.digest]}
    }
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [d], payload), [d], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "claim_name_invalid"
    assert "status" in error.value.detail


def test_array_digest_in_cnf_becomes_denied(issuer: KeyPair, agent: KeyPair) -> None:
    now = int(time.time())
    payload = claims_before(agent, now) | {"_sd_alg": "sha-256"}
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    payload["cnf"] = {"jwk": agent.public_jwk, "extra": [{"...": digest("x")}]}
    jwt = sign_with_payload(issuer, payload)
    pres = present(Credential(jwt, [], payload), [], agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        verify(parse(pres), issuer.key, AUD)
    assert reason(error) == "claim_name_invalid"


@pytest.mark.parametrize("kb", ["a.b.c", "!!!.!!!.!!!", "YWJj.YWJj.YWJj", "e30.e30.AA"])
def test_malformed_kb_jwt_is_one_regular_denial(
    credential: Credential, issuer: KeyPair, kb: str
) -> None:
    with pytest.raises(SdJwtError) as error:
        verify(parse(serialize(credential.jwt, [], kb)), issuer.key, AUD)
    assert reason(error) in ("kb_jwt_invalid", "kb_typ_incorrect")


@pytest.mark.parametrize("alg", ["none", "HS256"])
def test_kb_jwt_with_other_alg_becomes_denied(
    credential: Credential, issuer: KeyPair, agent: KeyPair, alg: str
) -> None:
    """Ook de key binding JWT accepteert alleen ES256 (DREIGINGSMODEL: `alg: none`)."""
    pres = present(credential, choose(credential), agent, AUD, "n-1")
    jwt, *disclosures, kb = pres.split("~")
    head = b64url(json.dumps({"alg": alg, "typ": "kb+jwt"}).encode())
    payload = kb.split(".")[1]
    signature = b64url(b"\x00" * 32) if alg == "HS256" else ""
    forged = "~".join([jwt, *disclosures, f"{head}.{payload}.{signature}"])
    with pytest.raises(SdJwtError) as error:
        verify(parse(forged), issuer.key, AUD)
    assert reason(error) in ("kb_alg_incorrect", "kb_jwt_invalid")


def test_verify_issuance_to_holder_side(
    credential: Credential, issuer: KeyPair, agent: KeyPair
) -> None:
    claims = sdjwt.verify_issuance(credential, issuer.key, "http://issuer:8000", agent.jkt)
    assert claims["purpose"] == "living-expenses-application"
    assert claims["cases"] == ["2026-0142", "2026-0143"]
    # Verkeerde uitgever, andere sleutelbinding, vervalste handtekening, gewijzigde disclosure.
    with pytest.raises(SdJwtError) as error:
        sdjwt.verify_issuance(credential, issuer.key, "http://other:8000", agent.jkt)
    assert reason(error) == "iss_incorrect"
    with pytest.raises(SdJwtError) as error:
        sdjwt.verify_issuance(credential, issuer.key, "http://issuer:8000", KeyPair.new().jkt)
    assert reason(error) == "cnf_incorrect"
    with pytest.raises(SdJwtError) as error:
        sdjwt.verify_issuance(credential, KeyPair.new("u2").key, "http://issuer:8000", agent.jkt)
    assert reason(error) == "signature_invalid"
    purpose = credential.disclosure_before("purpose")
    assert purpose is not None
    forged = Disclosure.decode(b64url(json.dumps([purpose.salt, "purpose", "fraude"]).encode()))
    disclosures = [forged if d is purpose else d for d in credential.disclosures]
    with pytest.raises(SdJwtError) as error:
        sdjwt.verify_issuance(
            Credential(credential.jwt, disclosures, credential.payload),
            issuer.key,
            "http://issuer:8000",
            agent.jkt,
        )
    assert reason(error) == "disclosure_unknown"


def _presentation(
    issuer: KeyPair,
    agent: KeyPair,
    extra: dict[str, Any],
    disclosures: list[Disclosure] | None = None,
) -> str:
    """Presentatie van een zelf samengestelde payload zonder de selectieve profielclaims."""
    payload = claims_before(agent, int(time.time()))
    for name in HIDDEN | PER_ELEMENT:
        payload.pop(name)
    payload.update(extra)
    selected = disclosures or []
    jwt = sign_with_payload(issuer, payload)
    return present(Credential(jwt, selected, payload), selected, agent, AUD, "n-1")


def _denial(issuer: KeyPair, presentation: str) -> str:
    with pytest.raises(SdJwtError) as error:
        verify(parse(presentation), issuer.key, AUD)
    return reason(error)


def test_nested_sd_alg_becomes_denied(issuer: KeyPair, agent: KeyPair) -> None:
    """RFC 9901 §4.1.1: `_sd_alg` alleen op het hoogste niveau, nooit genest."""
    pres = _presentation(issuer, agent, {"extra": {"_sd_alg": "sha-512", "a": 1}})
    assert _denial(issuer, pres) == "sd_alg_invalid"


@pytest.mark.parametrize(
    "extra",
    [
        {"x": {"...": 123}},
        {"x": {"...": digest("y")}},
        {"x": [{"...": digest("y"), "other": 1}]},
        {"x": [{"...": 123}]},
    ],
)
def test_three_points_outside_one_array_digest_becomes_denied(
    issuer: KeyPair, agent: KeyPair, extra: dict[str, Any]
) -> None:
    """RFC 9901 §4.1 regel 7 en §4.2.4.2: `...` alleen als enige sleutel van een array-element."""
    assert _denial(issuer, _presentation(issuer, agent, extra)) == "sd_invalid"


@pytest.mark.parametrize("with_sd_alg", [True, False])
def test_disclosure_with_name_sd_alg_becomes_denied(
    issuer: KeyPair, agent: KeyPair, with_sd_alg: bool
) -> None:
    """De botsing telt tegen de ontvangen sleutels, vóór `_sd_alg` wordt verwijderd (§7.1)."""
    d = Disclosure.new("_sd_alg", "sha-512")
    extra: dict[str, Any] = {"_sd": [d.digest]}
    if with_sd_alg:
        extra["_sd_alg"] = "sha-256"
    pres = _presentation(issuer, agent, extra, [d])
    assert _denial(issuer, pres) == "claim_name_invalid"


def test_disclosure_that_conflicts_with_nested_object_becomes_denied(
    issuer: KeyPair, agent: KeyPair
) -> None:
    d = Disclosure.new("name", "Forged")
    pres = _presentation(issuer, agent, {"caseworker": {"name": "Real", "_sd": [d.digest]}}, [d])
    assert _denial(issuer, pres) == "claim_name_invalid"


@pytest.mark.parametrize(
    "text",
    ["YWJj=", "YWJjZA==", "YW Jj", "YW+j", "YW/j", "YWJjZ", "YR", "YéJj", "YWJj\n"],
)
def test_base64url_is_strict(text: str) -> None:
    """Geen padding, witruimte, +/ of onmogelijke lengte; opvulbits moeten nul zijn."""
    with pytest.raises(ValueError, match="base64url"):
        sdjwt.b64url_decode(text)


def test_base64url_canonical_becomes_read() -> None:
    assert sdjwt.b64url_decode("YWJj") == b"abc"
    assert sdjwt.b64url_decode("YWI") == b"ab"
    assert sdjwt.b64url_decode("") == b""


def test_disclosure_with_padding_is_invalid(credential: Credential) -> None:
    d = credential.disclosures[0]
    with pytest.raises(SdJwtError) as error:
        Disclosure.decode(d.encoded + "=")
    assert reason(error) == "disclosure_invalid"


def test_presentation_with_not_ascii_becomes_denied(credential: Credential, agent: KeyPair) -> None:
    pres = present(credential, choose(credential), agent, AUD, "n-1")
    with pytest.raises(SdJwtError) as error:
        parse(pres.replace("~", "~é", 1))
    assert reason(error) == "presentation_invalid"


@pytest.mark.parametrize("head", [b'["alg"]', b'"ab"'])
def test_jose_head_that_no_object_is_becomes_denied(
    credential: Credential, issuer: KeyPair, agent: KeyPair, head: bytes
) -> None:
    pres = present(credential, choose(credential), agent, AUD, "n-1")
    jwt, *disclosures, kb = pres.split("~")
    _, payload, signature = jwt.split(".")
    forged = "~".join([f"{b64url(head)}.{payload}.{signature}", *disclosures, kb])
    with pytest.raises(SdJwtError) as error:
        parse(forged)
    assert reason(error) == "jwt_invalid"
    _, kb_payload, kb_signature = kb.split(".")
    forged_kb = "~".join([jwt, *disclosures, f"{b64url(head)}.{kb_payload}.{kb_signature}"])
    with pytest.raises(SdJwtError) as error:
        verify(parse(forged_kb), issuer.key, AUD)
    assert reason(error) == "kb_jwt_invalid"


@pytest.mark.parametrize(
    "aud",
    ["https://other-registry.test", ["https://other-registry.test"], [AUD, 7], 7, []],
)
def test_credential_before_one_other_recipient_becomes_denied(
    issuer: KeyPair, agent: KeyPair, aud: Any
) -> None:
    """RFC 7519 §4.1.3: een aanwezige credential-aud moet deze verifier noemen."""
    assert _denial(issuer, _presentation(issuer, agent, {"aud": aud})) == "aud_incorrect"


@pytest.mark.parametrize("aud", [AUD, [AUD], ["https://other-registry.test", AUD]])
def test_credential_with_this_recipient_becomes_admitted(
    issuer: KeyPair, agent: KeyPair, aud: Any
) -> None:
    g = verify(parse(_presentation(issuer, agent, {"aud": aud})), issuer.key, AUD)
    assert g.claims["aud"] == aud


def test_hidden_aud_becomes_denied(issuer: KeyPair, agent: KeyPair) -> None:
    """Een selectieve aud zou de houder laten kiezen of de verifier haar te zien krijgt."""
    d = Disclosure.new("aud", "https://other-registry.test")
    pres = _presentation(issuer, agent, {"_sd": [d.digest]}, [d])
    assert _denial(issuer, pres) == "claim_name_invalid"


@pytest.mark.parametrize(
    ("iss", "url"),
    [
        ("https://example.com", "https://example.com/.well-known/jwt-vc-issuer"),
        ("https://example.com/", "https://example.com/.well-known/jwt-vc-issuer"),
        (
            "https://example.com/tenant/1234",
            "https://example.com/.well-known/jwt-vc-issuer/tenant/1234",
        ),
        (
            "https://example.com/tenant/1234/",
            "https://example.com/.well-known/jwt-vc-issuer/tenant/1234",
        ),
        ("http://issuer:8000", "http://issuer:8000/.well-known/jwt-vc-issuer"),
    ],
)
def test_metadata_url_according_to_sd_jwt_vc(iss: str, url: str) -> None:
    """SD-JWT VC §4 en §4.1: het well-known-pad staat vóór het pad van de uitgever."""
    assert sdjwt.metadata_url(iss) == url


@pytest.mark.parametrize(
    "iss", ["https://example.com/?a=1", "https://example.com/#x", "https://e.com?"]
)
def test_metadata_url_denies_query_and_fragment(iss: str) -> None:
    with pytest.raises(ValueError, match="query of fragment"):
        sdjwt.metadata_url(iss)
