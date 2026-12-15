"""Token Status List: testvector uit draft-21 §4.1, token maken en lezen, weigeringen."""

from __future__ import annotations

import json
import time
import zlib

import pytest

from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import b64url
from delegation_proof.status_list import (
    MAX_BYTES,
    REVOKED,
    VALID,
    StatusList,
    StatusListError,
    TokenPolicy,
    create_token,
    read_token,
)

URI = "http://issuer:8000/status_lists/1"
POLICY = TokenPolicy(ttl_s=5, valid_s=60)


def test_testvector_out_the_draft() -> None:
    entries = StatusList.decode("eNrbuRgAAhcBXQ", 1)
    assert bytes(entries.content) == bytes.fromhex("b9a3")
    assert [entries.read(i) for i in range(16)] == [1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1]


def test_set_and_read_lsb_first() -> None:
    entries = StatusList.empty(16)
    for i in (0, 3, 4, 5, 7, 8, 9, 13, 15):
        entries.zet(i, REVOKED)
    assert bytes(entries.content) == bytes.fromhex("b9a3")
    entries.zet(0, VALID)
    assert entries.read(0) == VALID
    assert StatusList.decode(entries.lst, 1).content == entries.content


def test_index_outside_the_entries() -> None:
    entries = StatusList.empty(16)
    with pytest.raises(StatusListError, match="idx_outside_entries"):
        entries.read(16)
    with pytest.raises(StatusListError, match="idx_outside_entries"):
        entries.read(-1)
    with pytest.raises(StatusListError, match="idx_outside_entries"):
        entries.zet(16, 1)


def test_two_bits_per_position() -> None:
    entries = StatusList.empty(4, bits=2)
    entries.zet(1, 2)
    entries.zet(3, 3)
    assert [entries.read(i) for i in range(4)] == [0, 2, 0, 3]
    with pytest.raises(ValueError, match="past niet"):
        entries.zet(0, 4)


def test_token_create_and_read() -> None:
    key = KeyPair.new("u1")
    entries = StatusList.empty(1 << 16)
    entries.zet(48213, REVOKED)
    now = int(time.time())
    token = create_token(key, URI, entries, POLICY, now=now)
    read = read_token(token, key.key, URI, now=now)
    assert read.ttl == 5
    assert read.exp == now + 60
    assert read.claims["iss"] == "http://issuer:8000"
    assert read.entries.read(48213) == REVOKED
    assert read.entries.read(48212) == VALID
    assert read.entries.positions == 1 << 16


def test_token_with_other_key() -> None:
    token = create_token(KeyPair.new("u1"), URI, StatusList.empty(8), POLICY)
    with pytest.raises(StatusListError, match="signature_invalid"):
        read_token(token, KeyPair.new("u2").key, URI)


def test_token_with_wrong_sub() -> None:
    key = KeyPair.new("u1")
    token = create_token(key, "http://elders:8000/status_lists/1", StatusList.empty(8), POLICY)
    with pytest.raises(StatusListError, match="sub_incorrect"):
        read_token(token, key.key, URI)


def test_expired_token() -> None:
    key = KeyPair.new("u1")
    now = int(time.time())
    token = create_token(key, URI, StatusList.empty(8), POLICY, now=now - 120)
    with pytest.raises(StatusListError, match="token_expired"):
        read_token(token, key.key, URI, now=now)
    # Precies op exp is het token al verlopen; één seconde ervoor nog niet.
    token = create_token(key, URI, StatusList.empty(8), POLICY, now=now - POLICY.valid_s)
    with pytest.raises(StatusListError, match="token_expired"):
        read_token(token, key.key, URI, now=now)
    assert read_token(token, key.key, URI, now=now - 1).exp == now


def sign(key: KeyPair, head: dict, claims: dict) -> str:
    return key.sign(head, claims)


def base_claims(now: int) -> dict:
    return {
        "sub": URI,
        "iat": now,
        "exp": now + 60,
        "ttl": 5,
        "status_list": {"bits": 1, "lst": StatusList.empty(8).lst},
    }


def test_wrong_typ() -> None:
    key = KeyPair.new("u1")
    now = int(time.time())
    token = sign(key, {"typ": "JWT"}, base_claims(now))
    with pytest.raises(StatusListError, match="typ_incorrect"):
        read_token(token, key.key, URI, now=now)


@pytest.mark.parametrize("missing", ["sub", "iat", "exp", "ttl", "status_list"])
def test_missing_claim(missing: str) -> None:
    key = KeyPair.new("u1")
    now = int(time.time())
    claims = base_claims(now)
    claims.pop(missing)
    token = sign(key, {"typ": "statuslist+jwt"}, claims)
    with pytest.raises(StatusListError, match="claim_missing"):
        read_token(token, key.key, URI, now=now)


@pytest.mark.parametrize(
    ("field_name", "value"), [("ttl", 0), ("ttl", "5"), ("exp", True), ("iat", 1.5)]
)
def test_wrong_typed_claims(field_name: str, value: object) -> None:
    key = KeyPair.new("u1")
    now = int(time.time())
    claims = base_claims(now) | {field_name: value}
    token = sign(key, {"typ": "statuslist+jwt"}, claims)
    with pytest.raises(StatusListError, match="claim_invalid"):
        read_token(token, key.key, URI, now=now)


def test_status_list_without_lst() -> None:
    key = KeyPair.new("u1")
    now = int(time.time())
    claims = base_claims(now) | {"status_list": {"bits": 1}}
    token = sign(key, {"typ": "statuslist+jwt"}, claims)
    with pytest.raises(StatusListError, match="status_list_invalid"):
        read_token(token, key.key, URI, now=now)


def test_invalid_lst() -> None:
    with pytest.raises(StatusListError, match="lst_invalid"):
        StatusList.decode(b64url(b"geen zlib"), 1)
    with pytest.raises(StatusListError, match="bits_invalid"):
        StatusList.decode("eNrbuRgAAhcBXQ", 3)
    truncated = zlib.compress(b"\xff" * 64)[:-6]  # zonder adler32-controlesom en eindblok
    with pytest.raises(StatusListError, match="lst_invalid"):
        StatusList.decode(b64url(truncated), 1)


def test_decompression_bomb_becomes_bounded() -> None:
    bom = b64url(zlib.compress(b"\0" * (MAX_BYTES + 1), 9))
    with pytest.raises(StatusListError, match="lst_too_large"):
        StatusList.decode(bom, 1)


def test_token_payload_is_json_object() -> None:
    key = KeyPair.new("u1")
    token = key.sign({"typ": "statuslist+jwt"}, {"sub": URI})
    head, _, sig = token.split(".")
    false_value = f"{head}.{b64url(json.dumps([1]).encode())}.{sig}"
    with pytest.raises(StatusListError, match="signature_invalid"):
        read_token(false_value, key.key, URI)
