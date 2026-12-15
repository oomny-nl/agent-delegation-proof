"""Sleutels: JWK-vormen, thumbprint, bewaren en laden, weigering van privé-JWK's."""

from __future__ import annotations

import base64
import errno
import os
from pathlib import Path
from typing import Any

import pytest

from delegation_proof.keys import (
    KeyPair,
    create_protected,
    jose_head,
    public_key,
    read_protected,
    thumbprint,
)


def test_public_jwk_contains_no_private_member() -> None:
    pair = KeyPair.new("u1")
    assert set(pair.public_jwk) == {"kty", "crv", "x", "y"}
    assert pair.jwks_member["kid"] == "u1"
    assert pair.jwks_member["alg"] == "ES256"
    assert "d" not in pair.jwks_member
    assert thumbprint(pair.public_jwk) == pair.jkt


def test_save_and_load(tmp_path: Path) -> None:
    pair = KeyPair.new("u1")
    path = tmp_path / "lab_secrets" / "issuer.jwk"
    pair.save(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    loaded = KeyPair.load(path)
    assert loaded.jkt == pair.jkt
    assert loaded.kid == "u1"


def test_public_key_denies_private_and_other_types() -> None:
    pair = KeyPair.new()
    private = pair.key.as_dict(private=True)
    with pytest.raises(ValueError, match="publieke P-256"):
        public_key(private)
    with pytest.raises(ValueError, match="publieke P-256"):
        public_key({"kty": "RSA", "n": "x", "e": "AQAB"})
    assert public_key(pair.public_jwk).thumbprint() == pair.jkt


@pytest.mark.parametrize(
    "restriction",
    [{"use": "enc"}, {"alg": "ECDH-ES"}, {"key_ops": ["deriveKey"]}, {"key_ops": "verify"}],
)
def test_public_key_respects_usage_restrictions(restriction: dict[str, Any]) -> None:
    """RFC 7517 §4.2-4.4: een sleutel voor iets anders dan ES256-verificatie wordt geweigerd."""
    pair = KeyPair.new()
    with pytest.raises(ValueError, match=r"use|alg|key_ops"):
        public_key(pair.public_jwk | restriction)


def test_public_key_with_matching_restrictions() -> None:
    pair = KeyPair.new("u1")
    matching = pair.jwks_member | {"key_ops": ["verify"]}
    assert public_key(matching).thumbprint() == pair.jkt


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.mark.parametrize("head", [b'["alg"]', b"[]", b'"ES256"'])
def test_jose_head_requires_one_object(head: bytes) -> None:
    with pytest.raises(ValueError, match=r"JSON-object|compacte JWS"):
        jose_head(f"{_b64(head)}.{_b64(b'{}')}.")


def test_jose_head_of_one_real_jws() -> None:
    pair = KeyPair.new("u1")
    assert jose_head(pair.sign({"typ": "x"}, {})) == {"alg": "ES256", "typ": "x", "kid": "u1"}


def test_secret_exists_from_the_first_byte_with_rights_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """De rechten staan al op 0600 voordat er een byte geschreven is, ook met umask 0."""
    real_fdopen = os.fdopen
    seen: list[tuple[str, int]] = []

    def fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
        stat = os.fstat(fd)
        seen.append((oct(stat.st_mode & 0o777), stat.st_size))
        return real_fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(os, "fdopen", fdopen)
    old = os.umask(0)
    try:
        assert create_protected(tmp_path / "map" / "secret", "content")
    finally:
        os.umask(old)
    assert seen == [("0o600", 0)]
    assert oct((tmp_path / "map" / "secret").stat().st_mode & 0o777) == "0o600"
    assert [p.name for p in (tmp_path / "map").iterdir()] == ["secret"]


@pytest.mark.parametrize("step", ["fsync", "link"])
def test_aborted_creation_late_no_secret_and_no_temporary_file_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    """Een fout vóór de publicatie (vol volume, I/O-error) laat de map leeg achter."""

    def fail(*_: Any) -> None:
        raise OSError(errno.EIO, f"{step} faalt")

    monkeypatch.setattr(os, step, fail)
    with pytest.raises(OSError, match=f"{step} faalt"):
        create_protected(tmp_path / "secret", "content")
    assert list(tmp_path.iterdir()) == []


def test_existing_secret_becomes_not_overwritten(tmp_path: Path) -> None:
    path = tmp_path / "secret"
    assert create_protected(path, "first")
    assert not create_protected(path, "second")
    assert read_protected(path) == "first"
    assert [p.name for p in tmp_path.iterdir()] == ["secret"]


def test_secret_with_generous_rights_becomes_not_read(tmp_path: Path) -> None:
    path = tmp_path / "issuer.jwk"
    KeyPair.new("u1").save(path)
    path.chmod(0o644)
    with pytest.raises(PermissionError, match="chmod 600"):
        KeyPair.load(path)
