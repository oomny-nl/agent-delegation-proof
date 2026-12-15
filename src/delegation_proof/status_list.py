"""Token Status List (draft-ietf-oauth-status-list-21), JWT-vorm.

De lijst is een bytearray met `bits` bits per positie, gepakt van het minst significante bit naar
het meest significante (§4.1), gecomprimeerd met zlib (DEFLATE) en base64url-gecodeerd in `lst`.
Het Status List Token is een JWT met `typ: statuslist+jwt`, `sub` gelijk aan de URI van de
lijst, `iat`, `exp` en `ttl` (§5.1).
"""

from __future__ import annotations

import json
import time
import zlib
from dataclasses import dataclass
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

from delegation_proof.keys import KeyPair, jose_head
from delegation_proof.sdjwt import ALG, b64url, b64url_decode

TYP = "statuslist+jwt"
MEDIA_TYPE = "application/statuslist+jwt"
VALID = 0x00
REVOKED = 0x01
MAX_BYTES = 1 << 20


class StatusListError(Exception):
    """Ongeldig Status List Token of ongeldige index; `reden` is een korte code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


@dataclass
class StatusList:
    """Een statuslijst met 1, 2, 4 of 8 bits per positie."""

    bits: int
    content: bytearray

    @classmethod
    def empty(cls, positions: int, bits: int = 1) -> StatusList:
        """Nieuwe lijst waarin elke positie VALID is."""
        if bits not in (1, 2, 4, 8):
            raise ValueError("bits moet 1, 2, 4 of 8 zijn")
        return cls(bits, bytearray((positions * bits + 7) // 8))

    @classmethod
    def decode(cls, lst: str, bits: int) -> StatusList:
        """Lees `lst` (base64url van zlib-gecomprimeerde bytes)."""
        if bits not in (1, 2, 4, 8):
            raise StatusListError("bits_invalid", str(bits))
        try:
            d = zlib.decompressobj()
            content = d.decompress(b64url_decode(lst), MAX_BYTES + 1)
        except (zlib.error, ValueError) as error:
            raise StatusListError("lst_invalid", str(error)) from error
        if len(content) > MAX_BYTES:
            raise StatusListError("lst_too_large", f"meer dan {MAX_BYTES} bytes")
        if not d.eof:
            raise StatusListError("lst_invalid", "zlib-stroom is afgeknot of onvolledig")
        return cls(bits, bytearray(content))

    @property
    def positions(self) -> int:
        """Aantal posities in de lijst."""
        return len(self.content) * 8 // self.bits

    def read(self, idx: int) -> int:
        """Statuswaarde op `idx`; buiten de lijst is een fout (§8.3 stap 6)."""
        if not isinstance(idx, int) or idx < 0 or idx >= self.positions:
            raise StatusListError("idx_outside_entries", str(idx))
        byte, offset = divmod(idx * self.bits, 8)
        return (self.content[byte] >> offset) & ((1 << self.bits) - 1)

    def zet(self, idx: int, value: int) -> None:
        """Zet de statuswaarde op `idx`."""
        if idx < 0 or idx >= self.positions:
            raise StatusListError("idx_outside_entries", str(idx))
        if value < 0 or value >= 1 << self.bits:
            raise ValueError(f"waarde {value} past niet in {self.bits} bit(s)")
        byte, offset = divmod(idx * self.bits, 8)
        mask = ((1 << self.bits) - 1) << offset
        self.content[byte] = (self.content[byte] & ~mask) | (value << offset)

    @property
    def lst(self) -> str:
        """Gecomprimeerde, base64url-gecodeerde inhoud."""
        return b64url(zlib.compress(bytes(self.content), 9))


@dataclass(frozen=True)
class TokenPolicy:
    """Hoe lang een Status List Token gecachet mag worden (`ttl`) en geldig is (`exp`)."""

    ttl_s: int
    valid_s: int


def create_token(
    key: KeyPair, uri: str, entries: StatusList, policy: TokenPolicy, now: int | None = None
) -> str:
    """Teken een Status List Token voor `uri`.

    Args:
        sleutel: Uitgeverssleutel.
        uri: URI waarop het token wordt gepubliceerd (`sub`).
        lijst: De lijst.
        beleid: `ttl` (aanbevolen cacheduur) en geldigheid tot `exp`; na `exp` mag een verifier
            het token niet meer gebruiken.
        nu: Huidige tijd, voor tests.
    """
    now = int(time.time()) if now is None else now
    claims = {
        "iss": uri.rsplit("/status_lists/", 1)[0],
        "sub": uri,
        "iat": now,
        "exp": now + policy.valid_s,
        "ttl": policy.ttl_s,
        "status_list": {"bits": entries.bits, "lst": entries.lst},
    }
    return key.sign({"typ": TYP}, claims)


@dataclass(frozen=True)
class StatusToken:
    """Een gelezen en geverifieerd Status List Token."""

    claims: dict[str, Any]
    entries: StatusList

    @property
    def ttl(self) -> int:
        """Cacheduur in seconden."""
        return int(self.claims["ttl"])

    @property
    def exp(self) -> int:
        """Verlooptijd."""
        return int(self.claims["exp"])

    @property
    def iat(self) -> int:
        """Uitgiftetijd, om een ouder token niet over een nieuwer heen te schrijven."""
        return int(self.claims["iat"])


def _claims_out_token(token: str, key: ECKey) -> dict[str, Any]:
    try:
        head = jose_head(token)
    except ValueError as error:
        raise StatusListError("token_invalid", str(error)) from error
    if head.get("typ") != TYP:
        raise StatusListError("typ_incorrect", str(head.get("typ")))
    if head.get("alg") != ALG:
        raise StatusListError("alg_incorrect", str(head.get("alg")))
    try:
        claims = json.loads(jws.deserialize_compact(token, key, algorithms=[ALG]).payload)
    except (JoseError, ValueError) as error:
        raise StatusListError("signature_invalid", str(error)) from error
    if not isinstance(claims, dict):
        raise StatusListError("token_invalid", "payload is geen object")
    return claims


def _is_whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _verify_times(claims: dict[str, Any], now: int) -> None:
    for name in ("iat", "exp", "ttl"):
        if not _is_whole(claims[name]):
            raise StatusListError("claim_invalid", f"{name} is geen geheel getal")
    if claims["ttl"] <= 0:
        raise StatusListError("claim_invalid", "ttl moet positief zijn")
    if claims["exp"] <= now:
        raise StatusListError("token_expired", str(claims["exp"]))


def _verify_claims(claims: dict[str, Any], uri: str, now: int) -> None:
    missing = [n for n in ("sub", "iat", "exp", "ttl", "status_list") if n not in claims]
    if missing:
        raise StatusListError("claim_missing", ", ".join(missing))
    if claims["sub"] != uri:
        raise StatusListError("sub_incorrect", f"{claims['sub']!r} is niet {uri!r}")
    _verify_times(claims, now)
    sl = claims["status_list"]
    correct = isinstance(sl, dict) and _is_whole(sl.get("bits")) and isinstance(sl.get("lst"), str)
    if not correct:
        raise StatusListError("status_list_invalid", "bits of lst ontbreekt of heeft verkeerd type")


def read_token(token: str, key: ECKey, uri: str, now: int | None = None) -> StatusToken:
    """Verifieer een Status List Token (§8.3 stap 3 en 4) en decodeer de lijst.

    Raises:
        StatuslijstFout: Bij een verkeerde typ, handtekening, `sub`, verlopen `exp`, ontbrekende
            of verkeerd getypte claims.
    """
    now = int(time.time()) if now is None else now
    claims = _claims_out_token(token, key)
    _verify_claims(claims, uri, now)
    sl = claims["status_list"]
    return StatusToken(claims, StatusList.decode(sl["lst"], sl["bits"]))
