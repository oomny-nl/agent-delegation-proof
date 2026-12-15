"""SD-JWT (RFC 9901) en het SD-JWT VC-profiel (draft-ietf-oauth-sd-jwt-vc-19).

Drie rollen, drie functies:

- uitgever: `give_out` maakt een SD-JWT met `_sd`-digests voor objectclaims, `...`-digests voor
  array-elementen en decoy-digests;
- houder: `presenteer` kiest disclosures en tekent een key binding JWT (`kb+jwt`) met `aud`,
  `nonce` en `sd_hash`;
- verifier: `ontleed` en `verifieer` volgen RFC 9901 §7.1 en §7.3: elke disclosure hoort bij
  precies één digest, geen claimnaam die al op hetzelfde niveau staat, geen `_sd`, `...` of
  `_sd_alg` als claimnaam, `_sd_alg` alleen op het hoogste niveau, `...` alleen als enige sleutel
  van een array-element, strikte base64url, en verlopen, nog niet geldige of voor een andere
  ontvanger bestemde credentials worden geweigerd.

De digest is SHA-256 over de US-ASCII-bytes van de base64url-gecodeerde disclosure (§4.2.3).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

from delegation_proof.keys import ALG, KeyPair, jose_head, public_key

TYP_VC = "dc+sd-jwt"
TYP_KB = "kb+jwt"
SD_ALG = "sha-256"
CLOCK_SKEW_S = 30
KB_VALIDITY_S = 60
MAX_PRESENTATION = 16 * 1024
METADATA_PATH = "/.well-known/jwt-vc-issuer"
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


class SdJwtError(Exception):
    """Ongeldige SD-JWT of presentatie; `reden` is een korte code voor audit en challenge."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def b64url(data: bytes) -> str:
    """Base64url zonder padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    """Strikte base64url-decodering zonder padding (RFC 9901 §4 via RFC 7515 §2).

    Weigert padding, witruimte en andere tekens (die `urlsafe_b64decode` stil overslaat), een
    onmogelijke lengte en een niet-canonieke vorm met opvulbits die niet nul zijn.

    Raises:
        ValueError: Als de tekst geen canonieke base64url zonder padding is.
    """
    if not _BASE64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("geen base64url zonder padding")
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64url(data) != text:
        raise ValueError("niet-canonieke base64url: opvulbits zijn niet nul")
    return data


def digest(disclosure: str) -> str:
    """Digest van een gecodeerde disclosure (§4.2.3)."""
    return b64url(hashlib.sha256(disclosure.encode("ascii")).digest())


# SD-JWT VC §2.2.2.3 (iss, nbf, exp, cnf, vct, vct#integrity, status) plus dit mandaatprofiel
# (iat, jti, en aud: een verborgen aud zou de houder laten kiezen of de verifier haar ziet) en het
# niet-ondersteunde aka_vcts; ook hun subclaims mogen niet selectief zijn.
NOT_DISCLOSABLE = frozenset(
    {"iss", "vct", "vct#integrity", "aka_vcts", "jti", "iat", "nbf", "exp", "cnf", "status", "aud"}
)


def metadata_url(iss: str) -> str:
    """URL van de uitgeversmetadata: het well-known-pad vóór het pad van `iss` (SD-JWT VC §4).

    `https://example.com/tenant/1234` wordt `https://example.com/.well-known/jwt-vc-issuer/tenant/1234`;
    een afsluitende `/` valt weg (§4.1).

    Raises:
        ValueError: Als `iss` een query of fragment heeft, wat §4 uitsluit.
    """
    parts = urlsplit(iss)
    if parts.query or parts.fragment or "?" in iss or "#" in iss:
        raise ValueError(f"iss {iss!r} mag geen query of fragment hebben")
    path = METADATA_PATH + parts.path.rstrip("/")
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


@dataclass(frozen=True)
class Disclosure:
    """Eén disclosure: zout, claimnaam (None voor een array-element) en waarde.

    `ruw` is de ontvangen base64url-tekst; die bepaalt digest en `sd_hash`, nooit een
    her-serialisatie (RFC 9901 §4.3.1).
    """

    salt: str
    name: str | None
    value: Any
    raw: str | None = None

    @classmethod
    def new(cls, name: str | None, value: Any) -> Disclosure:
        """Nieuwe disclosure met 128 bits zout (§9.3)."""
        return cls(b64url(secrets.token_bytes(16)), name, value)

    @classmethod
    def decode(cls, encoded: str) -> Disclosure:
        """Lees een gecodeerde disclosure; weigert alles wat geen lijst van 2 of 3 is."""
        try:
            content = json.loads(b64url_decode(encoded))
        except (ValueError, UnicodeDecodeError) as error:
            raise SdJwtError("disclosure_invalid", "geen JSON") from error
        if not isinstance(content, list) or len(content) not in (2, 3):
            raise SdJwtError("disclosure_invalid", "geen lijst van 2 of 3 elementen")
        if not isinstance(content[0], str):
            raise SdJwtError("disclosure_invalid", "zout is geen string")
        if len(content) == 3:
            if not isinstance(content[1], str):
                raise SdJwtError("disclosure_invalid", "claimnaam is geen string")
            return cls(content[0], content[1], content[2], encoded)
        return cls(content[0], None, content[1], encoded)

    @property
    def encoded(self) -> str:
        """De ontvangen tekst, of anders base64url van de JSON-lijst."""
        if self.raw is not None:
            return self.raw
        if self.name is None:
            entries = [self.salt, self.value]
        else:
            entries = [self.salt, self.name, self.value]
        return b64url(json.dumps(entries, separators=(",", ":"), ensure_ascii=False).encode())

    @property
    def digest(self) -> str:
        """Digest van deze disclosure."""
        return digest(self.encoded)


# Uitgever ---------------------------------------------------------------------------------------


def give_out(
    key: KeyPair,
    claims: dict[str, Any],
    hidden: set[str],
    per_element: set[str],
    decoys: int = 2,
) -> tuple[str, list[Disclosure]]:
    """Maak een SD-JWT.

    Args:
        sleutel: Uitgeverssleutel (met kid).
        claims: Alle claims, inclusief de altijd zichtbare.
        verborgen: Claimnamen die als geheel selectief bekend te maken zijn (`_sd`).
        per_element: Claimnamen van lijsten waarvan elk element apart bekend te maken is (`...`).
        decoys: Aantal decoy-digests in `_sd`.

    Returns:
        De uitgiftevorm `<jwt>~<d1>~…~<dn>~` en de disclosures.
    """
    payload: dict[str, Any] = {}
    disclosures: list[Disclosure] = []
    sd_digests: list[str] = []
    for name, value in claims.items():
        if name in hidden:
            d = Disclosure.new(name, value)
            disclosures.append(d)
            sd_digests.append(d.digest)
        elif name in per_element:
            elements = []
            for element in value:
                d = Disclosure.new(None, element)
                disclosures.append(d)
                elements.append({"...": d.digest})
            payload[name] = elements
        else:
            payload[name] = value
    sd_digests.extend(digest(b64url(secrets.token_bytes(16))) for _ in range(decoys))
    if sd_digests:
        payload["_sd"] = sorted(sd_digests)
    payload["_sd_alg"] = SD_ALG
    jwt = key.sign({"typ": TYP_VC}, payload)
    return serialize(jwt, disclosures, None), disclosures


def serialize(jwt: str, disclosures: list[Disclosure], kb: str | None) -> str:
    """Compacte serialisatie: `<jwt>~<d1>~…~<dn>~[<kb-jwt>]`."""
    return "~".join([jwt, *[d.encoded for d in disclosures], kb or ""])


# Houder -----------------------------------------------------------------------------------------


@dataclass
class Credential:
    """Een ontvangen SD-JWT aan houderskant: de issuer-signed JWT met alle disclosures."""

    jwt: str
    disclosures: list[Disclosure]
    payload: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def out_serialization(cls, serialization: str) -> Credential:
        """Lees de uitgiftevorm; een SD-JWT+KB wordt geweigerd (§7.2)."""
        jwt, disclosures, kb = _split(serialization)
        if kb:
            raise SdJwtError("credential_invalid", "uitgiftevorm bevat een key binding JWT")
        payload = _payload_without_check(jwt)
        return cls(jwt, disclosures, payload)

    def disclosure_before(self, name: str, element: Any = None) -> Disclosure | None:
        """De disclosure van een objectclaim, of van één element van een lijstclaim."""
        if element is None:
            return next((d for d in self.disclosures if d.name == name), None)
        entries = self.payload.get(name)
        if not isinstance(entries, list):
            return None
        digests = {e["..."] for e in entries if isinstance(e, dict) and "..." in e}
        for d in self.disclosures:
            if d.name is None and d.value == element and d.digest in digests:
                return d
        return None

    @property
    def hidden_names(self) -> list[str]:
        """Namen van objectclaims die alleen via een disclosure bekend worden."""
        return sorted(d.name for d in self.disclosures if d.name is not None)


def sd_hash(jwt: str, disclosures: list[Disclosure]) -> str:
    """`sd_hash` over `<jwt>~<d1>~…~<dn>~` (§4.3.1)."""
    text = serialize(jwt, disclosures, None)
    return b64url(hashlib.sha256(text.encode("ascii")).digest())


def present(
    credential: Credential,
    selected: list[Disclosure],
    key: KeyPair,
    aud: str,
    nonce: str,
) -> str:
    """Maak een SD-JWT+KB met alleen de gekozen disclosures, getekend door de houder.

    Args:
        credential: De ontvangen credential.
        gekozen: Disclosures die bekend worden gemaakt.
        sleutel: Sleutel van de houder (hoort bij `cnf.jwk`).
        aud: Identifier van de verifier.
        nonce: Nonce van de verifier.

    Returns:
        De presentatie `<jwt>~<d1>~…~<dn>~<kb-jwt>`.
    """
    kb_claims = {
        "iat": int(time.time()),
        "aud": aud,
        "nonce": nonce,
        "sd_hash": sd_hash(credential.jwt, selected),
    }
    kb = key.sign({"typ": TYP_KB}, kb_claims)
    return serialize(credential.jwt, selected, kb)


# Verifier ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Parse:
    """Een presentatie, opgesplitst maar nog niet geverifieerd."""

    jwt: str
    disclosures: list[Disclosure]
    kb: str
    head: dict[str, Any]
    claims_without_check: dict[str, Any]

    @property
    def iss(self) -> str:
        """Uitgever volgens de (nog ongecontroleerde) payload."""
        return str(self.claims_without_check.get("iss", ""))

    @property
    def vct(self) -> str:
        """Credentialtype volgens de (nog ongecontroleerde) payload."""
        return str(self.claims_without_check.get("vct", ""))


@dataclass(frozen=True)
class Verified:
    """Uitkomst van een geslaagde verificatie."""

    claims: dict[str, Any]
    disclosed: list[str]
    nonce: str
    jkt: str


def _split(serialization: str) -> tuple[str, list[Disclosure], str]:
    if len(serialization) > MAX_PRESENTATION:
        raise SdJwtError("presentation_too_large", f"meer dan {MAX_PRESENTATION} tekens")
    if not serialization.isascii():
        raise SdJwtError("presentation_invalid", "bevat tekens buiten US-ASCII")
    parts = serialization.split("~")
    if len(parts) < 2:
        raise SdJwtError("presentation_invalid", "geen ~ gevonden")
    return parts[0], [Disclosure.decode(d) for d in parts[1:-1]], parts[-1]


def _payload_without_check(jwt: str) -> dict[str, Any]:
    try:
        obj = jws.extract_compact(jwt.encode())
    except (JoseError, ValueError) as error:
        raise SdJwtError("jwt_invalid", str(error)) from error
    try:
        payload = json.loads(obj.payload)
    except ValueError as error:
        raise SdJwtError("jwt_invalid", "payload is geen JSON") from error
    if not isinstance(payload, dict):
        raise SdJwtError("jwt_invalid", "payload is geen object")
    return payload


def parse(presentation: str) -> Parse:
    """Splits een presentatie en lees kop en payload zonder handtekeningcontrole.

    Daarmee kan de verifier eerst `iss` tegen de vertrouwenslijst toetsen voordat hij sleutels
    ophaalt. Niets uit `claims_without_check` mag worden vertrouwd vóór `verifieer`.
    """
    jwt, disclosures, kb = _split(presentation)
    if not kb:
        raise SdJwtError("kb_missing", "presentatie zonder key binding JWT")
    try:
        head = jose_head(jwt)
    except ValueError as error:
        raise SdJwtError("jwt_invalid", str(error)) from error
    return Parse(jwt, disclosures, kb, head, _payload_without_check(jwt))


def _verify_head(head: dict[str, Any], typ: str) -> None:
    if head.get("typ") != typ:
        raise SdJwtError("typ_incorrect", f"verwacht typ {typ}, kreeg {head.get('typ')!r}")
    if head.get("alg") != ALG:
        raise SdJwtError("alg_incorrect", f"alleen {ALG} is toegestaan, kreeg {head.get('alg')!r}")


def _verify_jws(jwt: str, key: ECKey, typ: str) -> dict[str, Any]:
    try:
        head = jose_head(jwt)
    except ValueError as error:
        raise SdJwtError("jwt_invalid", f"{typ}: {error}") from error
    _verify_head(head, typ)
    try:
        obj = jws.deserialize_compact(jwt, key, algorithms=[ALG])
    except (JoseError, ValueError) as error:
        raise SdJwtError("signature_invalid", f"{typ}: {error}") from error
    try:
        payload = json.loads(obj.payload)
    except ValueError as error:
        raise SdJwtError("jwt_invalid", f"{typ}: payload is geen JSON") from error
    if not isinstance(payload, dict):
        raise SdJwtError("jwt_invalid", "payload is geen object")
    return payload


def _time_window(claims: dict[str, Any], now: int) -> None:
    for name in ("nbf", "exp"):
        if name in claims and (not isinstance(claims[name], int) or isinstance(claims[name], bool)):
            raise SdJwtError("timestamp_invalid", f"{name} is geen geheel getal")
    if "exp" not in claims:
        raise SdJwtError("exp_missing", "credential zonder exp")
    if claims["exp"] + CLOCK_SKEW_S < now:
        raise SdJwtError("credential_expired", f"exp {claims['exp']} < nu {now}")
    if claims.get("nbf", 0) - CLOCK_SKEW_S > now:
        raise SdJwtError("credential_still_not_valid", f"nbf {claims['nbf']} > nu {now}")


class _Processor:
    """Vervangt digests door disclosures volgens §7.1 stap 3 en 4, en telt het gebruik."""

    def __init__(self, disclosures: list[Disclosure]) -> None:
        self.per_digest = {d.digest: d for d in disclosures}
        if len(self.per_digest) != len(disclosures):
            raise SdJwtError("disclosure_duplicate", "twee gelijke disclosures")
        self.seen: set[str] = set()
        self.used: set[str] = set()
        self.disclosed: list[str] = []

    def _take(self, dig: str) -> Disclosure | None:
        if dig in self.seen:
            raise SdJwtError("digest_duplicate", "digest komt meer dan eens voor")
        self.seen.add(dig)
        d = self.per_digest.get(dig)
        if d is not None:
            self.used.add(dig)
        return d

    def process(self, value: Any, name: str | None = None) -> Any:
        """Verwerk een JSON-waarde recursief; `naam` is de claim waar de waarde onder hangt."""
        if isinstance(value, dict):
            return self.object(value)
        if isinstance(value, list):
            return self._entries(value, name)
        return value

    def object(self, obj: dict[str, Any], top: bool = False) -> dict[str, Any]:
        """Verwerk een object; alleen het `bovenste` (de payload zelf) mag `_sd_alg` hebben."""
        if "_sd_alg" in obj and not top:
            raise SdJwtError("sd_alg_invalid", "_sd_alg mag alleen op het hoogste niveau staan")
        if "..." in obj:
            raise SdJwtError("sd_invalid", "... hoort alleen als enige sleutel in array-element")
        out: dict[str, Any] = {}
        for name, value in obj.items():
            if name not in ("_sd", "_sd_alg"):
                out[name] = self.process(value, name)
        sd = obj.get("_sd", [])
        if not isinstance(sd, list) or not all(isinstance(x, str) for x in sd):
            raise SdJwtError("sd_invalid", "_sd is geen lijst van strings")
        for dig in sd:
            d = self._take(dig)
            if d is not None:
                name = self._claim_name(d, obj, out)
                out[name] = self.process(d.value, name)
                self._record(name)
        return out

    @staticmethod
    def _claim_name(d: Disclosure, obj: dict[str, Any], out: dict[str, Any]) -> str:
        """Claimnaam van een objectdisclosure; botsingen gelden met de ontvangen sleutels (§7.1)."""
        if d.name is None:
            raise SdJwtError("disclosure_invalid", "objectdisclosure zonder claimnaam")
        if d.name in ("_sd", "...", "_sd_alg") or d.name in obj or d.name in out:
            raise SdJwtError("claim_name_invalid", f"claimnaam {d.name!r} is niet toegestaan")
        if d.name in NOT_DISCLOSABLE:
            raise SdJwtError("claim_name_invalid", f"{d.name!r} mag niet selectief zijn")
        return d.name

    def _record(self, name: str | None) -> None:
        if name is not None and name not in self.disclosed:
            self.disclosed.append(name)

    def _entries(self, entries: list[Any], name: str | None) -> list[Any]:
        out = []
        for element in entries:
            if _is_array_digest(element):
                d = self._take(element["..."])
                if d is None:
                    continue
                if d.name is not None:
                    raise SdJwtError("disclosure_invalid", "array-disclosure met claimnaam")
                out.append(self.process(d.value))
                self._record(name)
            else:
                out.append(self.process(element))
        return out


def _is_array_digest(element: Any) -> bool:
    return isinstance(element, dict) and set(element) == {"..."} and isinstance(element["..."], str)


def _contains_sd(value: Any) -> bool:
    """Of een subtree ergens een `_sd`-lid of een `...`-element heeft."""
    if isinstance(value, dict):
        return "_sd" in value or "..." in value or any(_contains_sd(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_sd(v) for v in value)
    return False


def process_payload(
    payload: dict[str, Any], disclosures: list[Disclosure]
) -> tuple[dict[str, Any], list[str]]:
    """Pas disclosures toe op een geverifieerde payload (§7.1 stap 3 tot en met 5).

    Geeft ook de namen van de bekendgemaakte claims terug; een bekendgemaakt lijstelement telt
    als de naam van zijn lijstclaim (`acties`, `dossiers`).
    """
    if payload.get("_sd_alg", SD_ALG) != SD_ALG:
        raise SdJwtError("sd_alg_incorrect", f"alleen {SD_ALG} wordt ondersteund")
    protected = [n for n in NOT_DISCLOSABLE if _contains_sd(payload.get(n))]
    if protected:
        raise SdJwtError("claim_name_invalid", f"selectieve subclaims in {', '.join(protected)}")
    processor = _Processor(disclosures)
    claims = processor.object(payload, top=True)
    unused = set(processor.per_digest) - processor.used
    if unused:
        raise SdJwtError("disclosure_unknown", f"{len(unused)} disclosure(s) horen nergens bij")
    return claims, sorted(processor.disclosed)


def _verify_kb(parse_: Parse, cnf_jwk: dict[str, Any], aud: str, now: int) -> dict[str, Any]:
    try:
        holder = public_key(cnf_jwk)
    except (ValueError, JoseError, TypeError) as error:
        raise SdJwtError("cnf_invalid", str(error)) from error
    try:
        kb = _verify_jws(parse_.kb, holder, TYP_KB)
    except SdJwtError as error:
        raise SdJwtError(f"kb_{error.reason}", error.detail) from error
    if kb.get("aud") != aud:
        raise SdJwtError("aud_incorrect", f"kb aud {kb.get('aud')!r} is niet {aud!r}")
    iat = kb.get("iat")
    if type(iat) is not int or abs(now - iat) > KB_VALIDITY_S:
        raise SdJwtError("kb_expired", f"iat {iat!r} buiten {KB_VALIDITY_S} s")
    if kb.get("sd_hash") != sd_hash(parse_.jwt, parse_.disclosures):
        raise SdJwtError("sd_hash_incorrect", "kb hoort niet bij deze set disclosures")
    if not isinstance(kb.get("nonce"), str) or not kb["nonce"]:
        raise SdJwtError("nonce_missing", "kb zonder nonce")
    return kb


def verify_issuance(credential: Credential, key: ECKey, iss: str, jkt: str) -> dict[str, Any]:
    """Controleer een ontvangen credential aan houderskant vóór die in de portemonnee komt.

    Args:
        credential: De uitgiftevorm (issuer-signed JWT met alle disclosures).
        sleutel: Publieke sleutel van de uitgever die bij `kid` in de kop hoort.
        iss: Verwachte uitgever.
        jkt: Thumbprint van de eigen sleutel; `cnf.jwk` moet daarmee overeenkomen.

    Returns:
        De volledige claims na toepassing van alle disclosures.

    Raises:
        SdJwtFout: Bij een ongeldige handtekening, disclosure, `iss`, tijdvenster of key binding.
    """
    payload = _verify_jws(credential.jwt, key, TYP_VC)
    claims, _ = process_payload(payload, credential.disclosures)
    if claims.get("iss") != iss:
        raise SdJwtError("iss_incorrect", f"{claims.get('iss')!r} is niet {iss!r}")
    _time_window(claims, int(time.time()))
    cnf = claims.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
        raise SdJwtError("cnf_missing", "credential zonder cnf.jwk")
    try:
        bound = public_key(cnf["jwk"]).thumbprint()
    except (ValueError, JoseError, TypeError, KeyError) as error:
        raise SdJwtError("cnf_invalid", str(error)) from error
    if bound != jkt:
        raise SdJwtError("cnf_incorrect", "credential is aan een andere sleutel gebonden")
    _verify_status_claim(claims)
    return claims


def _verify_status_claim(claims: dict[str, Any]) -> None:
    status = claims.get("status")
    if status is None:
        return
    sl = status.get("status_list") if isinstance(status, dict) else None
    if not isinstance(sl, dict):
        raise SdJwtError("status_invalid", "status zonder status_list")
    idx, uri = sl.get("idx"), sl.get("uri")
    if not isinstance(idx, int) or isinstance(idx, bool) or idx < 0:
        raise SdJwtError("status_invalid", "idx is geen niet-negatief geheel getal")
    if not isinstance(uri, str) or not uri:
        raise SdJwtError("status_invalid", "uri is geen string")


def _verify_aud(claims: dict[str, Any], aud: str) -> None:
    """Een aanwezige `aud` in de credential moet de verifier noemen (RFC 7519 §4.1.3)."""
    if "aud" not in claims:
        return
    value = claims["aud"]
    recipients = [value] if isinstance(value, str) else value
    if not isinstance(recipients, list) or not all(isinstance(o, str) for o in recipients):
        raise SdJwtError("aud_incorrect", "credential-aud is geen tekst of lijst van teksten")
    if aud not in recipients:
        raise SdJwtError(
            "aud_incorrect", f"credential is bestemd voor {value!r}, niet voor {aud!r}"
        )


def verify(parse_: Parse, key: ECKey, aud: str, now: int | None = None) -> Verified:
    """Verifieer een SD-JWT+KB (§7.3): uitgever, disclosures, tijdvenster, ontvanger en key binding.

    De aanroeper heeft `iss` al tegen zijn vertrouwenslijst getoetst en de sleutel bij `kid`
    opgehaald. De nonce wordt teruggegeven en moet door de aanroeper eenmalig worden verbruikt.

    Args:
        parse_: Uitkomst van `ontleed`.
        sleutel: Publieke sleutel van de uitgever die bij `kid` hoort.
        aud: Eigen identifier van de verifier.
        nu: Huidige tijd (seconden), voor tests.

    Returns:
        De verwerkte claims, de bekendgemaakte claimnamen, de nonce en de thumbprint van de houder.

    Raises:
        SdJwtFout: Bij elke afwijking; de eerste afwijking telt.
    """
    now = int(time.time()) if now is None else now
    payload = _verify_jws(parse_.jwt, key, TYP_VC)
    claims, disclosed = process_payload(payload, parse_.disclosures)
    _time_window(claims, now)
    _verify_aud(claims, aud)
    cnf = claims.get("cnf")
    if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), dict):
        raise SdJwtError("cnf_missing", "credential zonder cnf.jwk")
    _verify_status_claim(claims)
    kb = _verify_kb(parse_, cnf["jwk"], aud, now)
    jkt = public_key(cnf["jwk"]).thumbprint()
    return Verified(claims, disclosed, kb["nonce"], jkt)
