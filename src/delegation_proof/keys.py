"""P-256-sleutelparen voor uitgever en agent: JWK, thumbprint (RFC 7638), tekenen en bewaren.

Alle sleutels worden lokaal gegenereerd en staan nergens in git. In productie horen ze in een HSM,
TPM of key vault.
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, KeyParameters

ALG = "ES256"


@dataclass(frozen=True)
class KeyPair:
    """Een P-256-sleutelpaar.

    Attributes:
        sleutel: De joserfc-sleutel (privé).
    """

    key: ECKey

    @classmethod
    def new(cls, kid: str | None = None) -> KeyPair:
        """Genereer een nieuw sleutelpaar; `kid` is het sleutel-id voor een JWKS."""
        parameters: KeyParameters = {"use": "sig", "alg": ALG}
        if kid is not None:
            parameters["kid"] = kid
        return cls(ECKey.generate_key("P-256", parameters))

    @classmethod
    def load(cls, path: Path) -> KeyPair:
        """Lees een sleutelpaar uit een JWK-bestand (privé) dat alleen de eigenaar kan lezen."""
        return cls(ECKey.import_key(json.loads(read_protected(path))))

    def save(self, path: Path) -> bool:
        """Schrijf het sleutelpaar als privé-JWK, alleen leesbaar voor de eigenaar.

        Returns:
            False als er al een bestand stond; dat blijft dan ongewijzigd.
        """
        return create_protected(path, json.dumps(self.key.as_dict(private=True)))

    @property
    def kid(self) -> str | None:
        """Sleutel-id."""
        return self.key.kid

    @property
    def public_jwk(self) -> dict[str, Any]:
        """Publieke sleutel als JWK, alleen de leden die een `cnf.jwk` nodig heeft."""
        jwk = self.key.as_dict(private=False)
        return {k: jwk[k] for k in ("kty", "crv", "x", "y")}

    @property
    def jwks_member(self) -> dict[str, Any]:
        """Publieke sleutel als lid van een JWKS (met kid, use en alg)."""
        return self.key.as_dict(private=False)

    @property
    def jkt(self) -> str:
        """JWK-thumbprint (RFC 7638, SHA-256)."""
        return self.key.thumbprint()

    def sign(self, head: dict[str, Any], claims: dict[str, Any]) -> str:
        """Teken claims als compacte JWS (ES256) met de gegeven kopvelden (bijvoorbeeld `typ`)."""
        protected = {"alg": ALG, **head}
        if self.kid and "kid" not in protected:
            protected["kid"] = self.kid
        payload = json.dumps(claims, separators=(",", ":"), ensure_ascii=False).encode()
        return jws.serialize_compact(protected, payload, self.key)


def thumbprint(jwk: dict[str, Any]) -> str:
    """Thumbprint van een publieke EC-JWK."""
    return ECKey.import_key(jwk).thumbprint()


def public_key(jwk: dict[str, Any]) -> ECKey:
    """Maak een publieke ES256-verificatiesleutel uit een JWK.

    Weigert privé-leden en andere sleuteltypen, en een sleutel waarvan een aanwezige
    gebruiksbeperking ES256-verificatie uitsluit (RFC 7517 §4.2-4.4, RFC 8725 §3.1): `use`
    moet `sig` zijn, `alg` moet ES256 zijn en `key_ops` moet `verify` bevatten.

    Raises:
        ValueError: Als de JWK geen bruikbare publieke P-256-verificatiesleutel is.
    """
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("verwacht een publieke P-256 EC-sleutel")
    if "d" in jwk:
        raise ValueError("verwacht een publieke P-256 EC-sleutel, kreeg een privésleutel")
    if jwk.get("use", "sig") != "sig":
        raise ValueError(f"sleutel is bestemd voor use={jwk['use']!r}, niet voor handtekeningen")
    if jwk.get("alg", ALG) != ALG:
        raise ValueError(f"sleutel is bestemd voor alg={jwk['alg']!r}, niet voor {ALG}")
    operations = jwk.get("key_ops", ["verify"])
    if not isinstance(operations, list) or "verify" not in operations:
        raise ValueError(f"key_ops {operations!r} staat verificatie niet toe")
    return ECKey.import_key({k: jwk[k] for k in ("kty", "crv", "x", "y")})


def jose_head(compact: str) -> dict[str, Any]:
    """De beschermde kop van een compacte JWS, zonder handtekeningcontrole.

    joserfc geeft de kop terug zoals die in de JSON staat. Een lijst of tekst zou anders pas
    bij `.get` misgaan, of via `dict(["ab"])` stil een ander object worden; RFC 7515 §4 eist
    een JSON-object.

    Raises:
        ValueError: Als de tekst geen compacte JWS is of de kop geen JSON-object.
    """
    try:
        head = jws.extract_compact(compact.encode()).protected
    except (JoseError, ValueError) as error:
        raise ValueError(f"geen geldige compacte JWS: {error}") from error
    if not isinstance(head, dict):
        raise ValueError(f"JOSE-kop is geen JSON-object maar {type(head).__name__}")
    return head


def create_protected(path: Path, content: str) -> bool:
    """Maak een geheim bestand atomair aan, vanaf de eerste byte alleen leesbaar voor de eigenaar.

    Een tijdelijk bestand naast het doel wordt exclusief met rechten 0600 gemaakt, gevuld en
    gesynchroniseerd, en daarna met een harde link op zijn plaats gezet. Die link mislukt als het
    doel al bestaat, dus twee gelijktijdige starts overschrijven elkaars geheim niet.

    Returns:
        True als het bestand is aangemaakt, False als het al bestond (dan blijft het staan).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.link(temporary, path)
    except FileExistsError:
        return False
    finally:
        temporary.unlink(missing_ok=True)
    return True


def read_protected(path: Path) -> str:
    """Lees een geheim bestand; weigert als groep of anderen het kunnen lezen of schrijven.

    Raises:
        PermissionError: Als de rechten ruimer zijn dan 0600, met de herstelopdracht.
    """
    rights = path.stat().st_mode & 0o777
    if rights & 0o077:
        raise PermissionError(
            f"{path} heeft rechten {rights:o}; alleen de eigenaar mag een geheim lezen. "
            f"Herstel met: chmod 600 {path}"
        )
    return path.read_text(encoding="utf-8")
