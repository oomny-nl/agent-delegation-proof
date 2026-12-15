"""De portemonnee van de agent: eigen sleutelpaar, ontvangen mandaat en presentaties per aanroep.

De agent vraagt een mandaat aan bij de uitgever, haalt het na toestemming op met een bewijs van
sleutelbezit, en maakt per toolaanroep een presentatie met alleen de claims die de verifier voor
die tool nodig heeft (ONTWERP §6).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx2
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

from delegation_proof.keys import KeyPair, jose_head, public_key
from delegation_proof.sdjwt import (
    Credential,
    Disclosure,
    SdJwtError,
    metadata_url,
    present,
    verify_issuance,
)

TYP_PROOF = "delegation_proof-proof+jwt"


class WalletError(Exception):
    """De uitgever weigerde een verzoek of de portemonnee heeft geen mandaat."""


@dataclass
class Wallet:
    """Sleutel en mandaat van één agent.

    Attributes:
        sleutel: Het sleutelpaar van de agent (`cnf.jwk` in het mandaat).
        uitgever: Basis-URL van de uitgever.
        credential: Het ontvangen mandaat, of None.
    """

    key: KeyPair
    issuer: str
    credential: Credential | None = None
    http: httpx2.Client = field(default_factory=lambda: httpx2.Client(timeout=10))

    def close(self) -> None:
        """Sluit de HTTP-client naar de uitgever."""
        self.http.close()

    def __enter__(self) -> Wallet:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def jkt(self) -> str:
        """Thumbprint van de agentsleutel."""
        return self.key.jkt

    def question_delegation(
        self, caseworker: str, purpose: str, actions: list[str], cases: list[str]
    ) -> str:
        """Dien een mandaatverzoek in; geeft het verzoek-id voor het toestemmingsscherm."""
        reply = self.http.post(
            f"{self.issuer}/delegation_requests",
            json={
                "agent_jwk": self.key.public_jwk,
                "caseworker": caseworker,
                "purpose": purpose,
                "actions": actions,
                "cases": cases,
            },
        )
        if reply.status_code != 201:
            raise WalletError(f"mandaatverzoek geweigerd: {reply.status_code} {reply.text}")
        return str(reply.json()["id"])

    def _proof(self, request_id: str) -> str:
        claims = {"aud": self.issuer, "nonce": request_id, "iat": int(time.time())}
        return self.key.sign({"typ": TYP_PROOF}, claims)

    def fetch_op(self, request_id: str) -> Credential:
        """Haal het goedgekeurde mandaat op met een bewijs van sleutelbezit."""
        reply = self.http.post(
            f"{self.issuer}/delegation_requests/{request_id}/credential",
            json={"proof": self._proof(request_id)},
        )
        if reply.status_code != 200:
            raise WalletError(f"ophalen geweigerd: {reply.status_code} {reply.text}")
        self.credential = self.verify(str(reply.json()["credential"]))
        return self.credential

    def verify(self, serialization: str) -> Credential:
        """Controleer een ontvangen credential: handtekening van de uitgever (via diens
        gepubliceerde JWKS), disclosures, `iss`, tijdvenster en binding aan de eigen sleutel.

        Raises:
            PortemonneeFout: Als de credential niet klopt of de sleutel van de uitgever ontbreekt.
        """
        try:
            credential = Credential.out_serialization(serialization)
            kid = jose_head(credential.jwt).get("kid")
        except (SdJwtError, ValueError) as error:
            raise WalletError(f"credential onleesbaar: {error}") from error
        if not isinstance(kid, str):
            raise WalletError("credential zonder kid")
        try:
            verify_issuance(credential, self._issuer_key(kid), self.issuer, self.jkt)
        except SdJwtError as error:
            raise WalletError(f"credential afgewezen: {error.reason}: {error.detail}") from error
        return credential

    def _issuer_key(self, kid: str) -> ECKey:
        try:
            url = metadata_url(self.issuer)
        except ValueError as error:
            raise WalletError(f"uitgeversmetadata: {error}") from error
        meta = self._json(url)
        if meta.get("issuer") != self.issuer:
            raise WalletError("uitgeversmetadata: issuer klopt niet")
        jwks = meta.get("jwks")
        if not isinstance(jwks, dict):
            jwks = self._json(str(meta.get("jwks_uri", "")))
        for jwk in jwks.get("keys", []) if isinstance(jwks, dict) else []:
            if isinstance(jwk, dict) and jwk.get("kid") == kid:
                try:
                    return public_key(jwk)
                except (ValueError, JoseError, TypeError, KeyError) as error:
                    raise WalletError(f"uitgeverssleutel ongeldig: {error}") from error
        raise WalletError(f"uitgeverssleutel {kid!r} niet gevonden")

    def _json(self, url: str) -> dict[str, Any]:
        reply = self.http.get(url)
        if reply.status_code != 200:
            raise WalletError(f"{url}: HTTP {reply.status_code}")
        try:
            content = reply.json()
        except ValueError as error:
            raise WalletError(f"{url}: geen JSON") from error
        if not isinstance(content, dict):
            raise WalletError(f"{url}: geen object")
        return content

    def disclosures_before(self, action: str, case_id: str, with_purpose: bool) -> list[Disclosure]:
        """Alleen de disclosures die deze aanroep nodig heeft; wat ontbreekt, ontbreekt."""
        if self.credential is None:
            raise WalletError("geen mandaat in de portemonnee")
        candidates = [
            self.credential.disclosure_before("purpose") if with_purpose else None,
            self.credential.disclosure_before("actions", action),
            self.credential.disclosure_before("cases", case_id),
        ]
        return [d for d in candidates if d is not None]

    def presentation(self, aud: str, nonce: str, selected: list[Disclosure]) -> str:
        """SD-JWT+KB voor deze verifier en nonce."""
        if self.credential is None:
            raise WalletError("geen mandaat in de portemonnee")
        return present(self.credential, selected, self.key, aud, nonce)

    @property
    def delegation(self) -> dict[str, Any]:
        """Beschrijving van het mandaat voor de vertelling (jti, exp, verborgen claims)."""
        if self.credential is None:
            return {}
        p = self.credential.payload
        return {
            "jti": p.get("jti"),
            "iss": p.get("iss"),
            "exp": p.get("exp"),
            "status_idx": (p.get("status") or {}).get("status_list", {}).get("idx"),
            "hidden": sorted(self.credential.hidden_names),
        }
