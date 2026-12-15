"""De acht verificatiestappen van ONTWERP §7, in volgorde; de eerste weigering telt.

Na de cryptografische controle toetst de verifier het mandaatprofiel: `jti` is een niet-lege
string, `iat` en `nbf` zijn gehele getallen, `acties` en `dossiers` zijn lijsten van strings en
`doel` is, als het bekend is gemaakt, een string. Een credential die daar niet aan voldoet, wordt
geweigerd, ook als de handtekening klopt.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from delegation_proof.sdjwt import Parse, SdJwtError, Verified, parse, verify
from delegation_proof.status_list import VALID
from delegation_proof.verifier.case_data import TOOL_POLICY, ToolPolicy
from delegation_proof.verifier.nonces import Nonces
from delegation_proof.verifier.sources import KeySource, SourceError, StatusSource
from delegation_proof.verifier.trust_list import Issuer, TrustList


class Denial(Exception):
    """Een presentatie is geweigerd.

    Attributes:
        reden: Korte code voor audit en `WWW-Authenticate`.
        status: HTTP-status (401 voor de presentatie zelf, 403 voor het bereik).
        bevestigd: Gegevens die de verifier heeft vastgesteld (uit de geverifieerde credential
            en het eigen toolbeleid), voor het auditrecord; bij een weigering ná stap 5 minstens
            `iss`, `jti`, `jkt` en de bekendgemaakte claimnamen, na stap 6 ook de statusbron.
        onbevestigd: Gegevens uit nog niet gevalideerde delen, voor het auditrecord.
    """

    def __init__(
        self,
        reason: str,
        status: int = 401,
        detail: str = "",
        confirmed: dict[str, Any] | None = None,
        **unconfirmed: Any,
    ) -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.status = status
        self.detail = detail
        self.confirmed = confirmed or {}
        self.unconfirmed = unconfirmed


@dataclass(frozen=True)
class Admission:
    """Uitkomst van een geslaagde verificatie, voor het auditrecord en de tool."""

    iss: str
    issuer: str
    jti: str
    jkt: str
    purpose: str
    action: str
    case_id: str
    disclosed: list[str]
    status_source: str
    nonce: str


@dataclass
class Verification:
    """Verifieert presentaties voor één verifier-identifier (`aud`)."""

    aud: str
    trust_list: TrustList
    key_source: KeySource
    status_source: StatusSource
    nonces: Nonces
    tool_policy: dict[str, ToolPolicy] = field(default_factory=lambda: dict(TOOL_POLICY))

    async def verify(self, presentation: str, tool: str, case_id: str | None) -> Admission:
        """Doorloop stap 1 tot en met 7; stap 8 (audit) doet de aanroeper.

        Raises:
            Weigering: Bij de eerste afwijking.
        """
        policy = self.tool_policy.get(tool)
        if policy is None:
            raise Denial("tool_unknown", 403, tool)
        if not case_id:
            raise Denial("case_id_missing", 403, "tools/call zonder dossier")
        # Stap 1 en 2: syntax, uitgever op de vertrouwenslijst, vct toegestaan.
        o, issuer = self._parse(presentation)
        # Stap 3, 4 en 5: handtekening, disclosures, tijdvenster, key binding, nonce.
        g = await self._verify_signatures(o, issuer)
        # Stap 6: statuslijst.
        status_source = await self._status(g, issuer)
        # Stap 7: bereik.
        return _admission(g, issuer.name, policy, case_id, status_source)

    def _parse(self, presentation: str) -> tuple[Parse, Issuer]:
        try:
            o = parse(presentation)
        except SdJwtError as error:
            raise Denial(error.reason, 401, error.detail) from error
        issuer = self.trust_list.issuer(o.iss)
        if issuer is None:
            raise Denial("untrusted_issuer", 401, o.iss, iss=o.iss)
        if o.vct not in issuer.vct:
            raise Denial("vct_not_allowed", 401, o.vct, iss=o.iss)
        return o, issuer

    async def _verify_signatures(self, o: Parse, issuer: Issuer) -> Verified:
        kid = o.head.get("kid")
        if not isinstance(kid, str):
            raise Denial("kid_missing", 401, iss=o.iss)
        try:
            key = await self.key_source.key(issuer, kid)
        except SourceError as error:
            raise Denial(error.reason, 401, str(error), iss=o.iss) from error
        try:
            g = verify(o, key, self.aud)
        except SdJwtError as error:
            raise Denial(error.reason, 401, error.detail, iss=o.iss) from error
        _verify_profile(g)
        if not self.nonces.consumption(g.nonce):
            raise Denial("unknown_or_used_nonce", 401, confirmed=_confirmed(g))
        return g

    async def _status(self, g: Verified, issuer: Issuer) -> str:
        confirmed = _confirmed(g)
        status = g.claims.get("status")
        if status is None:
            raise Denial("status_missing", 401, confirmed=confirmed)
        sl = status["status_list"]
        try:
            outcome = await self.status_source.status(str(sl["uri"]), int(sl["idx"]), issuer)
        except SourceError as error:
            raise Denial(error.reason, 401, str(error), confirmed=confirmed) from error
        if outcome.value != VALID:
            raise Denial(
                "delegation_revoked",
                403,
                f"status {outcome.value}",
                confirmed={**confirmed, "status_source": outcome.source},
            )
        return outcome.source


def _confirmed(g: Verified) -> dict[str, Any]:
    """`iss`, `jti`, thumbprint en bekendgemaakte claimnamen uit een geverifieerde credential."""
    return {
        "iss": g.claims.get("iss"),
        "jti": g.claims.get("jti"),
        "jkt": g.jkt,
        "disclosed": g.disclosed,
    }


def _is_whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_text_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _verify_profile(g: Verified) -> None:
    """Het mandaatprofiel (zie de moduledocstring); `jti` is de sleutel van het auditbewijs."""
    c = g.claims
    errors = [
        name
        for name, correct in (
            ("jti", isinstance(c.get("jti"), str) and bool(c["jti"])),
            ("iat", _is_whole(c.get("iat"))),
            ("nbf", _is_whole(c.get("nbf"))),
            ("actions", _is_text_list(c.get("actions"))),
            ("cases", _is_text_list(c.get("cases"))),
            ("purpose", "purpose" not in c or isinstance(c["purpose"], str)),
        )
        if not correct
    ]
    if errors:
        confirmed = {"iss": c.get("iss"), "jkt": g.jkt, "disclosed": g.disclosed}
        if isinstance(c.get("jti"), str):
            confirmed["jti"] = c["jti"]
        raise Denial(
            "profile_invalid",
            401,
            f"ontbreekt of verkeerd type: {', '.join(errors)}",
            confirmed=confirmed,
        )


def _admission(
    g: Verified, name: str, policy: ToolPolicy, case_id: str, status_source: str
) -> Admission:
    claims = g.claims
    action = policy.action
    confirmed = {**_confirmed(g), "status_source": status_source, "action": action}
    if action not in claims["actions"]:
        raise Denial("action_outside_delegation", 403, action, confirmed=confirmed)
    if case_id not in claims["cases"]:
        raise Denial("case_outside_delegation", 403, case_id, confirmed=confirmed)
    purpose = claims.get("purpose")
    if purpose not in policy.purposes:
        raise Denial("purpose_not_accepted", 403, str(purpose), confirmed=confirmed)
    return Admission(
        iss=str(claims["iss"]),
        issuer=name,
        jti=claims["jti"],
        jkt=g.jkt,
        purpose=purpose,
        action=action,
        case_id=case_id,
        disclosed=g.disclosed,
        status_source=status_source,
        nonce=g.nonce,
    )
