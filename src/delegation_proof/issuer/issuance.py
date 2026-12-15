"""Credentialuitgifte en statustoken van de uitgever: de claims van het mandaat."""

from __future__ import annotations

import time
from dataclasses import dataclass

from delegation_proof.issuer.case_data import CASEWORKERS, VCT
from delegation_proof.issuer.registry import PendingRequest
from delegation_proof.keys import KeyPair
from delegation_proof.sdjwt import give_out
from delegation_proof.status_list import StatusList, TokenPolicy, create_token

HIDDEN = frozenset({"purpose", "caseworker", "department"})
PER_ELEMENT = frozenset({"actions", "cases"})


@dataclass(frozen=True)
class Issuance:
    """Tekent credentials en Status List Tokens namens de uitgever.

    Attributes:
        sleutel: Uitgeverssleutel met `kid`.
        iss: Identifier van de uitgever (basis-URL).
        beleid: `ttl` en geldigheid van het Status List Token.
    """

    key: KeyPair
    iss: str
    policy: TokenPolicy

    @property
    def status_list_uri(self) -> str:
        """URI van de enige statuslijst."""
        return f"{self.iss}/status_lists/1"

    def credential(
        self, request: PendingRequest, delegation_id: str, idx: int, validity_s: int
    ) -> tuple[str, int, int]:
        """Teken de SD-JWT VC voor een goedgekeurd verzoek; geeft (uitgiftevorm, iat, exp)."""
        now = int(time.time())
        m = CASEWORKERS[request.caseworker]
        claims = {
            "iss": self.iss,
            "vct": VCT,
            "jti": delegation_id,
            "iat": now,
            "nbf": now,
            "exp": now + validity_s,
            "cnf": {"jwk": request.agent_jwk},
            "status": {"status_list": {"idx": idx, "uri": self.status_list_uri}},
            "purpose": request.purpose,
            "caseworker": {"id": m.id, "name": m.name, "role": m.role},
            "department": m.department,
            "actions": list(request.actions),
            "cases": list(request.cases),
        }
        issuance_format, _ = give_out(self.key, claims, set(HIDDEN), set(PER_ELEMENT))
        return issuance_format, now, now + validity_s

    def status_token(self, entries: StatusList, iat: int) -> str:
        """Teken het Status List Token voor de huidige lijst met uitgiftetijd `iat`."""
        return create_token(self.key, self.status_list_uri, entries, self.policy, iat)
