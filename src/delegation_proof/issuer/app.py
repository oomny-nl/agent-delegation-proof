"""Uitgever van gemeente Lindevoort als FastAPI-dienst.

Publiek: uitgeversmetadata, JWKS en de statuslijst. Agent: mandaatverzoek indienen en de credential
ophalen met bewijs van sleutelbezit. Medewerker (HTTP Basic): toestemmingsscherm, ja/no, eigen
mandaten, intrekken. Beheerder: noodstop en auditlog.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Annotated, Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from joserfc import jws
from joserfc.errors import JoseError
from pydantic import BaseModel, Field

from delegation_proof.audit import Auditlog, read
from delegation_proof.issuer.case_data import (
    ADMINISTRATORS,
    CASEWORKERS,
    MAX_VALIDITY_S,
    ORGANIZATION,
    may_grant,
)
from delegation_proof.issuer.issuance import Issuance
from delegation_proof.issuer.lab_secrets import issuer_key, passwords
from delegation_proof.issuer.registry import PendingRequest, Registry, RegistryError
from delegation_proof.keys import ALG, jose_head, public_key, thumbprint
from delegation_proof.status_list import MEDIA_TYPE, TokenPolicy

log = logging.getLogger("issuer")
TYP_PROOF = "delegation_proof-proof+jwt"
PROOF_VALID_S = 60
basic = HTTPBasic(realm="issuer-lindevoort")


@dataclass(frozen=True)
class Settings:
    """Instellingen uit de omgeving."""

    iss: str
    data_directory: Path
    policy: TokenPolicy

    @classmethod
    def from_environment(cls) -> Settings:
        """Lees `ISSUER_ISS`, `ISSUER_DATA`, `STATUS_LIST_TTL` en `STATUS_LIST_VALID`."""
        return cls(
            os.environ.get("ISSUER_ISS", "http://issuer:8000").rstrip("/"),
            Path(os.environ.get("ISSUER_DATA", "/data")),
            TokenPolicy(
                int(os.environ.get("STATUS_LIST_TTL", "5")),
                int(os.environ.get("STATUS_LIST_VALID", "60")),
            ),
        )


@dataclass
class Service:
    """Gedeelde onderdelen; `create_app` bouwt ze allemaal bij de start, vóór het eerste verzoek.

    `functools.cached_property` beschermt een eerste gelijktijdige toegang niet (Python 3.12+):
    twee threads zouden twee `Auditlog`-objecten op hetzelfde bestand kunnen maken.
    """

    cfg: Settings
    _outgoing_slot: threading.Lock = field(
        default_factory=threading.Lock, init=False, repr=False, compare=False
    )

    @cached_property
    def registry(self) -> Registry:
        """Het mandaatregister."""
        return Registry(self.cfg.data_directory / "registry.db")

    @cached_property
    def issuance(self) -> Issuance:
        """Tekenaar."""
        return Issuance(issuer_key(self.cfg.data_directory), self.cfg.iss, self.cfg.policy)

    @cached_property
    def passwords(self) -> dict[str, str]:
        """Wachtwoorden van de medewerkers."""
        return passwords(self.cfg.data_directory)

    @cached_property
    def audit(self) -> Auditlog:
        """Auditlog van de uitgever."""
        return Auditlog(self.cfg.data_directory / "audit.jsonl", "lindevoort")

    def process_outgoing(self, *, strict: bool = False) -> None:
        """Schrijf de vastgelegde auditevents in volgorde naar het log en ruim de outbox op.

        Het event staat al in dezelfde transactie als de mutatie vast; mislukt het wegschrijven
        (vol volume), dan blijft het in de outbox en schrijft de volgende mutatie of de volgende
        start het alsnog, zonder dubbel record. Een verzoek waarvan de mutatie is gecommit,
        slaagt dus ook dan; de fout gaat naar het proceslog.

        Args:
            strikt: Laat een fout door in plaats van te loggen (bij de start).
        """
        with self._outgoing_slot:
            try:
                for number, fields in self.registry.outgoing():
                    self.audit.write_outgoing(number, fields)
                    self.registry.remove_outgoing(number)
            except Exception:
                if strict:
                    raise
                log.exception(
                    "auditoutbox niet weggeschreven; volgende poging bij de volgende mutatie"
                )


class DelegationRequest(BaseModel):
    """Body van `POST /delegation_requests`."""

    agent_jwk: dict[str, Any]
    caseworker: str = Field(min_length=1, max_length=64)
    purpose: str = Field(min_length=1, max_length=64)
    actions: list[str] = Field(max_length=10)
    cases: list[str] = Field(max_length=20)


class Consent(BaseModel):
    """Body van `POST /delegation_requests/{id}/consent`."""

    decision: str = Field(pattern="^(ja|no)$")
    validity_s: int = Field(default=MAX_VALIDITY_S, ge=60, le=MAX_VALIDITY_S)


class Evidence(BaseModel):
    """Body van `POST /delegation_requests/{id}/credential`."""

    proof: str = Field(max_length=4096)


class EmergencyStop(BaseModel):
    """Body van `POST /emergency_stop`."""

    jkt: str = Field(min_length=20, max_length=64)


def _error(error: RegistryError) -> HTTPException:
    return HTTPException(error.status, {"error": error.reason})


def _denied(service: Service, error: RegistryError, event: str, **fields: Any) -> HTTPException:
    """Audit een registerweigering en geef de HTTP-fout.

    Was de weigering zelf een overgang (`vastleggen`), dan staat haar event al in de outbox en
    wordt dat weggeschreven; anders schrijft deze functie het event direct.
    """
    if error.record:
        service.process_outgoing()
    else:
        service.audit.write(event=event, reason=error.reason, **fields)
    return _error(error)


def _service(request: Request) -> Service:
    return request.app.state.service


def caseworker(request: Request, cred: Annotated[HTTPBasicCredentials, Depends(basic)]) -> str:
    """HTTP Basic-login van een medewerker; geeft de gebruikersnaam."""
    service = _service(request)
    expected = service.passwords.get(cred.username, "")
    if not expected or not secrets.compare_digest(cred.password, expected):
        service.audit.write(event="login_denied", caseworker=cred.username)
        raise HTTPException(401, {"error": "login_incorrect"}, {"WWW-Authenticate": "Basic"})
    return cred.username


def administrator(request: Request, name: Caseworker) -> str:
    """Alleen functioneel beheerders."""
    if name not in ADMINISTRATORS:
        _service(request).audit.write(event="admin_denied", caseworker=name)
        raise HTTPException(403, {"error": "no_administrator"})
    return name


Caseworker = Annotated[str, Depends(caseworker)]
Administrator = Annotated[str, Depends(administrator)]


def create_app(service: Service) -> FastAPI:
    """Bouw de FastAPI-app: alle onderdelen, sleutel en wachtwoorden (de demo leest ze) meteen.

    Daarna schrijft de outbox events weg die bij een eerdere run niet in het log kwamen.
    """
    service.issuance, service.passwords, service.registry, service.audit  # noqa: B018
    service.process_outgoing(strict=True)
    app = FastAPI(title="Issuer of Lindevoort (fictional)", docs_url=None, redoc_url=None)
    app.state.service = service
    _public_routes(app, service)
    _agent_routes(app, service)
    _caseworker_routes(app, service)
    _management_routes(app, service)
    return app


def _public_routes(app: FastAPI, service: Service) -> None:
    @app.get("/.well-known/jwt-vc-issuer")
    def metadata() -> dict[str, Any]:
        return {"issuer": service.cfg.iss, "jwks_uri": f"{service.cfg.iss}/jwks.json"}

    @app.get("/jwks.json")
    def jwks() -> dict[str, Any]:
        return {"keys": [service.issuance.key.jwks_member]}

    @app.get("/status_lists/1")
    def status_list() -> Response:
        # Synchrone route, dus in de threadpool: `statustoken` mag hier tot een seconde wachten.
        try:
            token = service.registry.status_token(
                service.issuance.status_token, service.cfg.policy.ttl_s
            )
        except RegistryError as error:
            raise _error(error) from error
        return Response(
            token,
            media_type=MEDIA_TYPE,
            headers={"Cache-Control": f"max-age={service.cfg.policy.ttl_s}"},
        )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "organization": ORGANIZATION}


def _agent_routes(app: FastAPI, service: Service) -> None:
    @app.post("/delegation_requests", status_code=201)
    def submit_in(body: DelegationRequest) -> dict[str, Any]:
        return _submit_in(service, body)

    @app.post("/delegation_requests/{request_id}/credential")
    def fetch_op(request_id: str, body: Evidence) -> dict[str, str]:
        return _fetch_op(service, request_id, body)


def _submit_in(service: Service, body: DelegationRequest) -> dict[str, Any]:
    try:
        jkt = thumbprint(public_key(body.agent_jwk).as_dict(private=False))
    except (ValueError, JoseError, TypeError, KeyError) as error:
        raise HTTPException(400, {"error": "agent_jwk_invalid"}) from error
    if body.caseworker not in CASEWORKERS:
        raise HTTPException(404, {"error": "caseworker_unknown"})
    try:
        v = service.registry.new_request(body.model_dump(), jkt)
    except RegistryError as error:
        raise _denied(
            service, error, "request_denied", caseworker=body.caseworker, jkt=jkt
        ) from error
    service.process_outgoing()
    return v.public()


def _fetch_op(service: Service, request_id: str, body: Evidence) -> dict[str, str]:
    v = _request(service, request_id)
    reason = _verify_proof(body.proof, v, service.cfg.iss)
    if reason is not None:
        service.audit.write(event="fetch_denied", request=v.id, reason=reason)
        raise HTTPException(401, {"error": reason})
    try:
        credential = service.registry.fetch_op(request_id, v.jkt)
    except RegistryError as error:
        http = _denied(service, error, "fetch_denied", request=v.id)
        if error.reason == "blocked_key" and v.delegation_id:
            _revoke_in_after_block(service, v.delegation_id)
        raise http from error
    service.process_outgoing()
    return {"credential": credential}


def _revoke_in_after_block(service: Service, delegation_id: str) -> None:
    """Trek het mandaat van een geblokkeerde sleutel in; een al ingetrokken mandaat is goed zo."""
    try:
        service.registry.revoke(delegation_id, None, reason="blocked_key")
    except RegistryError as error:
        if error.reason != "delegation_al_revoked":
            log.error("intrekking van %s na blokkade mislukt: %s", delegation_id, error.reason)
        return
    service.process_outgoing()


def _request(service: Service, request_id: str) -> PendingRequest:
    try:
        return service.registry.request(request_id)
    except RegistryError as error:
        raise _error(error) from error


def _verify_proof(proof: str, v: PendingRequest, iss: str) -> str | None:
    """Reden van weigering van het bewijs van sleutelbezit, of None als het klopt."""
    try:
        head = jose_head(proof)
        if head.get("typ") != TYP_PROOF or head.get("alg") != ALG:
            return "proof_typ_of_alg_incorrect"
        claims = json.loads(
            jws.deserialize_compact(proof, public_key(v.agent_jwk), algorithms=[ALG]).payload
        )
    except (JoseError, ValueError, TypeError):
        return "proof_signature_invalid"
    if not isinstance(claims, dict) or claims.get("aud") != iss or claims.get("nonce") != v.id:
        return "proof_aud_of_nonce_incorrect"
    iat = claims.get("iat")
    if not isinstance(iat, int) or abs(int(time.time()) - iat) > PROOF_VALID_S:
        return "proof_expired"
    return None


def _caseworker_routes(app: FastAPI, service: Service) -> None:
    @app.get("/delegation_requests/{request_id}")
    def consent_screen(request_id: str, name: Caseworker) -> dict[str, Any]:
        v = _request(service, request_id)
        if v.caseworker != name:
            raise HTTPException(403, {"error": "request_belongs_at_other_caseworker"})
        m = CASEWORKERS[name]
        return {**v.public(), "caseworker_name": m.name, "organization": ORGANIZATION}

    @app.post("/delegation_requests/{request_id}/consent")
    def consent(request_id: str, body: Consent, name: Caseworker) -> dict[str, Any]:
        return _decide(service, request_id, body, name)

    @app.get("/delegations")
    def delegations(name: Caseworker) -> list[dict[str, Any]]:
        return service.registry.delegations(name)

    @app.delete("/delegations/{delegation_id}")
    def revoke(delegation_id: str, name: Caseworker) -> dict[str, Any]:
        try:
            m = service.registry.revoke(delegation_id, name)
        except RegistryError as error:
            raise _denied(
                service, error, "revocation_denied", delegation=delegation_id, caseworker=name
            ) from error
        service.process_outgoing()
        return m


def _decide(service: Service, request_id: str, body: Consent, name: str) -> dict[str, Any]:
    v = _request(service, request_id)
    reason = (
        may_grant(CASEWORKERS[name], v.purpose, v.actions, v.cases)
        if body.decision == "ja" and v.caseworker == name
        else None
    )
    if body.decision == "no" or reason is not None:
        try:
            v = service.registry.deny(request_id, name, reason)
        except RegistryError as error:
            raise _denied(
                service, error, "consent_denied", request=request_id, caseworker=name
            ) from error
        service.process_outgoing()
        if reason is not None:
            raise HTTPException(403, {"error": "authority_missing", "reason": reason})
        return v.public()

    def create(request: PendingRequest, delegation_id: str, idx: int) -> tuple[str, int, int]:
        return service.issuance.credential(request, delegation_id, idx, body.validity_s)

    try:
        v = service.registry.approve_correct(request_id, name, create)
    except RegistryError as error:
        raise _denied(
            service, error, "consent_denied", request=request_id, caseworker=name
        ) from error
    service.process_outgoing()
    return v.public()


def _management_routes(app: FastAPI, service: Service) -> None:
    @app.post("/emergency_stop")
    def emergency_stop(body: EmergencyStop, name: Administrator) -> dict[str, Any]:
        revoked = service.registry.emergency_stop(body.jkt, name)
        service.process_outgoing()
        return {"jkt": body.jkt, "revoked": revoked}

    @app.get("/audit")
    def audit(_: Administrator) -> list[dict[str, Any]]:
        service.process_outgoing()
        return read(service.audit.path)

    @app.get("/delegations/all")
    def all(_: Administrator) -> list[dict[str, Any]]:
        return service.registry.delegations()


def main() -> None:
    """Start de uitgever (in de container op poort 8000)."""
    logging.basicConfig(level=logging.INFO)
    service = Service(Settings.from_environment())
    uvicorn.run(create_app(service), host="0.0.0.0", port=8000, log_level="info")  # noqa: S104


__all__ = ["Request", "Service", "Settings", "create_app", "main"]
