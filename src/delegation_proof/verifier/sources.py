"""Publieke bronnen van een uitgever, veilig opgehaald en gecachet: metadata, JWKS, statuslijst.

Ophalen (ONTWERP §7): dezelfde oorsprong als `iss`, `https` tenzij `ALLOW_HTTP=1`, adrescontrole
vóór de verbinding, geen redirects, hoogstens 64 KiB (na eventuele decompressie) en 5 seconden
voor naamresolutie en download samen.

Ouderdom (RFC 9111 §4.2.3): een antwoord is zo oud als zijn `Age`-header plus de tijd sinds het
begin van de aanvraag. `Age` telt hele seconden en wordt naar beneden afgerond (Varnish), dus met
header telt er een seconde bij. Een ongeldige of dubbele `Age` telt als verlopen: eigen beleid,
strenger dan §5.1. `Date` telt niet mee: dat zou de klok van de uitgever met die van de verifier
vergelijken; RFC 9111 staat toe alleen `Age` te gebruiken, en een HTTP-cache die een opgeslagen
antwoord levert, moet `Age` sturen (§4).

Statuscache (ONTWERP §7), per combinatie van uitgever en lijst-URI: bruikbaar zolang
`opgehaald + ttl > nu` én `nu < exp`, met `opgehaald` het begin van de download min de
ouderdom. Een geldig token dat bij aankomst al ouder is dan `ttl` (of met een ongeldige `Age`)
wordt bewaard maar telt als netwerkfout, nooit als vers; zo ook een verlopen antwoord dat een
cache met grace levert. Bij een netwerkfout overbrugging tot `exp`; een ontvangen maar ongeldig
token, of elke onverwachte fout bij het verwerken ervan, maakt de cache onbruikbaar tot een
geldige verversing. Gelijktijdige verversingen van dezelfde lijst worden geserialiseerd en delen
de uitkomst, geslaagd of mislukt; alleen een te oud antwoord geldt niet voor wie pas na het begin
van die download aanvroeg: die haalt zelf op.
Het token met de hoogste `iat` blijft bewaard, ook als de cache onbruikbaar is: een ouder token
vervangt het nooit en bevestigt het ook niet (het telt als mislukte verversing), en een ander
token met dezelfde `iat` maar een andere lijst maakt de cache onbruikbaar. Een achtergrondtaak
houdt de bekende lijsten warm; de grens voor een beslissing komt uit de cacheregel hierboven.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx2
from joserfc.errors import JoseError
from joserfc.jwk import ECKey

from delegation_proof.keys import jose_head, public_key
from delegation_proof.sdjwt import metadata_url
from delegation_proof.status_list import MEDIA_TYPE, StatusListError, StatusToken, read_token
from delegation_proof.verifier.trust_list import Issuer

MAX_REPLY = 64 * 1024
TIMEOUT_S = 5.0
JWKS_CACHE_S = 300
JWKS_REPEAT_S = 10
# Een antwoord kwam aan maar was te oud; dat bewijst niets over een later begonnen download.
TOO_OLD = frozenset({"status_response_stale", "status_token_stale"})
# Deze headers beschrijven de ontvangen bytes, niet de gedecodeerde inhoud uit `_download`.
TRANSPORT_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding"})

# Alleen deze netwerken mogen in de demo (`STA_HTTP_TOE=1`) voor een host op de vertrouwenslijst:
# RFC 1918, ULA en loopback (lokaal draaien zonder Docker). Link-local (zoals 169.254.169.254),
# shared address space en andere niet-publieke adressen blijven altijd geweigerd.
DEMO_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


class SourceError(Exception):
    """Een bron kon niet worden gebruikt; `klasse` is `netwerk` of `ongeldig`."""

    def __init__(self, reason: str, class_name: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.class_name = class_name
        self.detail = detail


def _same_origin(a: str, b: str) -> bool:
    sa, sb = urlsplit(a), urlsplit(b)
    return (sa.scheme, sa.hostname, sa.port) == (sb.scheme, sb.hostname, sb.port)


def _addresses_allowed(
    addresses: set[str], host: str, http_to: bool, trusted_hosts: frozenset[str]
) -> bool:
    """Check that each address is public or belongs to a trusted local demo host."""
    if not addresses:
        return False
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
        if ip.is_multicast:  # `is_global` sluit multicast niet uit
            return False
        if ip.is_global:
            continue
        demo = http_to and host in trusted_hosts and any(ip in n for n in DEMO_NETWORKS)
        if not demo:
            return False
    return True


def _address_allowed(host: str, http_to: bool, trusted_hosts: frozenset[str]) -> bool:
    """Synchrone variant (resolutie via `socket.getaddrinfo`), voor tests en hulpscripts."""
    try:
        addresses = {str(info[4][0]) for info in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False
    return _addresses_allowed(addresses, host, http_to, trusted_hosts)


@dataclass
class Fetcher:
    """Haalt URL's op binnen de grenzen van ONTWERP §7."""

    http_to: bool
    trusted_hosts: frozenset[str]
    client: httpx2.AsyncClient = field(
        default_factory=lambda: httpx2.AsyncClient(timeout=TIMEOUT_S, follow_redirects=False)
    )

    def verify_url(self, url: str, iss: str) -> None:
        """Weiger een URL met een verkeerd schema of een andere oorsprong dan `iss`.

        De adrescontrole gebeurt in `haal`, na asynchrone naamresolutie.
        """
        parts = urlsplit(url)
        if parts.scheme != "https" and not (parts.scheme == "http" and self.http_to):
            raise SourceError("url_schema_invalid", "invalid", url)
        if not _same_origin(url, iss):
            raise SourceError("url_other_origin", "invalid", f"{url} hoort niet bij {iss}")

    async def _verify_address(self, host: str) -> None:
        loop = asyncio.get_running_loop()
        try:
            info = await loop.getaddrinfo(host, None)
        except socket.gaierror as error:
            raise SourceError("address_unknown", "network", f"{host}: {error}") from error
        addresses = {str(i[4][0]) for i in info}
        if not _addresses_allowed(addresses, host, self.http_to, self.trusted_hosts):
            raise SourceError("address_not_allowed", "invalid", host)

    async def fetch(self, url: str, iss: str, accept: str) -> httpx2.Response:
        """Haal een URL op; netwerkfouten, HTTP-fouten en de tijdslimiet zijn klasse `netwerk`."""
        self.verify_url(url, iss)
        try:
            async with asyncio.timeout(TIMEOUT_S):
                await self._verify_address(urlsplit(url).hostname or "")
                return await self._download(url, accept)
        except TimeoutError as error:
            raise SourceError("network_error", "network", f"{url}: tijdslimiet") from error
        except httpx2.HTTPError as error:
            raise SourceError("network_error", "network", f"{url}: {error}") from error

    async def _download(self, url: str, accept: str) -> httpx2.Response:
        """Download met grens op de gedecodeerde inhoud; het antwoord bevat de gedecodeerde bytes.

        Vraagt geen compressie aan. Comprimeert een tussenliggende proxy toch, dan decodeert
        `aiter_bytes` en vervallen de transportheaders, zodat niets twee keer wordt gedecodeerd.
        """
        head = {"Accept": accept, "Accept-Encoding": "identity"}
        async with self.client.stream("GET", url, headers=head) as reply:
            if reply.status_code != 200:
                raise SourceError("http_status", "network", f"{url} gaf {reply.status_code}")
            content = bytearray()
            async for part in reply.aiter_bytes():
                content.extend(part)
                if len(content) > MAX_REPLY:
                    raise SourceError("reply_too_large", "invalid", url)
            headers = [
                (k, v) for k, v in reply.headers.multi_items() if k.lower() not in TRANSPORT_HEADERS
            ]
            return httpx2.Response(
                200, content=bytes(content), headers=headers, request=reply.request
            )

    async def close(self) -> None:
        """Sluit de HTTP-client (bij het afsluiten van de app)."""
        await self.client.aclose()


def _cache_duration(reply: httpx2.Response, default: int) -> int:
    """Resterende versheid in seconden, geteld vanaf het begin van de aanvraag; 0 is niet bewaren.

    Levensduur is `max-age`, zonder `max-age` de lokale `standaard`, en hoogstens `standaard`
    (RFC 9111 §4.2.1). Daar gaat de ouderdom volgens `Age` af (§4.2.3, zie `_age`): wie de
    grens op begin van de aanvraag plus deze duur zet, rekent ook de transporttijd als ouderdom.
    Richtlijnen zijn hoofdletterongevoelig en mogen een gequote waarde hebben (`max-age="5"`).
    `no-store` en `no-cache` geven 0: deze cache hervalideert niet, dus elke keer opnieuw ophalen.
    Een ongeldige of dubbele `max-age` of een ongeldige `Age` geeft ook 0 (§4.2.1: dan als
    verouderd behandelen).
    """
    guidelines: dict[str, list[str]] = {}
    for part in reply.headers.get_list("cache-control", split_commas=True):
        name, _, value = part.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        guidelines.setdefault(name.strip().lower(), []).append(value)
    if "no-store" in guidelines or "no-cache" in guidelines:
        return 0
    max_age = guidelines.get("max-age")
    if max_age is None:
        duration: int | None = default
    else:
        duration = _delta_seconds(max_age[0]) if len(max_age) == 1 else None
    age = _age(reply)
    if duration is None or age is None:
        return 0
    return max(0, min(default, duration) - age)


def _age(reply: httpx2.Response) -> int | None:
    """Bovengrens van de ouderdom volgens `Age`, in seconden; 0 zonder header.

    `Age` telt hele seconden en een cache rondt af (Varnish naar beneden), dus de werkelijke
    ouderdom kan tot een seconde groter zijn: met header telt er één seconde bij. None als de
    waarde ongeldig is of de header meer dan eens voorkomt.
    """
    value = reply.headers.get("age")
    if value is None:
        return 0
    age = _delta_seconds(value.strip())
    return None if age is None else age + 1


def _delta_seconds(value: str) -> int | None:
    """`delta-seconds` (RFC 9111 §1.2.2): None als ongeldig; te grote waarden worden 2^31."""
    if not re.fullmatch(r"[0-9]+", value):
        return None
    return int(value) if len(value) <= 10 else 2**31


def _json(reply: httpx2.Response, reason: str) -> Any:
    try:
        return reply.json()
    except ValueError as error:
        raise SourceError(reason, "invalid", "antwoord is geen JSON") from error


@dataclass
class JwksCache:
    """Sleutels van één uitgever, via de metadata op `/.well-known/jwt-vc-issuer`."""

    keys: dict[str, ECKey] = field(default_factory=dict)
    valid_until: float = 0.0
    last_attempt: float = 0.0
    slot: asyncio.Lock = field(default_factory=asyncio.Lock)


class KeySource:
    """Uitgeverssleutels per `iss`, met cache en begrensde gedwongen verversing."""

    def __init__(self, fetcher: Fetcher) -> None:
        self.fetcher = fetcher
        self._caches: dict[str, JwksCache] = {}

    async def key(self, issuer: Issuer, kid: str) -> ECKey:
        """Sleutel bij `kid`.

        Alleen een sleutel uit een nog geldige cache of uit een zojuist geslaagde ophaalactie is
        bruikbaar. Haalt hoogstens eens per 10 seconden op, ook als de cache leeg of verlopen is;
        gelijktijdige aanvragen wachten op één ophaalactie. Binnen die 10 seconden wordt
        geweigerd: `kid_unknown` bij een geldige cache zonder deze kid, anders
        `jwks_not_beschikbaar` (klasse `netwerk`).
        """
        cache = self._caches.setdefault(issuer.iss, JwksCache())
        async with cache.slot:
            now = time.time()
            valid = cache.valid_until > now
            if valid and kid in cache.keys:
                return cache.keys[kid]
            if cache.last_attempt + JWKS_REPEAT_S > now:
                if valid:
                    raise SourceError("kid_unknown", "invalid", kid)
                raise SourceError("jwks_not_beschikbaar", "network", f"{issuer.iss}: wacht {kid}")
            cache.last_attempt = now
            keys = await self._refresh(issuer, cache)
            if kid not in keys:
                raise SourceError("kid_unknown", "invalid", kid)
            return keys[kid]

    async def _refresh(self, issuer: Issuer, cache: JwksCache) -> dict[str, ECKey]:
        """Haal de sleutels op; bewaar ze alleen zolang beide antwoorden vers zijn.

        Elke grens telt vanaf het begin van de aanvraag. Bij `jwks_uri` geldt
        de kortste van metadata en JWKS: de metadata bepaalt welke `jwks_uri` geldt.
        """
        meta_url = metadata_url(issuer.iss)
        begin = time.time()
        reply = await self.fetcher.fetch(meta_url, issuer.iss, "application/json")
        valid_until = begin + _cache_duration(reply, JWKS_CACHE_S)
        meta = _json(reply, "issuer_metadata_incorrect")
        if not isinstance(meta, dict) or meta.get("issuer") != issuer.iss:
            raise SourceError("issuer_metadata_incorrect", "invalid", f"issuer ≠ {issuer.iss}")
        if "jwks" in meta and "jwks_uri" in meta:
            raise SourceError("issuer_metadata_incorrect", "invalid", "jwks én jwks_uri aanwezig")
        if "jwks" in meta:
            jwks = meta["jwks"]
        else:
            jwks_uri = str(meta.get("jwks_uri", ""))
            begin = time.time()
            reply = await self.fetcher.fetch(jwks_uri, issuer.iss, "application/json")
            valid_until = min(valid_until, begin + _cache_duration(reply, JWKS_CACHE_S))
            jwks = _json(reply, "jwks_invalid")
        keys = _read_jwks(jwks)
        # `no-store`, `max-age=0` of al verlopen bij aankomst: alleen voor deze aanvraag.
        save = valid_until > time.time()
        cache.keys = keys if save else {}
        cache.valid_until = valid_until if save else 0.0
        return keys


def _read_jwks(jwks: Any) -> dict[str, ECKey]:
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise SourceError("jwks_invalid", "invalid", "geen keys-lijst")
    keys: dict[str, ECKey] = {}
    for jwk in jwks["keys"]:
        if not isinstance(jwk, dict) or not isinstance(jwk.get("kid"), str):
            raise SourceError("jwks_invalid", "invalid", "sleutel zonder kid")
        try:
            keys[jwk["kid"]] = public_key(jwk)
        except (ValueError, JoseError, TypeError, KeyError) as error:
            raise SourceError("jwks_invalid", "invalid", str(error)) from error
    return keys


@dataclass
class StatusCache:
    """Cache van één statuslijst van één uitgever.

    `afgerond` telt de afgeronde ophaalpogingen en `last_error` bewaart de uitkomst van de
    laatste, zodat wie op een lopende poging wachtte die uitkomst deelt in plaats van zelf opnieuw
    te downloaden. `attempt_begin` is het begin van de laatste poging.
    """

    issuer: Issuer
    token: StatusToken | None = None
    fetched: float = 0.0
    unusable: bool = False
    completed: int = 0
    last_error: SourceError | None = None
    attempt_begin: float = 0.0
    slot: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass(frozen=True)
class StatusResult:
    """Statuswaarde op `idx` en de bron ervan (`vers`, `cache` of `cache-verouderd`)."""

    value: int
    source: str


class StatusSource:
    """Statuslijsten per uitgever en URI, met de cacheregels uit ONTWERP §7."""

    def __init__(self, fetcher: Fetcher, key_source: KeySource) -> None:
        self.fetcher = fetcher
        self.key_source = key_source
        # Per (iss, uri): een lijst wordt alleen gebruikt voor de uitgever die hem ondertekende.
        self._caches: dict[tuple[str, str], StatusCache] = {}

    def _cache(self, uri: str, issuer: Issuer) -> StatusCache:
        return self._caches.setdefault((issuer.iss, uri), StatusCache(issuer))

    def _usable(self, cache: StatusCache, now: float) -> bool:
        t = cache.token
        return t is not None and not cache.unusable and cache.fetched + t.ttl > now and now < t.exp

    async def refresh(self, uri: str, issuer: Issuer) -> None:
        """Haal de lijst op; een ongeldig token maakt de cache onbruikbaar, een netwerkfout niet.

        Gelijktijdige verversingen van dezelfde lijst wachten op elkaar. Wie wachtte terwijl een
        andere aanvraag ophaalde, krijgt die uitkomst: dezelfde fout, of bij een geslaagde poging
        de bruikbare cache. Zo leidt een storing niet tot een rij downloads achter elkaar.

        Uitzondering: een antwoord dat aankwam maar te oud was (`TOO_OLD`), geldt alleen voor wie
        vóór het begin van die download aanvroeg. Wie later aanvroeg, haalt zelf op: een cache
        zonder grace levert hem dan mogelijk al een verser antwoord, en anders overbrugt hij op
        grond van zijn eigen poging. Zonder die uitzondering kreeg een aanroep op T + `ttl` die op
        een vóór T + `ttl` begonnen download wachtte, nog de oude lijst.
        """
        cache = self._cache(uri, issuer)
        self.fetcher.verify_url(uri, issuer.iss)
        seen, requested = cache.completed, time.time()
        async with cache.slot:
            if cache.completed != seen:
                error = cache.last_error
                if error is None:
                    if self._usable(cache, time.time()):
                        return
                elif error.reason not in TOO_OLD or cache.attempt_begin >= requested:
                    raise SourceError(error.reason, error.class_name, error.detail)
            cache.last_error = None  # een afgebroken poging laat geen oude fout achter
            cache.attempt_begin = time.time()
            try:
                await self._fetch_and_read(cache, uri, issuer)
            except SourceError as error:
                cache.last_error = error
                raise
            finally:
                cache.completed += 1

    async def _fetch_and_read(self, cache: StatusCache, uri: str, issuer: Issuer) -> None:
        """Download, controleer en bewaar het token; weiger een te oud antwoord als `vers`.

        De inhoud is minstens zo vers als het begin van de download min de ouderdom volgens de
        `Age` die een tussenliggende HTTP-cache meestuurt (zie `_age`). Is het token geldig
        en het nieuwste, maar bij aankomst al ouder dan `ttl` (of is de `Age` ongeldig), dan
        blijft het bewaard: het kan een intrekking bevatten die de oude cache mist. De verversing
        telt dan als netwerkfout, zodat `status()` hoogstens overbrugt tot `exp` en het nooit als
        vers meldt.
        """
        begin = time.time()
        try:
            reply = await self.fetcher.fetch(uri, issuer.iss, MEDIA_TYPE)
            media_type = reply.headers.get("content-type", "")
            if not media_type.startswith(MEDIA_TYPE):
                raise SourceError("media_type_incorrect", "network", media_type)
            token = await self._read(reply.text, issuer, uri)
            self._compare_with_cache(cache, token)
        except SourceError as error:
            if error.class_name == "invalid":
                cache.unusable = True
            raise
        except Exception as error:
            # Een fout die hier niet voorzien is, mag een oude lijst nooit bruikbaar laten.
            cache.unusable = True
            raise SourceError(
                "statusverwerking_failed", "invalid", f"{type(error).__name__}: {error}"
            ) from error
        age = _age(reply)
        fetched = begin - age if age is not None else -math.inf
        if cache.token is not None and token.iat == cache.token.iat:
            # Hetzelfde token (anders weigerde `_vergelijk_met_cache`): een eerder, verser
            # antwoord blijft bewijs dat deze inhoud toen actueel was.
            fetched = max(fetched, cache.fetched)
        cache.token, cache.fetched, cache.unusable = token, fetched, False
        if not self._usable(cache, time.time()):
            age = "ongeldige Age" if age is None else f"ouderdom {age} s"
            raise SourceError("status_response_stale", "network", f"{uri}: {age}")

    @staticmethod
    def _compare_with_cache(cache: StatusCache, token: StatusToken) -> None:
        """Weiger een token dat het gecachete token (hoogste `iat`) zou terugdraaien.

        Dat geldt ook als de cache onbruikbaar is. Een ouder token (bijvoorbeeld van een
        vertraagde download) telt als mislukte verversing van klasse `netwerk`: de cache wordt
        niet vervangen en ook niet als vers bevestigd. Hetzelfde token opnieuw (zelfde `iat`,
        zelfde lijst) bevestigt een bruikbare cache, maar herstelt een onbruikbare niet; daarvoor
        is een nieuwer token nodig. Dezelfde `iat` met een andere lijst kan bij deze uitgever
        niet (zijn `iat` stijgt strikt) en maakt de cache onbruikbaar.
        """
        old = cache.token
        if old is None or token.iat > old.iat:
            return
        same = (token.entries.bits, token.entries.content) == (
            old.entries.bits,
            old.entries.content,
        )
        if token.iat == old.iat and same and not cache.unusable:
            return
        if token.iat < old.iat or same:
            raise SourceError("status_token_stale", "network", f"iat {token.iat}, cache {old.iat}")
        cache.unusable = True
        raise SourceError("status_token_conflicting", "invalid", f"twee lijsten met iat {old.iat}")

    async def _read(self, text: str, issuer: Issuer, uri: str) -> StatusToken:
        try:
            kid = jose_head(text).get("kid")
        except ValueError as error:
            raise SourceError("status_token_invalid", "invalid", str(error)) from error
        if not isinstance(kid, str):
            raise SourceError("status_token_invalid", "invalid", "geen kid")
        key = await self.key_source.key(issuer, kid)
        try:
            return read_token(text, key, uri)
        except StatusListError as error:
            raise SourceError(f"status_token_{error.reason}", "invalid", str(error)) from error

    async def status(self, uri: str, idx: int, issuer: Issuer) -> StatusResult:
        """Statuswaarde op `idx` volgens de cacheregels.

        Raises:
            BronFout: `status_unknown` als er geen bruikbare lijst is.
        """
        # Ook bij een cachehit: de lijst moet van dezelfde oorsprong zijn als de uitgever van de
        # credential, anders kan een credential naar de (gecachete) lijst van een ander wijzen.
        if not _same_origin(uri, issuer.iss):
            raise SourceError("url_other_origin", "invalid", f"{uri} hoort niet bij {issuer.iss}")
        cache = self._cache(uri, issuer)
        if self._usable(cache, time.time()):
            return StatusResult(self._read_idx(cache, idx), "cache")
        try:
            await self.refresh(uri, issuer)
        except SourceError as error:
            t = cache.token
            now = time.time()  # na de (mislukte) download, niet ervoor: overbrugging stopt op exp
            if (
                error.class_name == "network"
                and not cache.unusable
                and t is not None
                and now < t.exp
            ):
                return StatusResult(self._read_idx(cache, idx), "cache-stale")
            raise SourceError("status_unknown", error.class_name, str(error)) from error
        return StatusResult(self._read_idx(cache, idx), "fresh")

    @staticmethod
    def _read_idx(cache: StatusCache, idx: int) -> int:
        if cache.token is None:
            raise SourceError("status_unknown", "invalid", "geen token")
        if cache.token.entries.bits != 1:
            raise SourceError("status_unknown", "invalid", "bits ≠ 1")
        try:
            return cache.token.entries.read(idx)
        except StatusListError as error:
            raise SourceError("status_unknown", "invalid", str(error)) from error

    async def refresh_everything(self) -> None:
        """Achtergrondverversing van alle bekende lijsten; fouten blijven in de cachetoestand."""
        for (_, uri), cache in list(self._caches.items()):
            try:
                await self.refresh(uri, cache.issuer)
            except SourceError:
                continue
