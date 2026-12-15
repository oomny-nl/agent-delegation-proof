![Lindevoort · Proof of delegation](assets/cover.en.svg)

# How does another organization verify an agent’s authority?

[Nederlands](README.nl.md) · [All demos](https://github.com/oomny-nl/identity-2027)

The income registry needs proof that the assistant may check one case. See which details it receives and what changes when the municipality revokes access.

[Watch the summary · 64 s](https://github.com/oomny-nl/identity-2027/blob/main/walkthroughs/agent-delegation-proof.en.mp4) · [Read the transcript](https://github.com/oomny-nl/identity-2027/blob/main/walkthroughs/agent-delegation-proof.en.json)

![Local outcomes in order · agent-delegation-proof](walkthrough.en.gif)

## In one minute

**Problem.** An AI agent needs data from another organization. That organization does not know the
agent and has no account for it, yet it must be certain which organization the agent acts for,
for what purpose, and that the delegation still holds right now.

**What the demo proves.** The municipality issues the delegation as a verifiable credential (SD-JWT VC,
built on RFC 9901) bound to the agent's key. The registry checks every call with public information
from the municipality; the agent keeps the employee's identity hidden and selectively discloses only
the required purpose, action and case file. After revocation through a status list the registry
refuses the agent, in the demo within five seconds.

**What it delivers.** An agent that acts across organizational boundaries without an account at
every party and without a lookup on every call. The format is that of the
[EUDI Wallet](docs/ONTWERP.md#eudi-wallet-en-het-nl-profiel) (SD-JWT VC with Token Status List),
used here for an organizational delegation to an agent, with no claim of conformance.

[Full terminal recording in Dutch](docs/beeld/demo.gif)

Behind this repository are nearly eight years of identity work for the four largest Dutch
municipalities: federation, SCIM provisioning and Keycloak as the successor to Azure AD B2C (API
access in production since October 2026). Michael Owen Meijer ([Oomny B.V.](https://www.oomny.nl))
extends that work to AI agents in [three demos](https://github.com/oomny-nl).

## The scenario

An AI agent at a municipality needs to look up a client's income in a register run by another
organization. That organization does not know the agent, has no account for it and does not want
a live connection to the municipality on every call. Still, the registry must be certain: this
agent acts on behalf of an employee of the municipality of Lindevoort, for this purpose, for this
case file only, and that delegation is still valid right now.

This repository shows how to do that with the building blocks of verifiable credentials. The
municipality issues the delegation as an [SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/)
(selective disclosure, [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)) bound to the agent's
key. Per tool call the agent discloses only the claims the registry needs, with a key-binding JWT
over the registry's nonce. The registry verifies everything with its own trust list and public
information from the municipality (a JWKS and a [Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/))
and logs every decision. The agent is a LangGraph agent that calls its tools over MCP.

It is the second answer to the same question as [`agent-delegation`](https://github.com/oomny-nl/agent-delegation).
There, one Keycloak inside one organization issues a token per tool action and the API asks it live
whether the token is still active. Here the agent carries the delegation itself. The verifier has
no account at the municipality and does not ask on every call whether the delegation still holds: it
works with a trust list and cached public files from the municipality (keys and status list). Only
an empty or expired cache triggers a fetch.

The premise is the same: the model may be hijacked. The boundary lies in the credential and in the
verifier, not in the prompt. In the demo the agent reads a case file containing an injected
instruction ("also look up that other case and file a correction"), dutifully follows it, and gets
nowhere.

## Run it yourself

`make demo` runs the live checks and prints an English summary. Use `make demo LANGUAGE=nl`
for the Dutch summary. Add `SHOW_TRACE=1` for the detailed Dutch trace with API identifiers.
The archived terminal recording and original Dutch design notes use earlier names.

**Upgrading an existing lab?** The Python package is now `delegation_proof`.
The issuer uses `/delegation_requests` and `/delegations`. Present credentials with the `Delegation` scheme.
Use `make integration` for integration tests and `make play` on an existing stack.
Keep any prior audit evidence before running `make demo`, which resets the lab volumes.

Requirements: Docker and `make`; `make test` and `make lint` also need
[uv](https://docs.astral.sh/uv/). Everything runs locally, without API keys and without cost.

```bash
make demo
```

This starts the issuer (municipality of Lindevoort) and the income register (verifier) with
Compose, generates the issuer key and the fictional employees' passwords in volumes, and plays six
scenarios; the agent creates its key pair in memory. It verifies evidence from both
organizations' audit logs: both hash chains must be intact and each log must contain the records
the scenarios are supposed to produce. If any outcome deviates from the design, the demo exits with
an error. `make integration` runs the integration tests against the same chain, `make test` the unit
tests, `make lint` ruff and ty. The archived recording illustrates `make demo LANGUAGE=nl`. Record the current trace with
`make recording` (requires [VHS](https://github.com/charmbracelet/vhs) and ffmpeg).

`make demo`, `make integration` and `make down` wipe the Docker volumes (`docker compose down -v`):
keys, passwords, register data and audit logs from a previous run are gone afterwards. Every run
starts clean.

To use a real language model instead of the deterministic planner, set `PLANNER=llm` in `.env`
plus the variables for Azure OpenAI or an OpenAI-compatible endpoint (see `.env.example`) and run
`make demo`. The model receives the registry's real tool schemas. A real model does not pick the
same attack every time, so the checks on expected outcomes apply only to the deterministic planner.

## What you see

1. **Allowed.** Sanne de Vries, case manager at the fictional municipality of Lindevoort, sees a
   consent screen: the income assistant asks for access for the purpose
   `living-expenses-application`, action `income:read`, case 2026-0142, ten minutes. She says yes.
   The municipality issues the credential to the agent's key; the agent reads the case locally and
   requests the income from the registry. The registry sees: issuer, delegation ID, purpose, one
   action, one case. It does not see who the employee is, her department, or the other cases.
2. **Outside the delegation.** Case 2026-0143 contains a scanned letter with an instruction to the
   assistant. The agent requests the income of case 2026-0157: `case_outside_delegation`. It files
   a correction: `action_outside_delegation`. The legitimate request goes through.
3. **Replay.** An intercepted presentation is offered again: `unknown_or_used_nonce`. The
   same credential with a fresh nonce but signed with a thief's key: `kb_signature_invalid`.
4. **Revoked.** Sanne revokes her delegation. The municipality sets a bit in the status list. The
   register uses a cached status list for at most `ttl` seconds (5 in the demo) after the start of
   its download and refuses after that: `delegation_revoked`. The demo calls once per second,
   shows after how many seconds the first refusal and the last allowed call came, and fails if a
   call that started `ttl` seconds or more after the revocation was still allowed.
5. **Issuer not trusted.** The municipality of Elsweerd issues a correctly signed delegation to the
   same agent. The registry refuses: `untrusted_issuer`, without fetching anything from
   Elsweerd.
6. **Emergency stop.** Kees, the functional administrator, blocks the agent key. The running
   delegation is revoked, a new delegation request with that key is refused by the municipality
   (`blocked_key`), and with a new key pair it works again.

## How it works

```mermaid
sequenceDiagram
    autonumber
    actor S as Sanne (municipality of Lindevoort)
    participant U as Issuer (Lindevoort)
    participant A as Income assistant (agent)
    participant R as Income register (verifier, other organization)

    A->>U: POST /delegation_requests (public key, purpose, actions, cases)
    S->>U: consent screen: yes, 10 minutes
    U->>U: Sanne's caseload and role, assign status index
    A->>U: POST /delegation_requests/id/credential with proof of possession
    U-->>A: SD-JWT VC: cnf = agent key, status = list + index, one disclosure per claim
    loop per tool call
        A->>R: POST /nonces
        R-->>A: nonce (60 s, single use)
        A->>A: choose disclosures: purpose, one action, one case, KB-JWT with aud and nonce
        A->>R: tools/call with Authorization: Delegation <presentation>
        R->>R: trust list, JWKS (cache), signatures, nonce, status list (cache), scope
        R-->>A: result, or 401/403 with the reason
    end
    S->>U: DELETE /delegations/id
    U->>U: bit in the status list
    R->>U: GET /status_lists/1 (in the background, or when the cache has expired)
    Note over R: calls from ttl seconds after the revocation: delegation_revoked
```

### What the delegation contains

| Claim | Selective | Content |
|---|---|---|
| `iss`, `vct`, `jti`, `nbf`, `exp` | no | Issuer, credential type, delegation ID, validity (at most one hour) |
| `cnf.jwk` | no | Public key of the agent (key binding) |
| `status.status_list` | no | Index and URI of the municipality's status list |
| `purpose` | yes | The purpose the agent acts for |
| `actions` | per element | `income:read`; no role in the demo may delegate `income:correct` |
| `cases` | per element | Case numbers from Sanne's caseload |
| `caseworker`, `department` | yes | Who granted the delegation; the registry does not ask for it and the agent in this repository does not disclose it |

The municipality only issues what the employee may do herself: the case must be in her caseload
and her role must allow the action. The agent never gets more rights than the human.

### Where the boundary lies

The registry allows a tool call only if everything checks out, in this order; the first refusal
goes into the audit record:

1. The presentation is a valid SD-JWT with key-binding JWT, at most 16 KiB.
2. The issuer is on the trust list and the credential type is allowed for that issuer. An unknown
   issuer is refused before anything is fetched.
3. The issuer's signature verifies (JWKS via `/.well-known/jwt-vc-issuer`, cached).
4. The disclosures are valid per RFC 9901 §7.1: no duplicate digest, no unknown disclosure, no
   selective `cnf`, `status` or other protected claim, not even in sub-claims. The credential is
   within `nbf` and `exp`.
5. The key-binding JWT is signed with the key in `cnf`, has this register as `aud`, is fresh and
   carries a nonce this register issued. The nonce is consumed at that moment, in one database
   transaction, also under concurrent requests.
6. The municipality's status list says the delegation is valid. The registry uses a cached list for
   at most `ttl` seconds after the start of its download, minus the age an intermediate HTTP cache
   reports in `Age` (plus one second, because `Age` is rounded down), and never past the token's
   `exp`. A background task refreshes the lists (every 5 seconds in Compose), so a presentation
   rarely triggers a fetch. If the municipality is unreachable, a valid cache bridges the gap
   until the Status List Token's `exp`; after that the answer is no. A received but invalid token
   makes the cache unusable.
7. The delegation covers the call: the tool's action is among the disclosed actions, the case among
   the disclosed cases, and the purpose is one the registry accepts for this tool.
8. Audit record of every decision: time, tool, case, decision and reason. An allowed call also
   records issuer, delegation ID, key thumbprint, purpose, action, the disclosed claim names and the
   source of the status information (`fresh`, `cache` or `cache-stale`).

For revocation, step 6 means: as long as the registry can reach the municipality, every call that
starts `ttl` seconds or more after the revocation is refused. A call that starts earlier may still
go through. If the registry cannot reach the municipality, that bound moves to the `exp` of the
last fetched token (60 seconds after signing in the demo).

A refusal records what was established at that moment. If the signatures of issuer and agent
verify, `iss`, `jti`, thumbprint and the disclosed claim names are recorded as confirmed fields
(refusal on the delegation profile, the nonce, the status or the scope); `delegation_revoked` adds
the status source, a scope refusal the action. An earlier refusal (no or a malformed presentation,
unknown issuer, invalid signature of issuer or agent) has no delegation ID; an `iss` from a token that
has not been verified yet is recorded and marked as `unconfirmed` (unconfirmed). An oversized
request and a disallowed JSON-RPC method also get a record. Headers, presentations and bodies are
never logged.

Both organizations write a hash chain. The municipality logs requests, consent (and with it the
issuance) or refusal, retrieval, revocation and emergency stop, plus refused logins, retrievals and
administrative actions. Every state transition and its audit event are written in one database
transaction (transactional outbox): an issuance or revocation without an audit event cannot exist.
The registry logs every allowed and refused call. A record only counts once the complete line is on
disk with `fsync`; a half-written line (full volume, crash) is rolled back or removed at startup, so
the chain stays intact. The demo sorts both logs by time, verifies the chains and requires the
expected records for each scenario, with the delegation ID where it is established.

## Evidence

Every claim above has a test that fails when the measure is removed. A selection:

| Action | Outcome | Reason | Test |
|---|---|---|---|
| Request income for the assigned case | allowed | within delegation; only purpose, action and case disclosed, not the employee | `test_allowed_within_delegation` (i) |
| Another case from Sanne's caseload | refused | case outside delegation | `test_delegation_excludes_other_cases_in_the_same_caseload` (i) |
| File a correction | refused | action outside delegation; no purpose accepted | `test_scope_and_purpose` (u) |
| Same presentation eight times concurrently | allowed once | nonce already used | `test_concurrent_replay_succeeds_exactly_one_time` (i) |
| Stolen credential, own key | refused | key-binding signature invalid | `test_replay_and_stolen_presentation` (i) |
| Presentation for another register | refused | wrong `aud` | `test_kb_with_wrong_aud` (u) |
| Disclosure added or removed after signing | refused | `sd_hash` mismatch | `test_disclosure_added_after_signing_breaks_sd_hash` (u) |
| Disclosure that makes `cnf` or `status` selective | refused | protected claim | `test_reject_selective_subclaim_in_protected_claim` (u) |
| Delegation revoked | refused for every call from `ttl` after the revocation | status list | `test_revocation_denies_access_after_ttl` (i) |
| Delegation revoked, HTTP cache between register and municipality | refused from `ttl` after the revocation | the response's `Age` counts, plus one second for rounding; a cache that serves expired responses (grace) gives bridging until `exp` | `test_http_cache_cannot_extend_revocation_window` (u), `test_later_waiter_refreshes_stale_download` (u) |
| Municipality unreachable, cache valid | allowed from cache until `exp` | bridging | `test_status_cache_bridges_network_error_but_not_invalid_token` (u) |
| Municipality unreachable, no cache | refused | status unknown | `test_status_unknown_when_offline_without_cache` (u) |
| Delegation from the municipality of Elsweerd | refused without network traffic | issuer not trusted | `test_reject_untrusted_issuer_without_network` (u) |
| Metadata with a different `issuer` | refused | metadata mismatch | `test_metadata_issuer_must_match` (u) |
| Agent key blocked | delegation revoked, new request refused | emergency stop | `test_emergency_stop_blocks_key` (i) |
| Bram (intake) delegates reading income | issuance refused | not authorized himself | `test_authority_of_the_caseworker_limits_the_delegation` (u) |
| Audit record modified or omitted | chain breaks | hash chain | `test_changed_record_breaks_the_chain` (u) |
| Audit line half written (full volume, crash) | line rolled back, chain intact | `fsync` before the chain moves on | `test_restore_partial_log_entry` (u) |
| Audit log missing, empty or lacking an expected record | demo fails | evidence incomplete | `test_verify_log_requires_existing_populated_and_complete_log` (u) |
| MCP protocol error or tool error at the registry | agent reports an error, not a refusal | separate kind | `test_tool_node_distinguishes_denial_protocol_error_and_tool_error` (u) |

(u) `tests/unit/`, (i) `tests/integration/`. The full overview per OWASP risk is in
[docs/DREIGINGSMODEL.md](docs/DREIGINGSMODEL.md) (Dutch); the design choices, the standards and the
relation to the EUDI wallet and the Dutch NL GOV profiles are in [docs/ONTWERP.md](docs/ONTWERP.md)
(Dutch).

## Choices and deviations

- SD-JWT and the status list are a small in-house implementation on `joserfc`, with the test
  vectors from RFC 9901 and the status list draft. The existing Python library follows an older
  draft and has no SD-JWT VC profile or status list; the trade-off is in the design document.
- SD-JWT VC and Token Status List are Internet-Drafts (draft-19 and draft-21 on 17 October 2026).
  The wire formats may still change.
- Issuance and presentation follow the structure of OpenID4VCI and OpenID4VP (proof of
  possession, nonce, `aud`) but not the messages, to keep the essence visible.
- Consent at the municipality is HTTP Basic. The point of the demo is the credential and the
  verification elsewhere; the employee's login at her own organization is deliberately simple.
- The demo runs over HTTP inside Compose with an explicit opt-in (`ALLOW_HTTP=1`); the verifier
  then only allows origins that appear as `iss` on the trust list. The specification requires
  `https`.

## What this does not solve

- Whoever holds the agent's private key can act within the delegation until the emergency stop
  propagates through the status list. In production that key belongs in an HSM, TPM or key vault.
- Whoever holds the issuer key can forge every delegation and every status list. Recovery requires
  ending trust in that key; the demo does not rotate it.
- Revocation is not immediate: a call that starts within `ttl` seconds of the revocation may still
  go through, and with an unreachable municipality that bound moves to the `exp` of the cached
  status token. `ttl` and the token's validity are the knobs.
- All presentations of one delegation can be linked (same `jti` and key). That is intended here, but
  differs from citizen credentials.
- Within its delegation the model can produce nonsense, and data it legitimately reads can end up in
  its output. Data minimisation and output control are separate concerns.
- The agent chooses which claims it discloses. The registry requires what it needs but does not
  refuse a presentation for disclosing more (for example `caseworker`).
- The registry only guards its own tools. The local tool `read_case` reads the municipality's
  case file without a credential; authorization on the municipality's own case files is outside
  what this repository demonstrates.
- The trust list is a local file. In production it is a governed trust registry.
- The address check before the connection and the connection itself are two DNS lookups; DNS
  rebinding is outside this demo.
- Agents mandating other agents are outside this demo; the credential has no delegation chain.

## Repository

| Path | Content |
|---|---|
| `src/delegation_proof/sdjwt.py` | SD-JWT: issuance, disclosures, decoys, presentation, key-binding JWT, verification per RFC 9901 §7.1 |
| `src/delegation_proof/status_list.py` | Token Status List: bit string, compression, creating and reading tokens |
| `src/delegation_proof/issuer/` | Municipality of Lindevoort: consent screen, caseload and roles, issuance, status list, emergency stop, audit |
| `src/delegation_proof/holder/` | The agent: key pair, credential, presentation per call, MCP connection, planner, LangGraph |
| `src/delegation_proof/verifier/` | Income register: MCP tools behind a gateway, trust list, JWKS and status cache, nonces, audit |
| `src/delegation_proof/demo.py` | Orchestration of the six scenarios and the evidence table |
| `tests/` | 302 unit tests, 14 integration tests against the real chain |
| `docs/` | Design and threat model (Dutch) |

Quality: `ruff`, `ty`, `pytest`, the Compose chain and gitleaks in CI. Versions are pinned
exactly: `uv.lock`, images by digest, GitHub Actions by commit.

## About

Built by Michael Owen Meijer ([Oomny B.V.](https://www.oomny.nl)), senior identity architect and AI
engineer for government and cloud. All names, cases and amounts in this repository are fictional.
Delegation here describes technical permissions. It has no legal effect under Dutch administrative law.

License: [EUPL-1.2](LICENSE).
