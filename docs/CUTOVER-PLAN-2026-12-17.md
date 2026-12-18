# Identity cutover plan (2026-12-17)

Goal: every login and authorization decision comes from platform-identity, and the old
issuer in platform-empire (tasks-api) is switched off. tasks-api itself stays: it still
serves tasks, executions and the graph. Builds on [DESIGN-2026-10-13](DESIGN-2026-10-13.md) §7
(eight steps) and [SHADOW-PARITY-2026-12-07](SHADOW-PARITY-2026-12-07.md).

## Where we are

- Step 3 of 8 (shadow). Steps 0–2 are done: tasks-api publishes a JWKS and the cells accept
  `<CELL>_JWT_JWKS_URL`.
- Live on 2026-12-17: identity `/health` reports `decide_mode: shadow`, `/readyz` 200, discovery
  lists token exchange and `client_credentials` with `private_key_jwt`.
- Shadow parity since the 2026-12-07 fix (Railway logs, 2026-12-07 12:30Z to 2026-12-17 16:13Z):
  11,614 shadow decisions, **0 decision differences**, 54 non-matches that were all errors
  (48 × 503, 6 × ReadTimeout; tasks-api allowed the request each time).
- Cause of the 503s: `psycopg.pool discarding closed connection` (Neon closes idle
  connections). #15 ("test pooled connections before use", `300df48`) targets it. identity-api
  restarted 2026-12-17 14:09Z; confirm that this deploy carries #15.
- Data: users, tenants, memberships, roles, policies and delegations need **no copy**. identity
  reads and writes the same Neon `platform-empire` database, schema `platform`, as role
  `identity_api` (NOBYPASSRLS).

## Who still depends on the old issuer

| Consumer | Today | Target |
|---|---|---|
| ~34 cellkit cells (life-*, platform-*-api, notifications, offers …) | verify old tokens; decide goes to tasks-api | also trust identity (`<CELL>_JWT_IDENTITY_ISSUER` / `_JWKS_URL`), decide at identity |
| 10 finance cells + finance-api | both issuers | identity only |
| Book Platform services (communication, security, payment, credits) | identity only since 2026-10-29 | done |
| api-gateway (`GATEWAY_TRUSTED_ISSUERS`) | trusts both | identity only |
| owner-web (solo-web) | `EMPIRE_CELL_TOKEN` (78 scopes) + own Google client | token exchange at `/v1/token` |
| owner-mcp (180 scopes), legacy-mcp, remote MCP (Clerk OAuth) | old tokens / Clerk | identity |
| 51 automations (`contracts/automations/v1/automations.json` in platform-empire), 35 deploy targets, weekly `token-rotate` | old tokens | identity service clients |
| CRM (static tokens), content-knowledgehub-web (own token) | off the RS256 path | later |

## Steps (each with a gate and a rollback)

1. **Close shadow.** Owner gate (decision 2026-12-18): **14 consecutive days with 0 decision
   mismatches and 0 identity errors** (503, timeout, unreachable) that are not yet fixed; tests for
   tenant isolation, token expiry, a canary and its rollback before switching all; a check of all 51
   automations; any auth/authz problem restarts the 14-day count. #15 is very likely live (identity
   restarted 2026-12-17 14:09Z, no 503 since); gate start 2026-12-18, earliest pass after 2026-12-31.
   Measured daily by `empire-monitor` (platform-empire PR #54). Canary, measures, rollback commands
   and the automations checklist: [CANARY-AND-ROLLBACK](CANARY-AND-ROLLBACK.md); isolation and expiry tests: PR #17.
   Rollback: unset `IDENTITY_SHADOW_URL`.
2. **Decide at identity, one cell at a time** (step 4). Before it carries every cell: set
   `IDENTITY_RATE_LIMIT_MODE=postgres` and `IDENTITY_TRUSTED_PROXIES` (SCALE-READINESS P1;
   identity is single-replica with an in-memory replay cache). Gate per cell: error rate unchanged,
   p95 < 50 ms. Rollback: unset the cell's decide-only URL (`EMPIRE_DECIDE_URL`; cells use `EMPIRE_PLATFORM_URL` for executions too, see CANARY-AND-ROLLBACK P1).
3. **Every cell trusts both issuers.** Set `<CELL>_JWT_IDENTITY_ISSUER` / `_JWKS_URL`. Gate: health
   plus one authenticated read per cell. Rollback: unset.
4. **Move automations** (step 5). First lift the limits: `MAX_CLIENTS = 32` (51 automations),
   32 scopes per client (owner-mcp has 180, solo-web 78), clients kept in an env JSON (a redeploy per
   change) → a database registry or API keys (`identity.api_keys`, not built yet). Then move one
   automation at a time and stop `token-rotate`. Gate: each automation completes one run.
   Rollback: re-enable `token-rotate`; old tokens live 30 days.
5. **One login** (step 6): owner-web, the metadata APIs and remote MCP exchange at `/v1/token`;
   Clerk is dropped. Gate: the owner logs in on every channel. Rollback: flag back to the allowlist.
6. **Retire the old issuer.** Stop minting, wait 30 days (longest token), remove the old issuer from
   cells and gateway, change `iss` to the URL (decision I4), remove authz and JWKS code from
   platform-empire. Keep the old key in Infisical for 30 more days. Rollback: restore the variables.
7. **Later (steps 7–8):** split the database when the first external tenant arrives (owner
   decision I2); drop the old tables 30 days after, with a snapshot first.

## Needs the owner

- The gate definition in step 1 (decided 2026-12-18).
- Production deploys of identity (not GitHub-connected; `railway up`).
- One Google login per channel in step 5; maybe new Google OAuth clients for solo-web and MCP.
- Dropping Clerk.

Nobody needs a password reset: Google stays the only way people prove who they are.

## Tenant management: what is missing for a multi-customer product

identity already has per-product sign-up (SPEC-006, open since 2026-11-29), invitations, member
management with a last-owner guard, workspace suspend/reactivate/close, role templates, delegated
tokens and forced row-level security on `app.workspace_id`. Missing:

- sign-up and invitation acceptance never tested end to end in production;
- API keys and signing-key rotation (one kid);
- sign-up / admin pages, invitation emails;
- plans and quotas per workspace (only finance has paid audiences);
- PDPA export and delete;
- MFA policy and a second login provider;
- service-client limits (32 × 32, env JSON) and single-replica limits;
- workspace events.
