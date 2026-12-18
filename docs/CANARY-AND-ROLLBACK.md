# Canary and rollback (2026-12-18)

How the identity cutover moves from shadow to live, one small step at a time. Every step has a
rollback that works in minutes. Builds on [CUTOVER-PLAN-2026-12-17](CUTOVER-PLAN-2026-12-17.md)
and the owner decision of 2026-12-18 on the gate.

## The gate (owner decision 2026-12-18)

Before any cell decides at identity, all of these must be true:

1. **14 consecutive days** (whole UTC days) with **0 decision mismatches** and **0 identity errors**
   (non-200 such as 503, timeout, unreachable, invalid answer) that are not yet fixed. A day with no
   shadow comparisons does not count.
2. Tests pass for tenant isolation, token expiry, a canary and its rollback (this document, step C1)
   before every cell is switched.
3. All 51 automations are checked against the identity limits (checklist below).
4. **Any auth/authz problem restarts the 14-day count**, including a problem found outside the
   shadow comparison. Record it so the daily check sees it (as `empire_migrator`):
   `SELECT platform.record_identity_shadow('incident');`

### Where the gate is measured

- From the tasks-api deploy that carries platform-empire PR #54: `empire-monitor` (daily, 02:17)
  reads `platform.identity_shadow_daily` and prints `identity gate: N/14 clean days`. It warns the
  owner when yesterday or today had a failure (the count restarts) and once when 14 clean days are
  reached.
- Before that deploy: count the tasks-api log lines in Railway (project `platform-empire`, service
  `tasks-api`). These are the RailQL queries used on 2026-12-18:
  - all: `logs{"identity_shadow outcome="} rollup count`, with a step of 86400 s
  - failures: `logs{"identity_shadow outcome=" -"outcome=match"} rollup count`

### Status on 2026-12-18

| UTC day | comparisons | non-match | of which unreachable |
|---|---|---|---|
| 12-07 | 1,833 | 0 | 0 |
| 12-08 | 1,657 | 0 | 0 |
| 12-09 | 1,459 | 3 | 0 |
| 12-10 | 629 | 0 | 0 |
| 12-11 | 612 | 0 | 0 |
| 12-12 | 1,385 | 6 | 0 |
| 12-13 | 973 | 16 | 2 |
| 12-14 | 1,027 | 7 | 1 |
| 12-15 | 1,098 | 6 | 0 |
| 12-16 | 1,010 | 7 | 1 |
| 12-17 | 1,190 | 9 | 1 |
| 12-18 (to 02:46Z) | 193+ | 0 | 0 |

- There were 0 decision differences. Every non-match was identity failing to answer: a 503
  (`shadow_status=503`), or a `ReadTimeout`. tasks-api allowed each of those requests.
- The last non-match was at **2026-12-17 12:54:50Z**. identity-api restarted at 14:09Z with
  deployment `b72458dd`.
- Fix #15 (`300df48`, merged 14:02Z) is very likely in that deployment, but this is not proven:
  - The deployment was a CLI upload, created 6 minutes after the merge, so Railway records no
    commit for it.
  - Before it, identity logged `discarding closed connection` 6 to 14 times a day. Since it, that
    line has not appeared.
  - Since it there have been 0 HTTP 5xx and 584+ matches by 02:32Z on 12-18.
  - To make it certain, next time deploy from Git, or have `/health` report the commit.
- **Gate start: 2026-12-18. Earliest pass: after 2026-12-31 (the check on 2027-01-01).** This
  holds only if nothing fails.

## Prerequisites before the canary

The owner steps that switch P1, P2 and the client registry on, with checks and rollbacks:
[OWNER-STEPS-2026-12-18](OWNER-STEPS-2026-12-18.md).

These are found in the code; they do not change the gate.

| # | What | Why | Where |
|---|---|---|---|
| P1 | A decide-only URL in the cell (`EMPIRE_DECIDE_URL`, default `EMPIRE_PLATFORM_URL`) | Cells use one `EMPIRE_PLATFORM_URL` for `/v1/authz/decide`, `/v1/executions`, `/v1/executions/{id}/finish` and `/v1/graph/events`. identity serves only decide, so pointing `EMPIRE_PLATFORM_URL` at identity (as CUTOVER-PLAN step 2 says) would break every write | `platform-notifications-api` `src/solo_notifications/platform.py` (`HttpPlatform`), then cellkit |
| P2 | identity records the decisions it answers for a cell, but not the mirrored ones | In `IDENTITY_DECIDE_MODE=shadow` identity rolls back and records nothing. tasks-api records every decide in `platform.authorization_decisions`, and the daily check counts cross-workspace denials from that table. Switching identity to `record` while the mirror runs would record each mirrored decision twice. Proposal: the mirror sends a marker header and identity skips recording when it sees it | platform-empire `identity_shadow.py`, platform-identity `app.py` decide |
| P3 | `IDENTITY_RATE_LIMIT_MODE=postgres`, `IDENTITY_TRUSTED_PROXIES` | identity has a single replica with an in-memory replay cache (SCALE-READINESS P1) | identity-api variables |

## Which cell goes first

**Canary: `platform-notifications-api`** (Railway project `platform-notifications-api`, service
`notifications-api`). **Reads only** (`notifications.notification:read`, `notifications.rule:read`).

- Why: it has real traffic. In the shadow it accounts for about 99% of all comparisons (500 a
  day) and every one matched. A wrong read decision only delays a notification; no data changes.
  Writes keep going through tasks-api executions (P1).
- Risk: the owner's alerts (including `empire-monitor --notify`) go through this cell. The
  dispatcher (`notifications-dispatcher`) keeps its own token and path, so it is not moved in the
  canary.
- Not chosen first:
  - finance cells: money
  - life-* cells: too little traffic to prove anything (`health.health-metric:read` had a few
    calls a day)
  - api-gateway: every caller at once

## Steps, measures and rollback

Variables are set with the Railway CLI (`railway variable set KEY=VALUE -p <project> -s <service>
-e production`). Each change redeploys the service. Every rollback is one command and needs no code.

| Step | Change | Success measure (watch for) | Rollback |
|---|---|---|---|
| C0 | Gate passed; P1 to P3 merged and deployed | `empire-monitor` shows `identity gate: PASS` | none |
| C1 | `railway variable set EMPIRE_DECIDE_URL=https://identity-api-production-fad1.up.railway.app -p platform-notifications-api -s notifications-api -e production` | 48 h: notifications read error rate the same as the 7 days before; identity decide p95 < 50 ms (`http{service=identity-api path=/v1/authz/decide} rollup histogram(duration) \| p95`); 0 identity 5xx; the owner gets the daily alerts; cross-workspace denials still counted | `railway variable delete EMPIRE_DECIDE_URL -p platform-notifications-api -s notifications-api -e production` |
| C2 | The same variable on one cell at a time, low traffic first (life-*, then platform-*, then finance) | the same per cell, 24 h each | the same command for that cell |
| C3 | api-gateway `GATEWAY_TRUSTED_ISSUERS` keeps both issuers (CUTOVER-PLAN step 3) | health plus one authenticated read per cell | restore the previous value |
| C4 | Switch all: every cell decides at identity | 7 days unchanged | delete `EMPIRE_DECIDE_URL` on each cell; the tasks-api decide stays live until step 6 of the plan |

Stop and roll back at once when any of these happens:

- a decision differs from what tasks-api would have answered
- identity returns a 5xx
- p95 is 50 ms or more for 15 minutes
- the owner misses an alert

Then record the incident, which restarts the 14-day count:
`SELECT platform.record_identity_shadow('incident');`

The shadow mirror itself is switched off with
`railway variable delete IDENTITY_SHADOW_URL -p platform-empire -s tasks-api -e production`.

## Automations checklist (51)

From `contracts/automations/v1/automations.json` and `deployments.json` in platform-empire
(`5a13e28`, 2026-12-18). The identity limits in `src/platform_identity/service_clients.py`:

- **`MAX_CLIENTS = 32`**: all 51 automations do not fit, whatever the order.
- **32 scopes per client**: 9 automations have more.
- Clients are kept in `IDENTITY_SERVICE_CLIENTS_JSON`, so each change needs a redeploy.

Update 2026-12-18: the database registry (SERVICE-CLIENTS.md, "Database registry") lifts these
limits to 256 clients of 256 scopes, and a change no longer needs a redeploy. The text below
describes the limits before it.

So step 4 of the plan (move the automations) waits for a client registry in the database or for
API keys.

In the "where deployed" column, "token file" means the automation has no entry in
`deployments.json`: it reads its token from the token directory on the owner's machines, which
`token-rotate` refreshes. Tick the last column when the automation has completed one run on an
identity client.

| # | automation | scopes | where deployed | identity limit hit | moved |
|---|---|---|---|---|---|
| 1 | `task-sync` | 2 | token file on the owner machines | none | [ ] |
| 2 | `engagement-sync` | 4 | token file on the owner machines | none | [ ] |
| 3 | `gmail-review-sync` | 8 | token file on the owner machines | none | [ ] |
| 4 | `email-pipeline` | 3 | token file on the owner machines | none | [ ] |
| 5 | `sales-pipeline` | 2 | token file on the owner machines | none | [ ] |
| 6 | `decision-review` | 5 | token file on the owner machines | none | [ ] |
| 7 | `role-evidence` | 7 | token file on the owner machines | none | [ ] |
| 8 | `portfolio-seeder` | 56 | token file on the owner machines | **scopes 56 > 32** | [ ] |
| 9 | `recurring-gen` | 2 | Railway platform-empire/recurring-gen | none | [ ] |
| 10 | `reminder-worker` | 6 | Railway platform-notifications-api/notifications-dispatcher | none | [ ] |
| 11 | `overdue-reconciler` | 3 | token file on the owner machines | none | [ ] |
| 12 | `calendar-sync` | 2 | token file on the owner machines | none | [ ] |
| 13 | `role-router` | 43 | token file on the owner machines | **scopes 43 > 32** | [ ] |
| 14 | `reporting-reader` | 48 | Infisical /empire-platform | **scopes 48 > 32** | [ ] |
| 15 | `governance-reader` | 44 | token file on the owner machines | **scopes 44 > 32** | [ ] |
| 16 | `portfolio-reader` | 37 | token file on the owner machines | **scopes 37 > 32** | [ ] |
| 17 | `engagement-reader` | 4 | token file on the owner machines | none | [ ] |
| 18 | `dashboard-api` | 45 | token file on the owner machines | **scopes 45 > 32** | [ ] |
| 19 | `progress-rollup` | 32 | token file on the owner machines | none | [ ] |
| 20 | `today-web` | 5 | token file on the owner machines | none | [ ] |
| 21 | `legacy-mcp` | 17 | token file on the owner machines | none | [ ] |
| 22 | `owner-cli` | 34 | Infisical /empire-platform | **scopes 34 > 32**; extra audiences: crm-api, crm-income-api | [ ] |
| 23 | `decision-engine` | 4 | token file on the owner machines | none | [ ] |
| 24 | `paas-operator` | 2 | token file on the owner machines | none | [ ] |
| 25 | `decisions-publisher` | 1 | Railway life-decisions-api/decisions-api; Railway life-decisions-api/decisions-publisher | none | [ ] |
| 26 | `habit-autolog` | 2 | Railway life-habits-api/habits-autogrant | none | [ ] |
| 27 | `evening-checkin` | 6 | Cloudflare solo-empire-checkin | none | [ ] |
| 28 | `strava-sync` | 2 | token file on the owner machines | none | [ ] |
| 29 | `habits-publisher` | 1 | Railway life-habits-api/habits-api; Railway life-habits-api/habits-publisher | none | [ ] |
| 30 | `finance-notifier` | 2 | token file on the owner machines | none | [ ] |
| 31 | `goals-publisher` | 1 | Railway life-goals-api/goals-api; Railway life-goals-api/goals-publisher | none | [ ] |
| 32 | `time-publisher` | 1 | Railway life-time-api/time-api; Railway life-time-api/time-publisher | none | [ ] |
| 33 | `projects-publisher` | 1 | Railway life-projects-api/projects-api; Railway life-projects-api/projects-publisher | none | [ ] |
| 34 | `roles-skills-publisher` | 1 | Railway life-roles-skills-api/roles-skills-api; Railway life-roles-skills-api/roles-skills-publisher | none | [ ] |
| 35 | `accounts-web` | 12 | Vercel accounts-web | none | [ ] |
| 36 | `content-web` | 14 | Vercel solo-empire-content-frontend | none | [ ] |
| 37 | `operating-publisher` | 1 | Railway life-operating-cycles-api/operating-api; Railway life-operating-cycles-api/operating-publisher | none | [ ] |
| 38 | `cron-runner` | 3 | token file on the owner machines | none | [ ] |
| 39 | `event-hub` | 5 | token file on the owner machines | none | [ ] |
| 40 | `line-webhook-worker` | 4 | token file on the owner machines | none | [ ] |
| 41 | `x-feed-collector` | 7 | token file on the owner machines | none | [ ] |
| 42 | `x-feed-lake-export` | 3 | token file on the owner machines | none | [ ] |
| 43 | `catalog-export` | 2 | Railway data-schedules/registry-export | none | [ ] |
| 44 | `solo-web` | 78 | Vercel owner-web | **scopes 78 > 32** | [ ] |
| 45 | `deploy-verifier` | 13 | token file on the owner machines | none | [ ] |
| 46 | `platform-monitor` | 2 | token file on the owner machines | none | [ ] |
| 47 | `suanklang-leads` | 2 | Railway suanklang-demo/web | none | [ ] |
| 48 | `owner-mcp` | 180 | Cloudflare solo-empire-mcp-remote; Infisical /empire-platform | **scopes 180 > 32**; extra audiences: crm-api, crm-income-api | [ ] |
| 49 | `backlog-sync` | 4 | Infisical /empire-platform; Railway platform-empire/backlog-sync | none | [ ] |
| 50 | `stripe-reconciler` | 6 | Infisical /empire-platform; Railway platform-empire/stripe-reconcile | extra audiences: crm-income-api | [ ] |
| 51 | `hiring-radar` | 1 | Railway data-schedules/hiring-radar | extra audiences: crm-api | [ ] |

Totals:

- 9 automations over 32 scopes: `portfolio-seeder` 56, `role-router` 43, `reporting-reader` 48,
  `governance-reader` 44, `portfolio-reader` 37, `dashboard-api` 45, `owner-cli` 34, `solo-web` 78,
  `owner-mcp` 180.
- 4 automations need extra audiences beyond the platform: `owner-cli`, `owner-mcp`,
  `stripe-reconciler`, `hiring-radar`.
- 35 deploy targets: Railway 23, Infisical 5, Cloudflare 4, Vercel 3.
