# Owner steps for the identity cutover (2026-12-18)

What is merged but not running yet, and the exact steps that switch it on. Every
step names its check and its rollback. Builds on
[CANARY-AND-ROLLBACK](CANARY-AND-ROLLBACK.md) and [SERVICE-CLIENTS](SERVICE-CLIENTS.md).

Merged on 2026-12-18, all off until the steps below:

| What | PRs | Switch |
|---|---|---|
| P1 decide-only URL in cells | platform-notifications-api#17, platform-cellkit#35 | `EMPIRE_DECIDE_URL` per cell (canary C1) |
| P2 mirrored decides not recorded twice | platform-identity#19, platform-empire#55 | `IDENTITY_SHADOW_MIRROR_KEY` on identity and tasks-api |
| Database client registry (cutover step 4) | platform-identity#21, platform-empire#57 (migration 0014) | `IDENTITY_SERVICE_CLIENTS_DB=on` |

The mirror key already exists in Infisical: `/empire-platform` `IDENTITY_SHADOW_MIRROR_KEY`
(48 random characters, made with `secret ensure`). Never print it; pass it with `secret run`.

## Why step 1 is worth doing now

identity-api is deployed by hand (`railway up`, ADR-0006), so today's production image has
none of the code above. The 14-day gate started on 2026-12-18. If a deploy causes an
identity error, the count restarts. Deploying now costs at most a day of the count;
deploying after the gate passes would put the canary at risk of a restart instead.
The 2026-12-17 restart caused no comparison errors.

## 1. Deploy identity main (owner: production deploy)

```bash
cd <platform-identity clone> && git switch main && git pull --ff-only
rm -rf /tmp/identity-main && mkdir /tmp/identity-main
git archive main | tar -x -C /tmp/identity-main
cd /tmp/identity-main && railway up --path-as-root . -p platform-identity -s identity-api -e production
secret run --from /empire-platform:IDENTITY_SHADOW_MIRROR_KEY -- \
  sh -c 'railway variable set "IDENTITY_SHADOW_MIRROR_KEY=$IDENTITY_SHADOW_MIRROR_KEY" -p platform-identity -s identity-api -e production'
```

Check: `curl https://identity-api-production-fad1.up.railway.app/health` shows
`"decide_mode":"shadow"`; `/readyz` answers 200; Railway logs show no `identity_shadow
outcome=` warning in tasks-api for 30 minutes. In shadow mode the key header is ignored,
so nothing changes for callers.

Rollback: redeploy the previous deployment (`b72458dd`) in the Railway dashboard.

## 2. Mirror key on tasks-api

Only after tasks-api runs platform-empire#55 or later.

```bash
secret run --from /empire-platform:IDENTITY_SHADOW_MIRROR_KEY -- \
  sh -c 'railway variable set "IDENTITY_SHADOW_MIRROR_KEY=$IDENTITY_SHADOW_MIRROR_KEY" -p platform-empire -s tasks-api -e production'
```

Check: tasks-api `/health` 200; the next `empire-monitor` line still counts the day clean.
Rollback: `railway variable delete IDENTITY_SHADOW_MIRROR_KEY -p platform-empire -s tasks-api -e production`.

## 3. Migration 0014 (additive table)

Needs the migrator connection URL in Infisical (`/empire-platform`
`EMPIRE_DB_URL_EMPIRE_MIGRATOR`); today it lives only in the owner's `db.env`. Once it is
there an agent can run this step:

```bash
cd <platform-empire clone> && git switch main && git pull --ff-only
secret run --from /empire-platform:EMPIRE_DB_URL_EMPIRE_MIGRATOR -- \
  env EMPIRE_DB_MODE=hosted .venv/bin/empire-db migrate
```

`empire-db migrate` applies every pending file, so list them first (read-only) and stop if
anything other than `0014_identity_service_clients.sql` is pending. Check: as
`identity_api`, `SELECT count(*) FROM platform.identity_service_clients` answers 0.
Rollback (no rows yet): `DROP TABLE platform.identity_service_clients;` and delete its
`public.schema_migrations` row, as `empire_migrator`.

## 4. Database clients on

After step 3: `railway variable set IDENTITY_SERVICE_CLIENTS_DB=on -p platform-identity -s
identity-api -e production`. Check: the log line `service client registry: N clients`
and no `database read failed`. Then register automations one at a time with
`scripts/service_client_sql.py` (SERVICE-CLIENTS.md, "Database registry").
Rollback: `railway variable delete IDENTITY_SERVICE_CLIENTS_DB ...`.

## 5. P3: shared rate limit (before canary step C2)

Needs a database and serving role for the limiter, its migration and the list of Railway
proxy networks (`IDENTITY_TRUSTED_PROXIES`); see [SHARED-RATE-LIMIT](SHARED-RATE-LIMIT.md).
This is new infrastructure and new credentials, so it is the owner's to set up.

## 6. Canary (after the gate passes, earliest 2027-01-01)

CANARY-AND-ROLLBACK step C1: `EMPIRE_DECIDE_URL` on notifications-api, which must first run
platform-notifications-api#17 or later.
