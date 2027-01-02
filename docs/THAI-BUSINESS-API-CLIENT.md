# Service client for thai-business-api (prepared 2026-12-18, not applied)

Status: **prepared only**. Nothing here is registered in production. Registering a client changes
`IDENTITY_SERVICE_CLIENTS_JSON` on identity-api and needs a redeploy; that is the owner's step.

## Why

thai-business-api keeps its own usage and audit records (platform-backend-core `apikit`). Its background forwarder
copies them to platform-credits (`POST /v1/usage`, record only) and platform-security (`POST /v1/audit/events`).
Both verify an identity token, so the forwarder needs a service client, exactly like `posture-monitor`
([PLATFORM-SERVICES-CUTOVER.md](PLATFORM-SERVICES-CUTOVER.md), 2026-11-03). Forwarding stays off until the owner
sets the variables in thai-business-api.

## The entry

[`service-clients/thai-business-api.json`](service-clients/thai-business-api.json), to merge into the existing
`IDENTITY_SERVICE_CLIENTS_JSON` object (one more key; 32 clients at most):

| Field | Value | Why |
|---|---|---|
| `subject` | `4fc1e120-11d1-430c-8687-5ea3b9c32563` | new random UUID, used by no person and no other client |
| `workspace` | `PLATFORM_SYSTEM_WORKSPACE_ID` (the value, as for `posture-monitor`) | usage and audit land in the system workspace; API keys are not identity workspaces |
| `audiences` | `credits-api`, `security-api` | the two receivers; both must be in `IDENTITY_TOKEN_AUDIENCES` |
| `scopes` | `credits:usage-write`, `audit:write` | exactly what the forwarder asks for; no read, no spend, no admin |
| `public_key_pem` | public half from step 1 | identity never holds the private key |

`audit:write` is already mapped (`security.audit:write`). `credits:usage-write` is new: it must be in
`IDENTITY_SHARED_SCOPE_PERMISSIONS_JSON` before identity starts with this entry (identity refuses to start
otherwise). The map is generated from platform-empire `PLATFORM_SHARED_SCOPES`; the matching platform-empire pull
request adds `credits:usage-write` → `credits.usage:write` and `credits:usage-read` → `credits.usage:read`.
`tests/service/test_thai_business_api_client.py` checks this file against the parser and the scope rules.

## Owner steps (in order; each one is the owner's call)

1. **Key pair, on WSL** (the private key never leaves the secret store, never printed):

   ```bash
   d=$(mktemp -d) && chmod 700 "$d"
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/client.pem" 2>/dev/null
   openssl pkey -in "$d/client.pem" -pubout -out "$d/client.pub.pem"
   secret put /thai-business-api TBA_FORWARD_PRIVATE_KEY_PEM --file "$d/client.pem"   # deletes the file
   secret has /thai-business-api TBA_FORWARD_PRIVATE_KEY_PEM
   cat "$d/client.pub.pem"   # the public half: safe to show, goes into the entry
   ```

   If the WSL login may not write to Infisical, `secret put` keeps it in the owner-only pending store and
   `secret sync` moves it later; `secret run` can use it at once.
2. **Scope map**: merge and deploy the platform-empire pull request, then regenerate
   `IDENTITY_SHARED_SCOPE_PERMISSIONS_JSON` from it (`--skip-deploys`), as on 2026-11-03.
3. **Audiences**: confirm `credits-api` and `security-api` are in `IDENTITY_TOKEN_AUDIENCES` (add `credits-api`
   if missing, `--skip-deploys`).
4. **Register**: add the entry (with the public half and the system workspace id) to
   `IDENTITY_SERVICE_CLIENTS_JSON` with `--skip-deploys`, check the whole variable set offline with
   `Config.from_env` (it raises on any error and never echoes values), then redeploy identity-api from a clean
   `git archive main`.
5. **Check**: `/health` 200; a token request for `thai-business-api` (audience `credits-api`, scope
   `credits:usage-write`) answers 200; the same client asking for `credits:admin` answers `invalid_scope`.
   Then set the thai-business-api variables (its docs/platform-standard.md).

## Rollback

Remove the `thai-business-api` key from `IDENTITY_SERVICE_CLIENTS_JSON` and redeploy identity-api. Tokens already
issued live at most 600 s. Leaving the scope map entries in place is harmless (no other holder). Rotating the key:
repeat step 1 and 4 with the new public half; the old key stops working at the redeploy.
