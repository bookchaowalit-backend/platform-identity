# Shadow parity report, 2026-12-07

Measured at 2026-12-07T13:56Z. Source: `identity_shadow` log lines of
`platform-empire` service `tasks-api` on Railway (production). Nothing was changed
to produce this report.

**Verdict: the gate is not met yet.** PRODUCT.md asks for 100% match over 14 days
before cutover. The last fix (platform-identity#12, commit `cd7b1c5`) went live on
2026-12-07T12:27Z. If every line matches from then on, the 14 days end on
**2026-12-21T12:27Z**.

No line in the logs shows the two services giving different decisions. Every line
that is not a match is identity answering with an error (401, 429 or 503) or not
answering in time.

## How the numbers were read

- platform-empire mirrors each authorization decision to identity and logs one line:
  `identity_shadow outcome=match|mismatch|unreachable action=<permission>
  primary=<decision>/<reason> shadow=<decision>/<reason>`, or `shadow_status=<http
  status>` when identity answered with an error.
- Railway keeps about 30 days of logs. The oldest line found is
  2026-11-07T12:31:33Z. Shadow mode started earlier (2026-10-22, PRODUCT.md), so
  older lines are gone.
- Every line that is not a match was listed for the whole retention window
  (filter `identity_shadow -"outcome=match"`). Totals were counted only for
  2026-11-29T00:00Z to 2026-12-07T12:14Z, deduplicated by timestamp and message.

## Totals, 2026-11-29 to 2026-12-07T12:14Z

| Day (UTC) | Lines | match | mismatch | unreachable |
|---|---:|---:|---:|---:|
| 11-29 | 1,626 | 1,571 | 55 (54 × 401, 1 × 503) | 0 |
| 11-30 | 1,534 | 1,534 | 0 | 0 |
| 12-01 | 1,561 | 1,561 | 0 | 0 |
| 12-02 | 1,465 | 1,464 | 1 (503) | 0 |
| 12-03 | 1,520 | 1,519 | 0 | 1 |
| 12-04 | 1,663 | 1,663 | 0 | 0 |
| 12-05 | 1,696 | 1,696 | 0 | 0 |
| 12-06 | 1,635 | 1,634 | 0 | 1 |
| 12-07 (to 12:14Z) | 983 | 983 | 0 | 0 |
| **Total** | **13,683** | **13,625 (99.58%)** | **56** | **2** |

After the 401 burst (from 2026-11-29T15:00Z): 12,539 of 12,542 lines match
(99.976%).

## Every line that is not a match, 2026-11-07 to now

| Time (UTC) | Outcome | Action | What identity answered |
|---|---|---|---|
| 11-10 14:27:18, 14:27:27 | mismatch × 2 | `intake.x-post:read` | 429 |
| 11-11 02:00:16 | unreachable | `notifications.rule:read` | ReadTimeout |
| 11-11 07:04:53 | mismatch | `notifications.rule:read` | 503 |
| 11-11 11:53:55 | mismatch | `content.content-calendar:write` | 503 |
| 11-11 12:37:03 | mismatch | `offers.offer:read` | 503 |
| 11-11 13:52:01 | mismatch | `budgets.budget-plan:read` | 503 |
| 11-11 14:03:03, 17:33:58 | mismatch × 2 | `notifications.rule:read` | 503 |
| 11-13 04:00:24, 09:34:19 | mismatch × 2 | `notifications.rule:read` | 503 |
| 11-13 06:06:39 | mismatch | `finance-accounts.account:write` | 503 |
| 11-13 13:00:10 | unreachable | `notifications.rule:read` | ReadTimeout |
| 11-15 16:01:12 | unreachable | `notifications.notification:read` | ReadTimeout |
| 11-16 17:31:29, 19:04:57, 23:02:17 | unreachable × 3 | `notifications.rule:read` | ReadTimeout |
| 11-17 18:02:52 | unreachable | `notifications.rule:read` | ReadTimeout |
| 11-18 15:07:51, 15:38:10 | mismatch × 2 | `habits.habit:read` | 503 |
| 11-25 18:09:22 | mismatch | `goals.goal:read` | 503 |
| 11-29 13:00:55 | mismatch | (see note) | 503 |
| 11-29 14:32:38, 14:33:28, 14:40:37 | mismatch × 54 | ten finance cells | 401 |
| 12-02 04:01:20 | mismatch | (see note) | 503 |
| 12-03 13:03:42 | unreachable | `notifications.notification:read` | ReadTimeout |
| 12-06 00:01:16 | unreachable | `notifications.notification:read` | ReadTimeout |

Note: the actions of the 11-29 13:00 and 12-02 503 lines were not recorded in the
earlier count.

In all: 70 mismatches (54 × 401, 14 × 503, 2 × 429) and 9 unreachable. In every
case platform-empire allowed the request (`primary=allow/allowed`).

## Causes

- **401 on finance (54 lines, 11-29).** Identity's decide refused tokens that
  identity itself issues, which platform-empire accepts. Fixed in
  platform-identity#12 (`cd7b1c5`), live 2026-12-07T12:27Z. Checked the same day:
  the owner-web finance page called all ten finance cells and every decision
  matched. There was no finance traffic between 11-29 and the fix, so the fix has
  only a few hours of real traffic so far.
- **503 and ReadTimeout (23 lines).** Identity did not answer, or answered "service
  unavailable". These are availability problems, not different decisions. Seven of
  the nine timeouts fall in the first five minutes of an hour, on
  `notifications.*:read`, when the notification cron starts a run. That suggests
  a slow first request after idle. Not investigated.
- **429 on `intake.x-post:read` (2 lines, 11-10).** Identity's rate limit refused
  the request. Not investigated.

## What the traffic covers

- **Deny decisions:** 67 lines where platform-empire denied (`deny/no_permission`),
  on 11-11 and 11-18, across finance, health, time, diary, content, learning and
  other cells. Identity gave the same denial in all 67. No deny has been seen since
  11-18.
- **Since the fix (12:27Z to 13:56Z):** only matches. Actions seen: the
  notification cron (`notifications.notification:read/write`,
  `notifications.rule:read/write`), the ten finance cells (read), goals, habits,
  `content.campaign:read` and `health.health-metric:read`.
- **Not seen in the logs:** delegated tokens (`del`/`obo`), denial reasons other
  than `no_permission`, and writes outside notifications, budgets and content.

## Open questions for the owner

1. **Do errors count against the gate?** As written, "100% match" counts every 503,
   timeout and 429 as a failure. If the gate is meant to measure *decision*
   parity, then no decision has differed in the whole retention window, and only
   the availability gate (≥ 99.5% monthly) would apply to these lines.
2. **7 or 14 days?** DESIGN-2026-10-13.md (step 3) says 100% over 7 days;
   PRODUCT.md says 14 days. This report uses 14.
3. **The 503 and timeout pattern.** Investigate before cutover: once cells depend on
   identity, these become failed requests, not log lines.

## How to refresh

Railway MCP or dashboard, project `platform-empire`, service `tasks-api`:

- every non-match: filter `identity_shadow -"outcome=match"`
- every deny: filter `identity_shadow -"primary=allow"`
- totals: filter `identity_shadow`, read in windows of 4 hours or less, because one
  query returns at most 500 lines
