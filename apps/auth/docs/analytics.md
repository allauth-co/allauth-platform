# Authentication analytics

AllAuth records native **authenticated activity**, rather than app engagement. A completed native sign-in, a valid native `get-session` request, or a successful authenticated native mutation can mark an identity active for a UTC day. Anonymous users, impersonation, and control/admin API requests do not generate activity. Organization activity requires a current member using an active organization or performing an authorized organization action.

Daily activity and actual identity creation/deletion facts live in each realm's PostgreSQL schema. They survive audit-log retention. Repeated polling records one row per identity/day, with bounded source flags and a bounded process cache. No tokens, cookies, passwords, IP addresses, user agents, or profile metadata enter the analytics tables. Deleted identities retain an ID and historical dates/counts; drill-downs return no deleted profile.

## Endpoints

The console requires a current, verified administrator session. Use `/api/auth/control` for platform accounts and `/api/projects/{slug}/auth/control` for the selected environment on the console origin. The server checks the session and administrator rights inside the selected project transaction. Project requests require a workspace owner or administrator, or a platform administrator. Protected workspaces require a platform administrator. Requests cannot choose a database schema or grant themselves a project role.

- `GET /api/auth/control/analytics` returns summary metrics, chart buckets, definitions and collection coverage.
- `GET /api/auth/control/analytics/entities` returns the exact identities represented by a cohort, with bounded pagination and safe current profiles.
- `GET /api/auth/control/analytics/history` returns a retention table or a user activity calendar. The project-scoped route also supports optional Stripe receipts. Its query parameters are described separately below.

Common query parameters:

| Parameter | Values | Default |
| --- | --- | --- |
| `entity` | `users`, `organizations` | `users` |
| `range` | `7d`, `30d`, `90d`, `6m` | `30d` |
| `bucket` | `day`, `week`, `month` | `day` |
| `end` | Inclusive UTC calendar date, `YYYY-MM-DD` | Today |
| `from`, `to` | Paired inclusive UTC dates overriding range/end; 1–186 days | Omitted |

Drill-down also accepts `cohort`, `limit` (1–100, default 25), `offset` (0–100000, default 0), and `q` (1–128 characters). Search is parameterized and wildcard characters are literal. `cohort` defaults to `active` and accepts every cohort below plus `all`.

Weeks start Monday. Calendar-month and week buckets are clipped at the selected window's edges. Each bucket compares to an immediately preceding interval of the same number of UTC days. Passing a chart point's `from`/`to` to drill-down reproduces its cohort exactly. Six months uses a calendar-month subtraction with month-end clamping, rather than assuming 180 days.

## Cohorts and coverage

| Cohort | Definition |
| --- | --- |
| Active | At least one observed authenticated activity day in the selected period. |
| New | Identity created in the selected period, whether active or inactive. |
| Retained | Active in both the selected period and its equally long preceding period. |
| Reactivated | Active now, inactive in the preceding period, with earlier observed activity. |
| Churned | Active in the preceding period with no observed activity now. This is authenticated inactivity, not confirmed customer churn. |
| First active | First observed activity now for an identity created after collection began but before this period. |
| Unknown | Active now without earlier observations, but created before collection began. Historical activity is unknown. |
| All | Currently existing nonanonymous identities, independent of selected dates. |

New includes inactive registrations, so it does not partition the active cohort. Cohorts retain historical deleted IDs; all includes only current identities. Identity counts are distinct within each bucket; daily totals must not be added to infer distinct weekly/monthly users.

Migration `006-analytics.sql` establishes the collection timestamp and imports surviving identities' actual creation dates. It does not infer past activity from current sessions or retained audit rows, and cannot reconstruct identities deleted before installation. Coverage explicitly distinguishes complete, partial and unknown periods. Metric `value` is the observed count; `complete:false` means absent historical collection can hide facts. In-progress current periods are labeled separately. Reactivated counts remain incomplete when active identities have unknown prior history.

Chart `values` are `null` for unknown or incomplete history, rather than fake zero. `observed` holds actual collected values for a distinct partial-data rendering. Hide unknown points; identify partial points clearly. Organization `traffic` and per-point sign-in fields are `null`: user sign-in attempts are not automatically attributed to an organization. User sign-in/failure traffic comes from canonical completion events and survives audit deletion. Pending MFA does not count as completed sign-in.

The summary and drill-down contracts are in `lib/control/analytics-types.ts`. Analytics facts have no automatic age-based pruning. Audit retention is controlled separately.

## History reports

The native console history route accepts one report per request. It rejects repeated or unknown parameters, bearer credentials, expired sessions and access outside the authorized realm. Responses have `Cache-Control: no-store`. Both authentication reports return inclusive UTC dates, the collection start, the first complete day and `through`, the earlier of yesterday and the selected end date. The response types are in `lib/control/analytics-history.ts`.

- `report=retention&entity=users&from=2024-01-01&to=2024-03-31` groups registrations by Monday week, clipped to the supplied 1–186 UTC days. Both dates are required. The optional entity selects `users` (default) or `organizations`. The denominator includes inactive and later deleted registrations. Each member can count once in each independent window of days 1–7, 8–14, 22–28 and 50–56 after their own creation date. Creation day is excluded.
- `report=user&userId=example&range=30d&end=2024-03-31` returns one day per date for an existing non-guest account. The required user ID is an exact match. The range uses the values above and defaults to `90d` when omitted. The console initially requests `30d`. The optional end date defaults to today. Missing, guest and deleted accounts return the same 404 response. No profile fields or raw event records are included.

For each retention row, `size` is null for a creation interval with incomplete coverage or one still in progress. Each cell returns a week number and a distinct retained count. Divide by the row size only when the cell is `complete`. A cell returns null for `retained` when the creation interval predates full coverage (`unknown`), the row has no registrations (`empty`), or the last registration date in the row has yet to finish that observation week (`pending`).

Calendar dates are marked `before-account`, `unknown`, `partial`, `in-progress` or `complete`. The `sources` list can include `sign-in`, `session` and `mutation` at most once each. An empty list indicates inactivity only on a complete day. Subscription status and seat counts do not establish paid amounts, so these reports include no revenue estimates.

## Optional Stripe receipts

Apply platform migration `043-tenant-revenue.sql` after tenant billing migration 028. Neither migration belongs in project schemas. Enable the existing Stripe customer integration and explicitly opt in with the top-level `revenueReporting` flag. Subscribe the existing signed webhook to `invoice_payment.paid`, `refund.created`, `refund.updated` and `refund.failed`. Allow reads of invoice payments, invoices, payment intents and refunds. See the [operator setup guide](../../../docs/content/docs/integrations/allauth-tenant-billing.mdx#report-stripe-subscription-receipts).

Call `GET /api/projects/{slug}/auth/control/analytics/history?report=revenue&from=2024-01-01&to=2024-01-31` using the selected project’s verified administrator session. The UTC interval includes both dates and permits 1–186 days. The project, live mode and activation period come from the locked project binding and stored integration. A new API key or reactivation starts a new period. No customer or payment identifiers are returned.

The contract in `lib/control/revenue-history.ts` returns `unsupported`, `disabled`, `waiting`, `incomplete` or `observed`. Only observed reports contain currency rows. Read `gross`, `refunded` and `net` as exact signed decimal integer strings in Stripe minor units. Each payment uses its paid timestamp. A successful refund uses its creation timestamp and may fall in a later interval. The pending count spans all tracked payments in the current activation period.

Reports rely on observed provider events. Check Stripe delivery history for gaps and replay failed events after correcting the cause. A refresh that cannot verify a tracked payment or all its refunds withholds totals until successful reconciliation. No entitlement decisions read these records. The public table retains the project, mode, activation time, hashed intent ID, currency, amounts, dates, pending count and synchronization state. It excludes raw webhook payloads, API keys, individual customer identifiers and card details. Project deletion cascades through the integration.

## Overview links

Selecting **MFA enrolled** opens the directory with `mfa=enrolled`. The
directory counts all accounts with MFA enabled, including accounts outside the
selected activity period. **OAuth applications** in an application environment
opens a read-only list of that environment’s registered clients. Client changes
require the project’s own verified administrator session.

On the platform, `totals.managedApplications` counts the clients managed by the
platform OAuth applications screen. Internal broker registrations remain in
`totals.applications`, which still counts every registered client. Project
overviews use `totals.applications` directly. Selecting a user or organization
in a cohort retains the application environment and workspace selection.
