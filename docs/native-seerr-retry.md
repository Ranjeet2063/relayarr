# Native Seerr retry compatibility

> **Update (2026-12-13):** the Seerr request-scope layer this document describes has been removed. Sonarr now uses the same trust model as Radarr (caller key trusted; submitted profile/monitored seasons are the default; visual rules are the only quality determiner). The durable post-add job mechanics below still apply, with a frozen *intent* (tvdb/seasons/profile from the proven add) replacing the frozen scope. Historical recovery procedures referencing scope DBs are kept for pre-removal journal forensics.


## Verified caller contract

Read-only inspection of the installed Seerr **3.5.1** package and compiled
`dist/routes/request.js`, `dist/entity/MediaRequest.js`, and
`dist/subscriber/MediaRequestSubscriber.js` confirmed:

- `POST /api/v1/request/:requestId/retry` requires `MANAGE_REQUESTS` and a
  `FAILED` request. It directly saves the same request as `APPROVED`, setting
  `modifiedBy`; it does **not** first save a pending state.
- `createdAt` stays unchanged. `updatedAt` is an `UpdateDateColumn`.
- The subscriber launches `sonarr.addSeries(...)` asynchronously. A later
  failure marks the request failed; an HTTP success on Retry alone does not
  establish backend acquisition success.

## Authorization rules

Fresh requests retain the existing creation-time window. An old approved request
may use a recent, nonfuture `updatedAt` plus a positive `modifiedBy.id` and
`media.id` as an explicit renewed approval snapshot. The window remains the
configured age limit (normally 300 seconds); creation timestamps are never
modified. This is **not a causal retry token or independent human authentication**:
the read-only Seerr API does not expose a dedicated approval-generation token.
The trusted approved request snapshot also supports a late explicit approval;
this mechanism cannot distinguish that approval from the Retry route.

The first admission freezes its deadline. Later saves cannot extend an active
attempt. An expired, uncompleted attempt can renew only with a matching durable
original request/media/TVDB/seasons/destination/profile-selection identity and
matching resolved profile. The raw explicit/default destination and profile
selection modes are frozen even when they resolve to equal values. Creation
time and root-folder selection are included in the identity binding. List and
detail reads must agree before admission; admission rechecks persistent state.
The adapter reclaims expired in-memory scopes rather than keeping a stale cache.

A completed request stays permanently consumed regardless of `updatedAt` or a
later native Retry. Retrying a failed caller after a successful, completed gateway
acquisition does not authorize a duplicate search.

**Migration limit:** expired legacy frozen rows that lack the new original
identity binding remain held. They cannot safely be retroactively assigned an
original media/selection contract. Baseline requests also remain excluded.
Neither the baseline nor existing scope/journal records should be deleted to
bypass these holds. A separate, explicitly authorized reconciliation decision
is required for such historical requests.

## Unknown outcomes

Before an existing-series mutation/search, the adapter checks started operations
for both the Sonarr series ID and the original add's TVDB identity, independent
of authorization hash. Before a new add, it checks the TVDB add identity.
A renewed approval or another request for the same identity cannot bypass an
old started journal merely by acquiring a different hash. No uncertain add or
search is replayed or silently marked done; old journal rows remain intact.

These conservative holds are intentional exceptions, not a promise that every
native Retry must succeed. No ingestion or network policy changes are involved.
The scope provider still sends GETs only; its Seerr key remains ADMIN-capable.

## Verification boundary

`tests/test_sonarr_native_retry.py` exercises the real provider and adapter over
loopback HTTP, including captured native Stick lookup/detail representations,
new-series add/refresh/search, same-process retry, restart, immutable drift,
expiry, completed replay and old uncertain journals. Unaired requested seasons
are monitored without dispatching EpisodeSearch. These are protocol fixtures,
not live native acquisition verification. Deployment and any historical
recovery are separate gates.
