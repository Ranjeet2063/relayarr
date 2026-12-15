# Native-compatible Sonarr add acknowledgment (Archived)

> **Update (2026-12-14):** The durable post-add follow-up worker (`sonarr_jobs`) has been retired. Because the Seerr request-scope layer was already removed on 2026-12-13, Relayarr now forwards `addOptions` (including `searchForMissingEpisodes`) natively to Sonarr on `POST /api/v3/series` — matching Radarr and direct Seerr → Sonarr behavior with zero background worker, zero `blocked` jobs, and zero reconciliation queue. This document is kept solely as historical context for pre-2026-12-14 journal forensics.

> **Update (2026-12-13):** the Seerr request-scope layer this document describes has been removed. Sonarr now uses the same trust model as Radarr (caller key trusted; submitted profile/monitored seasons are the default; visual rules are the only quality determiner).


## Contract and source

Pinned reference: Sonarr **4.0.20.3014**, `SeriesController.AddSeries` calls
`AddSeriesService.AddSeries` and returns `Created(series.Id)`; metadata loading
and post-add search are not response prerequisites. `SeriesScannedHandler`
performs post-add actions and queues searches after scanning. Seerr **3.5.1**
`SonarrAPI.addSeries` accepts a new-series response when it has an `id`.

Sources (read before implementation):
- https://github.com/Sonarr/Sonarr/blob/v4.0.20.3014/src/Sonarr.Api.V3/Series/SeriesController.cs
- https://github.com/Sonarr/Sonarr/blob/v4.0.20.3014/src/NzbDrone.Core/Tv/SeriesScannedHandler.cs
- https://github.com/seerr-team/seerr/blob/v3.5.1/server/api/servarr/sonarr.ts

Relayarr continues returning its existing HTTP200 series object (Seerr does not
require 201). It authenticates, freezes/verifies scope, constructs the trusted
add payload, records add intent, submits exactly once, validates the add and
readback, and commits durable follow-up responsibility **before** responding.
It does not wait for RefreshSeries or EpisodeSearch. Acceptance is not proof
that an episode was found, grabbed or imported. Pre-acceptance errors and
ambiguous adds still fail closed. There is no retry of an uncertain mutation.

Existing-series PUT remains a bounded monitoring update with readback; native
Seerr subsequently sends a separate MissingEpisodeSearch command. That command
selects approved episodes and returns the Arr command acknowledgment, not search
completion. No new refresh wait was added to either existing-series path.
Prevent-search adds consume the scope synchronously and create no follow-up.

## Durability and lifecycle

`sonarr_jobs` lives in the **same SQLite database** as the original operations
journal. Handoff atomically stores the validated add response on its started
operation and inserts a `pending` job. The original started operation remains
an identity-wide barrier until follow-up and scope consumption finish.

| Phase | Restart behavior |
|---|---|
| pending | Revalidate frozen authorization and backend; start one refresh |
| refresh_intent | Block: refresh may have been accepted |
| waiting | Poll only the persisted exact acknowledged RefreshSeries ID |
| search_intent | Block: one or more EpisodeSearch chunks may have been accepted |
| finishing | Block: scope consumption in the other DB may have succeeded |
| blocked | Operator reconciliation required; never retry automatically |
| done | No replay |

All follow-up exceptions move the job to blocked while retaining the original
started journal. Shutdown cancellation preserves safe pending/waiting phases;
restart blocks uncertain intent/finishing phases. Restart never renews the
persisted deadline: it is the earlier of scope expiry and acceptance time plus
SONARR_TIMEOUT. The worker also uses monotonic cancellation and explicit final
pre-dispatch deadline checks. Each mutation is preceded by live scope verification
and backend identity/profile/path/monitoring validation. Refresh completion and
exact target validation remain prerequisites for episode selection. Requested,
monitored, aired, missing, unqueued episode selection and 100-ID chunking remain.

One supervised task is owned by the Sonarr Starlette lifespan; the combined
gateway explicitly enters that mounted application's lifespan. Shutdown cancels
and joins the task. A private sibling `.worker.lock` advisory flock prevents
another process from running this journal concurrently; a second owner refuses
startup. Do not unlink that lock file while any instance is running. Production
must run the provided CLI with lifespan enabled, one process and persistent state.
A transient event only wakes the worker; the database, not the event/task, owns
responsibility. Jobs are processed serially with no new infrastructure or deps.
Slow metadata work does not hold the global caller mutation lock. The started
identity journal prevents same-series callers from racing the worker.

## Operational inspection / rollback

Read `sonarr_jobs.key,phase,data` privately and correlate its key with operations;
data contains the scoped identity and series response and is not public logging.
Failure logs retain redacted stage/exception/frame coordinates and use the route
`scoped-followup`, method `internal`. A successful add response remains successful
if later acquisition fails. Blocked jobs need operator attention; they are not
silently reported as completed acquisitions.

Back up the Sonarr journal and scope DB consistently before rollout/reconciliation.
Rollback must preserve both current DBs, including the new table; never restore
an old journal snapshot or delete started rows to permit a retry. Legacy images
will safely reject pending started identities but will not process these jobs;
resume the candidate or reconcile explicitly. No automatic legacy-job migration
is performed: a legacy started row has insufficient checkpoint evidence.

## Exact request1952 recovery is separate

This code does not change production or recover request1952. Its legacy started
add key is `4e5b2f779842a60a0459fe2dc5f6c9319737228a3ec847781ea0b12aed13701b`,
subject `sonarr:new:278518:ca06eb748ae6011eb62187beb77b84e61ee7819a98e8ed77ddffa4a481d63989`.
The confirmed series is771, TVDB278518, profile9, service0, season13. Frozen
expiry1793549813.0 is historical; do not widen it or manufacture a queued job.

After independent review and verified deployment, the recovery owner must:
1. Re-read exact Seerr request1952, identity, scope and any renewed approval;
   inspect current files, queue, monitoring and retained Sonarr commands.
2. Back up and audit the exact original journal/scope/immutable identity. Rebuild
   its key and corroborate the successful add and historical failure stage.
   Reconcile only the proven add outcome, never erase uncertainty or repeat adds.
3. Preserve acquisition's uncompleted scope. The existing native-retry provider
   may renew an expired uncompleted scope only with its immutable original identity
   and the pinned Failed→Approved retry snapshot; a new scope hash must not hide
   any unresolved old add/search. Do not manually alter timestamps or status.
4. Once old uncertainty is reconciled and the live code verified, submit supported
   native Retry for **1952 once**, with same-origin CSRF and an exclusive durable
   attempt marker. The series already exists, so expect native PUT then the
   separate MissingEpisodeSearch flow, not a second new add or new async job.
5. Verify request state/linkage plus exact EpisodeSearch command and requested
   season effects. HTTP200 is acceptance, not search completion or availability.
   Ambiguous retry outcomes must be investigated with reads, never repeated.

## Verification boundaries

Tests use HTTP/ASGI fixtures and real persistent SQLite state; they are not live
Seerr/Sonarr acquisition proof. The slow-refresh regression was RED on baseline
(caller timeout while waiting) and GREEN after durable handoff. Existing protocol
coverage is retained with explicit lifespan/drain and acceptance-vs-completion
assertions. Independent review and packaged nonroot/read-only/network-none
verification remain separate rollout gates.
