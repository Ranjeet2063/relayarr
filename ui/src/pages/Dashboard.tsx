import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  CircleFadingArrowUp,
  Film,
  ShieldAlert,
  Sparkles,
  Tv,
  XCircle,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api, fmtRelativeTs, fmtTs } from "@/api";
import { AuditEventDialog, CALLER_LABELS, SERVICE_ICONS, actionLabel } from "@/components/AuditEventDialog";
import { RelayarrLogo } from "@/components/RelayarrLogo";

const HEALTH_GROUPS = [
  { id: "seerr", label: "Seerr", iconSrc: "/admin/ui/icons/seerr.ico" },
  { id: "radarr", label: "Radarr", iconSrc: "/admin/ui/icons/radarr.ico" },
  { id: "sonarr", label: "Sonarr", iconSrc: "/admin/ui/icons/sonarr.ico" },
  { id: "tautulli", label: "Tautulli", iconSrc: "/admin/ui/icons/tautulli.ico" },
  { id: "tmdb", label: "TMDB", iconSrc: "/admin/ui/icons/tmdb.ico" },
  { id: "gateway", label: "Relayarr", isBrand: true },
];

export function StatusPage({ onNavigate, onOpenService, onTestTitle }: {
  onNavigate?: (tab: string) => void;
  onOpenService?: (service: string) => void;
  onTestTitle?: (service: "radarr" | "sonarr", id: number) => void;
} = {}) {
  const [data, setData] = useState<any>(null);
  const [checks, setChecks] = useState<any[] | null>(null);
  const [recentRequests, setRecentRequests] = useState<any[] | null>(null);
  const [recentBlocked, setRecentBlocked] = useState<any[]>([]);
  const [ruleStats, setRuleStats] = useState<{ enabled: number; total: number } | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.status().then(setData).catch((e) => setError(String(e)));

    api.setupCheck().then((r) => setChecks(r.checks || [])).catch(() => setChecks([]));
    api.audit("success", 5, { caller: "radarr,sonarr" })
      .then((r) => setRecentRequests(r.events || []))
      .catch(() => setRecentRequests([]));
    api.audit("denied,auth-failed", 5)
      .then((r) => setRecentBlocked(r.events || []))
      .catch(() => setRecentBlocked([]));
    Promise.all([api.rules("radarr"), api.rules("sonarr")])
      .then(([r, s]) => {
        const all = [...(r.rules || []), ...(s.rules || [])];
        setRuleStats({ enabled: all.filter((x: any) => x.enabled !== false).length, total: all.length });
      })
      .catch(() => setRuleStats(null));
  }, []);

  if (error) return <p className="text-sm text-destructive">Status could not be loaded. {error}</p>;
  if (!data) {
    return (
      <div className="flex flex-col gap-6" aria-busy="true" aria-label="Loading status">
        <Skeleton className="h-12 w-full rounded-xl" />
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Skeleton className="h-28 w-full rounded-xl" />
          <Skeleton className="h-28 w-full rounded-xl" />
          <Skeleton className="h-28 w-full rounded-xl" />
          <Skeleton className="h-28 w-full rounded-xl" />
        </div>
        <Skeleton className="h-64 w-full rounded-xl" />
      </div>
    );
  }

  const enabledRules = ruleStats?.enabled ?? data.rules_count ?? 0;
  const totalRules = ruleStats?.total ?? data.rules_count ?? 0;
  const alertsOn = !!data.notifications_configured;
  const act7 = data.activity_7d || { days: 7, total: 0, upgraded: 0, kept: 0, blocked: 0 };
  const upgradePct = act7.total > 0 ? Math.round((act7.upgraded / act7.total) * 100) : null;

  const isOptionalUnconfigured = (c: any) =>
    (c?.optional === true && c?.configured === false) || String(c?.name || "").toLowerCase() === "tautulli optional";
  const healthPills = HEALTH_GROUPS.map((g) => {
    const items = (checks || []).filter((c) => c.group === g.id);
    const loading = checks === null;
    const unconfigured = items.length > 0 && items.every(isOptionalUnconfigured);
    const ok = items.length > 0 && items.every((c) => c.ok);
    const fail = items.find((c) => !c.ok);
    return { ...g, loading, unconfigured, ok, detail: fail ? `${fail.name}: ${fail.detail}` : items.length ? "All checks passed" : "Checking…" };
  }).filter((p) => !p.unconfigured);
  const failingServices = healthPills.filter((p) => !p.loading && !p.ok);

  return (
    <div className="flex flex-col gap-6">
      {/* Live service health strip — tidy 2x3 grid on mobile, compact inline bar on desktop */}
      <div className="rounded-xl border bg-card px-3.5 py-3 sm:px-4 sm:py-2.5">
        <div className="mb-2.5 flex items-center justify-between gap-2 sm:hidden">
          <span className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Services</span>
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            {failingServices.length > 0 ? (
              <>
                <AlertTriangle className="size-3.5 text-destructive" />
                <span className="font-medium text-destructive">
                  {failingServices.length} issue{failingServices.length === 1 ? "" : "s"}
                </span>
              </>
            ) : (
              <>
                <CheckCircle2 className="size-3.5 text-success" />
                <span>All healthy</span>
              </>
            )}
          </span>
        </div>
        <div className="grid grid-cols-2 gap-2 sm:flex sm:flex-wrap sm:items-center">
          <span className="mr-1 hidden text-xs font-medium uppercase tracking-wide text-muted-foreground sm:inline">Services</span>
          {healthPills.map((p) => (
            <Tooltip key={p.id}>
              <TooltipTrigger asChild>
                <button
                  type="button"
                  onClick={() => onOpenService?.(p.id)}
                  className="flex w-full items-center justify-between gap-2 rounded-lg border bg-muted/25 px-2.5 py-2 text-xs font-medium transition-colors hover:bg-muted sm:w-auto sm:justify-start sm:gap-1.5 sm:rounded-full sm:bg-transparent sm:px-2.5 sm:py-1"
                >
                  <span className="flex min-w-0 items-center gap-1.5">
                    {"isBrand" in p && p.isBrand ? (
                      <RelayarrLogo className="size-3.5" />
                    ) : p.iconSrc ? (
                      <img src={p.iconSrc} alt="" className="size-3.5 shrink-0 rounded-[3px]" />
                    ) : null}
                    <span className="truncate">{p.label}</span>
                  </span>
                  {p.loading ? (
                    <span className="size-2 shrink-0 rounded-full bg-muted-foreground/40" />
                  ) : p.ok ? (
                    <span className="size-2 shrink-0 rounded-full bg-success" />
                  ) : (
                    <XCircle className="size-3.5 shrink-0 text-destructive" />
                  )}
                </button>
              </TooltipTrigger>
              <TooltipContent>{p.detail}</TooltipContent>
            </Tooltip>
          ))}
          <span className="ml-auto hidden items-center gap-1.5 text-xs text-muted-foreground sm:flex">
            {failingServices.length > 0 ? (
              <>
                <AlertTriangle className="size-3.5 text-destructive" />
                <span className="font-medium text-destructive">
                  {failingServices.length} service issue{failingServices.length === 1 ? "" : "s"}
                </span>
              </>
            ) : (
              <>
                <CheckCircle2 className="size-3.5 text-success" />
                <span>All healthy{alertsOn ? " · Alerts on" : ""}</span>
              </>
            )}
          </span>
        </div>
      </div>

      {/* 4-column KPI overview */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className={onNavigate ? "cursor-pointer transition-colors hover:border-foreground/20" : undefined} onClick={() => onNavigate?.("activity")}>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Requests (7d)</CardTitle>
            <Activity className="size-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{act7.total}</div>
            <p className="text-xs text-muted-foreground">
              {act7.upgraded} upgraded · {act7.kept} kept · {act7.blocked} blocked
            </p>
          </CardContent>
        </Card>

        <Card className={onNavigate ? "cursor-pointer transition-colors hover:border-foreground/20" : undefined} onClick={() => onNavigate?.("rules")}>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Upgrade rate (7d)</CardTitle>
            <Sparkles className="size-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{upgradePct !== null ? `${upgradePct}%` : "—"}</div>
            <p className="text-xs text-muted-foreground">
              {act7.total > 0 ? `${act7.upgraded} of ${act7.total} requests` : "No requests yet"}
            </p>
          </CardContent>
        </Card>

        <Card className={onNavigate ? "cursor-pointer transition-colors hover:border-foreground/20" : undefined} onClick={() => onNavigate?.("rules")}>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Active rules</CardTitle>
            <CircleFadingArrowUp className="size-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {enabledRules}
              <span className="text-sm font-normal text-muted-foreground"> / {totalRules}</span>
            </div>
            <p className="text-xs text-muted-foreground">
              Evaluated in priority order
            </p>
          </CardContent>
        </Card>

        <Card className={onNavigate ? "cursor-pointer transition-colors hover:border-foreground/20" : undefined} onClick={() => onNavigate?.("activity")}>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium">Blocked calls (7d)</CardTitle>
            <ShieldAlert className="size-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className={`text-2xl font-bold ${act7.blocked > 0 ? "text-destructive" : ""}`}>
              {act7.blocked}
            </div>
            <p className="text-xs text-muted-foreground">
              {act7.blocked > 0 ? "Policy blocks & auth failures" : "None in the last 7 days"}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Recent requests with posters & rule decisions */}
      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div>
            <CardTitle>Recent requests</CardTitle>
            <CardDescription>Latest movie and series requests.</CardDescription>
          </div>
          {onNavigate && <Button variant="outline" size="sm" onClick={() => onNavigate("activity")}>View all</Button>}
        </CardHeader>
        <CardContent>
          {recentRequests === null ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-14 w-full" />
              <Skeleton className="h-14 w-full" />
              <Skeleton className="h-14 w-full" />
            </div>
          ) : recentRequests.length === 0 ? (
            <p className="text-sm text-muted-foreground">No requests recorded yet.</p>
          ) : (
            <div className="divide-y">
              {recentRequests.map((e: any, i: number) => {
                const profileName = e.profile_applied || e.profile_submitted;
                return (
                  <div
                    key={i}
                    className="flex cursor-pointer items-center gap-3 rounded-md px-1.5 py-2.5 transition-colors hover:bg-muted/50 first:pt-2 last:pb-2"
                    onClick={(ev) => {
                      if ((ev.target as HTMLElement).closest("a,button")) return;
                      setSelectedEvent(e);
                    }}
                  >
                    {e.poster_url ? (
                      <img src={e.poster_url} alt="" className="h-12 w-8 shrink-0 rounded object-cover" loading="lazy" />
                    ) : (
                      <span className="flex h-12 w-8 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
                        {e.caller === "sonarr" ? <Tv className="size-4" /> : <Film className="size-4" />}
                      </span>
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="truncate font-medium">{e.title || e.reason}</span>
                        <span className="text-xs text-muted-foreground">· {e.caller === "sonarr" ? "Series" : "Movie"}</span>
                      </div>
                      <p className="text-xs text-muted-foreground" title={fmtTs(e.ts)}>
                        {e.requested_by ? `${e.requested_by} · ` : ""}{fmtRelativeTs(e.ts)}
                      </p>
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-0.5">
                      {e.upgraded ? (
                        <Badge variant="outline" className="gap-1 border-emerald-500/35 bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300">
                          <ArrowUpRight className="size-3" />{profileName || "Upgraded"}
                        </Badge>
                      ) : (
                        <Badge variant="outline" className="border-sky-500/35 bg-sky-500/15 text-sky-700 dark:bg-sky-500/20 dark:text-sky-300">
                          {profileName || "Default"}
                        </Badge>
                      )}
                      {e.rule_name && <span className="text-[11px] text-muted-foreground">{e.rule_name}</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Recently blocked requests */}
      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div>
            <CardTitle className="flex items-center gap-2">
              <ShieldAlert className="size-4 text-muted-foreground" />
              Recently blocked requests
            </CardTitle>
            <CardDescription>Blocked by policy or invalid credentials.</CardDescription>
          </div>
          {onNavigate && <Button variant="outline" size="sm" onClick={() => onNavigate("activity")}>View all</Button>}
        </CardHeader>
        <CardContent>
          {recentBlocked.length === 0 ? (
            <p className="text-sm text-muted-foreground">Nothing has been blocked recently.</p>
          ) : (
            <Table>
              <TableHeader><TableRow><TableHead>Time</TableHead><TableHead>Blocked request</TableHead><TableHead>Service</TableHead><TableHead>Result</TableHead></TableRow></TableHeader>
              <TableBody>
                {recentBlocked.map((e: any, i: number) => (
                  <TableRow
                    key={i}
                    className="cursor-pointer"
                    onClick={() => setSelectedEvent(e)}
                  >
                    <TableCell className="whitespace-nowrap text-muted-foreground" title={fmtTs(e.ts)}>{fmtRelativeTs(e.ts)}</TableCell>
                    <TableCell>
                      <span className="flex items-center gap-2.5">
                        {e.poster_url ? (
                          <img src={e.poster_url} alt="" className="h-11 w-7 shrink-0 rounded object-cover" loading="lazy" />
                        ) : e.title ? (
                          <span className="flex h-11 w-7 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
                            {e.caller === "sonarr" ? <Tv className="size-3.5" /> : <Film className="size-3.5" />}
                          </span>
                        ) : null}
                        <span className="flex min-w-0 flex-col">
                          <span className="font-medium leading-snug">
                            {e.title || actionLabel(e)}
                            {e.title && e.year ? <span className="ml-1 font-normal text-muted-foreground">({e.year})</span> : null}
                          </span>
                          {e.title && (
                            <span className="text-xs text-muted-foreground">{actionLabel(e)}</span>
                          )}
                        </span>
                      </span>
                    </TableCell>
                    <TableCell>
                      <span className="inline-flex items-center gap-1.5">
                        {SERVICE_ICONS[e.caller] && <img src={SERVICE_ICONS[e.caller]} alt="" className="size-4 rounded-[3px]" />}
                        {CALLER_LABELS[e.caller] || e.caller}
                      </span>
                    </TableCell>
                    <TableCell><Badge variant="destructive">{e.status}</Badge></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onTestTitle={onTestTitle}
        onOpenService={onOpenService}
      />
    </div>
  );
}
