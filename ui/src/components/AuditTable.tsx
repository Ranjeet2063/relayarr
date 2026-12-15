import { useEffect, useRef, useState } from "react";
import { ArrowUpRight, Film, FlaskConical, RefreshCw, Search, Tv, X } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api, fmtRelativeTs, fmtTs } from "@/api";
import { AuditEventDialog, actionLabel, eventIds, formatSeasons } from "@/components/AuditEventDialog";

const METHODS = ["", "GET", "POST", "PUT", "DELETE"];
const CALLERS = ["", "radarr", "sonarr", "tautulli", "admin", "unknown"];

export interface KindOption { value: string; label: string }

const PAGE_SIZE = 50;

/** Filterable audit table with pagination, detail popup, and responsive mobile cards. */
export function AuditTable({ presetKind, kindOptions, showCallerFilter = true, presetCaller, activity = false, onTestTitle, onOpenService }: {
  presetKind: string;
  kindOptions: KindOption[];
  showCallerFilter?: boolean;
  presetCaller?: string;
  /** Simplified requester view (Activity page): time / who / what / decision / status. */
  activity?: boolean;
  onTestTitle?: (service: "radarr" | "sonarr", id: number) => void;
  onOpenService?: (service: string) => void;
}) {
  const [counts, setCounts] = useState<Record<string, number>>({});
  const [events, setEvents] = useState<any[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<any | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [kind, setKind] = useState(presetKind);
  const [method, setMethod] = useState("all");
  const [caller, setCaller] = useState("all");
  const [q, setQ] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  async function fetchPage(offset: number, append: boolean) {
    try {
      const r = await api.audit(
        kind ? kind : undefined,
        PAGE_SIZE,
        {
          method: method === "all" ? undefined : method,
          caller: activity ? (caller !== "all" ? caller : presetCaller) : showCallerFilter && caller !== "all" ? caller : presetCaller,
          q: activity ? undefined : q.trim() || undefined,
          offset,
        }
      );
      const batch = r.events || [];
      setEvents((prev) => (append ? [...prev, ...batch] : batch));
      setHasMore(batch.length === PAGE_SIZE);
      setCounts(r.counts || {});
    } catch (e) {
      toast.error(String(e));
    }
  }

  async function load() {
    await fetchPage(0, false);
  }

  async function loadMore() {
    setLoadingMore(true);
    try {
      await fetchPage(events.length, true);
    } finally {
      setLoadingMore(false);
    }
  }

  useEffect(() => {
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(load, 250);
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [kind, method, caller, q]);

  const filtered = kind !== presetKind || method !== "all" || caller !== "all" || q.trim() !== "";
  const visibleEvents = activity && q.trim()
    ? events.filter((e: any) => [e.title, e.requested_by, e.reason, e.rule_name, e.profile_applied].some((v) => String(v || "").toLowerCase().includes(q.trim().toLowerCase())))
    : events;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        {activity ? (
          <>
            <Select value={caller} onValueChange={setCaller}>
              <SelectTrigger className="w-36"><SelectValue placeholder="Type" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All types</SelectItem>
                <SelectItem value="radarr">Movies</SelectItem>
                <SelectItem value="sonarr">Series</SelectItem>
              </SelectContent>
            </Select>
            <Select value={kind === presetKind ? "all" : kind} onValueChange={(v) => setKind(v === "all" ? presetKind : v)}>
              <SelectTrigger className="w-44"><SelectValue placeholder="Status" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All statuses</SelectItem>
                <SelectItem value="success">OK</SelectItem>
                <SelectItem value="denied">Blocked</SelectItem>
                <SelectItem value="auth-failed">Rejected (bad key)</SelectItem>
              </SelectContent>
            </Select>
          </>
        ) : (
          <Select value={kind} onValueChange={setKind}>
            <SelectTrigger className="w-52"><SelectValue placeholder="Kind" /></SelectTrigger>
            <SelectContent>
              {kindOptions.map((o) => <SelectItem key={o.value} value={o.value}>{o.label}</SelectItem>)}
            </SelectContent>
          </Select>
        )}
        {!activity && (
          <Select value={method} onValueChange={setMethod}>
            <SelectTrigger className="w-36"><SelectValue placeholder="Method" /></SelectTrigger>
            <SelectContent>{METHODS.map((m) => <SelectItem key={m} value={m || "all"}>{m || "any method"}</SelectItem>)}</SelectContent>
          </Select>
        )}
        {!activity && showCallerFilter && (
          <Select value={caller} onValueChange={setCaller}>
            <SelectTrigger className="w-44"><SelectValue placeholder="Caller" /></SelectTrigger>
            <SelectContent>{CALLERS.map((c) => <SelectItem key={c} value={c || "all"}>{c || "any caller"}</SelectItem>)}</SelectContent>
          </Select>
        )}
        <div className="relative">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input className="w-64 pl-8" placeholder={activity ? "Search title or person…" : "Search route, reason, caller…"} value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {filtered && (
          <Button variant="ghost" size="sm" onClick={() => { setKind(presetKind); setMethod("all"); setCaller("all"); setQ(""); }}>
            <X className="size-4" /> Clear
          </Button>
        )}
        <Button variant="outline" size="sm" onClick={load}><RefreshCw className="size-4" /> Refresh</Button>
      </div>
      {!activity && (
        <p className="text-xs text-muted-foreground">
          Counts: {Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(" · ") || "none yet"}
        </p>
      )}
      {(activity ? visibleEvents.length === 0 : events.length === 0) ? (
        <p className="text-sm text-muted-foreground">
          {filtered ? "No events match these filters." : "No events recorded yet."}
        </p>
      ) : activity ? (
        <>
        {/* Mobile stacked cards */}
        <div className="flex flex-col gap-2 md:hidden">
          {visibleEvents.map((e: any, i: number) => {
            const { previewId } = eventIds(e);
            const ok = e.kind === "success" && e.status >= 200 && e.status < 300;
            const blocked = e.kind === "denied" || e.kind === "auth-failed";
            return (
              <div
                key={i}
                className="flex cursor-pointer items-start gap-3 rounded-lg border p-3 transition-colors hover:bg-muted/50"
                onClick={(ev) => {
                  if ((ev.target as HTMLElement).closest("a,button,input,select,[role=switch]")) return;
                  setSelectedEvent(e);
                }}
              >
                {e.poster_url ? (
                  <img src={e.poster_url} alt="" className="h-16 w-11 shrink-0 rounded object-cover" loading="lazy" />
                ) : (
                  <span className="flex h-16 w-11 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
                    {e.caller === "sonarr" ? <Tv className="size-4" /> : <Film className="size-4" />}
                  </span>
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex items-start justify-between gap-2">
                    <span className="font-medium leading-snug">
                      {e.title || (blocked ? actionLabel(e) : e.reason)}
                    </span>
                    <Badge variant={ok ? "default" : "destructive"} className={ok ? "bg-success text-success-foreground shrink-0" : "shrink-0"}>
                      {ok ? "OK" : e.status}
                    </Badge>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {blocked && e.title ? `${actionLabel(e)} · ` : ""}
                    {e.requested_by ? `${e.requested_by} · ` : ""}{fmtRelativeTs(e.ts)}
                  </p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    {e.upgraded ? (
                      <Badge className="gap-1 text-xs"><ArrowUpRight className="size-3" />{e.profile_applied || "Upgraded"}{e.rule_name ? ` · ${e.rule_name}` : ""}</Badge>
                    ) : e.profile_applied ? (
                      <Badge variant="secondary" className="text-xs">Kept {e.profile_applied}</Badge>
                    ) : blocked ? (
                      <Badge variant="outline" className="border-destructive/40 text-xs text-destructive">{actionLabel(e)}</Badge>
                    ) : null}
                    {onTestTitle && (e.caller === "radarr" || e.caller === "sonarr") && previewId ? (
                      <Button type="button" variant="outline" size="xs" className="ml-auto gap-1" onClick={() => onTestTitle(e.caller, previewId)}>
                        <FlaskConical className="size-3" /> Test
                      </Button>
                    ) : null}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
        {/* Desktop table */}
        <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Time</TableHead>
              <TableHead>Requested by</TableHead>
              <TableHead>Title</TableHead>
              <TableHead>Decision</TableHead>
              <TableHead>Status</TableHead>
              {onTestTitle && <TableHead className="w-10"><span className="sr-only">Test</span></TableHead>}
            </TableRow>
          </TableHeader>
          <TableBody>
            {visibleEvents.map((e: any, i: number) => {
              const { tmdbId, previewId } = eventIds(e);
              const tmdbUrl = tmdbId ? `https://www.themoviedb.org/${e.caller === "sonarr" ? "tv" : "movie"}/${tmdbId}` : null;
              const typeLabel = e.caller === "radarr" ? "Movie" : e.caller === "sonarr" ? "Series" : null;
              const ok = e.kind === "success" && e.status >= 200 && e.status < 300;
              const blocked = e.kind === "denied" || e.kind === "auth-failed";
              return (
                <TableRow
                  key={i}
                  className="cursor-pointer"
                  title="Click for full event details"
                  onClick={(ev) => {
                    if ((ev.target as HTMLElement).closest("a,button,input,select,[role=switch]")) return;
                    setSelectedEvent(e);
                  }}
                >
                  <TableCell className="whitespace-nowrap text-muted-foreground" title={fmtTs(e.ts)}>
                    {fmtRelativeTs(e.ts)}
                  </TableCell>
                  <TableCell>
                    {e.requested_by ? (
                      e.seerr_user_url ? (
                        <a href={e.seerr_user_url} target="_blank" rel="noreferrer" className="hover:underline" title="View Seerr profile">{e.requested_by}</a>
                      ) : e.requested_by
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <span className="flex items-center gap-2.5">
                      {e.poster_url ? (
                        <img src={e.poster_url} alt="" className="h-14 w-9 shrink-0 rounded object-cover" loading="lazy" />
                      ) : (
                        <span className="flex h-14 w-9 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
                          {e.caller === "sonarr" ? <Tv className="size-4" /> : <Film className="size-4" />}
                        </span>
                      )}
                      <span className="flex min-w-0 flex-col">
                        <span className="flex flex-wrap items-center gap-1.5">
                          {tmdbUrl ? (
                            <a href={tmdbUrl} target="_blank" rel="noreferrer" className="font-medium hover:underline" title="Open on TMDB">
                              {e.title || (blocked ? actionLabel(e) : e.reason)}
                            </a>
                          ) : (
                            <span className={e.title ? "font-medium" : "text-muted-foreground"}>{e.title || (blocked ? actionLabel(e) : e.reason)}</span>
                          )}
                          {e.title && e.year ? <span className="text-xs text-muted-foreground">({e.year})</span> : null}
                          {typeLabel && <span className="text-xs text-muted-foreground">· {typeLabel}</span>}
                        </span>
                        {blocked && e.title && (
                          <span className="text-xs text-destructive">{actionLabel(e)} blocked</span>
                        )}
                        {e.caller === "sonarr" && Array.isArray(e.seasons) && e.seasons.length > 0 && (
                          <span className="text-xs text-muted-foreground">{formatSeasons(e.seasons)} requested</span>
                        )}
                      </span>
                    </span>
                  </TableCell>
                  <TableCell>
                    {e.upgraded ? (
                      <div className="flex flex-col gap-0.5">
                        <Badge className="w-fit gap-1">
                          <ArrowUpRight className="size-3" />
                          {e.profile_applied || "Upgraded"}
                        </Badge>
                        {e.rule_name && <span className="text-xs text-muted-foreground">via {e.rule_name}</span>}
                      </div>
                    ) : e.profile_applied ? (
                      <div className="flex flex-col gap-0.5">
                        <Badge variant="secondary" className="w-fit">Kept {e.profile_applied}</Badge>
                        <span className="text-xs text-muted-foreground">{e.rule_name ? `via ${e.rule_name}` : "No rule matched"}</span>
                      </div>
                    ) : blocked ? (
                      <div className="flex flex-col gap-0.5">
                        <Badge variant="outline" className="w-fit border-destructive/40 text-destructive">
                          {e.kind === "auth-failed" ? "Auth failed" : "Policy blocked"}
                        </Badge>
                        <span className="text-xs text-muted-foreground">{actionLabel(e)}</span>
                      </div>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <Badge variant={ok ? "default" : "destructive"} className={ok ? "bg-success text-success-foreground hover:bg-success/90" : undefined}>
                      {ok ? "OK" : e.status}
                    </Badge>
                  </TableCell>
                  {onTestTitle && (
                    <TableCell>
                      {(e.caller === "radarr" || e.caller === "sonarr") && previewId ? (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              aria-label="Test against rules"
                              onClick={() => onTestTitle(e.caller, previewId)}
                            >
                              <FlaskConical className="size-4" />
                            </Button>
                          </TooltipTrigger>
                          <TooltipContent>Test against current rules</TooltipContent>
                        </Tooltip>
                      ) : null}
                    </TableCell>
                  )}
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        </div>
        </>
      ) : (
        <Table>
          <TableHeader><TableRow><TableHead>Time</TableHead><TableHead>Kind</TableHead><TableHead>Route</TableHead><TableHead>Method</TableHead><TableHead>Caller</TableHead><TableHead>Key fp</TableHead><TableHead>Status</TableHead><TableHead>Detail</TableHead></TableRow></TableHeader>
          <TableBody>
            {events.map((e: any, i: number) => (
              <TableRow key={i} className="cursor-pointer" onClick={() => setSelectedEvent(e)}>
                <TableCell className="whitespace-nowrap">{fmtTs(e.ts)}</TableCell>
                <TableCell>
                  <Badge variant={e.kind === "denied" || e.kind === "auth-failed" ? "destructive" : "secondary"}
                    className={e.kind === "success" ? "bg-success text-success-foreground hover:bg-success/90" : undefined}>
                    {e.kind}
                  </Badge>
                </TableCell>
                <TableCell className="font-mono text-xs">{e.route}</TableCell>
                <TableCell>{e.method}</TableCell>
                <TableCell>{e.caller}</TableCell>
                <TableCell className="font-mono text-xs">{e.key_fp || "—"}</TableCell>
                <TableCell>{e.status}</TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  <span className="flex items-center gap-2">
                    {e.poster_url && <img src={e.poster_url} alt="" className="h-8 w-5 shrink-0 rounded object-cover" loading="lazy" />}
                    <span className="truncate">{e.title ? `${e.title} — ${e.reason}` : e.reason}</span>
                  </span>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {hasMore && (
        <div className="flex justify-center pt-1">
          <Button variant="outline" size="sm" onClick={loadMore} disabled={loadingMore}>
            {loadingMore ? "Loading…" : "Load more"}
          </Button>
        </div>
      )}
      <AuditEventDialog
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onTestTitle={onTestTitle}
        onOpenService={onOpenService}
      />
    </div>
  );
}

export const REQUEST_KINDS: KindOption[] = [
  { value: "success,denied,auth-failed", label: "All request activity" },
  { value: "success", label: "Successful requests" },
  { value: "denied", label: "Blocked (policy)" },
  { value: "auth-failed", label: "Rejected (bad key)" },
];

export const ADMIN_KINDS: KindOption[] = [
  { value: "admin-denied,admin-login,admin-rules,admin-settings,admin-restart", label: "All admin activity" },
  { value: "admin-login", label: "Sign-ins" },
  { value: "admin-rules", label: "Rule changes" },
  { value: "admin-settings", label: "Settings changes" },
  { value: "admin-restart", label: "Restarts" },
  { value: "admin-denied", label: "Admin access denied" },
];
