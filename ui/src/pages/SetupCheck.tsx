import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, Loader2, MinusCircle, RefreshCw, XCircle, type LucideIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api } from "@/api";
import { RelayarrLogo } from "@/components/RelayarrLogo";
import { cn } from "@/lib/utils";

interface GroupDef {
  id: string;
  label: string;
  iconSrc?: string;
  isBrand?: boolean;
  icon?: LucideIcon;
  section?: string;
}

const GROUPS: GroupDef[] = [
  { id: "seerr", label: "Seerr", iconSrc: "/admin/ui/icons/seerr.ico", section: "seerr" },
  { id: "radarr", label: "Radarr", iconSrc: "/admin/ui/icons/radarr.ico", section: "radarr" },
  { id: "sonarr", label: "Sonarr", iconSrc: "/admin/ui/icons/sonarr.ico", section: "sonarr" },
  { id: "tautulli", label: "Tautulli", iconSrc: "/admin/ui/icons/tautulli.ico", section: "tautulli" },
  { id: "gateway", label: "Relayarr", isBrand: true },
];

const FALLBACK_GROUP: Array<[string, string]> = [
  ["radarr", "radarr"],
  ["sonarr", "sonarr"],
  ["tautulli", "tautulli"],
  ["rules", "gateway"],
];

function groupOf(check: any): string {
  if (check.group) return String(check.group);
  const name = String(check.name || "").toLowerCase();
  return FALLBACK_GROUP.find(([prefix]) => name.startsWith(prefix))?.[1] || "gateway";
}

const CHECK_LABELS: Record<string, string> = {
  "seerr backend online": "Server reachable",
  "seerr api key": "API key",
  "radarr in seerr": "Radarr server",
  "sonarr in seerr": "Sonarr server",
  "tautulli in seerr": "Tautulli server",
  "radarr backend online": "Server reachable",
  "sonarr backend online": "Server reachable",
  "tautulli backend online": "Server reachable",
  "radarr api key": "API key",
  "sonarr api key": "API key",
  "tautulli api key": "API key",
  "tautulli optional": "Optional integration",
  "settings file valid": "Settings file",
  "audit log readable": "Audit log",
  "rules file valid": "Rules file",
};

function checkLabel(c: any): string {
  const labelled = CHECK_LABELS[String(c.name || "").toLowerCase()];
  if (labelled) return labelled;
  const raw = String(c.name || "");
  return raw ? raw.charAt(0).toUpperCase() + raw.slice(1) : raw;
}

function formatVersion(raw?: string | null): string | null {
  const v = String(raw || "").trim();
  if (!v) return null;
  return v.startsWith("v") ? v : `v${v}`;
}

function groupVersion(checks: any[]): string | null {
  for (const c of checks) {
    if (c.version) return formatVersion(c.version);
  }
  return null;
}

/** Detail text to display alongside a check row. Returns empty string when a passing
 *  row's green check + label already say everything (avoids "✓ Online · Connected · Pass"). */
function checkDetail(c: any): string {
  const raw = String(c.detail || "").trim();
  const status = raw.match(/^status (\d+|None)$/);
  if (status) return c.ok ? "" : status[1] === "None" ? "No response" : `HTTP ${status[1]}`;
  if (/^\d+ rules$/.test(raw)) return `${raw} loaded`;
  if (c.ok && (raw === "" || raw.toLowerCase() === "ok" || raw.toLowerCase() === "connected")) return "";
  return raw || (c.ok ? "" : "Failed");
}

function isOptionalUnconfigured(c: any): boolean {
  return (c?.optional === true && c?.configured === false) || String(c?.name || "").toLowerCase() === "tautulli optional";
}

function groupSummary(_groupId: string, checks: any[]): string {
  const failed = checks.filter((c) => !c.ok);
  if (failed.length) return failed.map((c) => `${checkLabel(c)}: ${checkDetail(c) || "Failed"}`).join(" · ");
  if (!checks.length) return "No checks reported";
  const useful = [...new Set(checks.map(checkDetail).filter(Boolean))]
    .filter((detail) => !/^(connected|default at\b|points at\b)/i.test(detail));
  return useful.join(" · ");
}

export function SetupCheckPanel({ onJump }: { onJump?: (section: string) => void }) {
  const [checks, setChecks] = useState<any[] | null>(null);
  const [buildInfo, setBuildInfo] = useState<{ version?: string; revision?: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [open, setOpen] = useState<Record<string, boolean>>({});

  async function load() {
    setLoading(true);
    try {
      const [r, st] = await Promise.all([api.setupCheck(), api.status().catch(() => null)]);
      if (st?.version) setBuildInfo({ version: st.version, revision: st.revision });
      const cs = r.checks || [];
      setChecks(cs);
      setError(null);
      // Failed groups start expanded; passing groups start collapsed.
      setOpen(Object.fromEntries(GROUPS.map((g) => [
        g.id,
        cs.some((c: any) => groupOf(c) === g.id && !c.ok),
      ])));
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { load(); }, []);


  const grouped = GROUPS.map((g) => {
    const items = (checks || []).filter((c) => groupOf(c) === g.id);
    const unconfigured = items.length > 0 && items.every(isOptionalUnconfigured);
    return { def: g, items, unconfigured, ok: items.length > 0 && items.every((c) => c.ok) };
  });
  const failedGroups = grouped.filter((g) => g.items.length && !g.ok).length;
  const failedChecks = (checks || []).filter((c) => !c.ok).length;

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <div className="flex items-center gap-2">
              <CardTitle>System checks</CardTitle>
              {buildInfo?.version && (
                <Badge variant="outline" className="font-mono text-[11px] font-normal text-muted-foreground" title={buildInfo.revision ? `Build ${buildInfo.revision}` : undefined}>
                  v{buildInfo.version}{buildInfo.revision && buildInfo.revision !== "dev" ? ` · ${buildInfo.revision.slice(0, 7)}` : ""}
                </Badge>
              )}
            </div>
            <CardDescription>
              Service connectivity, API keys, Seerr servers, and local state.
            </CardDescription>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {checks && (failedChecks ? (
              <Badge variant="destructive" className="gap-1"><XCircle className="size-3.5" />{failedGroups} group{failedGroups === 1 ? "" : "s"} {failedGroups === 1 ? "needs" : "need"} attention</Badge>
            ) : (
              <Badge className="gap-1 bg-success text-success-foreground hover:bg-success/90"><CheckCircle2 className="size-3.5" />All checks passed</Badge>
            ))}
            <Button variant="outline" size="sm" onClick={load} disabled={loading}>
              {loading ? <Loader2 className="size-4 animate-spin" /> : <RefreshCw className="size-4" />} Re-run
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error && <Alert variant="destructive"><AlertTitle>Check failed</AlertTitle><AlertDescription>{error}</AlertDescription></Alert>}
        {checks && failedChecks > 0 && (
          <Alert variant="destructive">
            <AlertTriangle className="size-4" />
            <AlertTitle>{failedChecks} check{failedChecks === 1 ? "" : "s"} failing</AlertTitle>
            <AlertDescription>Expand a failing group below for details.</AlertDescription>
          </Alert>
        )}


        {checks === null && !error ? (
          <div className="flex flex-col gap-2" aria-label="Running checks">
            {GROUPS.map((g) => <Skeleton key={g.id} className="h-16 w-full rounded-lg" />)}
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            {grouped.map(({ def, items, unconfigured, ok }) => {
              const expanded = !!open[def.id];
              const version = groupVersion(items);
              const firstFail = items.find((c) => !c.ok);
              const summary = groupSummary(def.id, items);
              const tip = items.length === 0
                ? "No checks reported"
                : firstFail ? `${checkLabel(firstFail)}: ${checkDetail(firstFail) || "Failed"}` : summary || "All checks passed";
              return (
                <div key={def.id} className="rounded-lg border">
                  <div className="flex items-center">
                    <Button
                      type="button"
                      variant="ghost"
                      aria-expanded={expanded}
                      onClick={() => setOpen((o) => ({ ...o, [def.id]: !o[def.id] }))}
                      className="h-auto min-w-0 flex-1 justify-start gap-3 px-4 py-3 whitespace-normal hover:bg-transparent dark:hover:bg-transparent aria-expanded:bg-transparent"
                    >
                      {def.isBrand ? (
                        <RelayarrLogo className="size-5" />
                      ) : def.iconSrc ? (
                        <img src={def.iconSrc} alt="" className="size-5 shrink-0 rounded-[4px]" />
                      ) : def.icon ? (
                        <def.icon className="size-5 shrink-0 text-muted-foreground" />
                      ) : null}
                      <span className="flex min-w-0 flex-1 flex-col gap-0.5 text-left">
                        <span className="flex items-center gap-2">
                          <span className="font-medium">{def.label}</span>
                          {version && (
                            <Badge variant="outline" className="px-1.5 py-0 font-mono text-[11px] font-normal text-muted-foreground">
                              {version}
                            </Badge>
                          )}
                        </span>
                        {summary && (
                          <span className={cn("truncate text-xs", !ok && items.length ? "text-destructive" : "text-muted-foreground")}>
                            {summary}
                          </span>
                        )}
                      </span>
                      <ChevronDown className={cn("size-4 shrink-0 text-muted-foreground transition-transform", expanded && "rotate-180")} />
                    </Button>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <span className="mr-4 shrink-0" tabIndex={0} aria-label={tip}>
                          {!items.length ? <AlertTriangle className="size-5 text-muted-foreground" />
                            : unconfigured ? <MinusCircle className="size-5 text-muted-foreground" />
                            : ok ? <CheckCircle2 className="size-5 text-success" />
                            : <XCircle className="size-5 text-destructive" />}
                        </span>
                      </TooltipTrigger>
                      <TooltipContent>{tip}</TooltipContent>
                    </Tooltip>
                  </div>
                  {expanded && (
                    <div className="flex flex-col border-t px-4 py-1.5">
                      {items.length === 0 && <p className="py-2 text-sm text-muted-foreground">No checks reported.</p>}
                      {items.map((c) => {
                        const detail = checkDetail(c);
                        return (
                          <div key={c.name} className="flex items-center justify-between gap-3 border-b py-2 last:border-b-0">
                            <div className="flex min-w-0 items-center gap-2.5">
                              {isOptionalUnconfigured(c)
                                ? <MinusCircle className="size-4 shrink-0 text-muted-foreground" />
                                : c.ok
                                ? <CheckCircle2 className="size-4 shrink-0 text-success" />
                                : <XCircle className="size-4 shrink-0 text-destructive" />}
                              <span className="truncate text-sm">{checkLabel(c)}</span>
                            </div>
                            {detail && (
                              <span className={cn("shrink-0 text-xs", c.ok ? "text-muted-foreground" : "font-medium text-destructive")}>
                                {detail}
                              </span>
                            )}
                          </div>
                        );
                      })}
                      {onJump && def.section && (
                        <div className="flex justify-end pt-2 pb-1">
                          <Button type="button" variant="outline" size="sm" onClick={() => onJump(def.section!)}>
                            Open {def.label} settings
                          </Button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}

      </CardContent>
    </Card>
  );
}
