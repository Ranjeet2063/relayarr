import { useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  PlugZap,
  RefreshCw,
  Save,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { api } from "@/api";

const SERVICE_ROWS = [
  { id: "radarr", label: "Radarr", mount: "/radarr", iconSrc: "/admin/ui/icons/radarr.ico" },
  { id: "sonarr", label: "Sonarr", mount: "/sonarr", iconSrc: "/admin/ui/icons/sonarr.ico" },
  { id: "tautulli", label: "Tautulli", mount: "/tautulli", iconSrc: "/admin/ui/icons/tautulli.ico" },
];

export function SeerrSection({ view, onSaved }: { view: any; onSaved: () => void }) {
  const saved = view?.seerr || {};
  const [url, setUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [busy, setBusy] = useState("");
  const [servers, setServers] = useState<any>(null);
  const [loadingServers, setLoadingServers] = useState(false);
  const [configuring, setConfiguring] = useState<string>("");
  const [testedOk, setTestedOk] = useState(false);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string>("");
  const [serviceUrl, setServiceUrl] = useState("");

  useEffect(() => {
    setUrl(saved.url || "");
    setApiKey("");
    setServiceUrl(String(view?.app?.service_url || ""));
  }, [view]);

  const sharedSet = !!view?.gateway?.seerr_key?.set;
  const listenersSplit = !!view?.app?.listeners_split;
  const savedServiceUrl = String(view?.app?.service_url || "").trim().replace(/\/+$/, "");
  const serviceMissing = listenersSplit && !savedServiceUrl;
  const appBase = String(view?.app?.url || "").trim().replace(/\/+$/, "").replace(/\/mcp$/, "") || window.location.origin;
  const proxyBase = savedServiceUrl || (listenersSplit ? "" : appBase);
  const reachable = testedOk || !!(servers?.configured && SERVICE_ROWS.every((s) => !servers.services?.[s.id]?.error));

  const normalizeUrl = (v: string) => {
    const s = v.trim();
    if (!s) return "";
    return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s) ? s : `https://${s}`;
  };
  const formOverride = () => {
    const u = normalizeUrl(url);
    const k = apiKey.trim();
    return (u && u !== (saved.url || "")) || k ? { url: u || undefined, api_key: k || undefined } : undefined;
  };

  async function loadServers(override?: { url?: string; api_key?: string }) {
    setLoadingServers(true);
    try {
      setServers(await api.seerrServers(override));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setLoadingServers(false);
    }
  }
  useEffect(() => { loadServers(); }, []);

  async function save() {
    setBusy("save");
    try {
      await api.saveSettings({
        seerr: {
          url: normalizeUrl(url) || null,
          ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
        },
        app: { service_url: normalizeUrl(serviceUrl) || null },
      });
      toast.success("Seerr settings saved");
      setApiKey("");
      onSaved();
      loadServers();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy("");
    }
  }

  async function test() {
    setBusy("test");
    try {
      const r = await api.testService({
        service: "seerr",
        ...(normalizeUrl(url) ? { url: normalizeUrl(url) } : {}),
        ...(apiKey.trim() ? { key: apiKey.trim() } : {}),
      });
      if (r.ok) {
        toast.success(`Seerr reachable (status ${r.status}${r.detail ? ` — ${r.detail}` : ""})`);
        setTestedOk(true);
        loadServers(formOverride());
      } else {
        toast.error(`Seerr test failed (status ${r.status || r.error || "error"})`);
      }
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy("");
    }
  }

  async function configure(services?: string[]) {
    setConfiguring(services?.length === 1 ? services[0] : "all");
    try {
      const r = await api.seerrAutoConfigure(services);
      const results: Record<string, any> = r.results || {};
      const created = Object.entries(results).filter(([, v]: any) => v.action === "created").map(([k]) => k);
      const promoted = Object.entries(results).filter(([, v]: any) => v.action === "promoted_default").map(([k]) => k);
      const repaired = Object.entries(results).filter(([, v]: any) => v.action === "repaired").map(([k]) => k);
      const matched = Object.entries(results).filter(([, v]: any) => v.action === "exists_match").map(([k]) => k);
      const problems = Object.entries(results).filter(([, v]: any) => !["created", "exists_match", "promoted_default", "repaired"].includes(v.action));
      const createdDefaults = created.filter((k) => k !== "tautulli");
      if (createdDefaults.length) toast.success(`Added to Seerr as default: ${createdDefaults.join(", ")}`);
      if (created.includes("tautulli")) toast.success("Tautulli pointed at Relayarr in Seerr");
      if (promoted.length) toast.success(`Set as default in Seerr: ${promoted.join(", ")}`);
      if (repaired.length) toast.success(`Fixed in Seerr: ${repaired.join(", ")}`);
      if (matched.length) toast.success(`Already pointing at Relayarr: ${matched.join(", ")}`);
      if (problems.length) toast.error(`${problems.map(([k, v]: any) => `${k}: ${v.detail || v.action}`).join(" · ")}`);
      loadServers();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setConfiguring("");
    }
  }

  function flashCopied(id: string) {
    setCopiedId(id);
    setTimeout(() => setCopiedId((curr) => (curr === id ? "" : curr)), 1600);
  }

  async function copyText(text: string, msg: string, id: string) {
    try {
      await navigator.clipboard.writeText(text);
      flashCopied(id);
      toast.success(msg);
    } catch {
      toast.error("Copy failed — select and copy manually");
    }
  }

  async function copyKey(service: string, id: string) {
    try {
      const r = await api.seerrKey(service);
      await copyText(r.key, "Caller key copied", id);
    } catch (e) {
      toast.error(String(e));
    }
  }

  async function toggleReveal(rowId: string, service: string) {
    if (revealed[rowId]) {
      setRevealed((prev) => ({ ...prev, [rowId]: "" }));
      return;
    }
    try {
      const r = await api.seerrKey(service);
      setRevealed((prev) => ({ ...prev, [rowId]: r.key }));
    } catch (e) {
      toast.error(String(e));
    }
  }

  const rowStates = SERVICE_ROWS.map((svc) => {
    const data = servers?.services?.[svc.id] || {};
    const entries: any[] = svc.id === "tautulli" ? (data.entry ? [data.entry] : []) : (data.entries || []);
    const isTautulli = svc.id === "tautulli";
    const matched = entries.some((e) => e.matches);
    const matchedDefault = entries.some((e) => e.matches && e.isDefault);
    const allGood = isTautulli ? matched : matchedDefault;
    const repairable = isTautulli && entries.some((e) => e.pointsAtRelayarr && !e.matches);
    const matchedEntry = entries.find((e) => e.matches);
    const canConfigure = !serviceMissing && !servers?.error && reachable && !data.error && (isTautulli
      ? (!entries.length || repairable)
      : (!entries.length || (matched && !matchedDefault)));
    return { svc, data, entries, isTautulli, matched, matchedDefault, allGood, repairable, matchedEntry, canConfigure };
  });

  const connectedCount = rowStates.filter((r) => r.allGood).length;
  const anyCanConfigure = rowStates.some((r) => r.canConfigure);
  const allConnected = reachable && connectedCount === SERVICE_ROWS.length;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <img src="/admin/ui/icons/seerr.ico" alt="" className="size-5 rounded-[4px]" />
            Seerr
            {saved.url && <Badge variant="secondary">Configured</Badge>}
          </CardTitle>
          <CardDescription>
            Verify routing, auto-configure servers, and attribute requests to users.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="grid gap-4 md:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="seerr-url">Seerr URL</FieldLabel>
              <Input
                id="seerr-url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://seerr.example.com"
                spellCheck={false}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="seerr-apikey">Admin API Key</FieldLabel>
              <Input
                id="seerr-apikey"
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder={saved.api_key?.set ? `Saved ••••${saved.api_key.fp} (blank keeps it)` : "Admin API key from Seerr"}
                autoComplete="new-password"
                className="font-mono text-xs"
              />
              <FieldDescription>Seerr → Settings → General</FieldDescription>
            </Field>
          </div>
          <Field>
            <FieldLabel htmlFor="seerr-service-url">Seerr service URL</FieldLabel>
            <Input
              id="seerr-service-url"
              value={serviceUrl}
              onChange={(e) => setServiceUrl(e.target.value)}
              placeholder={listenersSplit ? "https://relayarr.example.com:8787" : "Leave empty to use the Application URL"}
              spellCheck={false}
            />
            <FieldDescription>
              Base URL Seerr uses to reach Relayarr. Required when the admin UI listens on a separate port.
            </FieldDescription>
          </Field>
          {serviceMissing && (
            <p className="text-sm text-warning">
              Admin UI is on a separate port. Set and save the Seerr service URL before auto-configure. The Application URL is not used for Seerr.
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={test} disabled={busy !== ""}>
              {busy === "test" ? <Loader2 className="size-4 animate-spin" /> : <PlugZap className="size-4" />} Test connection
            </Button>
            <Button size="sm" onClick={save} disabled={busy !== ""}>
              {busy === "save" ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} Save
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <CardTitle>Seerr server routing</CardTitle>
              {reachable && (
                allConnected ? (
                  <Badge className="gap-1 bg-success text-success-foreground hover:bg-success/90">
                    <CheckCircle2 className="size-3" /> {connectedCount}/{SERVICE_ROWS.length} connected
                  </Badge>
                ) : (
                  <Badge variant="outline" className="border-warning/40 bg-warning/15 text-warning">
                    {connectedCount}/{SERVICE_ROWS.length} connected
                  </Badge>
                )
              )}
            </div>
            <CardDescription>
              {reachable
                ? "Server entries configured in Seerr. Entries pointing elsewhere are never overwritten."
                : "Test your Seerr connection above to check status, or expand any service for manual credentials."}
            </CardDescription>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => loadServers(formOverride())}
              disabled={loadingServers}
            >
              <RefreshCw className={cn("size-3.5", loadingServers && "animate-spin")} />
              <span className="hidden sm:inline">Refresh</span>
            </Button>
            {anyCanConfigure && (
              <Button
                type="button"
                size="sm"
                onClick={() => configure()}
                disabled={configuring !== ""}
              >
                {configuring === "all" ? <Loader2 className="size-3.5 animate-spin" /> : <PlugZap className="size-3.5" />}
                Auto-configure all
              </Button>
            )}
          </div>
        </CardHeader>

        <CardContent>
          {servers?.error && (
            <p className="mb-3 text-sm text-warning">{String(servers.error)}</p>
          )}
          {loadingServers && !servers ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-16 w-full rounded-lg" />
              <Skeleton className="h-16 w-full rounded-lg" />
              <Skeleton className="h-16 w-full rounded-lg" />
            </div>
          ) : (
            <div className="divide-y overflow-hidden rounded-lg border">
              {rowStates.map(({ svc, data, entries, isTautulli, matched, matchedDefault, allGood, repairable, matchedEntry, canConfigure }) => {
                const proxyUrl = proxyBase ? `${proxyBase}${svc.mount}` : "";
                const keyService = sharedSet ? "shared" : svc.id;
                const shownKey = revealed[svc.id] || "";
                const isOpen = expanded[svc.id] ?? !reachable;
                const urlCopyId = `url:${svc.id}`;
                const keyCopyId = `key:${svc.id}`;

                const statusPill = !reachable ? null : data.error ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-destructive/30 bg-destructive/10 px-2 py-0.5 text-[11px] font-medium text-destructive">
                    <span className="size-1.5 rounded-full bg-destructive" />
                    Check failed
                  </span>
                ) : allGood ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-success/30 bg-success/10 px-2 py-0.5 text-[11px] font-medium text-success">
                    <span className="size-1.5 rounded-full bg-success" />
                    {isTautulli ? "Connected" : "Connected · Default"}
                  </span>
                ) : matched && !isTautulli ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-warning/40 bg-warning/15 px-2 py-0.5 text-[11px] font-medium text-warning">
                    <span className="size-1.5 rounded-full bg-warning" />
                    Not default
                  </span>
                ) : entries.length ? (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-warning/40 bg-warning/15 px-2 py-0.5 text-[11px] font-medium text-warning">
                    <span className="size-1.5 rounded-full bg-warning" />
                    {repairable ? "Needs repair" : "Points elsewhere"}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 rounded-full border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                    <span className="size-1.5 rounded-full bg-muted-foreground/60" />
                    Not added
                  </span>
                );

                return (
                  <div key={svc.id} className="bg-card">
                    <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                      <div className="flex min-w-0 items-center gap-3">
                        <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40">
                          <img src={svc.iconSrc} alt="" className="size-5 rounded-[3px]" />
                        </span>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-sm">{svc.label}</span>
                            {statusPill}
                          </div>
                          <p className="truncate text-xs text-muted-foreground">
                            {data.error ? (
                              <span className="text-destructive">{data.error}</span>
                            ) : allGood ? (
                              <>
                                Seerr server: <span className="text-foreground/80">{matchedEntry?.name || svc.label}</span>
                                <span className="mx-1.5 text-muted-foreground/50">·</span>
                                <span className="font-mono">{svc.mount}</span>
                              </>
                            ) : reachable && entries.length > 0 ? (
                              repairable
                                ? "Points at Relayarr host, but URL base or key doesn't match."
                                : matched && !matchedDefault
                                  ? "Added in Seerr, but not marked as the default server."
                                  : "Existing Seerr server points elsewhere — left untouched."
                            ) : proxyUrl ? (
                              <span className="font-mono">{proxyUrl}</span>
                            ) : (
                              <span className="text-warning">Set the Seerr service URL first</span>
                            )}
                          </p>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1.5">
                        {canConfigure && (
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            disabled={configuring !== ""}
                            onClick={() => configure([svc.id])}
                          >
                            {configuring === svc.id ? <Loader2 className="size-3.5 animate-spin" /> : <PlugZap className="size-3.5" />}
                            {isTautulli ? (entries.length ? "Repair" : "Auto-configure") : matched ? "Make default" : "Auto-configure"}
                          </Button>
                        )}
                        <Button
                          type="button"
                          variant="ghost"
                          size="sm"
                          className="gap-1.5 text-xs text-muted-foreground hover:text-foreground"
                          onClick={() => setExpanded((prev) => ({ ...prev, [svc.id]: !isOpen }))}
                          aria-expanded={isOpen}
                        >
                          <KeyRound className="size-3.5" />
                          <span className="hidden sm:inline">Credentials</span>
                          <ChevronDown className={cn("size-3.5 transition-transform", isOpen && "rotate-180")} />
                        </Button>
                      </div>
                    </div>

                    {reachable && !allGood && entries.length > 0 && (
                      <div className="border-t bg-warning/5 px-4 py-2.5 text-xs">
                        <div className="flex flex-col gap-1">
                          {entries.map((e: any, i: number) => (
                            <div key={e.id ?? i} className="flex items-center gap-2 font-mono text-muted-foreground">
                              {e.matches && (isTautulli || e.isDefault) ? (
                                <CheckCircle2 className="size-3.5 shrink-0 text-success" />
                              ) : (
                                <XCircle className="size-3.5 shrink-0 text-warning" />
                              )}
                              <span className="truncate">
                                {e.name ? `${e.name} · ` : ""}{e.hostname}:{e.port}{e.urlBase || ""} · key ••••{e.apiKeyFp || "—"}{e.isDefault ? " · default" : ""}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {isOpen && (
                      <div className="grid gap-3 border-t bg-muted/25 px-4 py-3 sm:grid-cols-2">
                        <div className="min-w-0 space-y-1">
                          <span className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                            Proxy URL
                          </span>
                          <div className="flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1.5">
                            <span className={cn("min-w-0 flex-1 truncate font-mono text-xs", !proxyUrl && "text-warning")}>
                              {proxyUrl || "Set the Seerr service URL first"}
                            </span>
                            {proxyUrl && (
                              <Button
                                type="button"
                                variant="ghost"
                                size="icon-xs"
                                aria-label={`Copy ${svc.label} URL`}
                                onClick={() => copyText(proxyUrl, `${svc.label} URL copied`, urlCopyId)}
                              >
                                {copiedId === urlCopyId ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                              </Button>
                            )}
                          </div>
                        </div>

                        <div className="min-w-0 space-y-1">
                          <span className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
                            {sharedSet ? "Shared Seerr key" : `${svc.label} caller key`}
                          </span>
                          <div className="flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1.5">
                            <span className={cn("min-w-0 flex-1 truncate font-mono text-xs", !shownKey && "tracking-widest text-muted-foreground")}>
                              {shownKey || "••••••••••••••••••••"}
                            </span>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={shownKey ? `Hide ${svc.label} key` : `Reveal ${svc.label} key`}
                              onClick={() => toggleReveal(svc.id, keyService)}
                            >
                              {shownKey ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                            </Button>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`Copy ${svc.label} key`}
                              onClick={() => copyKey(keyService, keyCopyId)}
                            >
                              {copiedId === keyCopyId ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                            </Button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
