import { useEffect, useState } from "react";
import { AlertTriangle, Bell, BellOff, Clapperboard, Eye, EyeOff, Gauge, Globe, KeyRound, Loader2, PlugZap, RefreshCw, RotateCcw, Save, ScrollText, ShieldAlert, ShieldCheck, Tv, LayoutGrid, ListChecks } from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
import { AuditTable, ADMIN_KINDS } from "@/components/AuditTable";
import { SetupCheckPanel } from "./SetupCheck";
import { SeerrSection } from "./SeerrSettings";
import { NotificationsSection } from "./NotificationsSettings";
import { ApiSettingsSection } from "./ApiSettings";
import { AuthSettingsSection } from "./AuthSettings";
import { api } from "@/api";
import { cn } from "@/lib/utils";

const SERVICES: Record<string, { title: string; desc: string; urlField: string; keyField: string; urlLabel: string; keyLabel: string; iconSrc?: string; timeouts: [string, string][] }> = {
  radarr: { title: "Radarr", desc: "Movie backend API (/api/v3)", urlField: "url", keyField: "backend_key", urlLabel: "Radarr URL", keyLabel: "Radarr API Key", iconSrc: "/admin/ui/icons/radarr.ico", timeouts: [["radarr_timeout", "Request timeout (seconds)"]] },
  sonarr: { title: "Sonarr", desc: "Series backend API (/api/v3)", urlField: "url", keyField: "backend_key", urlLabel: "Sonarr URL", keyLabel: "Sonarr API Key", iconSrc: "/admin/ui/icons/sonarr.ico", timeouts: [["sonarr_timeout", "Request timeout (seconds)"]] },
  tautulli: { title: "Tautulli", desc: "Playback stats API (/api/v2)", urlField: "url", keyField: "backend_key", urlLabel: "Tautulli URL", keyLabel: "Tautulli API Key", iconSrc: "/admin/ui/icons/tautulli.ico", timeouts: [["tautulli_timeout", "Request timeout (seconds)"]] },
};

// Top-level Settings sections. All apps live under the Services tab;
// SERVICE_TABS is the selector shown inside it.
const SECTIONS = [
  { id: "status", label: "Status", icon: ListChecks },
  { id: "services", label: "Services", icon: LayoutGrid },
  { id: "notifications", label: "Notifications", icon: Bell },
  { id: "logs", label: "Logs", icon: ScrollText },
  { id: "admin", label: "Admin", icon: ShieldCheck },
];
const SERVICE_TABS = [
  { id: "seerr", label: "Seerr", iconSrc: "/admin/ui/icons/seerr.ico" },
  { id: "radarr", label: "Radarr", icon: Clapperboard, iconSrc: "/admin/ui/icons/radarr.ico" },
  { id: "sonarr", label: "Sonarr", icon: Tv, iconSrc: "/admin/ui/icons/sonarr.ico" },
  { id: "tautulli", label: "Tautulli", icon: Gauge, iconSrc: "/admin/ui/icons/tautulli.ico" },
];
const SERVICE_IDS = SERVICE_TABS.map((s) => s.id);

function KeyField({ label, saved, value, onChange, warning }: { label: string; saved: any; value: string; onChange: (v: string) => void; warning?: string }) {
  const [show, setShow] = useState(false);
  return (
    <Field>
      <FieldLabel className="flex items-center gap-2"><KeyRound className="size-3.5" />{label}
        {saved?.override_set && <Badge variant="secondary">override saved</Badge>}</FieldLabel>
      <div className="flex gap-2">
        <Input
          type={show ? "text" : "password"}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={saved?.set ? `Saved key •••• ${saved.fp}` : "No key configured"}
          autoComplete="new-password"
        />
        <Button type="button" variant="outline" size="icon" onClick={() => setShow(!show)} aria-label="Toggle key visibility">
          {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
        </Button>
      </div>
      {warning ? <p className="text-xs text-warning">{warning}</p> : <p className="text-xs text-muted-foreground">Leave blank to keep the saved key.</p>}
    </Field>
  );
}

function serviceUrlExample(name: string): { placeholder: string; hint: string } {
  if (name === "sonarr") {
    return {
      placeholder: "http://192.168.1.20:8989",
      hint: "http://sonarr:8989 or http://192.168.1.20:8989. /api/v3 is added if you leave it off.",
    };
  }
  if (name === "tautulli") {
    return {
      placeholder: "http://192.168.1.20:8181",
      hint: "http://tautulli:8181 or http://192.168.1.20:8181. /api/v2 is added if you leave it off.",
    };
  }
  return {
    placeholder: "http://192.168.1.20:7878",
    hint: "http://radarr:7878 or http://192.168.1.20:7878. /api/v3 is added if you leave it off.",
  };
}

function completeServiceUrl(name: string, raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const suffix = name === "tautulli" ? "/api/v2" : "/api/v3";
  let s = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;
  s = s.replace(/\/+$/, "");
  if (s.endsWith(suffix)) return s;
  try {
    const u = new URL(s);
    const path = u.pathname.replace(/\/+$/, "");
    if (path === "" || path === "/") {
      u.pathname = suffix;
      return u.toString().replace(/\/+$/, "");
    }
  } catch {
    return s;
  }
  return s;
}

function formatFreeSpace(bytes: number): string {
  if (bytes >= 1e12) return `${(bytes / 1e12).toFixed(1)} TB`;
  if (bytes >= 1e9) return `${(bytes / 1e9).toFixed(1)} GB`;
  if (bytes >= 1e6) return `${(bytes / 1e6).toFixed(1)} MB`;
  return `${bytes} B`;
}

function ServiceCard({ name, view, savedRoots, effectiveRoots, onSaved }: {
  name: string; view: any; savedRoots?: string[]; effectiveRoots?: string[]; onSaved: () => void;
}) {
  const meta = SERVICES[name];
  const isArrService = name === "radarr" || name === "sonarr";
  const [url, setUrl] = useState("");
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState("");
  const [folders, setFolders] = useState<any[] | null>(null);
  const [foldersError, setFoldersError] = useState("");
  const [foldersLoaded, setFoldersLoaded] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);

  useEffect(() => { setUrl(view?.[meta.urlField] || ""); }, [view]);
  useEffect(() => { setSelected(savedRoots?.length ? savedRoots : effectiveRoots || []); }, [savedRoots, effectiveRoots]);

  async function loadFolders() {
    if (!isArrService) return;
    setFolders(null);
    setFoldersError("");
    try {
      const r = await api.rootFolders(name);
      if (r.partial) {
        setFolders([]);
        setFoldersLoaded(false);
        setFoldersError(`Could not load folders from ${meta.title}.`);
      } else {
        setFolders(r.folders || []);
        setFoldersLoaded(true);
      }
    } catch (e) {
      setFolders([]);
      setFoldersLoaded(false);
      setFoldersError(String(e));
    }
  }
  useEffect(() => { loadFolders(); }, [name]);

  function toggleFolder(path: string, checked: boolean) {
    setSelected((prev) => (checked ? [...prev, path] : prev.filter((p) => p !== path)));
  }

  async function test() {
    setBusy("test");
    const nextUrl = completeServiceUrl(name, url);
    if (nextUrl !== url) setUrl(nextUrl);
    try {
      const r = await api.testService({ service: name, ...(nextUrl ? { url: nextUrl } : {}), ...(key ? { key } : {}) });
      if (r.ok) toast.success(`${meta.title} reachable (status ${r.status}${r.detail ? ` — ${r.detail}` : ""})`);
      else toast.error(`${meta.title} test failed (status ${r.status || r.error || "error"})`);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy("");
    }
  }

  async function save() {
    if (isArrService && foldersLoaded && selected.length === 0) {
      toast.error(`Select at least one ${meta.title} root folder before saving.`);
      return;
    }
    setBusy("save");
    try {
      const nextUrl = completeServiceUrl(name, url);
      if (nextUrl !== url) setUrl(nextUrl);
      const patch: any = { services: { [name]: {} } };
      patch.services[name][meta.urlField] = nextUrl ? nextUrl : null;
      if (key) patch.services[name][meta.keyField] = key;
      if (isArrService && foldersLoaded) patch.roots = { [name]: selected };
      await api.saveSettings(patch);
      setKey("");
      toast.success("Saved");
      onSaved();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy("");
    }
  }

  const extraSaved = selected.filter((p) => !(folders || []).some((f) => f.path === p));
  const missingRootFolder = isArrService && foldersLoaded && selected.length === 0;
  const savedUrl = completeServiceUrl(name, view?.[meta.urlField] || "");
  const testUrl = completeServiceUrl(name, url || savedUrl);
  const hasTestKey = Boolean(key.trim() || (testUrl === savedUrl && view?.key?.set));
  const canTest = Boolean(testUrl && hasTestKey);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {meta.iconSrc && <img src={meta.iconSrc} alt="" className="h-5 w-5 rounded-[4px]" />}
          {meta.title}
          {view?.url_override && <Badge variant="secondary">override saved</Badge>}
        </CardTitle>
        <CardDescription>{meta.desc}</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_320px]">
          <div className="flex min-w-0 flex-col gap-4">
            <Field>
              <FieldLabel>{meta.urlLabel}</FieldLabel>
              <Input value={url} onChange={(e) => setUrl(e.target.value)} placeholder={serviceUrlExample(name).placeholder} spellCheck={false} />
              <FieldDescription>{serviceUrlExample(name).hint}</FieldDescription>
            </Field>
            <KeyField label={meta.keyLabel} saved={view?.key} value={key} onChange={setKey} />
            <div className="flex gap-2">
              <Button
                variant="outline"
                onClick={test}
                disabled={busy !== "" || !canTest}
                title={!canTest ? "Enter or save a service URL and API key to test the connection." : undefined}
              >
                {busy === "test" ? <Loader2 className="size-4 animate-spin" /> : <PlugZap className="size-4" />} Test connection
              </Button>
              <Button onClick={save} disabled={busy !== "" || missingRootFolder}>
                {busy === "save" ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} Save
              </Button>
            </div>
          </div>
          {isArrService && (
            <div className="flex min-w-0 flex-col gap-2 lg:border-l lg:pl-6">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">Root folders</span>
                <Button type="button" variant="ghost" size="sm" onClick={loadFolders} disabled={folders === null}>
                  <RefreshCw className="size-3.5" /> Refresh
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">
                Allowed root folders for incoming requests. At least one must be selected for Relayarr to accept additions.
              </p>
              {missingRootFolder && (
                <p className="flex items-start gap-2 text-xs text-destructive" role="alert">
                  <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
                  Select at least one root folder. Relayarr rejects movie and series additions when none are allowed.
                </p>
              )}
              {foldersError && <p className="text-xs text-destructive">{foldersError}</p>}
              {folders === null ? (
                <p className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="size-4 animate-spin" /> Loading folders…</p>
              ) : (
                <>
                  {(folders || []).map((f) => (
                    <label key={f.path} className="flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 hover:bg-muted/50">
                      <Checkbox className="mt-0.5" checked={selected.includes(f.path)} onCheckedChange={(v) => toggleFolder(f.path, v === true)} />
                      <span className="min-w-0">
                        <span className="block break-all font-mono text-xs">{f.path}</span>
                        <span className="block text-xs text-muted-foreground">
                          {typeof f.freeSpace === "number" ? `${formatFreeSpace(f.freeSpace)} free · ` : ""}
                          {f.accessible === false ? <span className="text-destructive">Not accessible</span> : "Accessible"}
                        </span>
                      </span>
                    </label>
                  ))}
                  {extraSaved.map((path) => (
                    <label key={path} className="flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 hover:bg-muted/50">
                      <Checkbox className="mt-0.5" checked onCheckedChange={(v) => toggleFolder(path, v === true)} />
                      <span className="min-w-0">
                        <span className="block break-all font-mono text-xs">{path}</span>
                        <span className="block text-xs text-muted-foreground">Not currently reported</span>
                      </span>
                    </label>
                  ))}
                  {foldersLoaded && (folders || []).length === 0 && extraSaved.length === 0 && (
                    <p className="text-sm text-muted-foreground">No folders reported by {meta.title}.</p>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

function ApiActionsCard({ service }: { service: string }) {
  const [rows, setRows] = useState<any[] | null>(null);
  const [busyId, setBusyId] = useState<string>("");
  const meta = SERVICES[service];

  async function load() {
    try {
      const r = await api.actions(service);
      setRows(r.actions || []);
    } catch (e) {
      toast.error(String(e));
      setRows([]);
    }
  }
  useEffect(() => { setRows(null); load(); }, [service]);

  async function updateAction(id: string, patch: { enabled?: boolean; notify?: boolean }) {
    setBusyId(id);
    setRows((prev) => (prev || []).map((r) => (r.id === id ? { ...r, ...patch } : r)));
    try {
      const res = await api.saveActions(service, { actions: { [id]: patch } });
      setRows(res.actions || []);
      toast.success("Permissions updated");
    } catch (e) {
      toast.error(String(e));
      await load();
    } finally {
      setBusyId("");
    }
  }

  async function resetDefaults() {
    setBusyId("reset");
    try {
      const res = await api.saveActions(service, { reset: true });
      setRows(res.actions || []);
      toast.success("Permissions reset to defaults");
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusyId("");
    }
  }

  const anyModified = (rows || []).some((r) => r.modified);

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div>
          <CardTitle className="flex items-center gap-2">
            <ShieldAlert className="size-4" /> API permissions
          </CardTitle>
          <CardDescription>
            Seerr permissions for {meta?.title || service}. Unlisted endpoints are always blocked.
          </CardDescription>
        </div>
        {anyModified && (
          <Button variant="outline" size="sm" onClick={resetDefaults} disabled={busyId !== ""}>
            <RotateCcw className="size-3.5" /> Reset defaults
          </Button>
        )}
      </CardHeader>
      <CardContent>
        {rows === null ? (
          <div className="flex flex-col gap-2">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-14 w-full" />
          </div>
        ) : (
          <div className="divide-y rounded-lg border">
            {rows.map((r) => {
              const warning = r.enabled ? r.warning_when_on : r.warning_when_off;
              const highRiskOn = r.enabled && r.danger === "high";
              return (
                <div key={r.id} className={cn("flex flex-wrap items-center justify-between gap-3 px-4 py-3", highRiskOn && "bg-destructive/5")}>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-sm">{r.label}</span>
                      {r.danger === "high" && !r.default_enabled && (
                        <Badge variant={r.enabled ? "destructive" : "outline"} className="text-[11px]">
                          {r.enabled ? "High risk · enabled" : "Off by default"}
                        </Badge>
                      )}
                      {r.danger === "warn" && !r.default_enabled && (
                        <Badge variant="outline" className="border-warning/40 bg-warning/15 text-warning text-[11px]">
                          Optional
                        </Badge>
                      )}
                      {r.modified && <Badge variant="secondary" className="text-[11px]">Modified</Badge>}
                    </div>
                    <p className="text-xs text-muted-foreground">{r.description}</p>
                    {warning && (
                      <p className={cn("mt-1 flex items-center gap-1 text-xs", highRiskOn ? "text-destructive font-medium" : "text-warning")}>
                        <AlertTriangle className="size-3.5 shrink-0" />
                        {warning}
                      </p>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-3">
                    {!r.enabled && (
                      <Button
                        type="button"
                        variant={r.notify ? "secondary" : "ghost"}
                        size="sm"
                        disabled={busyId === r.id}
                        onClick={() => updateAction(r.id, { notify: !r.notify })}
                        title={r.notify ? "Alert enabled when this blocked action is called" : "Alert muted when this blocked action is called"}
                        className="gap-1.5 text-xs"
                      >
                        {r.notify ? <Bell className="size-3.5" /> : <BellOff className="size-3.5 text-muted-foreground" />}
                        {r.notify ? "Alert on block" : "Muted"}
                      </Button>
                    )}
                    <Switch
                      checked={!!r.enabled}
                      disabled={busyId === r.id}
                      onCheckedChange={(v) => updateAction(r.id, { enabled: v })}
                      aria-label={`Allow ${r.label}`}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function AppUrlCard({ view, onSaved }: { view: any; onSaved: () => void }) {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { setUrl(view?.app?.url || ""); }, [view]);
  const manual = !!view?.app?.url_override;
  const detected = view?.app?.detected_url || window.location.origin;
  const effective = view?.app?.effective_url || (manual ? view.app.url : detected);
  async function save() {
    setBusy(true);
    try {
      await api.saveSettings({ app: { url: url.trim() || null } });
      toast.success("Application URL saved");
      onSaved();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><PlugZap className="size-4" /> Application URL</CardTitle>
        <CardDescription>
          Public URL for this Relayarr instance. Leave blank to auto-detect.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="app-public-url" className="flex items-center gap-2">
              Instance URL
              {manual ? <Badge variant="secondary">Manual</Badge> : <Badge variant="outline">Auto-detected</Badge>}
            </FieldLabel>
            <Input id="app-public-url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder={detected} spellCheck={false} />
            <FieldDescription>
              Active: <span className="font-mono">{effective}</span>
            </FieldDescription>
          </Field>
          <div>
            <Button size="sm" onClick={save} disabled={busy}>{busy ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} Save application URL</Button>
          </div>
        </FieldGroup>
      </CardContent>
    </Card>
  );
}

const ADMIN_TABS = [
  { id: "network", label: "Network", icon: Globe },
  { id: "api", label: "API", icon: KeyRound },
  { id: "oidc", label: "Auth & OIDC", icon: ShieldCheck },
];

export function SettingsPage({ initialSection, initialService, initialAdminTab, onRouteChange }: {
  initialSection?: string;
  initialService?: string;
  initialAdminTab?: string;
  onRouteChange?: (section: string, service: string, adminTab?: string) => void;
} = {}) {
  const [view, setView] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);
  const [section, setSection] = useState(initialSection || "status");
  const [service, setService] = useState(initialService || "seerr");
  const [adminTab, setAdminTab] = useState(initialAdminTab || "network");
  const goAdminTab = (s: string) => { setAdminTab(s); onRouteChange?.("admin", service, s); };
  const goSection = (s: string) => { setSection(s); onRouteChange?.(s, service); };
  const goService = (s: string) => { setService(s); onRouteChange?.(section, s); };
  useEffect(() => { if (initialSection && initialSection !== section) setSection(initialSection); }, [initialSection]);
  useEffect(() => { if (initialService && initialService !== service) setService(initialService); }, [initialService]);
  useEffect(() => { if (initialAdminTab && initialAdminTab !== adminTab) setAdminTab(initialAdminTab); }, [initialAdminTab]);
  const jumpTo = (s: string) => {
    if (SERVICE_IDS.includes(s)) { setService(s); setSection("services"); onRouteChange?.("services", s); }
    else { setSection(s); onRouteChange?.(s, service); }
  };
  async function load() {
    try {
      const v = await api.settings();
      setView(v);
      setError(null);
    } catch (e) {
      setError(String(e));
    }
  }
  useEffect(() => { load(); }, []);

  if (error) return <p className="text-destructive">{error}</p>;
  if (!view) return <p className="text-muted-foreground">Loading settings…</p>;

  const isService = service in SERVICES;

  return (
    <div className="flex flex-col gap-6">
      {view.load_error && (
        <Alert variant="destructive">
          <AlertTitle>Settings file could not be parsed</AlertTitle>
          <AlertDescription>settings.json could not be parsed; running on environment defaults.</AlertDescription>
        </Alert>
      )}

      <div className="flex flex-col gap-4">
        <Tabs value={section} onValueChange={(v) => goSection(v)}>
          <TabsList aria-label="Settings sections" className="flex h-auto max-w-full flex-nowrap justify-start gap-1 overflow-x-auto overflow-y-hidden [touch-action:pan-x]">
            {SECTIONS.map((s) => (
              <TabsTrigger key={s.id} value={s.id} className="gap-2 shrink-0">
                <s.icon className="size-4 shrink-0" />
                {s.label}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>

        <div className="min-w-0 flex-1 flex flex-col gap-4">
          {section === "status" && <SetupCheckPanel onJump={jumpTo} />}
          {section === "services" && (
            <>
              <div className="flex max-w-full flex-wrap gap-1 sm:flex-nowrap sm:overflow-x-auto sm:overflow-y-hidden sm:[touch-action:pan-x]" role="tablist" aria-label="Services">
                {SERVICE_TABS.map((s) => {
                  const active = service === s.id;
                  return (
                    <Button
                      key={s.id}
                      type="button"
                      variant="outline"
                      size="sm"
                      className={cn(
                        "shrink-0 gap-2 transition-colors",
                        active && "border-primary/60 bg-primary/10 text-foreground ring-1 ring-primary/25 hover:bg-primary/15 dark:bg-primary/15 dark:hover:bg-primary/20"
                      )}
                      aria-pressed={active}
                      onClick={() => goService(s.id)}
                    >
                      {"iconSrc" in s && s.iconSrc ? (
                        <img src={s.iconSrc} alt="" className="size-4 shrink-0 rounded-[3px]" />
                      ) : (
                        <s.icon className="size-4 shrink-0" />
                      )}
                      {s.label}
                    </Button>
                  );
                })}
              </div>
              {service === "seerr" && <SeerrSection view={view} onSaved={load} />}
              {isService && (
                <>
                  <ServiceCard name={service} view={view.services?.[service]} savedRoots={view.roots?.[service] || []} effectiveRoots={view.roots_effective?.[service] || []} onSaved={load} />
                  {(service === "radarr" || service === "sonarr" || service === "tautulli") && (
                    <ApiActionsCard service={service} />
                  )}
                </>
              )}
            </>
          )}

          {section === "notifications" && <NotificationsSection view={view} onSaved={load} />}

          {section === "logs" && (
            <Card>
              <CardHeader>
                <CardTitle>Admin audit log</CardTitle>
                <CardDescription>
                  Admin sign-ins, setting changes, and restarts.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <AuditTable
                  presetKind="admin-denied,admin-login,admin-rules,admin-settings,admin-restart"
                  kindOptions={ADMIN_KINDS}
                  showCallerFilter={false}
                />
              </CardContent>
            </Card>
          )}

          {section === "admin" && (
            <>
              <div className="flex max-w-full flex-wrap gap-1 sm:flex-nowrap sm:overflow-x-auto sm:[touch-action:pan-x]" role="tablist" aria-label="Admin sections">
                {ADMIN_TABS.map((s) => (
                  <Button key={s.id} type="button" variant={adminTab === s.id ? "default" : "outline"} size="sm" className="shrink-0 gap-2" aria-pressed={adminTab === s.id} onClick={() => goAdminTab(s.id)}>
                    <s.icon className="size-4 shrink-0" />
                    {s.label}
                  </Button>
                ))}
              </div>
              {adminTab === "network" && <AppUrlCard view={view} onSaved={load} />}
              {adminTab === "api" && <ApiSettingsSection view={view} onSaved={load} />}
              {adminTab === "oidc" && <AuthSettingsSection view={view} onSaved={load} />}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
