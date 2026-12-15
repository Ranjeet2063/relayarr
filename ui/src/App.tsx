import { Component, Suspense, lazy, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { ThemeProvider } from "next-themes";
import { Activity, CircleFadingArrowUp, LayoutDashboard, RefreshCw, Search, Settings2 } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Breadcrumb, BreadcrumbItem, BreadcrumbLink, BreadcrumbList, BreadcrumbPage, BreadcrumbSeparator } from "@/components/ui/breadcrumb";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
  useSidebar,
} from "@/components/ui/sidebar";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { NavUser } from "@/components/nav-user";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type SessionInfo } from "@/api";
import { handleOidcCallback } from "@/oidc";
import { resolveProvider } from "@/oidcProviders";
import { Login } from "@/pages/Login";
import { StatusPage } from "@/pages/Dashboard";

const RulesPage = lazy(() => import("@/pages/Rules").then((m) => ({ default: m.RulesPage })));
const ActivityPage = lazy(() => import("@/pages/Activity").then((m) => ({ default: m.ActivityPage })));
const SettingsPage = lazy(() => import("@/pages/Settings").then((m) => ({ default: m.SettingsPage })));
const McpDialog = lazy(() => import("@/components/McpDialog").then((m) => ({ default: m.McpDialog })));
const CommandPalette = lazy(() => import("@/components/CommandPalette").then((m) => ({ default: m.CommandPalette })));

const ICON = "/admin/ui/relayarr-icon.png";

const NAV_ITEMS = [
  { id: "status", label: "Dashboard", icon: LayoutDashboard },
  { id: "activity", label: "Activity", icon: Activity },
  { id: "rules", label: "Upgrade rules", icon: CircleFadingArrowUp },
  { id: "settings", label: "Settings", icon: Settings2 },
];

type TabId = "status" | "activity" | "rules" | "settings";

interface RouteState {
  tab: TabId;
  section?: string;
  service?: string;
  adminTab?: string;
  rulesService?: "radarr" | "sonarr";
  previewId?: number;
}
const SERVICE_IDS = ["radarr", "sonarr", "tautulli", "seerr", "tmdb"];
const SETTINGS_SECTIONS = ["status", "services", "notifications", "logs", "admin"];

/** URL is the source of truth for where you are: /admin/ui/(activity|rules[/radarr|sonarr]|
 *  settings[/<section>[/<service>]]), root = Dashboard. Refresh and deep
 *  links restore the same page. */
function parseRoute(pathname: string, search = ""): RouteState {
  const base = "/admin/ui";
  const p = pathname.startsWith(base) ? pathname.slice(base.length) : pathname;
  const seg = p.split("/").filter(Boolean);
  if (seg[0] === "activity") return { tab: "activity" };
  if (seg[0] === "rules") {
    const rs = seg[1] === "sonarr" ? "sonarr" : "radarr";
    const sp = new URLSearchParams(search);
    const pid = Number(sp.get("preview") || 0);
    return { tab: "rules", rulesService: rs, previewId: Number.isInteger(pid) && pid > 0 ? pid : undefined };
  }
  if (seg[0] === "settings") {
    const section = seg[1] && SETTINGS_SECTIONS.includes(seg[1]) ? seg[1] : "status";
    if (section === "admin") {
      return { tab: "settings", section, adminTab: seg[2] && ["network", "api", "oidc"].includes(seg[2]) ? seg[2] : "network" };
    }
    return {
      tab: "settings",
      section,
      service: seg[2] && SERVICE_IDS.includes(seg[2]) ? seg[2] : undefined,
    };
  }
  return { tab: "status" };
}

function pathFor(route: RouteState): string {
  if (route.tab === "settings") {
    if (route.section === "services") return `/admin/ui/settings/services/${route.service || "seerr"}`;
    if (route.section === "admin") return `/admin/ui/settings/admin/${route.adminTab || "network"}`;
    return `/admin/ui/settings/${route.section || "status"}`;
  }
  if (route.tab === "rules") {
    const base = `/admin/ui/rules/${route.rulesService || "radarr"}`;
    return route.previewId ? `${base}?preview=${route.previewId}` : base;
  }
  return route.tab === "status" ? "/admin/ui/" : `/admin/ui/${route.tab}`;
}

class PanelErrorBoundary extends Component<{ children: ReactNode }, { error: string | null }> {
  state = { error: null as string | null };
  static getDerivedStateFromError(err: unknown) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
  render() {
    if (this.state.error) {
      return (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 p-4 text-sm text-destructive">
          <p className="font-medium">This panel failed to render.</p>
          <pre className="mt-2 overflow-auto text-xs">{this.state.error}</pre>
          <button className="mt-3 underline" onClick={() => window.location.reload()}>Reload page</button>
        </div>
      );
    }
    return this.props.children;
  }
}

const SIDEBAR_WIDTH_KEY = "relayarr-sidebar-width";

/** Drag handle on the sidebar's right edge: resizes --sidebar-width live
 *  (persisted to localStorage, double-click resets). The variable must be
 *  set on the SidebarProvider wrapper element — the provider sets it
 *  inline there, which shadows any value set on <html>. Renders only in
 *  the expanded desktop state; the upstream rail still toggles collapse. */
function SidebarResizeHandle() {
  const { open, isMobile } = useSidebar();
  const [dragging, setDragging] = useState(false);
  const drag = useRef<{ startX: number; startW: number; el: HTMLElement | null } | null>(null);

  const wrapper = () => document.querySelector('[data-slot="sidebar-wrapper"]') as HTMLElement | null;
  const applyWidth = (w: number | null) => {
    const el = drag.current?.el ?? wrapper();
    if (!el) return;
    if (w === null) el.style.removeProperty("--sidebar-width");
    else el.style.setProperty("--sidebar-width", `${w}px`);
  };

  // Layout effect (not passive): apply the saved width before first paint,
  // so a fresh mount never flashes the provider's default 16rem width.
  useLayoutEffect(() => {
    const saved = Number(localStorage.getItem(SIDEBAR_WIDTH_KEY));
    if (Number.isFinite(saved) && saved > 0) applyWidth(Math.min(480, Math.max(200, saved)));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (!open || isMobile) return null;

  const currentWidth = () => {
    const el = document.querySelector('[data-slot="sidebar-inner"]');
    return el ? (el as HTMLElement).offsetWidth : 256;
  };
  const clamp = (w: number) => Math.min(480, Math.max(200, w));

  return (
    <div
      role="separator"
      aria-label="Resize sidebar"
      aria-orientation="vertical"
      tabIndex={-1}
      className="group fixed inset-y-0 z-40 hidden w-3 cursor-col-resize touch-none md:block"
      style={{ left: "var(--sidebar-width)", transform: "translateX(-50%)" }}
      onPointerDown={(e) => {
        drag.current = { startX: e.clientX, startW: currentWidth(), el: wrapper() };
        setDragging(true);
        (e.target as HTMLElement).setPointerCapture(e.pointerId);
      }}
      onPointerMove={(e) => {
        if (!drag.current) return;
        applyWidth(clamp(drag.current.startW + e.clientX - drag.current.startX));
      }}
      onPointerUp={(e) => {
        if (!drag.current) return;
        const w = clamp(drag.current.startW + e.clientX - drag.current.startX);
        localStorage.setItem(SIDEBAR_WIDTH_KEY, String(w));
        drag.current = null;
        setDragging(false);
      }}
      onDoubleClick={() => {
        localStorage.removeItem(SIDEBAR_WIDTH_KEY);
        applyWidth(null);
      }}
    >
      <div className={`mx-auto h-full w-0.5 transition-colors ${dragging ? "bg-foreground/50" : "bg-transparent group-hover:bg-sidebar-border"}`} />
    </div>
  );
}

function subtitleFor(session: SessionInfo): string {
  const principal = session.principal;
  if (principal === "admin") return "Built-in password login";
  if (principal === "admin-key") return "Admin API key";
  if (principal?.startsWith("apikey-read:")) return `Read-only key · ${principal.slice("apikey-read:".length)}`;
  if (principal?.startsWith("apikey:")) return `API key · ${principal.slice("apikey:".length)}`;
  if (session.methods.oidc) {
    const prov = resolveProvider(session.methods.oidc.provider, session.methods.oidc.issuer);
    return prov.id !== "generic" ? `${prov.label} SSO` : "OIDC SSO";
  }
  return "SSO";
}

export default function App() {
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [route, setRoute] = useState<RouteState>(() => parseRoute(window.location.pathname, window.location.search));
  const tab = route.tab;
  const navigate = (next: RouteState) => {
    const r: RouteState = { section: "status", service: "seerr", ...next };
    const path = pathFor(r);
    if (window.location.pathname + window.location.search !== path) window.history.pushState({}, "", path);
    setRoute(r);
  };
  useEffect(() => {
    const onPop = () => setRoute(parseRoute(window.location.pathname, window.location.search));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const [bootError, setBootError] = useState<string | null>(null);
  const [pendingRestart, setPendingRestart] = useState(false);
  const [mcpOpen, setMcpOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [restartOpen, setRestartOpen] = useState(false);
  const [restarting, setRestarting] = useState(false);

  async function refreshPending() {
    try {
      const v = await api.settings();
      setPendingRestart(!!v.restart_pending);
    } catch {
      /* not authenticated yet / transient */
    }
  }

  useEffect(() => {
    if (session?.authenticated) refreshPending();
  }, [session?.authenticated, tab]);

  async function doRestart() {
    setRestartOpen(false);
    setRestarting(true);
    try {
      await api.restart();
      toast.info("Gateway restarting…");
    } catch {
      /* connection drops during restart — expected */
    }
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
        const s = await api.session();
        if (s.methods) {
          setRestarting(false);
          toast.success("Gateway is back up");
          await refreshPending();
          refresh();
          return;
        }
      } catch {
        /* still restarting */
      }
    }
    setRestarting(false);
    toast.error("Gateway did not come back within 60s — check container logs");
  }

  async function refresh() {
    try {
      setSession(await api.session());
    } catch (err) {
      setBootError(String(err));
    }
  }

  async function logout() {
    await api.logout();
    await refresh();
  }

  useEffect(() => {
    const onExpired = () => { refresh(); };
    window.addEventListener("relayarr:auth-expired", onExpired);
    return () => window.removeEventListener("relayarr:auth-expired", onExpired);
  }, []);

  useEffect(() => {
    (async () => {
      try {
        const initial = await api.session();
        if (!initial.authenticated && initial.methods.oidc) {
          try {
            await handleOidcCallback(initial.methods.oidc);
          } catch (err) {
            setBootError(String(err));
          }
        }
        await refresh();
      } catch (err) {
        setBootError(String(err));
      }
    })();
  }, []);

  if (bootError) {
    return (
      <main className="flex min-h-screen items-center justify-center p-4">
        <p className="text-destructive">Could not load Relayarr admin: {bootError}</p>
      </main>
    );
  }
  if (!session) return <main className="flex min-h-screen items-center justify-center"><p className="text-muted-foreground">Loading…</p></main>;
  if (!session.authenticated)
    return (
      <ThemeProvider attribute="class" defaultTheme="system" enableSystem disableTransitionOnChange>
        <Login session={session} onLoggedIn={refresh} />
        <Toaster richColors position="bottom-right" mobileOffset={{ left: 16, right: 16, bottom: 16 }} />
      </ThemeProvider>
    );

  const title = NAV_ITEMS.find((n) => n.id === tab)?.label || "Relayarr";

  return (
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem disableTransitionOnChange>
    <TooltipProvider>
    <SidebarProvider>
      <Sidebar collapsible="icon">
        <SidebarHeader>
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton size="lg" asChild>
                <a href="#" onClick={(e) => e.preventDefault()}>
                  <img src={ICON} alt="Relayarr" className="size-8 rounded-lg" />
                  <div className="grid flex-1 text-left text-sm leading-tight group-data-[collapsible=icon]:hidden">
                    <span className="truncate font-medium">Relayarr</span>
                    <span className="truncate text-xs">Admin console</span>
                  </div>
                </a>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
        </SidebarHeader>
        <SidebarContent>
          <SidebarMenu>
            {NAV_ITEMS.map((item) => (
              <SidebarMenuItem key={item.id}>
                <SidebarMenuButton isActive={tab === item.id} tooltip={item.label} onClick={() => navigate({ tab: item.id as TabId })}>
                  <item.icon />
                  <span>{item.label}</span>
                </SidebarMenuButton>
              </SidebarMenuItem>
            ))}
          </SidebarMenu>
        </SidebarContent>
        <SidebarFooter>
          <NavUser
            user={{ name: "Administrator", email: subtitleFor(session), avatar: ICON }}
            onNavigate={(t) => navigate({ tab: t as TabId })}
            onLogout={logout}
            onOpenMcp={() => setMcpOpen(true)}
          />
        </SidebarFooter>
        <SidebarRail />
      </Sidebar>
      <SidebarInset>
        <header className="flex h-16 shrink-0 items-center gap-2 transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12">
          <div className="flex items-center gap-2 px-4">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mr-2 data-vertical:h-4 data-vertical:self-auto"
            />
            <Breadcrumb>
              <BreadcrumbList>
                <BreadcrumbItem className="hidden md:block">
                  <BreadcrumbLink href="#" onClick={(e) => { e.preventDefault(); navigate({ tab: "status" }); }}>
                    Relayarr
                  </BreadcrumbLink>
                </BreadcrumbItem>
                <BreadcrumbSeparator className="hidden md:block" />
                <BreadcrumbItem>
                  <BreadcrumbPage>{title}</BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
          </div>
          <div className="ml-auto flex items-center gap-2 px-4">
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="gap-2 text-muted-foreground"
              onClick={() => setCmdOpen(true)}
            >
              <Search className="size-3.5" />
              <span className="hidden sm:inline">Search…</span>
              <kbd className="hidden rounded border bg-muted px-1.5 py-0.5 font-mono text-[10px] sm:inline">⌘K</kbd>
            </Button>
            {pendingRestart && (
              <>
                <Badge variant="outline" className="border-warning/40 bg-warning/15 text-warning">Restart required</Badge>
                <Button size="sm" variant="outline" onClick={() => setRestartOpen(true)} disabled={restarting}>
                  <RefreshCw className="size-3.5" />{restarting ? "Restarting…" : "Restart gateway"}
                </Button>
              </>
            )}
          </div>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 p-4 md:p-6">
          {import.meta.env.DEV && (
            <p className="mb-4 rounded-lg border border-warning/40 bg-warning/15 px-3 py-2 text-sm text-warning">
              {import.meta.env.VITE_DEV_BANNER || "Dev environment (isolated from production)"}
            </p>
          )}
          {/* Boundary scopes to page content only (key resets it per tab). Wrapping
              the whole shell here remounted the sidebar on every tab switch, resetting
              --sidebar-width to the 16rem default before the saved width re-applied. */}
          <PanelErrorBoundary key={tab}>
            <Suspense fallback={<div className="flex flex-col gap-4"><Skeleton className="h-24 w-full rounded-xl" /><Skeleton className="h-64 w-full rounded-xl" /></div>}>
            {tab === "status" && (
              <StatusPage
                onNavigate={(t) => navigate({ tab: t as TabId })}
                onOpenService={(svc) => navigate({ tab: "settings", section: svc === "gateway" ? "status" : "services", service: svc === "gateway" ? undefined : svc })}
                onTestTitle={(svc, id) => navigate({ tab: "rules", rulesService: svc, previewId: id })}
              />
            )}
            {tab === "activity" && (
              <ActivityPage
                onTestTitle={(svc, id) => navigate({ tab: "rules", rulesService: svc, previewId: id })}
                onOpenService={(svc) => navigate({ tab: "settings", section: "services", service: svc })}
              />
            )}
            {tab === "rules" && (
              <RulesPage
                initialService={route.rulesService || "radarr"}
                initialPreviewId={route.previewId}
                onServiceChange={(svc) => {
                  const path = pathFor({ tab: "rules", rulesService: svc });
                  if (window.location.pathname + window.location.search !== path) window.history.pushState({}, "", path);
                  setRoute({ tab: "rules", rulesService: svc });
                }}
              />
            )}
            {tab === "settings" && (
              <SettingsPage
                onPendingChange={setPendingRestart}
                initialSection={route.section}
                initialService={route.service}
                initialAdminTab={route.adminTab}
                onRouteChange={(section, service, adminTab) => {
                  const path = pathFor({ tab: "settings", section, service, adminTab });
                  if (window.location.pathname !== path) window.history.pushState({}, "", path);
                  setRoute({ tab: "settings", section, service, adminTab });
                }}
              />
            )}
            </Suspense>
          </PanelErrorBoundary>
        </main>
      </SidebarInset>
      <SidebarResizeHandle />
      {mcpOpen && (
        <Suspense fallback={null}>
          <McpDialog open={mcpOpen} onOpenChange={setMcpOpen} />
        </Suspense>
      )}
      {cmdOpen && (
        <Suspense fallback={null}>
          <CommandPalette
            open={cmdOpen}
            onOpenChange={setCmdOpen}
            nav={{
              onTab: (t, extra) => navigate({ tab: t, ...(extra || {}) }),
              onOpenMcp: () => setMcpOpen(true),
              onPreviewTitle: (svc, id) => navigate({ tab: "rules", rulesService: svc, previewId: id }),
            }}
          />
        </Suspense>
      )}
      <Toaster richColors position="bottom-right" mobileOffset={{ left: 16, right: 16, bottom: 16 }} />
    </SidebarProvider>
    </TooltipProvider>
    <Dialog open={restartOpen} onOpenChange={setRestartOpen}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Restart gateway?</DialogTitle>
          <DialogDescription>
            Restart the gateway (~2s) to apply saved settings. Incoming requests will pause briefly.
          </DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="outline" onClick={() => setRestartOpen(false)}>Cancel</Button>
          <Button onClick={doRestart}>Restart now</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
    </ThemeProvider>
  );
}
