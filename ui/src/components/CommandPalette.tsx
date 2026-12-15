import { useEffect, useRef, useState } from "react";
import { useTheme } from "next-themes";
import {
  Activity,
  Bell,
  CircleFadingArrowUp,
  Film,
  LayoutDashboard,
  ListChecks,
  Monitor,
  Moon,
  PlugZap,
  ScrollText,
  ShieldCheck,
  Sun,
  Tv,
} from "lucide-react";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { api, type SearchHit } from "@/api";

export interface PaletteNav {
  onTab: (tab: "status" | "activity" | "rules" | "settings", extra?: any) => void;
  onOpenMcp: () => void;
  onPreviewTitle: (service: "radarr" | "sonarr", id: number) => void;
}

export function CommandPalette({ open, onOpenChange, nav }: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  nav: PaletteNav;
}) {
  const { setTheme } = useTheme();
  const [query, setQuery] = useState("");
  const [movies, setMovies] = useState<SearchHit[]>([]);
  const [series, setSeries] = useState<SearchHit[]>([]);
  const [searching, setSearching] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onOpenChange]);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setMovies([]);
      setSeries([]);
      return;
    }
    const q = query.trim();
    if (timer.current) clearTimeout(timer.current);
    if (q.length < 2) {
      setMovies([]);
      setSeries([]);
      setSearching(false);
      return;
    }
    setSearching(true);
    timer.current = setTimeout(async () => {
      try {
        const [m, s] = await Promise.all([
          api.searchMovie(q).catch(() => []),
          api.searchSeries(q).catch(() => []),
        ]);
        setMovies(m.slice(0, 4));
        setSeries(s.slice(0, 4));
      } finally {
        setSearching(false);
      }
    }, 250);
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [query, open]);

  const run = (fn: () => void) => {
    onOpenChange(false);
    fn();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="overflow-hidden p-0 sm:max-w-lg" aria-describedby={undefined}>
        <DialogTitle className="sr-only">Quick jump and rule preview</DialogTitle>
        <Command shouldFilter={true}>
          <CommandInput
            placeholder="Jump to page, service, or search a movie/series to test rules…"
            value={query}
            onValueChange={setQuery}
          />
          <CommandList className="max-h-96">
            <CommandEmpty>{searching ? "Searching Radarr & Sonarr…" : "No matching pages or titles."}</CommandEmpty>

            {(movies.length > 0 || series.length > 0) && (
              <>
                <CommandGroup heading="Test title against rules">
                  {movies.map((m) => (
                    <CommandItem key={`m-${m.id}`} value={`movie ${m.name} ${m.detail} ${query}`} onSelect={() => run(() => nav.onPreviewTitle("radarr", m.id))}>
                      <Film className="size-4 text-muted-foreground" />
                      <span className="flex-1 truncate">{m.name}</span>
                      <span className="text-xs text-muted-foreground">{m.detail ? `${m.detail} · ` : ""}Radarr</span>
                    </CommandItem>
                  ))}
                  {series.map((s) => (
                    <CommandItem key={`s-${s.id}`} value={`series ${s.name} ${s.detail} ${query}`} onSelect={() => run(() => nav.onPreviewTitle("sonarr", s.id))}>
                      <Tv className="size-4 text-muted-foreground" />
                      <span className="flex-1 truncate">{s.name}</span>
                      <span className="text-xs text-muted-foreground">{s.detail ? `${s.detail} · ` : ""}Sonarr</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
                <CommandSeparator />
              </>
            )}

            <CommandGroup heading="Pages">
              <CommandItem onSelect={() => run(() => nav.onTab("status"))}>
                <LayoutDashboard className="size-4" /> Dashboard
              </CommandItem>
              <CommandItem onSelect={() => run(() => nav.onTab("activity"))}>
                <Activity className="size-4" /> Activity
              </CommandItem>
              <CommandItem onSelect={() => run(() => nav.onTab("rules", { rulesService: "radarr" }))}>
                <CircleFadingArrowUp className="size-4" /> Upgrade rules · Radarr movies
              </CommandItem>
              <CommandItem onSelect={() => run(() => nav.onTab("rules", { rulesService: "sonarr" }))}>
                <CircleFadingArrowUp className="size-4" /> Upgrade rules · Sonarr series
              </CommandItem>
            </CommandGroup>

            <CommandSeparator />

            <CommandGroup heading="Settings & Services">
              <CommandItem onSelect={() => run(() => nav.onTab("settings", { section: "status" }))}>
                <ListChecks className="size-4" /> System checks
              </CommandItem>
              {(["seerr", "radarr", "sonarr", "tautulli", "tmdb"] as const).map((svc) => (
                <CommandItem key={svc} onSelect={() => run(() => nav.onTab("settings", { section: "services", service: svc }))}>
                  <img src={`/admin/ui/icons/${svc}.ico`} alt="" className="size-4 rounded-[3px]" />
                  Settings · {svc.charAt(0).toUpperCase() + svc.slice(1)}
                </CommandItem>
              ))}
              <CommandItem onSelect={() => run(() => nav.onTab("settings", { section: "notifications" }))}>
                <Bell className="size-4" /> Settings · Notifications
              </CommandItem>
              <CommandItem onSelect={() => run(() => nav.onTab("settings", { section: "logs" }))}>
                <ScrollText className="size-4" /> Settings · Admin logs
              </CommandItem>
              <CommandItem onSelect={() => run(() => nav.onTab("settings", { section: "admin", adminTab: "api" }))}>
                <ShieldCheck className="size-4" /> Settings · Admin & API keys
              </CommandItem>
              <CommandItem onSelect={() => run(nav.onOpenMcp)}>
                <PlugZap className="size-4" /> MCP server setup
              </CommandItem>
            </CommandGroup>

            <CommandSeparator />

            <CommandGroup heading="Appearance">
              <CommandItem onSelect={() => run(() => setTheme("light"))}><Sun className="size-4" /> Light theme</CommandItem>
              <CommandItem onSelect={() => run(() => setTheme("dark"))}><Moon className="size-4" /> Dark theme</CommandItem>
              <CommandItem onSelect={() => run(() => setTheme("system"))}><Monitor className="size-4" /> System theme</CommandItem>
            </CommandGroup>
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
