import { useEffect, useRef, useState } from "react";
import { Check, Copy, FlaskConical, Folder, GripVertical, Pencil, Play, Plus, ShieldBan, SlidersHorizontal, Trash2, X } from "lucide-react";
import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, arrayMove, sortableKeyboardCoordinates, useSortable, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { HoverCard, HoverCardContent, HoverCardTrigger } from "@/components/ui/hover-card";
import { Input } from "@/components/ui/input";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { SearchCombobox } from "@/components/SearchCombobox";
import { api, fmtRelativeTs, fmtTs, type SearchHit } from "@/api";

type Kind = "int" | "float" | "str" | "bool" | "list_str" | "list_int";
const RADARR_FIELDS: Record<string, Kind> = {
  tmdb_id: "int", title: "str", year: "int", release_age_days: "int", is_current_year: "bool",
  rating: "float", votes: "int", imdb_rating: "float", imdb_votes: "int", runtime: "int",
  popularity: "float", original_language: "str", genre: "list_str", studio_id: "list_int",
  studio: "list_str", collection_id: "int", director: "list_str", cast: "list_str",
  in_approved_snapshot: "bool", adult: "bool",
};
const SONARR_FIELDS: Record<string, Kind> = {
  tvdb_id: "int", tmdb_id: "int", title: "str", year: "int",
  rating: "float", votes: "int", imdb_rating: "float", imdb_votes: "int",
  is_current_year: "bool",
  genre: "list_str", network: "str", seasons_count: "int", monitored_seasons_count: "int",
  requested_profile_id: "int",
};
// Exact per-field operators mirroring quality_relay/rules.py SCHEMAS so the UI
// never offers an operator the backend rejects with HTTP 400.
const NUM_CMP = ["eq", "ne", "gt", "gte", "lt", "lte"];
const ID_OPS = ["eq", "ne", "in_list"];
const LIST_OPS = ["contains", "not_contains", "contains_any", "contains_all"];
const FIELD_OPS: Record<string, string[]> = {
  tmdb_id: ID_OPS, tvdb_id: ID_OPS, collection_id: ID_OPS, requested_profile_id: ID_OPS,
  title: ["eq", "ne", "contains"], network: ["eq", "ne", "contains"],
  original_language: ["eq", "ne", "in_list"],
  year: NUM_CMP, release_age_days: NUM_CMP, votes: NUM_CMP, imdb_votes: NUM_CMP, runtime: NUM_CMP,
  seasons_count: NUM_CMP, monitored_seasons_count: NUM_CMP,
  rating: NUM_CMP, imdb_rating: NUM_CMP, popularity: NUM_CMP,
  genre: LIST_OPS, studio_id: LIST_OPS, studio: LIST_OPS, director: LIST_OPS, cast: LIST_OPS,
  in_approved_snapshot: ["is_true", "is_false"], adult: ["is_true", "is_false"],
  is_current_year: ["is_true", "is_false"],
};
const opsForField = (field: string, kind: Kind) =>
  FIELD_OPS[field] || (kind === "bool" ? ["is_true", "is_false"] : kind.startsWith("list_") ? LIST_OPS : NUM_CMP);
const OP_LABELS: Record<string, string> = {
  eq: "is", ne: "is not", gt: ">", gte: "≥", lt: "<", lte: "≤",
  contains: "contains", not_contains: "does not contain",
  contains_any: "contains any of", contains_all: "contains all of",
  in_list: "is any of", is_true: "is true", is_false: "is false",
};
const GENRES = ["Action", "Adventure", "Animation", "Comedy", "Crime", "Documentary", "Drama", "Family",
  "Fantasy", "History", "Horror", "Music", "Mystery", "Romance", "Science Fiction", "Thriller", "War", "Western"];

const FIELD_LABELS: Record<string, string> = {
  tmdb_id: "TMDB ID", tvdb_id: "TVDB ID", title: "Title", year: "Year",
  release_age_days: "Release age (days)", is_current_year: "Current year or newer",
  rating: "TMDB rating", votes: "TMDB votes", imdb_rating: "IMDb rating", imdb_votes: "IMDb votes",
  runtime: "Runtime (min)", popularity: "Popularity", original_language: "Original language",
  genre: "Genre", studio_id: "Studio (TMDB id)", studio: "Studio", collection_id: "Collection ID",
  director: "Director", cast: "Cast", in_approved_snapshot: "In approved snapshot", adult: "Adult",
  network: "Network", seasons_count: "Seasons", monitored_seasons_count: "Monitored seasons",
  requested_profile_id: "Requested profile",
};

interface RuleTemplate {
  label: string;
  subtitle: string;
  description: string;
  name: string;
  match: "all" | "any";
  actionType: "apply_profile" | "keep_default";
  conditions: Cond[];
}

const TEMPLATES: Record<"radarr" | "sonarr", RuleTemplate[]> = {
  radarr: [
    {
      label: "Top IMDb",
      subtitle: "IMDb ≥ 7.5 · 50k+ votes",
      description: "Upgrades widely voted, highly rated movies using IMDb ratings from Radarr.",
      name: "Top IMDb",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "50000" },
      ],
    },
    {
      label: "Top TMDB",
      subtitle: "TMDB ≥ 7.5 · 2k+ votes",
      description: "Upgrades highly rated movies using TMDB community ratings and vote counts.",
      name: "Top TMDB",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "rating", op: "gte", value: "7.5" },
        { field: "votes", op: "gte", value: "2000" },
      ],
    },
    {
      label: "Top IMDb + TMDB",
      subtitle: "IMDb ≥ 7.5 · TMDB ≥ 7.5",
      description: "Upgrades movies that score highly on both IMDb and TMDB with strong vote counts.",
      name: "Top Rated",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "50000" },
        { field: "rating", op: "gte", value: "7.5" },
        { field: "votes", op: "gte", value: "2000" },
      ],
    },
    {
      label: "New Releases",
      subtitle: "Released within 180 days",
      description: "Upgrades newly released movies within 180 days of their release date.",
      name: "New Releases",
      match: "all",
      actionType: "apply_profile",
      conditions: [{ field: "release_age_days", op: "lte", value: "180" }],
    },
  ],
  sonarr: [
    {
      label: "Top IMDb",
      subtitle: "IMDb ≥ 7.5 · 25k+ votes",
      description: "Upgrades widely voted, highly rated series using IMDb ratings from Sonarr.",
      name: "Top IMDb",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "25000" },
      ],
    },
    {
      label: "Top TMDB",
      subtitle: "TMDB ≥ 7.5 · 1k+ votes",
      description: "Upgrades highly rated series using TMDB community ratings and vote counts.",
      name: "Top TMDB",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "rating", op: "gte", value: "7.5" },
        { field: "votes", op: "gte", value: "1000" },
      ],
    },
    {
      label: "Top IMDb + TMDB",
      subtitle: "IMDb ≥ 7.5 · TMDB ≥ 7.5",
      description: "Upgrades series that score highly on both IMDb and TMDB with strong vote counts.",
      name: "Top Rated",
      match: "all",
      actionType: "apply_profile",
      conditions: [
        { field: "imdb_rating", op: "gte", value: "7.5" },
        { field: "imdb_votes", op: "gte", value: "25000" },
        { field: "rating", op: "gte", value: "7.5" },
        { field: "votes", op: "gte", value: "1000" },
      ],
    },
    {
      label: "New Series",
      subtitle: "Current year or newer",
      description: "Upgrades newly premiered series from the current year or newer.",
      name: "New Series",
      match: "all",
      actionType: "apply_profile",
      conditions: [{ field: "is_current_year", op: "is_true", value: "" }],
    },
  ],
};
const fieldLabel = (f: string) => FIELD_LABELS[f] || f;

interface Cond { field: string; op: string; value: string | string[] | number[] }

function parseValue(kind: Kind, op: string, raw: string | string[] | number[]): unknown {
  if (Array.isArray(raw)) return raw;
  if (op === "is_true" || op === "is_false") return true;
  const s = String(raw);
  if (op === "in_list") {
    const parts = s.split(",").map((x) => x.trim()).filter(Boolean);
    return kind === "int" ? parts.map((p) => parseInt(p, 10)) : parts;
  }
  if (kind === "int" || kind === "list_int") return parseInt(s, 10);
  if (kind === "float") return parseFloat(s);
  return s;
}

function asStringArray(v: string | string[] | number[]): string[] {
  return Array.isArray(v) ? v.map(String) : v ? [v] : [];
}

/** Multi-select chip editor backed by async search (cast/director/studio/genre). */
function MultiSearchEditor({ values, onChange, fetcher, staticOptions, placeholder }: {
  values: string[];
  onChange: (v: string[]) => void;
  fetcher?: (q: string) => Promise<SearchHit[]>;
  staticOptions?: string[];
  placeholder: string;
}) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [options, setOptions] = useState<SearchHit[]>([]);
  const [loading, setLoading] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!open) return;
    if (staticOptions) {
      setOptions(staticOptions.map((n, i) => ({ id: i, name: n, detail: "" })));
      return;
    }
    if (!fetcher) return;
    if (timer.current) clearTimeout(timer.current);
    if (input.trim().length < 2) { setOptions([]); return; }
    setLoading(true);
    timer.current = setTimeout(async () => {
      try { setOptions(await fetcher(input.trim())); } catch { setOptions([]); } finally { setLoading(false); }
    }, 250);
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [input, open, fetcher, staticOptions]);

  function add(name: string) {
    const n = name.trim();
    if (!n || values.some((v) => v.toLowerCase() === n.toLowerCase())) return;
    onChange([...values, n]);
    setInput("");
  }

  return (
    <span className="flex flex-wrap items-center gap-1.5">
      {values.map((v) => (
        <Badge key={v} variant="secondary" className="gap-1">
          {v}
          <Button type="button" variant="ghost" size="icon-xs" aria-label={`Remove ${v}`} onClick={() => onChange(values.filter((x) => x !== v))}><X /></Button>
        </Badge>
      ))}
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <Button type="button" variant="outline" size="sm"><Plus className="size-3.5" />{placeholder}</Button>
        </PopoverTrigger>
        <PopoverContent className="w-[min(20rem,calc(100vw-2rem))] p-0" align="start">
          <Command shouldFilter={!fetcher}>
            <CommandInput placeholder="Type to search…" value={input} onValueChange={setInput} />
            <CommandList>
              <CommandEmpty>{loading ? "Searching…" : fetcher ? "Type at least 2 characters." : "No results."}</CommandEmpty>
              <CommandGroup>
                {options.filter((o) => !values.some((v) => v.toLowerCase() === o.name.toLowerCase())).map((o) => (
                  <CommandItem key={o.id} value={`${o.name} ${o.id}`} onSelect={() => add(o.name)}>
                    <span className="flex-1 truncate">{o.name}</span>
                    {o.detail && <span className="text-xs text-muted-foreground">{o.detail}</span>}
                  </CommandItem>
                ))}
                {fetcher && input.trim().length >= 2 && !options.some((o) => o.name.toLowerCase() === input.trim().toLowerCase()) && (
                  <CommandItem value={`use-${input}`} onSelect={() => add(input.trim())}>
                    <span className="ml-2">Add “{input.trim()}” as typed</span>
                  </CommandItem>
                )}
              </CommandGroup>
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>
    </span>
  );
}

/** Plain chips editor (numeric ids / typed lists). */
function ChipsInput({ values, onChange, numeric, placeholder }: { values: (string | number)[]; onChange: (v: (string | number)[]) => void; numeric?: boolean; placeholder: string }) {
  const [text, setText] = useState("");
  function add() {
    const t = text.trim();
    if (!t) return;
    const v = numeric ? parseInt(t, 10) : t;
    if ((numeric && Number.isNaN(v as number)) || values.includes(v as never)) { setText(""); return; }
    onChange([...values, v as string | number]);
    setText("");
  }
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      {values.map((v, i) => (
        <Badge key={i} variant="secondary" className="gap-1">
          {String(v)}
          <Button type="button" variant="ghost" size="icon-xs" aria-label={`Remove ${v}`} onClick={() => onChange(values.filter((_, j) => j !== i))}><X /></Button>
        </Badge>
      ))}
      <span className="flex items-center gap-1">
        <Input className="w-36" value={text} onChange={(e) => setText(e.target.value)} placeholder={placeholder}
          onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } }} />
        <Button type="button" variant="outline" size="sm" onClick={add}><Plus className="size-3.5" />Add</Button>
      </span>
    </span>
  );
}

function ConditionValue({ service, cond, onChange }: { service: string; cond: Cond; onChange: (v: Cond["value"]) => void }) {
  const fields = service === "radarr" ? RADARR_FIELDS : SONARR_FIELDS;
  const kind = fields[cond.field];
  if (cond.op === "is_true" || cond.op === "is_false") return null;

  const multi = cond.op === "contains_any" || cond.op === "contains_all";
  if (multi && kind === "list_str") {
    const values = asStringArray(cond.value);
    if (cond.field === "cast" || cond.field === "director")
      return <MultiSearchEditor values={values} onChange={onChange} fetcher={api.searchPerson} placeholder="Add actor/director" />;
    if (cond.field === "studio")
      return <MultiSearchEditor values={values} onChange={onChange} fetcher={api.searchCompany} placeholder="Add studio" />;
    if (cond.field === "genre")
      return <MultiSearchEditor values={values} onChange={onChange} staticOptions={GENRES} placeholder="Add genre" />;
  }
  if (multi && kind === "list_int")
    return <ChipsInput values={asStringArray(cond.value)} onChange={(v) => onChange(v.map(Number))} numeric placeholder="Company id" />;
  if (cond.op === "in_list")
    return <ChipsInput values={asStringArray(cond.value)} onChange={(v: (string | number)[]) => onChange(v as unknown as Cond["value"])} numeric={kind === "int"} placeholder={kind === "int" ? "Add id" : "Add value"} />;

  const single = Array.isArray(cond.value) ? cond.value.join(", ") : cond.value;
  if (cond.field === "cast" || cond.field === "director")
    return <SearchCombobox value={single} onChange={(v) => onChange(v)} fetcher={api.searchPerson} placeholder="Search TMDB people…" className="w-full sm:w-72" />;
  if (cond.field === "studio")
    return <SearchCombobox value={single} onChange={(v) => onChange(v)} fetcher={api.searchCompany} placeholder="Search TMDB companies…" className="w-full sm:w-72" />;
  if (cond.field === "genre")
    return <SearchCombobox value={single} onChange={(v) => onChange(v)} staticOptions={GENRES} placeholder="Pick a genre…" className="w-full sm:w-72" />;
  if (cond.field === "title")
    return (
      <SearchCombobox
        value={single}
        onChange={(v) => onChange(v)}
        fetcher={service === "radarr" ? api.searchMovie : api.searchSeries}
        placeholder={service === "radarr" ? "Search movies…" : "Search series…"}
        className="w-full sm:w-72"
      />
    );
  return (
    <Input
      className="w-full sm:w-64"
      value={single}
      onChange={(e) => onChange(e.target.value)}
      placeholder={kind === "list_int" ? "TMDB numeric id" : "value"}
      inputMode={kind === "int" || kind === "float" || kind === "list_int" ? "decimal" : undefined}
    />
  );
}

const NO_GROUP_FIELDS = new Set(["year", "tmdb_id", "tvdb_id", "collection_id", "studio_id", "requested_profile_id"]);

function formatValue(v: unknown, field?: string): string {
  if (Array.isArray(v)) return v.map((item) => formatValue(item, field)).join(", ");
  if (typeof v === "number") {
    return field && NO_GROUP_FIELDS.has(field) ? String(v) : v.toLocaleString("en-US");
  }
  if (typeof v === "boolean") return v ? "true" : "false";
  if (v === null || v === undefined) return "—";
  return String(v);
}

// Chip text must stay short even for single list-valued conditions
// (a 40-name cast contains_any is still one chip).
function formatChipValue(v: unknown, field?: string): string {
  if (Array.isArray(v)) {
    const shown = v.slice(0, 3).map((item) => formatValue(item, field)).join(", ");
    return v.length > 3 ? `${shown} +${v.length - 3} more` : shown;
  }
  const s = formatValue(v, field);
  return s.length > 42 ? `${s.slice(0, 42)}…` : s;
}

function conditionText(c: any): string {
  const label = fieldLabel(c.field);
  if (c.op === "is_true") return `${label} is true`;
  if (c.op === "is_false") return `${label} is false`;
  return `${label} ${OP_LABELS[c.op] || c.op} ${formatValue(c.value !== undefined ? c.value : c.expected, c.field)}`;
}

function chipText(c: any): string {
  if (c.op === "is_true" || c.op === "is_false") return conditionText(c);
  return `${fieldLabel(c.field)} ${OP_LABELS[c.op] || c.op} ${formatChipValue(c.value, c.field)}`;
}

const byPriority = (a: any, b: any) => (a.priority ?? 100) - (b.priority ?? 100) || String(a.name || "").localeCompare(String(b.name || ""));
const nextPriority = (list: any[]) => (list.length ? Math.max(...list.map((r) => r.priority ?? 100)) + 10 : 10);

function RuleForm({ service, profiles, rootFolders, initialRule, appendPriority, onSaved, onCancel }: {
  service: "radarr" | "sonarr";
  profiles: any[];
  rootFolders: string[];
  initialRule: any | null;
  appendPriority: number;
  onSaved: () => Promise<void> | void;
  onCancel: () => void;
}) {
  const fields = service === "radarr" ? RADARR_FIELDS : SONARR_FIELDS;
  const [name, setName] = useState(initialRule?.name || "");
  const [enabled, setEnabled] = useState(initialRule?.enabled !== false);
  const [matchMode, setMatchMode] = useState<"all" | "any">(initialRule?.match === "any" ? "any" : "all");
  const [actionType, setActionType] = useState<"apply_profile" | "keep_default">(
    initialRule?.action?.type === "keep_default" ? "keep_default" : "apply_profile"
  );
  const [profileId, setProfileId] = useState(initialRule?.action?.profile_id ? String(initialRule.action.profile_id) : "");
  const [rootFolder, setRootFolder] = useState(initialRule?.action?.root_folder || "");
  const [conds, setConds] = useState<Cond[]>(() =>
    (initialRule?.conditions?.length
      ? initialRule.conditions.map((c: any) => ({
          field: c.field,
          op: c.op,
          value: Array.isArray(c.value) ? c.value : c.op === "is_true" || c.op === "is_false" ? "" : String(c.value ?? ""),
        }))
      : [{ field: service === "radarr" ? "rating" : "genre", op: service === "radarr" ? "gte" : "contains", value: "" }])
  );
  const [busy, setBusy] = useState(false);
  const [testHit, setTestHit] = useState<SearchHit | null>(null);
  const [testId, setTestId] = useState("");
  const [testBusy, setTestBusy] = useState(false);
  const [testRes, setTestRes] = useState<any>(null);
  const [appliedTemplate, setAppliedTemplate] = useState<string | null>(null);
  const isEdit = Boolean(initialRule?.id);

  function applyTemplate(tpl: RuleTemplate) {
    setName(tpl.name);
    setMatchMode(tpl.match);
    setActionType(tpl.actionType);
    setConds(tpl.conditions.map((c) => ({ ...c })));
    setAppliedTemplate(tpl.name);
    setTestRes(null);
  }

  function buildPayload() {
    let action: Record<string, unknown>;
    if (actionType === "keep_default") {
      action = { type: "keep_default" };
    } else {
      const profile = profiles.find((p) => String(p.id) === String(profileId));
      if (!profile) throw new Error("Pick a target profile first");
      action = { type: "apply_profile", profile_id: profile.id, profile_name: profile.name };
    }
    if (rootFolder) action.root_folder = rootFolder;
    return {
      service,
      name: name.trim() || "Draft rule",
      priority: initialRule?.priority ?? appendPriority,
      enabled,
      match: matchMode,
      conditions: conds.map((c) => ({ field: c.field, op: c.op, value: parseValue(fields[c.field], c.op, c.value) })),
      action,
    };
  }

  async function runDraftTest() {
    const id = testHit?.id ?? parseInt(testId, 10);
    if (!id) { toast.error("Pick a title or enter an ID to test"); return; }
    let draft: any;
    try {
      draft = buildPayload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
      return;
    }
    setTestBusy(true);
    try {
      const body = service === "radarr"
        ? { service, tmdb_id: id, draft_rule: draft }
        : { service, tvdb_id: id, draft_rule: draft };
      setTestRes(await api.preview(body));
    } catch (err) {
      toast.error(String(err));
      setTestRes(null);
    } finally {
      setTestBusy(false);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    let payload: any;
    try {
      payload = buildPayload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
      return;
    }
    setBusy(true);
    try {
      if (isEdit) {
        await api.updateRule(initialRule.id, payload);
        toast.success(`Rule “${name}” updated`);
      } else {
        await api.createRule(payload);
        toast.success(`Rule “${name}” saved`);
      }
      await onSaved();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setBusy(false);
    }
  }

  const canSubmit = Boolean(name.trim()) && (actionType === "keep_default" || Boolean(profileId)) && !busy;

  return (
    <form onSubmit={submit} className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-4 py-4">
      <FieldGroup>
      {!isEdit && TEMPLATES[service].length > 0 && (
        <div className="flex flex-col gap-2 border-b pb-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-muted-foreground">Starter templates</span>
            <span className="text-[11px] text-muted-foreground">Hover to preview · click to fill</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {TEMPLATES[service].map((tpl) => {
              const active = appliedTemplate === tpl.name;
              return (
                <HoverCard key={tpl.name} openDelay={150} closeDelay={100}>
                  <HoverCardTrigger asChild>
                    <button
                      type="button"
                      onClick={() => applyTemplate(tpl)}
                      className={`flex items-center gap-3 rounded-lg border px-3 py-2 text-left transition-colors ${
                        active
                          ? "border-primary/60 bg-primary/5"
                          : "bg-card hover:border-foreground/25 hover:bg-muted/40"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 text-sm font-medium">
                          <span>{tpl.label}</span>
                          {active && <Check className="size-3.5 text-primary" />}
                        </div>
                        <p className="text-xs text-muted-foreground">{tpl.subtitle}</p>
                      </div>
                    </button>
                  </HoverCardTrigger>
                  <HoverCardContent align="start" className="w-[min(20rem,calc(100vw-2rem))]">
                    <div className="flex flex-col gap-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-semibold">{tpl.name}</span>
                        <Badge variant="secondary" className="text-[11px] font-normal">
                          {tpl.actionType === "keep_default" ? "Keep default" : "Apply profile"}
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">{tpl.description}</p>
                      <div className="rounded-md border bg-muted/40 px-2.5 py-2 text-xs">
                        <div className="mb-1 text-[11px] font-medium text-muted-foreground">
                          Matches {tpl.match === "any" ? "any" : "all"} of:
                        </div>
                        <ul className="flex flex-col gap-1 font-mono text-[11px]">
                          {tpl.conditions.map((c, idx) => (
                            <li key={idx}>
                              {fieldLabel(c.field)} {OP_LABELS[c.op] || c.op} {Array.isArray(c.value) ? c.value.join(", ") : c.value}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </HoverCardContent>
                </HoverCard>
              );
            })}
          </div>
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <Field><FieldLabel>Rule name</FieldLabel><Input value={name} onChange={(e) => setName(e.target.value)} required placeholder="e.g. Top IMDb" /></Field>
        <Field>
          <FieldLabel>Action</FieldLabel>
          <Select value={actionType} onValueChange={(v) => setActionType(v === "keep_default" ? "keep_default" : "apply_profile")}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="apply_profile">Apply quality profile</SelectItem>
              <SelectItem value="keep_default">Keep submitted profile (stop)</SelectItem>
            </SelectContent>
          </Select>
        </Field>
        <Field orientation="horizontal" className="items-end pb-1">
          <Switch id="rule-enabled" checked={enabled} onCheckedChange={setEnabled} /><Label htmlFor="rule-enabled">Enabled</Label>
        </Field>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        {actionType === "apply_profile" ? (
          <Field>
            <FieldLabel>Target profile</FieldLabel>
            <Select value={profileId} onValueChange={setProfileId} required>
              <SelectTrigger><SelectValue placeholder="Select profile…" /></SelectTrigger>
              <SelectContent>
                {profiles.map((p: any) => <SelectItem key={p.id} value={String(p.id)}>{p.name} (#{p.id})</SelectItem>)}
              </SelectContent>
            </Select>
          </Field>
        ) : (
          <div className="flex items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
            <ShieldBan className="size-4 shrink-0" />
            <span>Keeps the submitted profile and stops checking lower rules.</span>
          </div>
        )}
        {rootFolders.length > 0 && (
          <Field>
            <FieldLabel>Root folder override (optional)</FieldLabel>
            <Select value={rootFolder || "__keep__"} onValueChange={(v) => setRootFolder(v === "__keep__" ? "" : v)}>
              <SelectTrigger><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__keep__">Keep submitted root folder</SelectItem>
                {rootFolders.map((rf) => <SelectItem key={rf} value={rf}>{rf}</SelectItem>)}
              </SelectContent>
            </Select>
          </Field>
        )}
      </div>

      <Field>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <FieldLabel>Conditions</FieldLabel>
          <div className="inline-flex rounded-md border p-0.5 text-xs">
            <button type="button" onClick={() => setMatchMode("all")}
              className={`rounded px-2 py-0.5 font-medium transition-colors ${matchMode === "all" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}>
              Match ALL (AND)
            </button>
            <button type="button" onClick={() => setMatchMode("any")}
              className={`rounded px-2 py-0.5 font-medium transition-colors ${matchMode === "any" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}>
              Match ANY (OR)
            </button>
          </div>
        </div>
        <p className="text-xs text-muted-foreground">
          {matchMode === "all" ? "All conditions must match." : "Any condition may match."}
        </p>
        {conds.map((c, i) => (
          <div key={i} className="flex flex-wrap items-center gap-2">
            <Select value={c.field} onValueChange={(v) => setConds(conds.map((x, j) => j === i ? { field: v, op: opsForField(v, fields[v])[0], value: "" } : x))}>
              <SelectTrigger className="w-full sm:w-44"><SelectValue /></SelectTrigger>
              <SelectContent>{Object.keys(fields).map((f) => <SelectItem key={f} value={f}>{fieldLabel(f)}</SelectItem>)}</SelectContent>
            </Select>
            <Select value={c.op} onValueChange={(v) => setConds(conds.map((x, j) => j === i ? { ...x, op: v, value: "" } : x))}>
              <SelectTrigger className="w-full sm:w-44"><SelectValue /></SelectTrigger>
              <SelectContent>{opsForField(c.field, fields[c.field]).map((op) => <SelectItem key={op} value={op}>{OP_LABELS[op] || op}</SelectItem>)}</SelectContent>
            </Select>
            <ConditionValue service={service} cond={c} onChange={(v) => setConds(conds.map((x, j) => j === i ? { ...x, value: v } : x))} />
            <Button type="button" variant="ghost" size="icon" onClick={() => setConds(conds.filter((_, j) => j !== i))} disabled={conds.length === 1} aria-label="Remove condition"><X className="size-4" /></Button>
          </div>
        ))}
        <Button type="button" variant="outline" size="sm" onClick={() => { const f = Object.keys(fields)[0]; setConds([...conds, { field: f, op: opsForField(f, fields[f])[0], value: "" }]); }}>Add condition</Button>
      </Field>

      {/* Inline draft tester — test before saving */}
      <div className="flex flex-col gap-2 rounded-lg border bg-muted/30 p-3">
        <span className="flex items-center gap-1.5 text-xs font-medium">
          <FlaskConical className="size-3.5" /> Test draft
        </span>
        <div className="flex flex-wrap items-center gap-2">
          <SearchCombobox
            value={testHit ? testHit.name : ""}
            onChange={(n) => { if (!n) { setTestHit(null); setTestId(""); } }}
            onSelectHit={(h) => { setTestHit(h); setTestId(String(h.id)); }}
            fetcher={service === "radarr" ? api.searchMovie : api.searchSeries}
            placeholder={service === "radarr" ? "Search movies…" : "Search series…"}
            className="w-full sm:w-60"
          />
          <Input className="w-32 sm:w-28" type="number" placeholder={service === "radarr" ? "TMDB id" : "TVDB id"} value={testId} onChange={(e) => { setTestId(e.target.value); setTestHit(null); }} />
          <Button type="button" variant="secondary" size="sm" onClick={runDraftTest} disabled={testBusy}>
            <Play className="size-3.5" /> {testBusy ? "Testing…" : "Test draft"}
          </Button>
        </div>
        {testRes && (
          <div className="mt-1 flex flex-col gap-1.5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <strong>{testRes.title}</strong>
              {testRes.rules_trace?.[0]?.matched ? (
                <Badge variant="outline" className="gap-1 border-emerald-500/35 bg-emerald-500/15 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300"><Check className="size-3" />Would match</Badge>
              ) : (
                <Badge variant="secondary">Would not match</Badge>
              )}
            </div>
            {(testRes.rules_trace?.[0]?.checks || []).map((c: any, ci: number) => (
              <div key={ci} className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground">
                <span>{conditionText(c)}</span>
                <span>actual: {formatValue(c.actual)} · {c.pass ? "✓" : "✗"}</span>
              </div>
            ))}
          </div>
        )}
      </div>

      </FieldGroup>
      </div>
      <div className="flex shrink-0 items-center justify-end gap-2 border-t bg-muted/40 px-4 py-3 pb-[max(0.75rem,env(safe-area-inset-bottom))]">
        <Button type="button" variant="outline" onClick={onCancel}>Cancel</Button>
        <Button type="submit" disabled={!canSubmit}>{isEdit ? "Save changes" : "Save rule"}</Button>
      </div>
    </form>
  );
}

function SortableRuleRow({ rule, stat, onEdit, onDelete, onDuplicate, onToggle }: {
  rule: any;
  stat?: { hits: number; last_ts: number };
  onEdit: (r: any) => void;
  onDelete: (r: any) => void;
  onDuplicate: (r: any) => void;
  onToggle: (r: any, enabled: boolean) => void;
}) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id: rule.id });
  return (
    <TableRow
      ref={setNodeRef}
      style={{ transform: CSS.Transform.toString(transform), transition }}
      className={`${rule.enabled === false ? "opacity-60" : ""} ${isDragging ? "relative z-10 bg-muted/60" : ""}`}
    >
      <TableCell className="w-8 pr-0">
        <Button type="button" variant="ghost" size="icon-xs" className="cursor-grab touch-none" aria-label={`Reorder ${rule.name}`} {...attributes} {...listeners}>
          <GripVertical />
        </Button>
      </TableCell>
      <TableCell>
        <div className="font-medium">{rule.name}</div>
        <div className="text-xs text-muted-foreground" title={stat?.last_ts ? `Last matched ${fmtTs(stat.last_ts)}` : undefined}>
          {stat?.hits ? `Matched ${stat.hits}× · ${fmtRelativeTs(stat.last_ts)}` : "No matches yet"}
        </div>
      </TableCell>
      <TableCell>
        {(rule.conditions || []).length ? (
          <div className="flex flex-wrap items-center gap-1">
            {rule.match === "any" && (
              <Badge variant="outline" className="px-1.5 py-0 text-[10px] uppercase">ANY</Badge>
            )}
            {(rule.conditions || []).slice(0, 2).map((c: any, i: number) => (
              <span key={i} title={conditionText(c)} className="rounded-md bg-muted px-2 py-0.5 text-xs text-foreground/80">
                {chipText(c)}
              </span>
            ))}
            {(rule.conditions || []).length > 2 && (
              <span title={(rule.conditions || []).slice(2).map(conditionText).join(rule.match === "any" ? " OR " : " AND ")} className="rounded-md bg-muted px-2 py-0.5 text-xs text-foreground/80">
                +{(rule.conditions || []).length - 2}
              </span>
            )}
          </div>
        ) : (
          <span className="text-xs text-muted-foreground">No conditions</span>
        )}
      </TableCell>
      <TableCell>
        <div className="flex flex-wrap items-center gap-1">
          {rule.action?.type === "keep_default" ? (
            <Badge variant="secondary" className="gap-1"><ShieldBan className="size-3" />Keep default · stop</Badge>
          ) : (
            <Badge>{rule.action?.profile_name} <span className="opacity-60">#{rule.action?.profile_id}</span></Badge>
          )}
          {rule.action?.root_folder && (
            <Badge variant="outline" className="gap-1 font-mono text-[11px]"><Folder className="size-3" />{rule.action.root_folder}</Badge>
          )}
        </div>
      </TableCell>
      <TableCell>
        <Switch checked={rule.enabled !== false} onCheckedChange={(v) => onToggle(rule, v)} aria-label={`Enable ${rule.name}`} />
      </TableCell>
      <TableCell>
        <span className="flex gap-1">
          <Button variant="ghost" size="icon" onClick={() => onDuplicate(rule)} aria-label={`Duplicate ${rule.name}`}><Copy className="size-4" /></Button>
          <Button variant="ghost" size="icon" onClick={() => onEdit(rule)} aria-label={`Edit ${rule.name}`}><Pencil className="size-4" /></Button>
          <Button variant="ghost" size="icon" onClick={() => onDelete(rule)} aria-label={`Delete ${rule.name}`}><Trash2 className="size-4" /></Button>
        </span>
      </TableCell>
    </TableRow>
  );
}

function RulesPanel({ service, initialPreviewId, onCountChange }: { service: "radarr" | "sonarr"; initialPreviewId?: number; onCountChange?: (n: number) => void }) {
  const [rules, setRules] = useState<any[]>([]);
  const [stats, setStats] = useState<Record<string, { hits: number; last_ts: number }>>({});
  const [profiles, setProfiles] = useState<any[]>([]);
  const [rootFolders, setRootFolders] = useState<string[]>([]);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<any | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<any | null>(null);
  const [previewHit, setPreviewHit] = useState<SearchHit | null>(null);
  const [previewId, setPreviewId] = useState(initialPreviewId ? String(initialPreviewId) : "");
  const [preview, setPreview] = useState<any>(null);
  const previewCardRef = useRef<HTMLDivElement | null>(null);
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );

  async function load() {
    try {
      const [r, p, s] = await Promise.all([
        api.rules(service),
        api.profiles(service),
        api.settings().catch(() => null),
      ]);
      setRules([...(r.rules || [])].sort(byPriority));
      setStats(r.stats || {});
      setProfiles(p.profiles || []);
      const effRoots = s?.roots_effective?.[service] || [];
      setRootFolders(Array.isArray(effRoots) ? effRoots : []);
    } catch (e) {
      toast.error(String(e));
    }
  }
  useEffect(() => { load(); }, [service]);
  useEffect(() => { onCountChange?.(rules.length); }, [rules.length]);

  async function runPreviewFor(id: number) {
    try {
      const body = service === "radarr" ? { service, tmdb_id: id } : { service, tvdb_id: id };
      setPreview(await api.preview(body));
    } catch (err) {
      toast.error(String(err));
      setPreview(null);
    }
  }

  useEffect(() => {
    if (!initialPreviewId) return;
    setPreviewId(String(initialPreviewId));
    setPreviewHit(null);
    void runPreviewFor(initialPreviewId);
    setTimeout(() => previewCardRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }), 150);
  }, [initialPreviewId, service]);

  function openCreate() {
    setEditing(null);
    setDialogOpen(true);
  }
  function openEdit(rule: any) {
    setEditing(rule);
    setDialogOpen(true);
  }

  async function persistReorder(next: any[]) {
    const renumbered = next.map((r, i) => ({ ...r, priority: (i + 1) * 10 }));
    setRules(renumbered);
    try {
      const res = await api.saveRules(service, renumbered);
      setRules([...(res.rules || renumbered)].sort(byPriority));
    } catch (err) {
      toast.error(String(err));
      await load();
    }
  }

  function onDragEnd(e: DragEndEvent) {
    const { active, over } = e;
    if (!over || active.id === over.id) return;
    const oldIndex = rules.findIndex((r) => r.id === active.id);
    const newIndex = rules.findIndex((r) => r.id === over.id);
    if (oldIndex < 0 || newIndex < 0) return;
    void persistReorder(arrayMove(rules, oldIndex, newIndex));
  }

  async function toggle(rule: any, enabled: boolean) {
    setRules(rules.map((x) => (x.id === rule.id ? { ...x, enabled } : x)));
    try {
      await api.updateRule(rule.id, { ...rule, enabled });
    } catch (err) {
      toast.error(String(err));
      await load();
    }
  }

  async function duplicate(rule: any) {
    const names = new Set(rules.map((x) => x.name));
    let name = `${rule.name} copy`;
    for (let n = 2; names.has(name); n++) name = `${rule.name} copy ${n}`;
    try {
      const { id: _id, ...rest } = rule;
      await api.createRule({ ...rest, name, priority: nextPriority(rules), conditions: JSON.parse(JSON.stringify(rule.conditions || [])) });
      toast.success(`Rule “${name}” created`);
      await load();
    } catch (err) {
      toast.error(String(err));
    }
  }

  async function removeConfirmed() {
    if (!confirmDelete) return;
    const rule = confirmDelete;
    setConfirmDelete(null);
    try {
      await api.deleteRule(rule.id);
      toast.success("Rule deleted");
      await load();
    } catch (err) {
      toast.error(String(err));
    }
  }

  async function runPreview() {
    const id = previewHit?.id ?? parseInt(previewId, 10);
    if (!id) { toast.error("Pick a title from search (or enter an ID)"); return; }
    await runPreviewFor(id);
  }

  const enabledCount = rules.filter((r) => r.enabled !== false).length;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row items-start justify-between gap-4">
          <div>
            <CardTitle>{service === "radarr" ? "Movie upgrade rules" : "Series profile rules"}</CardTitle>
            <CardDescription>
              Evaluated top to bottom; first match wins. Unmatched titles keep their submitted profile.
            </CardDescription>
            <p className="mt-1 text-xs text-muted-foreground">
              {rules.length} rule{rules.length === 1 ? "" : "s"} · {enabledCount} enabled · drag to reorder
            </p>
          </div>
          <Button onClick={openCreate}><Plus className="size-4" /> New rule</Button>
        </CardHeader>
        <CardContent>
          {rules.length === 0 ? (
            <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-10 text-center">
              <SlidersHorizontal className="size-6 text-muted-foreground" />
              <p className="font-medium">No rules yet</p>
              <p className="max-w-sm text-sm text-muted-foreground">
                Add a rule to override quality profiles for matching titles.
              </p>
              <Button onClick={openCreate} className="mt-1"><Plus className="size-4" /> New rule</Button>
            </div>
          ) : (
            <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
              <SortableContext items={rules.map((r) => r.id)} strategy={verticalListSortingStrategy}>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-8"><span className="sr-only">Reorder</span></TableHead>
                      <TableHead>Name</TableHead>
                      <TableHead>Conditions</TableHead>
                      <TableHead>Applies profile</TableHead>
                      <TableHead>Enabled</TableHead>
                      <TableHead><span className="sr-only">Actions</span></TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {rules.map((r: any) => (
                      <SortableRuleRow key={r.id} rule={r} stat={stats[r.id] || stats[r.name]} onEdit={openEdit} onDelete={setConfirmDelete} onDuplicate={duplicate} onToggle={toggle} />
                    ))}
                  </TableBody>
                </Table>
              </SortableContext>
            </DndContext>
          )}
        </CardContent>
      </Card>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent
          className="flex max-h-[calc(100dvh-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-h-[90dvh] sm:max-w-3xl"
          onOpenAutoFocus={(e) => e.preventDefault()}
        >
          <DialogHeader className="shrink-0 border-b px-4 py-3.5 pr-12">
            <DialogTitle>{editing ? "Edit rule" : "New rule"}</DialogTitle>
            <DialogDescription>
              Evaluated in list order; changes apply immediately.
            </DialogDescription>
          </DialogHeader>
          {dialogOpen && (
            <RuleForm
              key={editing?.id || "new"}
              service={service}
              profiles={profiles}
              rootFolders={rootFolders}
              initialRule={editing}
              appendPriority={nextPriority(rules)}
              onSaved={async () => { setDialogOpen(false); await load(); }}
              onCancel={() => setDialogOpen(false)}
            />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!confirmDelete} onOpenChange={(o) => { if (!o) setConfirmDelete(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Delete rule?</DialogTitle>
            <DialogDescription>
              Delete “{confirmDelete?.name}”? This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setConfirmDelete(null)}>Cancel</Button>
            <Button variant="destructive" onClick={removeConfirmed}>Delete rule</Button>
          </div>
        </DialogContent>
      </Dialog>

      <Card ref={previewCardRef}>
        <CardHeader>
          <CardTitle>Preview</CardTitle>
          <CardDescription>Test how a title matches your current rules.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <SearchCombobox
              value={previewHit ? `${previewHit.name}` : ""}
              onChange={(n) => { if (!n) { setPreviewHit(null); setPreviewId(""); } }}
              onSelectHit={(h) => { setPreviewHit(h); setPreviewId(String(h.id)); }}
              fetcher={service === "radarr" ? api.searchMovie : api.searchSeries}
              placeholder={service === "radarr" ? "Search movies…" : "Search series…"}
              className="w-80"
            />
            <Input className="w-36" type="number" placeholder={service === "radarr" ? "or TMDB id" : "or TVDB id"} value={previewId} onChange={(e) => { setPreviewId(e.target.value); setPreviewHit(null); }} />
            <Button variant="secondary" onClick={runPreview}><Play className="size-4" /> Preview</Button>
          </div>
          {preview && (
            <div className="flex flex-col gap-3 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <strong>{preview.title}</strong>
                <span aria-hidden="true">→</span>
                {preview.final_profile?.profile_name ? (
                  <Badge className="text-sm">{preview.final_profile.profile_name}</Badge>
                ) : (
                  <Badge variant="secondary" className="text-sm">Submitted / existing profile kept</Badge>
                )}
                {preview.rule_applied && <span className="text-muted-foreground">via rule “{preview.rule_applied}”</span>}
              </div>
              {preview.final_profile?.note && <p className="text-xs text-muted-foreground">{preview.final_profile.note}</p>}
              <div className="flex flex-col gap-2">
                {(preview.rules_trace || []).map((t: any, ti: number) => (
                  <div key={t.id || `${t.rule}-${ti}`} className={`rounded-lg border px-3 py-2 ${t.matched ? "border-primary/50 bg-primary/5" : ""}`}>
                    <div className="mb-1 flex flex-wrap items-center gap-2">
                      <span className="font-medium">{t.rule}</span>
                      {t.matched ? (
                        <Badge className="gap-1"><Check className="size-3.5" />Matched</Badge>
                      ) : t.skipped ? (
                        <Badge variant="secondary">Disabled — skipped</Badge>
                      ) : (
                        <span className="text-xs text-muted-foreground">No match</span>
                      )}
                    </div>
                    {(t.checks || []).length > 0 && (
                      <ul className="flex flex-col gap-1">
                        {t.checks.map((c: any, i: number) => (
                          <li key={i} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                            <span>{conditionText(c)}</span>
                            <span className="flex items-center gap-2 text-muted-foreground">
                              <span className="max-w-56 truncate" title={formatValue(c.actual, c.field)}>actual: {formatValue(c.actual, c.field)}</span>
                              {c.pass ? <Badge className="gap-1"><Check className="size-3.5" />Pass</Badge> : <span>✗</span>}
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function RulesPage({ initialService = "radarr", initialPreviewId, onServiceChange }: {
  initialService?: "radarr" | "sonarr";
  initialPreviewId?: number;
  onServiceChange?: (svc: "radarr" | "sonarr") => void;
} = {}) {
  const [svc, setSvc] = useState<"radarr" | "sonarr">(initialService);
  const [counts, setCounts] = useState<Record<string, number>>({});
  useEffect(() => { setSvc(initialService); }, [initialService]);
  const report = (service: string) => (n: number) => setCounts((c) => (c[service] === n ? c : { ...c, [service]: n }));
  return (
    <Tabs value={svc} onValueChange={(v) => { const next = v === "sonarr" ? "sonarr" : "radarr"; setSvc(next); onServiceChange?.(next); }}>
      <TabsList>
        <TabsTrigger value="radarr" className="gap-2">Radarr movies{counts.radarr !== undefined && <Badge variant="secondary">{counts.radarr}</Badge>}</TabsTrigger>
        <TabsTrigger value="sonarr" className="gap-2">Sonarr series{counts.sonarr !== undefined && <Badge variant="secondary">{counts.sonarr}</Badge>}</TabsTrigger>
      </TabsList>
      <TabsContent value="radarr" className="mt-4"><RulesPanel service="radarr" initialPreviewId={svc === "radarr" ? initialPreviewId : undefined} onCountChange={report("radarr")} /></TabsContent>
      <TabsContent value="sonarr" className="mt-4"><RulesPanel service="sonarr" initialPreviewId={svc === "sonarr" ? initialPreviewId : undefined} onCountChange={report("sonarr")} /></TabsContent>
    </Tabs>
  );
}
