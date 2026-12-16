import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  Eye,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  Shield,
  Terminal,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { api, fmtRelativeTs, fmtTs } from "@/api";

export function ApiSettingsSection({ view, onSaved }: { view: any; onSaved?: () => void }) {
  const [keys, setKeys] = useState<any[] | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [access, setAccess] = useState<"full" | "read">("full");
  const [busy, setBusy] = useState("");
  const [onceKey, setOnceKey] = useState<{ key: string; name: string; rotated?: boolean } | null>(null);
  const [copiedId, setCopiedId] = useState("");
  const [revokeTarget, setRevokeTarget] = useState<any | null>(null);
  const [showRevoked, setShowRevoked] = useState(false);

  const appBase = String(view?.app?.effective_url || view?.app?.url || "").trim().replace(/\/+$/, "").replace(/\/mcp$/, "") || window.location.origin;
  const mcpEndpoint = `${appBase}/mcp`;
  const [mcpEnabled, setMcpEnabled] = useState(!!view?.mcp?.enabled);
  useEffect(() => { setMcpEnabled(!!view?.mcp?.enabled); }, [view?.mcp?.enabled]);

  async function setMcp(next: boolean) {
    setBusy("mcp");
    try {
      await api.saveSettings({ mcp: { enabled: next } });
      setMcpEnabled(next);
      toast.success(next ? "MCP server enabled" : "MCP server disabled");
      onSaved?.();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy("");
    }
  }

  async function load() {
    try {
      const r = await api.apiKeys();
      setKeys(r.keys || []);
    } catch (e) {
      toast.error(String(e));
    }
  }
  useEffect(() => { load(); }, []);

  function flashCopy(id: string) {
    setCopiedId(id);
    setTimeout(() => setCopiedId((c) => (c === id ? "" : c)), 1600);
  }

  async function copy(text: string, msg: string, id: string) {
    try {
      await navigator.clipboard.writeText(text);
      flashCopy(id);
      toast.success(msg);
    } catch {
      toast.error("Copy failed");
    }
  }

  async function create(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = name.trim();
    if (!trimmed) {
      toast.error("Enter a key name");
      return;
    }
    setBusy("create");
    try {
      const r = await api.createApiKey({ name: trimmed, access });
      setOnceKey({ key: r.key, name: r.name });
      setCreateOpen(false);
      setName("");
      setAccess("full");
      toast.success("API key created");
      load();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setBusy("");
    }
  }

  async function rotate(k: any) {
    setBusy(`rotate:${k.id}`);
    try {
      const r = await api.rotateApiKey(k.id);
      setOnceKey({ key: r.key, name: r.name, rotated: true });
      toast.success("API key rotated");
      load();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setBusy("");
    }
  }

  async function confirmRevoke() {
    if (!revokeTarget) return;
    const target = revokeTarget;
    setBusy(`revoke:${target.id}`);
    try {
      await api.revokeApiKey(target.id);
      setRevokeTarget(null);
      toast.success(`Revoked "${target.name}"`);
      load();
    } catch (err) {
      toast.error(String(err));
    } finally {
      setBusy("");
    }
  }

  const activeKeys = (keys || []).filter((k) => !k.revoked);
  const revokedKeys = (keys || []).filter((k) => k.revoked);

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <CardTitle>MCP server</CardTitle>
            <CardDescription>
              Served at <span className="font-mono">/mcp</span> on the same port as this admin UI. Off until you turn it on. Clients authenticate with an API key from below.
            </CardDescription>
          </div>
          <Switch
            checked={mcpEnabled}
            disabled={busy === "mcp"}
            onCheckedChange={(v) => void setMcp(v)}
            aria-label="Enable MCP server"
          />
        </CardHeader>
      </Card>
      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <CardTitle>API keys</CardTitle>
              {keys !== null && (
                <Badge variant="secondary">{activeKeys.length} active</Badge>
              )}
            </div>
            <CardDescription>Scoped credentials for scripts and MCP clients.</CardDescription>
          </div>
          <Button size="sm" onClick={() => setCreateOpen(true)}>
            <Plus className="size-4" /> New API key
          </Button>
        </CardHeader>

        <CardContent className="flex flex-col gap-4">
          {onceKey && (
            <Alert className="border-primary/40 bg-primary/5">
              <KeyRound className="size-4" />
              <AlertTitle>
                {onceKey.rotated ? `Rotated "${onceKey.name}"` : `Created "${onceKey.name}"`} — copy now
              </AlertTitle>
              <AlertDescription className="mt-2 flex flex-col gap-2">
                <p className="text-xs text-muted-foreground">
                  This token is shown once and cannot be retrieved later.
                </p>
                <div className="flex items-center gap-2">
                  <Input readOnly value={onceKey.key} className="bg-background font-mono text-xs" />
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => copy(onceKey.key, "API key copied", "once")}
                  >
                    {copiedId === "once" ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                    Copy
                  </Button>
                  <Button type="button" variant="ghost" size="sm" onClick={() => setOnceKey(null)}>
                    Done
                  </Button>
                </div>
              </AlertDescription>
            </Alert>
          )}

          {keys === null ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-12 w-full" />
            </div>
          ) : activeKeys.length === 0 ? (
            <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed px-4 py-10 text-center">
              <KeyRound className="size-6 text-muted-foreground" />
              <p className="font-medium text-sm">No active API keys</p>
              <p className="max-w-xs text-xs text-muted-foreground">
                Create a named key for automation scripts or MCP assistants.
              </p>
              <Button size="sm" className="mt-1" onClick={() => setCreateOpen(true)}>
                <Plus className="size-4" /> New API key
              </Button>
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Scope</TableHead>
                    <TableHead>Last used</TableHead>
                    <TableHead className="hidden sm:table-cell">Created</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {activeKeys.map((k) => (
                    <TableRow key={k.id}>
                      <TableCell>
                        <div className="font-medium text-sm">{k.name}</div>
                        <div className="font-mono text-xs text-muted-foreground">••••{k.fingerprint}</div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={k.access === "full" ? "default" : "secondary"}>
                          {k.access === "full" ? "Full access" : "Read-only"}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground" title={k.last_used_at ? fmtTs(k.last_used_at) : undefined}>
                        {k.last_used_at ? fmtRelativeTs(k.last_used_at) : "Never"}
                      </TableCell>
                      <TableCell className="hidden text-xs text-muted-foreground sm:table-cell" title={fmtTs(k.created_at)}>
                        {fmtRelativeTs(k.created_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center gap-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            disabled={busy !== ""}
                            onClick={() => rotate(k)}
                          >
                            {busy === `rotate:${k.id}` ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
                            Rotate
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="sm"
                            className="text-destructive hover:text-destructive"
                            disabled={busy !== ""}
                            onClick={() => setRevokeTarget(k)}
                          >
                            <Trash2 className="size-3.5" />
                            Revoke
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}

          {revokedKeys.length > 0 && (
            <div className="flex flex-col gap-2">
              <div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-xs text-muted-foreground"
                  onClick={() => setShowRevoked((v) => !v)}
                >
                  {showRevoked ? "Hide revoked keys" : `Show revoked (${revokedKeys.length})`}
                </Button>
              </div>
              {showRevoked && (
                <div className="divide-y rounded-lg border bg-muted/20">
                  {revokedKeys.map((k) => (
                    <div key={k.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs text-muted-foreground">
                      <div className="flex items-center gap-2">
                        <span className="font-medium line-through">{k.name}</span>
                        <span className="font-mono">••••{k.fingerprint}</span>
                        <Badge variant="outline" className="text-[10px]">Revoked</Badge>
                      </div>
                      <span>Created {fmtTs(k.created_at)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Compact endpoint quick-reference */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <Terminal className="size-4 text-muted-foreground" /> Endpoints &amp; authentication
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2">
          {[
            { id: "rest", label: "Admin REST API", value: `${appBase}/admin/api` },
            { id: "mcp", label: "MCP server (same port as this UI)", value: mcpEndpoint },
          ].map((item) => (
            <div key={item.id} className="min-w-0 space-y-1">
              <span className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{item.label}</span>
              <div className="flex items-center gap-1.5 rounded-md border bg-muted/30 px-2.5 py-1.5">
                <span className="min-w-0 flex-1 truncate font-mono text-xs">{item.value}</span>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`Copy ${item.label}`}
                  onClick={() => copy(item.value, `${item.label} URL copied`, item.id)}
                >
                  {copiedId === item.id ? <Check className="size-3.5 text-success" /> : <Copy className="size-3.5" />}
                </Button>
              </div>
            </div>
          ))}
          <p className="text-xs text-muted-foreground sm:col-span-2">
            Authenticate with header <code className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px]">Authorization: Bearer &lt;key&gt;</code>
          </p>
        </CardContent>
      </Card>

      {/* Create API key dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>New API key</DialogTitle>
            <DialogDescription>Create a revocable credential for a client or script.</DialogDescription>
          </DialogHeader>
          <form onSubmit={create} className="flex flex-col gap-4">
            <Field>
              <FieldLabel htmlFor="new-key-name">Name</FieldLabel>
              <Input
                id="new-key-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. Claude MCP, Homelab script"
                autoFocus
                required
              />
            </Field>
            <Field>
              <FieldLabel>Permissions</FieldLabel>
              <div className="grid gap-2">
                {[
                  { id: "full" as const, title: "Full access", desc: "Read and modify rules, settings, and actions", icon: Shield },
                  { id: "read" as const, title: "Read-only", desc: "Status, setup checks, rules, and activity logs only", icon: Eye },
                ].map((opt) => {
                  const Icon = opt.icon;
                  const active = access === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setAccess(opt.id)}
                      className={cn(
                        "flex items-start gap-3 rounded-lg border p-3 text-left transition-colors",
                        active ? "border-primary bg-primary/5" : "hover:bg-muted/40"
                      )}
                    >
                      <Icon className={cn("mt-0.5 size-4 shrink-0", active ? "text-primary" : "text-muted-foreground")} />
                      <div className="min-w-0">
                        <div className="text-sm font-medium">{opt.title}</div>
                        <div className="text-xs text-muted-foreground">{opt.desc}</div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </Field>
            <DialogFooter>
              <Button type="button" variant="outline" size="sm" onClick={() => setCreateOpen(false)}>Cancel</Button>
              <Button type="submit" size="sm" disabled={busy === "create" || !name.trim()}>
                {busy === "create" && <Loader2 className="size-3.5 animate-spin" />} Create key
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Revoke confirmation dialog */}
      <Dialog open={!!revokeTarget} onOpenChange={(o) => { if (!o) setRevokeTarget(null); }}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>Revoke API key?</DialogTitle>
            <DialogDescription>
              “{revokeTarget?.name}” will immediately stop working. This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setRevokeTarget(null)}>Cancel</Button>
            <Button type="button" variant="destructive" size="sm" disabled={busy !== ""} onClick={confirmRevoke}>
              {busy.startsWith("revoke:") && <Loader2 className="size-3.5 animate-spin" />} Revoke key
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
