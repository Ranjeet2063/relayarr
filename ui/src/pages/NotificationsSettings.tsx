import { useEffect, useState } from "react";
import {
  Bell,
  Loader2,
  Mail,
  MessageSquare,
  Send,
  Settings2,
  ShieldAlert,
  Sparkles,
  Trash2,
  Webhook,
} from "lucide-react";
import { toast } from "sonner";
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
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/api";

type ChannelId = "discord" | "ntfy" | "webhook" | "smtp";

export function NotificationsSection({ view, onSaved }: { view: any; onSaved: () => void }) {
  const notif = view?.notifications || {};
  const smtpSaved = view?.smtp || {};

  const [events, setEvents] = useState({
    blocked: notif.events?.blocked !== false,
    upgraded: notif.events?.upgraded === true,
  });
  const [savingEvent, setSavingEvent] = useState("");
  const [testing, setTesting] = useState<ChannelId | "">("");
  const [editing, setEditing] = useState<ChannelId | null>(null);
  const [saving, setSaving] = useState(false);

  // Per-channel modal form states
  const [discordUrl, setDiscordUrl] = useState("");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [ntfyUrl, setNtfyUrl] = useState("");
  const [ntfyTopic, setNtfyTopic] = useState("");
  const [ntfyToken, setNtfyToken] = useState("");
  const [smtp, setSmtp] = useState({
    host: "",
    port: 587,
    username: "",
    password: "",
    from: "",
    to: "",
    starttls: true,
  });

  useEffect(() => {
    setEvents({
      blocked: notif.events?.blocked !== false,
      upgraded: notif.events?.upgraded === true,
    });
  }, [view]);

  function openChannel(ch: ChannelId) {
    setDiscordUrl("");
    setWebhookUrl("");
    setNtfyUrl(notif.ntfy_url || "");
    setNtfyTopic(notif.ntfy_topic || "");
    setNtfyToken("");
    setSmtp({
      host: smtpSaved.host || "",
      port: smtpSaved.port || 587,
      username: smtpSaved.username || "",
      password: "",
      from: smtpSaved.from || "",
      to: (smtpSaved.to || []).join("\n"),
      starttls: smtpSaved.starttls !== false,
    });
    setEditing(ch);
  }

  async function toggleEvent(key: "blocked" | "upgraded", value: boolean) {
    const next = { ...events, [key]: value };
    setEvents(next);
    setSavingEvent(key);
    try {
      await api.saveSettings({ notifications: { events: next } });
      toast.success("Alert trigger updated");
      onSaved();
    } catch (e) {
      toast.error(String(e));
      setEvents(events);
    } finally {
      setSavingEvent("");
    }
  }

  async function testChannel(ch: ChannelId) {
    setTesting(ch);
    try {
      const r = ch === "smtp" ? await api.testNotify() : await api.testNotify(ch);
      if (r.ok) toast.success(`Test ${ch === "smtp" ? "email" : ch} sent`);
      else toast.error(r.error || "Test failed");
    } catch (e) {
      toast.error(String(e));
    } finally {
      setTesting("");
    }
  }

  async function saveDiscord(clear = false) {
    setSaving(true);
    try {
      const val = clear ? null : discordUrl.trim();
      if (!clear && !val && !notif.discord_url?.set) {
        toast.error("Enter a Discord webhook URL");
        return;
      }
      await api.saveSettings({ notifications: { ...(clear ? { discord_url: null } : val ? { discord_url: val } : {}) } });
      toast.success(clear ? "Discord removed" : "Discord saved");
      setEditing(null);
      onSaved();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function saveWebhook(clear = false) {
    setSaving(true);
    try {
      const val = clear ? null : webhookUrl.trim();
      if (!clear && !val && !notif.webhook_url?.set) {
        toast.error("Enter a webhook URL");
        return;
      }
      await api.saveSettings({ notifications: { ...(clear ? { webhook_url: null } : val ? { webhook_url: val } : {}) } });
      toast.success(clear ? "Webhook removed" : "Webhook saved");
      setEditing(null);
      onSaved();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function saveNtfy(clear = false) {
    setSaving(true);
    try {
      if (clear) {
        await api.saveSettings({ notifications: { ntfy_url: null, ntfy_topic: null, ntfy_token: null } });
        toast.success("Ntfy removed");
      } else {
        if (!ntfyUrl.trim() || !ntfyTopic.trim()) {
          toast.error("Server URL and topic are required");
          return;
        }
        const patch: any = { ntfy_url: ntfyUrl.trim(), ntfy_topic: ntfyTopic.trim() };
        if (ntfyToken.trim()) patch.ntfy_token = ntfyToken.trim();
        await api.saveSettings({ notifications: patch });
        toast.success("Ntfy saved");
      }
      setEditing(null);
      onSaved();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  }

  async function saveSmtp(clear = false) {
    setSaving(true);
    try {
      if (clear) {
        await api.saveSettings({ smtp: { host: null, username: null, password: null, from: null, to: null } });
        toast.success("SMTP cleared — restart gateway to apply");
      } else {
        const to = smtp.to.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
        await api.saveSettings({
          smtp: {
            host: smtp.host.trim(),
            port: Number(smtp.port) || 587,
            username: smtp.username.trim(),
            ...(smtp.password ? { password: smtp.password } : {}),
            from: smtp.from.trim(),
            to,
            starttls: smtp.starttls,
          },
        });
        toast.success("SMTP saved — restart gateway to apply");
      }
      setEditing(null);
      onSaved();
    } catch (e) {
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  }

  const smtpConfigured = Boolean(smtpSaved.host && smtpSaved.from && (smtpSaved.to || []).length);
  const ntfyConfigured = Boolean(notif.ntfy_url && notif.ntfy_topic);

  const channels: {
    id: ChannelId;
    name: string;
    icon: typeof Bell;
    configured: boolean;
    summary: string;
    live: boolean;
  }[] = [
    {
      id: "discord",
      name: "Discord",
      icon: MessageSquare,
      configured: Boolean(notif.discord_url?.set),
      summary: notif.discord_url?.set ? `Webhook ••••${notif.discord_url.fp}` : "Send alerts to a Discord channel",
      live: true,
    },
    {
      id: "ntfy",
      name: "Ntfy",
      icon: Bell,
      configured: ntfyConfigured,
      summary: ntfyConfigured
        ? `${String(notif.ntfy_url).replace(/\/+$/, "")}/${notif.ntfy_topic}${notif.ntfy_token?.set ? " · authenticated" : ""}`
        : "Push notifications via ntfy.sh or self-hosted Ntfy",
      live: true,
    },
    {
      id: "webhook",
      name: "Webhook",
      icon: Webhook,
      configured: Boolean(notif.webhook_url?.set),
      summary: notif.webhook_url?.set ? `Endpoint ••••${notif.webhook_url.fp}` : "JSON POST to any custom endpoint",
      live: true,
    },
    {
      id: "smtp",
      name: "Email (SMTP)",
      icon: Mail,
      configured: smtpConfigured,
      summary: smtpConfigured
        ? `${smtpSaved.host}:${smtpSaved.port || 587} → ${(smtpSaved.to || []).length} recipient${(smtpSaved.to || []).length === 1 ? "" : "s"}`
        : "Email alerts via SMTP relay",
      live: false,
    },
  ];

  const activeCount = channels.filter((c) => c.configured).length;

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle>Alert triggers</CardTitle>
          <CardDescription>Events that send notifications to configured channels.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="divide-y overflow-hidden rounded-lg border">
            <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3.5 hover:bg-muted/30">
              <div className="flex items-center gap-3">
                <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-muted-foreground">
                  <ShieldAlert className="size-4" />
                </span>
                <div>
                  <span className="block text-sm font-medium">Blocked API calls</span>
                  <span className="block text-xs text-muted-foreground">Policy blocks (403) and invalid keys (401)</span>
                </div>
              </div>
              <Switch
                checked={events.blocked}
                disabled={savingEvent === "blocked"}
                onCheckedChange={(v) => toggleEvent("blocked", v)}
              />
            </label>

            <label className="flex cursor-pointer items-center justify-between gap-4 px-4 py-3.5 hover:bg-muted/30">
              <div className="flex items-center gap-3">
                <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-muted-foreground">
                  <Sparkles className="size-4" />
                </span>
                <div>
                  <span className="block text-sm font-medium">Rule upgrades</span>
                  <span className="block text-xs text-muted-foreground">When a visual rule upgrades a requested title</span>
                </div>
              </div>
              <Switch
                checked={events.upgraded}
                disabled={savingEvent === "upgraded"}
                onCheckedChange={(v) => toggleEvent("upgraded", v)}
              />
            </label>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2.5">
              <CardTitle>Delivery channels</CardTitle>
              <Badge variant={activeCount > 0 ? "secondary" : "outline"}>
                {activeCount} active
              </Badge>
            </div>
            <CardDescription>Configure where Relayarr sends alerts.</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <div className="divide-y overflow-hidden rounded-lg border">
            {channels.map((ch) => {
              const Icon = ch.icon;
              return (
                <div key={ch.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                  <div className="flex min-w-0 items-center gap-3">
                    <span className="flex size-9 shrink-0 items-center justify-center rounded-lg border bg-muted/40 text-foreground/80">
                      <Icon className="size-4" />
                    </span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium">{ch.name}</span>
                        {ch.configured ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-success/30 bg-success/10 px-2 py-0.5 text-[11px] font-medium text-success">
                            <span className="size-1.5 rounded-full bg-success" />
                            Active
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-full border bg-muted px-2 py-0.5 text-[11px] font-medium text-muted-foreground">
                            <span className="size-1.5 rounded-full bg-muted-foreground/60" />
                            Not configured
                          </span>
                        )}
                      </div>
                      <p className="truncate text-xs text-muted-foreground">{ch.summary}</p>
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    {ch.configured && (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={testing !== ""}
                        onClick={() => testChannel(ch.id)}
                      >
                        {testing === ch.id ? <Loader2 className="size-3.5 animate-spin" /> : <Send className="size-3.5" />}
                        Test
                      </Button>
                    )}
                    <Button
                      type="button"
                      variant={ch.configured ? "ghost" : "outline"}
                      size="sm"
                      onClick={() => openChannel(ch.id)}
                    >
                      <Settings2 className="size-3.5" />
                      {ch.configured ? "Edit" : "Configure"}
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        </CardContent>
      </Card>

      {/* Discord modal */}
      <Dialog open={editing === "discord"} onOpenChange={(o) => { if (!o) setEditing(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Discord</DialogTitle>
            <DialogDescription>Channel webhook URL for alert messages.</DialogDescription>
          </DialogHeader>
          <Field>
            <FieldLabel>Webhook URL</FieldLabel>
            <Input
              type="password"
              value={discordUrl}
              onChange={(e) => setDiscordUrl(e.target.value)}
              placeholder={notif.discord_url?.set ? `Saved ••••${notif.discord_url.fp}` : "https://discord.com/api/webhooks/…"}
              autoComplete="new-password"
            />
          </Field>
          <DialogFooter className="sm:justify-between">
            {notif.discord_url?.set ? (
              <Button type="button" variant="ghost" size="sm" className="text-destructive hover:text-destructive" disabled={saving} onClick={() => saveDiscord(true)}>
                <Trash2 className="size-3.5" /> Remove
              </Button>
            ) : <span />}
            <div className="flex gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>Cancel</Button>
              <Button type="button" size="sm" disabled={saving} onClick={() => saveDiscord(false)}>
                {saving && <Loader2 className="size-3.5 animate-spin" />} Save
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Ntfy modal */}
      <Dialog open={editing === "ntfy"} onOpenChange={(o) => { if (!o) setEditing(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Ntfy</DialogTitle>
            <DialogDescription>Push alerts to an Ntfy topic.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel>Server URL</FieldLabel>
              <Input value={ntfyUrl} onChange={(e) => setNtfyUrl(e.target.value)} placeholder="https://ntfy.sh" spellCheck={false} />
            </Field>
            <Field>
              <FieldLabel>Topic</FieldLabel>
              <Input value={ntfyTopic} onChange={(e) => setNtfyTopic(e.target.value)} placeholder="relayarr-alerts" spellCheck={false} />
            </Field>
            <Field>
              <FieldLabel>Access token (optional)</FieldLabel>
              <Input
                type="password"
                value={ntfyToken}
                onChange={(e) => setNtfyToken(e.target.value)}
                placeholder={notif.ntfy_token?.set ? `Saved ••••${notif.ntfy_token.fp} (blank keeps it)` : "tk_…"}
                autoComplete="new-password"
              />
            </Field>
          </FieldGroup>
          <DialogFooter className="sm:justify-between">
            {ntfyConfigured ? (
              <Button type="button" variant="ghost" size="sm" className="text-destructive hover:text-destructive" disabled={saving} onClick={() => saveNtfy(true)}>
                <Trash2 className="size-3.5" /> Remove
              </Button>
            ) : <span />}
            <div className="flex gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>Cancel</Button>
              <Button type="button" size="sm" disabled={saving} onClick={() => saveNtfy(false)}>
                {saving && <Loader2 className="size-3.5 animate-spin" />} Save
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Generic webhook modal */}
      <Dialog open={editing === "webhook"} onOpenChange={(o) => { if (!o) setEditing(null); }}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Webhook</DialogTitle>
            <DialogDescription>Sends a JSON POST with event, subject, body, and timestamp.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel>Webhook URL</FieldLabel>
              <Input
                type="password"
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                placeholder={notif.webhook_url?.set ? `Saved ••••${notif.webhook_url.fp}` : "https://hooks.example.com/relayarr"}
                autoComplete="new-password"
              />
            </Field>
            <pre className="overflow-x-auto rounded-md border bg-muted/40 p-2.5 font-mono text-[11px] text-muted-foreground">
{`{"event":"denied","subject":"...","body":"...","ts":1734134400}`}
            </pre>
          </FieldGroup>
          <DialogFooter className="sm:justify-between">
            {notif.webhook_url?.set ? (
              <Button type="button" variant="ghost" size="sm" className="text-destructive hover:text-destructive" disabled={saving} onClick={() => saveWebhook(true)}>
                <Trash2 className="size-3.5" /> Remove
              </Button>
            ) : <span />}
            <div className="flex gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>Cancel</Button>
              <Button type="button" size="sm" disabled={saving} onClick={() => saveWebhook(false)}>
                {saving && <Loader2 className="size-3.5 animate-spin" />} Save
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* SMTP modal */}
      <Dialog open={editing === "smtp"} onOpenChange={(o) => { if (!o) setEditing(null); }}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Email (SMTP)</DialogTitle>
            <DialogDescription>SMTP changes take effect after restarting the gateway.</DialogDescription>
          </DialogHeader>
          <FieldGroup className="grid gap-3 sm:grid-cols-2">
            <Field>
              <FieldLabel>SMTP host</FieldLabel>
              <Input value={smtp.host} onChange={(e) => setSmtp({ ...smtp, host: e.target.value })} placeholder="smtp.example.com" />
            </Field>
            <Field>
              <FieldLabel>Port</FieldLabel>
              <Input type="number" value={smtp.port} onChange={(e) => setSmtp({ ...smtp, port: Number(e.target.value) })} />
            </Field>
            <Field>
              <FieldLabel>Username</FieldLabel>
              <Input value={smtp.username} onChange={(e) => setSmtp({ ...smtp, username: e.target.value })} />
            </Field>
            <Field>
              <FieldLabel>Password</FieldLabel>
              <Input
                type="password"
                value={smtp.password}
                onChange={(e) => setSmtp({ ...smtp, password: e.target.value })}
                placeholder={smtpSaved.password_set ? "Saved •••• (blank keeps it)" : "SMTP password"}
                autoComplete="new-password"
              />
            </Field>
            <Field>
              <FieldLabel>From address</FieldLabel>
              <Input value={smtp.from} onChange={(e) => setSmtp({ ...smtp, from: e.target.value })} placeholder="relayarr@example.com" />
            </Field>
            <Field>
              <FieldLabel>STARTTLS</FieldLabel>
              <div className="pt-1.5">
                <Switch checked={smtp.starttls} onCheckedChange={(v) => setSmtp({ ...smtp, starttls: v })} />
              </div>
            </Field>
            <Field className="sm:col-span-2">
              <FieldLabel>Recipients</FieldLabel>
              <Textarea rows={2} value={smtp.to} onChange={(e) => setSmtp({ ...smtp, to: e.target.value })} placeholder="ops@example.com" />
              <FieldDescription>One email per line or comma-separated.</FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter className="sm:justify-between">
            {smtpConfigured ? (
              <Button type="button" variant="ghost" size="sm" className="text-destructive hover:text-destructive" disabled={saving} onClick={() => saveSmtp(true)}>
                <Trash2 className="size-3.5" /> Remove
              </Button>
            ) : <span />}
            <div className="flex gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)}>Cancel</Button>
              <Button type="button" size="sm" disabled={saving} onClick={() => saveSmtp(false)}>
                {saving && <Loader2 className="size-3.5 animate-spin" />} Save
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
