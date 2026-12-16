import { useEffect, useState } from "react";
import { Check, Copy, KeyRound, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { api } from "@/api";

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      type="button"
      variant="ghost"
      size="icon-xs"
      aria-label={label}
      className="absolute right-1.5 top-1.5"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          toast.success("Copied to clipboard");
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          toast.error("Copy failed — select and copy manually");
        }
      }}
    >
      {copied ? <Check /> : <Copy />}
    </Button>
  );
}

export function McpDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  // The configured value is the application URL (Settings → Admin → Network,
  // persisted server-side in settings.json). The HTTP MCP sidecar runs
  // separately on port 8788 (not on the :8787 gateway), unless a reverse
  // proxy routes /mcp to it.
  const [configuredUrl, setConfiguredUrl] = useState("");
  const [promptCopied, setPromptCopied] = useState(false);
  const [keyName, setKeyName] = useState("MCP prompt");
  const [keyAccess, setKeyAccess] = useState("full");
  const [generatedKey, setGeneratedKey] = useState("");
  const [generatedFp, setGeneratedFp] = useState("");
  const [generatingKey, setGeneratingKey] = useState(false);
  useEffect(() => {
    if (!open) return;
    let live = true;
    api.settings().then((v) => { if (live) setConfiguredUrl(v?.app?.url || v?.mcp?.url || ""); }).catch(() => {});
    return () => { live = false; };
  }, [open ]);
  const baseUrl = configuredUrl.trim().replace(/\/+$/, "").replace(/\/mcp$/, "") || window.location.origin;
  const normalizedUrl = (() => {
    try {
      const u = new URL(baseUrl);
      if (u.port === "8787") u.port = "8788";
      return `${u.origin}/mcp`;
    } catch {
      return `${baseUrl}/mcp`;
    }
  })();

  const prompt = `Connect to my Relayarr gateway MCP server and use it as your admin interface for Relayarr.

Server URL (requires the optional HTTP MCP sidecar on :8788 or a reverse-proxied /mcp route): ${normalizedUrl}
Authentication: send header \`Authorization: Bearer <ADMIN_KEY>\` on every request. This is a static bearer token (a Relayarr API key), not an OAuth flow — in OpenCode set \`"oauth": false\` and that header with the key from my RELAYARR_ADMIN_KEY environment variable; in generic mcpServers configs use the same header; for local stdio (works directly against the gateway without the HTTP sidecar) run \`relayarr mcp\` with RELAYARR_ADMIN_BASE_URL=${baseUrl} and RELAYARR_ADMIN_KEY set.

Add it to your MCP configuration in whatever format your client uses, then verify it works by calling relayarr_status and relayarr_setup_check and telling me the result and how many tools you can see. Once verified, roll this key by calling relayarr_api_key_rotate_current and give me the new key so I can update my config/env for future sessions (the old key stops working immediately) — never echo keys back to me beyond that single handoff.

You have full control: inspect status, setup, audit log, settings, profiles and search TMDB/library; change settings (applied live automatically), create/update/replace/delete rules and preview them, change the admin password, and send test notifications. Ask me before destructive changes (password change, rule deletes, gateway restarts).`.replaceAll("<ADMIN_KEY>", generatedKey || "<ADMIN_KEY>");

  return (
    <Dialog open={open} onOpenChange={(v) => { if (!v) { setGeneratedKey(""); setGeneratedFp(""); } onOpenChange(v); }}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>MCP server</DialogTitle>
          <DialogDescription>
            Connect an MCP-compatible AI client to Relayarr.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-4">
          <Field>
            <FieldLabel htmlFor="mcp-url">Server URL</FieldLabel>
            <div className="flex gap-2">
              <Input id="mcp-url" readOnly value={normalizedUrl} className="font-mono text-xs" />
              <Button
                type="button"
                variant="outline"
                size="icon"
                aria-label="Copy MCP server URL"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(normalizedUrl);
                    toast.success("MCP URL copied");
                  } catch {
                    toast.error("Copy failed — select and copy manually");
                  }
                }}
              >
                <Copy />
              </Button>
            </div>
          </Field>


          <div className="flex flex-col gap-2 rounded-md border bg-muted/40 p-3">
            <div className="flex items-center gap-2">
              <KeyRound className="size-4 text-muted-foreground" />
              <span className="text-sm font-medium">Step 1 · Create your key</span>
              {generatedKey && <Badge variant="secondary">Ready ••••{generatedFp}</Badge>}
            </div>
            <p className="text-xs text-muted-foreground">
              Creates a scoped API key embedded in the setup prompt.
            </p>
            <div className="flex flex-wrap gap-2">
              <Input value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="Key name" className="w-40" />
              <Select value={keyAccess} onValueChange={setKeyAccess}>
                <SelectTrigger className="w-40"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="full">Full access</SelectItem>
                  <SelectItem value="read">Read-only</SelectItem>
                </SelectContent>
              </Select>
              <Button
                type="button"
                variant="outline"
                disabled={generatingKey}
                onClick={async () => {
                  setGeneratingKey(true);
                  try {
                    const r = await api.createApiKey({ name: keyName.trim() || "MCP prompt", access: keyAccess });
                    setGeneratedKey(r.key);
                    setGeneratedFp(r.fingerprint || "");
                    toast.success("API key created — it is embedded in the prompt below");
                  } catch (e) {
                    toast.error(String(e));
                  } finally {
                    setGeneratingKey(false);
                  }
                }}
              >
                {generatingKey ? <Loader2 className="animate-spin" /> : <KeyRound />} {generatedKey ? "Regenerate" : "Create key"}
              </Button>
            </div>
          </div>

          <Field>
            <FieldLabel>Step 2 · Copy prompt</FieldLabel>
            <div>
              <Button
                type="button"
                disabled={!generatedKey}
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(prompt);
                    toast.success("MCP prompt copied");
                    setPromptCopied(true);
                    setTimeout(() => setPromptCopied(false), 1500);
                  } catch {
                    toast.error("Copy failed — clipboard unavailable");
                  }
                }}
              >
                {promptCopied ? <Check /> : <Copy />} Copy prompt
              </Button>
            </div>
            <FieldDescription>
              {generatedKey
                ? "Paste into your MCP client. The agent rotates the key on first connect."
                : "Create a key in Step 1 first."}
            </FieldDescription>
          </Field>

        </div>
      </DialogContent>
    </Dialog>
  );
}
