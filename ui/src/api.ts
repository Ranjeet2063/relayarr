export interface SessionInfo {
  authenticated: boolean;
  setup_required?: boolean;
  principal: string | null;
  methods: {
    password: boolean;
    oidc: { issuer: string; client_id: string; audience: string; provider?: string } | null;
    forwardauth: boolean;
    admin_key: boolean;
  };
  notifications_configured: boolean;
}

export interface SearchHit {
  id: number;
  name: string;
  detail: string;
}

const TOKEN_KEY = "relayarr_oidc_access_token";

export function getOidcToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setOidcToken(token: string | null) {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* ignore */
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  const token = getOidcToken();
  if (token && !headers["Authorization"]) headers["Authorization"] = `Bearer ${token}`;
  if (init.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { credentials: "include", ...init, headers });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { error: text };
  }
  if (!res.ok) {
    if (res.status === 401 && token) {
      setOidcToken(null);
      window.dispatchEvent(new Event("relayarr:auth-expired"));
    }
    const msg = (data as { error?: string; message?: string })?.error || (data as { message?: string })?.message || res.statusText;
    throw new Error(`${res.status}: ${msg}`);
  }
  return data as T;
}

export const api = {
  session: () => request<SessionInfo>("/admin/api/auth/session"),
  setup: (password: string) =>
    request("/admin/api/auth/setup", { method: "POST", body: JSON.stringify({ password }) }),
  login: (password: string) =>
    request("/admin/api/auth/login", { method: "POST", body: JSON.stringify({ password }) }),
  logout: async () => {
    setOidcToken(null);
    try {
      await request("/admin/api/auth/logout", { method: "POST" });
    } catch {
      /* already logged out */
    }
  },
  status: () => request<any>("/admin/api/status"),
  setupCheck: () => request<any>("/admin/api/setup-check"),
  audit: (kind?: string, limit = 100, filters?: { method?: string; caller?: string; q?: string; offset?: number }) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (kind) params.set("kind", kind);
    if (filters?.method) params.set("method", filters.method);
    if (filters?.caller) params.set("caller", filters.caller);
    if (filters?.q) params.set("q", filters.q);
    if (filters?.offset) params.set("offset", String(filters.offset));
    return request<any>(`/admin/api/audit?${params.toString()}`);
  },
  testNotify: (channel?: string) =>
    request<any>("/admin/api/notifications/test", { method: "POST", body: JSON.stringify(channel ? { channel } : {}) }),
  seerrKey: (service: string) => request<any>("/admin/api/settings/seerr-key", { method: "POST", body: JSON.stringify({ service }) }),
  seerrServers: (override?: { url?: string; api_key?: string }) =>
    override?.url || override?.api_key
      ? request<any>("/admin/api/seerr/servers", { method: "POST", body: JSON.stringify(override) })
      : request<any>("/admin/api/seerr/servers"),
  seerrAutoConfigure: (services?: string[]) =>
    request<any>("/admin/api/seerr/auto-configure", {
      method: "POST",
      body: JSON.stringify(services && services.length ? { services } : {}),
    }),
  apiKeys: () => request<any>("/admin/api/api-keys"),
  createApiKey: (body: unknown) => request<any>("/admin/api/api-keys", { method: "POST", body: JSON.stringify(body) }),
  revokeApiKey: (id: string) => request<any>(`/admin/api/api-keys/${id}`, { method: "DELETE" }),
  rotateApiKey: (id: string) => request<any>(`/admin/api/api-keys/${id}/rotate`, { method: "POST", body: "{}" }),
  profiles: (service: string) => request<any>(`/admin/api/profiles?service=${service}`),
  rules: (service?: string) => request<any>(service ? `/admin/api/rules?service=${service}` : "/admin/api/rules"),
  rootFolders: (service: string) => request<any>(`/admin/api/root-folders?service=${service}`),
  createRule: (rule: unknown) => request<any>("/admin/api/rules", { method: "POST", body: JSON.stringify(rule) }),
  updateRule: (id: string, rule: unknown) =>
    request<any>(`/admin/api/rules/${id}`, { method: "PUT", body: JSON.stringify(rule) }),
  deleteRule: (id: string) => request<any>(`/admin/api/rules/${id}`, { method: "DELETE" }),
  saveRules: (service: string, rules: unknown) =>
    request<any>(`/admin/api/rules?service=${service}`, { method: "PUT", body: JSON.stringify({ rules }) }),
  preview: (body: unknown) =>
    request<any>("/admin/api/rules/preview", { method: "POST", body: JSON.stringify(body) }),
  settings: () => request<any>("/admin/api/settings"),
  saveSettings: (patch: unknown) =>
    request<any>("/admin/api/settings", { method: "PUT", body: JSON.stringify(patch) }),
  actions: (service: string) => request<any>(`/admin/api/actions?service=${encodeURIComponent(service)}`),
  saveActions: (service: string, body: unknown) =>
    request<any>(`/admin/api/actions/${encodeURIComponent(service)}`, { method: "PUT", body: JSON.stringify(body) }),
  testService: (body: unknown) =>
    request<any>("/admin/api/settings/test", { method: "POST", body: JSON.stringify(body) }),
  restart: () => request<any>("/admin/api/system/restart", { method: "POST" }),
  changePassword: (current_password: string, new_password: string) =>
    request<any>("/admin/api/settings/password", { method: "POST", body: JSON.stringify({ current_password, new_password }) }),
  searchPerson: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/person?q=${encodeURIComponent(q)}`)).results || [],
  searchCompany: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/company?q=${encodeURIComponent(q)}`)).results || [],
  searchSeries: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/series?q=${encodeURIComponent(q)}`)).results || [],
  searchMovie: async (q: string): Promise<SearchHit[]> =>
    (await request<any>(`/admin/api/search/movie?q=${encodeURIComponent(q)}`)).results || [],
};

export function fmtTs(ts: number | null | undefined): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

export function fmtRelativeTs(ts: number | null | undefined): string {
  if (!ts) return "—";
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (diff < 60) return "Just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 86400 * 30) return `${Math.floor(diff / 86400)}d ago`;
  return new Date(ts * 1000).toLocaleDateString();
}
