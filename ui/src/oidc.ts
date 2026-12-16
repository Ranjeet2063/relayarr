import { setOidcToken } from "./api";

interface OidcConfig {
  issuer: string;
  client_id: string;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256B64(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return b64url(new Uint8Array(digest));
}

async function discover(issuer: string) {
  const res = await fetch(issuer.replace(/\/$/, "") + "/.well-known/openid-configuration");
  if (!res.ok) throw new Error(`OIDC discovery failed: ${res.status}`);
  return res.json();
}

export async function startOidcLogin(cfg: OidcConfig) {
  const doc = await discover(cfg.issuer);
  const verifierBytes = crypto.getRandomValues(new Uint8Array(48));
  const verifier = b64url(verifierBytes);
  const challenge = await sha256B64(verifier);
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(16)));
  sessionStorage.setItem(
    "relayarr_oidc",
    JSON.stringify({ verifier, state, nonce, token_endpoint: doc.token_endpoint }),
  );
  const redirectUri = `${window.location.origin}/admin/ui/`;
  const url = new URL(doc.authorization_endpoint);
  url.searchParams.set("client_id", cfg.client_id);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid profile email");
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  window.location.href = url.toString();
}

/** If the current URL carries an OIDC callback (code+state), exchange it. Returns true when handled. */
export async function handleOidcCallback(cfg: OidcConfig | null): Promise<boolean> {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  const state = params.get("state");
  if (!code || !state || !cfg) return false;
  const stored = sessionStorage.getItem("relayarr_oidc");
  if (!stored) return false;
  const { verifier, state: expectedState, nonce: expectedNonce, token_endpoint } = JSON.parse(stored);
  if (state !== expectedState) return false;
  sessionStorage.removeItem("relayarr_oidc");
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: `${window.location.origin}/admin/ui/`,
    client_id: cfg.client_id,
    code_verifier: verifier,
  });
  const res = await fetch(token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });
  if (!res.ok) throw new Error(`OIDC token exchange failed: ${res.status}`);
  const data = await res.json();
  const token: string | undefined = data.id_token || data.access_token;
  if (!token) throw new Error("OIDC token response missing id_token");
  if (data.id_token && expectedNonce) {
    const parts = String(data.id_token).split(".");
    if (parts.length !== 3) throw new Error("OIDC id_token is not a JWT");
    const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(parts[1].length / 4) * 4, "=");
    const claims = JSON.parse(atob(padded));
    if (claims.nonce !== expectedNonce) {
      throw new Error("OIDC id_token nonce mismatch");
    }
  }
  setOidcToken(token);
  window.history.replaceState({}, "", "/admin/ui/");
  return true;
}
