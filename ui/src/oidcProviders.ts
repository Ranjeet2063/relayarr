/** OIDC provider presets for the sign-in picker (Settings → Admin → OIDC)
 *  and the login page button. Issuers are defaults/templates — self-hosted
 *  providers (Pocket ID, Authentik, Keycloak, Okta, Auth0) need their real
 *  instance URL edited in. Icons are bundled locally (Simple Icons SVGs;
 *  Pocket ID's own favicon; Microsoft has no Simple Icons entry, so it
 *  falls back to a generic key icon). */
export interface OidcProvider {
  id: string;
  label: string;
  issuer: string;
  icon: string | null;
}

export const OIDC_PROVIDERS: OidcProvider[] = [
  { id: "pocket-id", label: "Pocket ID", issuer: "https://auth.example.com", icon: "/admin/ui/icons/oidc/pocketid.ico" },
  { id: "google", label: "Google", issuer: "https://accounts.google.com", icon: "/admin/ui/icons/oidc/google.svg" },
  { id: "microsoft", label: "Microsoft", issuer: "https://login.microsoftonline.com/common/v2.0", icon: null },
  { id: "authentik", label: "Authentik", issuer: "https://authentik.example.com", icon: "/admin/ui/icons/oidc/authentik.svg" },
  { id: "keycloak", label: "Keycloak", issuer: "https://keycloak.example.com/realms/myrealm", icon: "/admin/ui/icons/oidc/keycloak.svg" },
  { id: "okta", label: "Okta", issuer: "https://example.okta.com", icon: "/admin/ui/icons/oidc/okta.svg" },
  { id: "auth0", label: "Auth0", issuer: "https://example.auth0.com", icon: "/admin/ui/icons/oidc/auth0.svg" },
  { id: "generic", label: "Generic OIDC", issuer: "", icon: null },
];

export function resolveProvider(providerId?: string | null, issuer?: string | null): OidcProvider {
  const byId = OIDC_PROVIDERS.find((p) => p.id === providerId);
  if (byId) return byId;
  if (issuer && /pocket/i.test(issuer)) return OIDC_PROVIDERS[0];
  return OIDC_PROVIDERS[OIDC_PROVIDERS.length - 1];
}
