import { useState } from "react";
import { KeyRound } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldSeparator } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import type { SessionInfo } from "@/api";
import { api } from "@/api";
import { RelayarrLogo } from "@/components/RelayarrLogo";
import { startOidcLogin } from "@/oidc";
import { resolveProvider } from "@/oidcProviders";
import { cn } from "@/lib/utils";

// Layout follows the shadcn login-03 block (muted background, centered card,
// Field components); auth actions are Relayarr's own (password page + the
// configured OIDC provider, chosen in Settings -> Admin -> OIDC).
export function Login({ session, onLoggedIn }: { session: SessionInfo; onLoggedIn: () => void }) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const isFirstRun = Boolean(session.setup_required);
  const methods = session.methods;
  const showOidc = !isFirstRun && Boolean(methods.oidc);
  const oidcProvider = showOidc ? resolveProvider(methods.oidc?.provider, methods.oidc?.issuer) : null;
  const showPassword = methods.password;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (isFirstRun) {
      if (password.length < 8) {
        setError("Password must be at least 8 characters");
        return;
      }
      if (password !== confirm) {
        setError("Passwords do not match");
        return;
      }
    }
    setBusy(true);
    setError(null);
    try {
      if (isFirstRun) {
        await api.setup(password);
      } else {
        await api.login(password);
      }
      onLoggedIn();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="bg-muted flex min-h-svh flex-col items-center justify-center gap-6 p-6 md:p-10">
      <div className="flex w-full max-w-sm flex-col gap-6">
        <a href="#" className="flex items-center gap-2 self-center font-medium" onClick={(e) => e.preventDefault()}>
          <RelayarrLogo className="size-6" />
          Relayarr
        </a>
        <div className={cn("flex flex-col gap-6")}>
          <Card>
            <CardHeader className="text-center">
              <CardTitle className="text-xl">{isFirstRun ? "Create admin password" : "Welcome back"}</CardTitle>
              {isFirstRun && (
                <CardDescription>
                  First-time setup. Set a password to secure Relayarr — you can add OIDC SSO later in Settings.
                </CardDescription>
              )}
            </CardHeader>
            <CardContent>
              <form onSubmit={submit}>
                <FieldGroup>
                  {isFirstRun ? (
                    <>
                      <Field>
                        <FieldLabel htmlFor="password">Admin password</FieldLabel>
                        <Input
                          id="password"
                          type="password"
                          autoComplete="new-password"
                          minLength={8}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          placeholder="At least 8 characters"
                          required
                        />
                      </Field>
                      <Field>
                        <FieldLabel htmlFor="confirm-password">Confirm password</FieldLabel>
                        <Input
                          id="confirm-password"
                          type="password"
                          autoComplete="new-password"
                          minLength={8}
                          value={confirm}
                          onChange={(e) => setConfirm(e.target.value)}
                          required
                        />
                      </Field>
                      <Field>
                        <Button type="submit" className="w-full" disabled={busy || password.length < 8 || password !== confirm}>
                          {busy ? "Creating…" : "Complete setup"}
                        </Button>
                      </Field>
                    </>
                  ) : (
                    <>
                      {showOidc && (
                        <Field>
                          <Button
                            variant="outline"
                            type="button"
                            className="w-full"
                            onClick={() =>
                              startOidcLogin({ issuer: methods.oidc!.issuer, client_id: methods.oidc!.client_id }).catch((e) =>
                                setError(String(e))
                              )
                            }
                          >
                            {oidcProvider?.icon ? (
                              <img src={oidcProvider.icon} alt="" className={`size-4 ${oidcProvider.icon.endsWith(".svg") ? "dark:invert" : ""}`} />
                            ) : (
                              <KeyRound className="size-4" />
                            )}
                            Sign in with {oidcProvider && oidcProvider.id !== "generic" ? oidcProvider.label : "OIDC"}
                          </Button>
                        </Field>
                      )}
                      {showOidc && showPassword && (
                        <FieldSeparator className="*:data-[slot=field-separator-content]:bg-card">
                          Or continue with
                        </FieldSeparator>
                      )}
                      {showPassword ? (
                        <>
                          <Field>
                            <FieldLabel htmlFor="password">Admin password</FieldLabel>
                            <Input
                              id="password"
                              type="password"
                              autoComplete="current-password"
                              value={password}
                              onChange={(e) => setPassword(e.target.value)}
                              required
                            />
                          </Field>
                          <Field>
                            <Button type="submit" className="w-full" disabled={busy || !password}>
                              {busy ? "Signing in…" : "Login"}
                            </Button>
                          </Field>
                        </>
                      ) : (
                        !showOidc && (
                          <FieldDescription className="text-center">
                            Sign in via your SSO reverse proxy.
                          </FieldDescription>
                        )
                      )}
                    </>
                  )}
                  {error && (
                    <p role="alert" className="text-center text-sm text-destructive">
                      {error}
                    </p>
                  )}
                </FieldGroup>
              </form>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
