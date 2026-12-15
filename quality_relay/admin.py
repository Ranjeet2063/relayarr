"""Admin API + UI hosting for Relayarr.

Enabled only when RELAYARR_ADMIN_KEY_FILE is set. Authentication accepts
any of: built-in password login (session cookie, scrypt), OIDC Bearer JWT
(Pocket-ID or any JWKS issuer), admin-key header, or Traefik forward-auth
headers accompanied by a shared-secret header injected at the edge.
Denied adapter calls are audit-logged + notified by AuditMiddleware.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from .audit import fingerprint
from .policy import load_policy
from .rules import evaluate, radarr_context, sonarr_context, validate_rule, validate_rules

COOKIE = "relayarr_admin_session"
SESSION_TTL = 12 * 3600


# ---------------- passwords & sessions ----------------

def hash_password(password):
    # Dot separators (not $): the value travels through Docker Compose
    # interpolation, where bare $ starts variable substitution and mangles it.
    import secrets as _secrets
    salt = _secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt.16384.8.1.{salt.hex()}.{dk.hex()}"


def verify_password(password, stored):
    try:
        kind, n, r, p, salt_hex, hash_hex = re.split(r"[$.]", stored)
        if kind != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex),
                             n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def _b64encode(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_session_token(secret, principal, ttl=SESSION_TTL):
    payload = {"sub": principal, "exp": int(time.time()) + ttl, "iat": int(time.time())}
    body = _b64encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret, body.encode(), hashlib.sha256).digest()
    return f"{body}.{_b64encode(sig)}"


def verify_session_token(secret, token):
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(secret, body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64decode(sig), expected):
            return None
        payload = json.loads(_b64decode(body))
        if payload.get("exp", 0) < time.time() or not isinstance(payload.get("sub"), str):
            return None
        return payload["sub"]
    except Exception:
        return None


def derive_session_secret(base, epoch):
    """Epoch 0 keeps the startup secret, so a deploy does not sign everyone out.
    A password change bumps the epoch and every cookie signed with the old
    secret stops verifying."""
    epoch = int(epoch or 0)
    if epoch <= 0:
        return base
    return hmac.new(base, f"relayarr-session:{epoch}".encode(), hashlib.sha256).digest()


# Password login only. One bucket per client address, in this process.
_LOGIN_WINDOW = 600
_LOGIN_MAX_FAILURES = 8
_login_failures = {}


def _login_client_key(request):
    client = request.client
    peer = ((client.host if client else "") or "unknown")[:80]
    trust_proxy = os.environ.get("RELAYARR_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    if trust_proxy or peer in ("127.0.0.1", "::1", "localhost"):
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if parts:
            return parts[-1][:80]
    return peer


def _login_prune(key, now):
    if len(_login_failures) > 256:
        for k in list(_login_failures):
            fresh = [t for t in _login_failures.get(k, ()) if now - t < _LOGIN_WINDOW]
            if fresh:
                _login_failures[k] = fresh
            else:
                _login_failures.pop(k, None)
    hits = [t for t in _login_failures.get(key, ()) if now - t < _LOGIN_WINDOW]
    if hits:
        _login_failures[key] = hits
    else:
        _login_failures.pop(key, None)
    return hits


def login_is_limited(request, now=None):
    now = time.time() if now is None else now
    return len(_login_prune(_login_client_key(request), now)) >= _LOGIN_MAX_FAILURES


def login_record_failure(request, now=None):
    now = time.time() if now is None else now
    key = _login_client_key(request)
    hits = _login_prune(key, now)
    hits.append(now)
    _login_failures[key] = hits


# ---------------- config ----------------

@dataclass
class AdminConfig:
    admin_key: str = field(repr=False, default="")
    password_hash: str = ""
    setup_required: bool = False
    session_secret: bytes = b""
    # Pre-epoch material. Password changes re-derive session_secret from this
    # plus session_epoch so the base (admin key or secret file) stays put.
    session_secret_base: bytes = b""
    session_epoch: int = 0
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_client_id: str = ""
    oidc_provider: str = ""
    oidc_allowed_users: tuple = ()
    oidc_allowed_groups: tuple = ()
    forwardauth_secret: str = field(repr=False, default="")
    api_key_store: object = field(default=None, repr=False)
    _jwks_client: object = field(default=None, repr=False)
    _discovery_at: float = 0.0

    @property
    def password_enabled(self):
        return bool(self.password_hash)

    @property
    def oidc_enabled(self):
        return bool(self.oidc_issuer and self.oidc_audience)

    def oidc_party_matches(self, claims):
        """When a client id is configured, a token that names a party must name
        that client. `azp` wins over a `client_id` claim. Tokens that carry
        neither still pass: the audience check already ran, and Pocket-ID
        access tokens are not guaranteed to include `azp`."""
        expected = self.oidc_client_id
        if not expected or not isinstance(claims, dict):
            return True
        azp = claims.get("azp")
        cid = claims.get("client_id")
        if isinstance(azp, str) and azp:
            return azp == expected
        if isinstance(cid, str) and cid:
            return cid == expected
        return True

    async def _ensure_jwks(self, force=False):
        """Discovery is cached for an hour. A forced refresh builds a new
        JWKS client so a key rotation that keeps the same `kid` is picked up
        without waiting out the process lifetime."""
        now = time.time()
        if (self._jwks_client is not None and not force
                and (self._discovery_at == 0 or now - self._discovery_at < 3600)):
            return
        async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
            r = await client.get(self.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration")
            r.raise_for_status()
            jwks_uri = r.json()["jwks_uri"]
        from jwt import PyJWKClient
        self._jwks_client = PyJWKClient(jwks_uri, lifespan=300)
        self._discovery_at = now

    def oidc_principal_allowed(self, claims):
        """Enforce optional user/group allowlists on verified OIDC tokens.

        When both allowlists are empty, any valid token from the configured
        issuer/audience is accepted (dedicated IdP mode). When either allowlist
        is configured, the token must match at least one allowed user or group.
        """
        allowed_users = {u.strip().lower() for u in (self.oidc_allowed_users or ()) if isinstance(u, str) and u.strip()}
        allowed_groups = {g.strip().lower() for g in (self.oidc_allowed_groups or ()) if isinstance(g, str) and g.strip()}
        if not allowed_users and not allowed_groups:
            return True
        if not isinstance(claims, dict):
            return False
        if allowed_users:
            candidates = []
            for key in ("sub", "preferred_username"):
                val = claims.get(key)
                if isinstance(val, str) and val.strip():
                    candidates.append(val.strip().lower())
            email = claims.get("email")
            if isinstance(email, str) and email.strip() and claims.get("email_verified") is not False:
                candidates.append(email.strip().lower())
            if any(c in allowed_users for c in candidates):
                return True
        if allowed_groups:
            raw_groups = []
            for key in ("groups", "roles"):
                val = claims.get(key)
                if isinstance(val, str) and val.strip():
                    raw_groups.append(val.strip().lower())
                elif isinstance(val, list):
                    raw_groups.extend(str(x).strip().lower() for x in val if isinstance(x, str) and x.strip())
            if any(g in allowed_groups for g in raw_groups):
                return True
        return False

    async def _decode_jwt(self, token):
        from jwt import decode as jwt_decode
        import asyncio
        key = await asyncio.to_thread(self._jwks_client.get_signing_key_from_jwt, token)
        claims = jwt_decode(token, key.key, algorithms=["RS256", "PS256", "ES256", "ES384", "EdDSA"],
                            audience=self.oidc_audience,
                            issuer=self.oidc_issuer, options={"require": ["exp", "sub"]})
        if not self.oidc_party_matches(claims):
            return None
        if not self.oidc_principal_allowed(claims):
            return None
        return claims.get("preferred_username") or claims.get("email") or str(claims.get("sub"))

    async def verify_jwt(self, token):
        """Validate an OIDC access token via the issuer JWKS. Returns principal or None."""
        if not self.oidc_enabled or token.count(".") != 2:
            return None
        try:
            await self._ensure_jwks()
            return await self._decode_jwt(token)
        except Exception as exc:
            # A same-kid key rotation fails the signature while the cached JWKS
            # still holds the old key. Refresh discovery once for that case.
            # Every other failure (expired, wrong audience, admin-key bearers)
            # must not call the IdP again.
            if self._discovery_at == 0 or type(exc).__name__ != "InvalidSignatureError":
                return None
            try:
                await self._ensure_jwks(force=True)
                return await self._decode_jwt(token)
            except Exception:
                return None


async def resolve_principal(request, cfg):
    """Return principal name or None.

    Order: session, JWT, admin key / API key (x-relayarr-admin-key header or
    Bearer token), forward-auth. API-key principals are "apikey:<name>"
    (full) or "apikey-read:<name>" (read-only).
    """
    token = request.cookies.get(COOKIE)
    if token:
        principal = verify_session_token(cfg.session_secret, token)
        if principal:
            return principal
    auth = request.headers.get("authorization", "")
    bearer_token = ""
    if auth.lower().startswith("bearer "):
        bearer_token = auth.split(" ", 1)[1].strip()
        principal = await cfg.verify_jwt(bearer_token)
        if principal:
            return principal
    candidates = []
    presented = request.headers.get("x-relayarr-admin-key", "")
    if presented:
        candidates.append(presented)
    if bearer_token and bearer_token not in candidates:
        candidates.append(bearer_token)
    for candidate in candidates:
        if cfg.admin_key and hmac.compare_digest(candidate.encode(), cfg.admin_key.encode()):
            return "admin-key"
        store = getattr(cfg, "api_key_store", None)
        if store is not None:
            rec = store.find_by_hash(hashlib.sha256(candidate.encode()).hexdigest())
            if rec is not None:
                store.touch(rec)
                return f"apikey-read:{rec['name']}" if rec["access"] == "read" else f"apikey:{rec['name']}"
    if cfg.forwardauth_secret:
        shared = request.headers.get("x-relayarr-forwardauth", "")
        user = (request.headers.get("remote-user") or request.headers.get("x-forwarded-user") or "")
        if user and shared and hmac.compare_digest(shared.encode(), cfg.forwardauth_secret.encode()):
            return user
    return None


# ---------------- audit middleware ----------------

def _route_template(path):
    parts = path.strip("/").split("/")
    if parts and parts[0] in ("radarr", "sonarr", "tautulli"):
        parts = parts[1:]
    return "/" + "/".join("{id}" if re.fullmatch(r"[0-9]+", p) else p for p in parts)


def _extract_arr_target(path, reason=""):
    """Extract (service_hint, kind_word, item_id) from a route path or audit reason."""
    for text in (path or "", reason or ""):
        m = re.search(r"(?:^|/)movie/([1-9][0-9]{0,9})(?:/|$)", text)
        if m:
            return "radarr", "movie", int(m.group(1))
        m = re.search(r"(?:^|/)series/([1-9][0-9]{0,9})(?:/|$)", text)
        if m:
            return "sonarr", "series", int(m.group(1))
        m = re.search(r"\bmovie #([1-9][0-9]{0,9})\b", text)
        if m:
            return "radarr", "movie", int(m.group(1))
        m = re.search(r"\bseries #([1-9][0-9]{0,9})\b", text)
        if m:
            return "sonarr", "series", int(m.group(1))
    return None, None, None


class AuditMiddleware:
    def __init__(self, app, audit, notifier, caller_fps, action_policy=None):
        self.app, self.audit, self.notifier, self.caller_fps, self.action_policy = app, audit, notifier, caller_fps, action_policy

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or self.audit is None:
            return await self.app(scope, receive, send)
        status_holder = {}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
            await send(message)

        await self.app(scope, receive, send_wrapper)
        status = status_holder.get("status", 0)
        method = scope.get("method", "")
        if status not in (401, 403):
            return
        path = scope.get("path", "")
        headers = {k.decode().lower(): v.decode(errors="ignore") for k, v in scope.get("headers", [])}
        presented = headers.get("x-api-key") or headers.get("x-relayarr-admin-key") or ""
        if not presented:
            query = dict(_parse_qs(scope.get("query_string", b"").decode(errors="ignore")))
            presented = query.get("apikey", "")
        label = self.caller_fps.get(fingerprint(presented), "unknown")
        if label == "unknown" and status == 403:
            first_seg = path.strip("/").split("/", 1)[0]
            if first_seg in ("radarr", "sonarr", "tautulli"):
                label = first_seg
        if path.startswith("/admin/api"):
            kind, caller = "admin-denied", label if label != "unknown" else "admin"
            self.audit.record(kind, _route_template(path), method, caller, presented, f"status {status}", status)
            return
        kind = "auth-failed" if status == 401 else "denied"
        _, target_kind, target_id = _extract_arr_target(path)
        if kind == "auth-failed":
            reason = f"auth failed on {target_kind} #{target_id} (status 401)" if target_id else f"status {status}"
        elif target_id:
            reason = f"{method} blocked on {target_kind} #{target_id} (status {status})"
        else:
            reason = f"{method} blocked (status {status})" if method == "DELETE" else f"status {status}"
        self.audit.record(kind, _route_template(path), method, label, presented, reason, status)
        should_email = True
        if kind == "denied" and self.action_policy is not None:
            q_cmd = dict(_parse_qs(scope.get("query_string", b"").decode(errors="ignore"))).get("cmd", "")
            should_email = self.action_policy.should_notify_denied(path, method, q_cmd)
        if self.notifier is not None and should_email and getattr(self.notifier, "event_enabled", lambda _e: True)("blocked"):
            route = _route_template(path)
            subject = f"Relayarr {kind}: {method} {route} ({status})"
            body = (f"Denied API call recorded.\nkind: {kind}\nroute: {route}\nmethod: {method}\n"
                    f"status: {status}\ncaller: {label}\nkey-fingerprint: {fingerprint(presented)}\n")
            try:
                import asyncio
                asyncio.get_running_loop().create_task(self.notifier.notify(kind, subject, body))
            except Exception:
                pass


def _parse_qs(qs):
    from urllib.parse import parse_qsl
    return parse_qsl(qs)


async def _tmdb_search(runtime, kind, q):
    base = getattr(runtime, "tmdb_base_url", "https://api.themoviedb.org/3").rstrip("/")
    async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
        r = await client.get(f"{base}/search/{kind}", params={"api_key": runtime.tmdb_key, "query": q, "page": 1})
        r.raise_for_status()
        return r.json().get("results") or []


async def search_person(runtime, q):
    rows = await _tmdb_search(runtime, "person", q)
    return [{"id": x["id"], "name": x["name"], "detail": x.get("known_for_department") or ""}
            for x in rows[:8] if isinstance(x, dict) and isinstance(x.get("id"), int) and isinstance(x.get("name"), str)]


async def search_company(runtime, q):
    rows = await _tmdb_search(runtime, "company", q)
    return [{"id": x["id"], "name": x["name"], "detail": ""}
            for x in rows[:8] if isinstance(x, dict) and isinstance(x.get("id"), int) and isinstance(x.get("name"), str)]


async def _backend_lookup(runtime, service, term):
    svc_cfg = runtime.sonarr if service == "sonarr" else runtime.radarr
    if svc_cfg is None:
        return []
    if service == "sonarr":
        url, key = svc_cfg.upstream_url + "/series/lookup", svc_cfg.backend_key
    else:
        url, key = svc_cfg.upstream_url + "/movie/lookup", svc_cfg.backend_key
    async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
        r = await client.get(url, headers={"X-Api-Key": key}, params={"term": term})
        r.raise_for_status()
        data = r.json()
        return data if isinstance(data, list) else []


async def search_series(runtime, q):
    rows = await _backend_lookup(runtime, "sonarr", q)
    return [{"id": x["tvdbId"], "name": x["title"], "detail": str(x.get("year") or "")}
            for x in rows[:8] if isinstance(x, dict) and isinstance(x.get("tvdbId"), int) and isinstance(x.get("title"), str)]


async def search_movie(runtime, q):
    rows = await _backend_lookup(runtime, "radarr", q)
    return [{"id": x["tmdbId"], "name": x["title"], "detail": str(x.get("year") or "")}
            for x in rows[:8] if isinstance(x, dict) and isinstance(x.get("tmdbId"), int) and isinstance(x.get("title"), str)]


def _exec_restart():
    import os
    import sys
    os.execvpe(sys.executable, [sys.executable, "-m", "quality_relay.gateway_main"], os.environ)


# ---------------- admin application ----------------

def _db_counts(runtime):
    out = {"sonarr_ops": {}, "radarr_ops": {}}
    if runtime.sonarr is not None:
        try:
            con = sqlite3.connect(f"file:{runtime.sonarr.state_path}?mode=ro", uri=True)
            out["sonarr_ops"] = dict(con.execute("SELECT state,count(*) FROM operations GROUP BY state").fetchall())
            out["sonarr_open_ops"] = out["sonarr_ops"].get("started", 0)
            con.close()
        except Exception:
            out["sonarr_ops"] = {}
    if runtime.radarr is not None:
        try:
            con = sqlite3.connect(f"file:{runtime.radarr.state_path}?mode=ro", uri=True)
            out["radarr_ops"] = dict(con.execute("SELECT state,count(*) FROM operations GROUP BY state").fetchall())
            con.close()
        except Exception:
            out["radarr_ops"] = {}
    return out


async def _probe(runtime):
    """Two checks per service: endpoint online (responds at all, even an
    auth challenge) and API key valid (authenticated request succeeds).
    Gateway file/database checks are added by the caller."""
    checks = []

    async def get(url, key, params=None):
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                r = await client.get(url, headers={"X-Api-Key": key} if key else {}, params=params)
                return r.status_code, r
        except Exception as exc:
            return None, exc

    async def service_checks(prefix, status_url, key, group, section,
                             query=None, query_key_name=None, ok_pred=None, auth_detail=None, version_fn=None):
        st_online, _ = await get(status_url, None, params=query)
        checks.append({"name": f"{prefix} backend online", "ok": st_online is not None,
                       "detail": f"status {st_online}" if st_online is not None else "No response",
                       "group": group, "section": section})
        auth_params = dict(query or {})
        if query_key_name:
            auth_params[query_key_name] = key
        st_auth, r = await get(status_url, None if query_key_name else key, params=auth_params)
        ok = st_auth == 200
        if ok and ok_pred is not None:
            try:
                ok = bool(ok_pred(r.json()))
            except Exception:
                ok = False
        ver = None
        if ok and version_fn is not None:
            try:
                ver = version_fn(r)
            except Exception:
                ver = None
        detail = (auth_detail(r) if (auth_detail and st_auth == 200) else None) or f"status {st_auth}"
        entry = {"name": f"{prefix} api key", "ok": ok, "detail": detail,
                 "group": group, "section": section}
        if ver:
            entry["version"] = ver
        checks.append(entry)

    def _arr_version(r):
        v = r.json().get("version")
        return v.strip() if isinstance(v, str) and v.strip() else None

    if runtime.radarr is not None:
        await service_checks("radarr", runtime.radarr.upstream_url + "/system/status",
                             runtime.radarr.backend_key, "radarr", "radarr", version_fn=_arr_version)
    else:
        checks.append({"name": "radarr configured", "ok": False,
                       "detail": "Not configured — add URL & API key in Settings",
                       "group": "radarr", "section": "radarr"})
    if runtime.sonarr is not None:
        await service_checks("sonarr", runtime.sonarr.upstream_url + "/system/status",
                             runtime.sonarr.backend_key, "sonarr", "sonarr", version_fn=_arr_version)
    else:
        checks.append({"name": "sonarr configured", "ok": False,
                       "detail": "Not configured — add URL & API key in Settings",
                       "group": "sonarr", "section": "sonarr"})
    if runtime.tautulli is not None:
        def _tautulli_ver(r):
            v = (r.json().get("response") or {}).get("data", {}).get("tautulli_version")
            return v.strip() if isinstance(v, str) and v.strip() else None
        await service_checks(
            "tautulli", runtime.tautulli.upstream_url, runtime.tautulli.backend_key,
            "tautulli", "tautulli",
            query={"cmd": "get_tautulli_info"}, query_key_name="apikey",
            ok_pred=lambda d: (d.get("response") or {}).get("result") == "success",
            version_fn=_tautulli_ver,
        )
    else:
        checks.append({"name": "tautulli optional", "ok": True,
                       "detail": "Not configured (optional)",
                       "group": "tautulli", "section": "tautulli"})
    if runtime.tmdb_key:
        tmdb_base = str(getattr(runtime, "tmdb_base_url", "") or "https://api.themoviedb.org/3").rstrip("/")
        await service_checks("tmdb", f"{tmdb_base}/movie/550",
                             runtime.tmdb_key, "tmdb", "tmdb", query_key_name="api_key")
    else:
        checks.append({"name": "tmdb configured", "ok": False,
                       "detail": "Not configured — add API key in Settings",
                       "group": "tmdb", "section": "tmdb"})
    return checks


class _UiCacheMiddleware:
    """Cache policy for the built UI: index.html must revalidate on every
    load (it points at hashed assets; without Cache-Control browsers
    heuristically cache it across deploys and keep serving the old bundle),
    while hashed /assets/ files are immutable."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path in ("/", "/ui", "/ui/", "/index.html") or path.endswith("/ui/"):
            cache = b"no-cache"
        elif "/assets/" in path:
            cache = b"public, max-age=31536000, immutable"
        else:
            await self.app(scope, receive, send)
            return

        async def send_with_cache(message):
            if message["type"] == "http.response.start" and message.get("status") == 200:
                headers = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"cache-control"]
                headers.append((b"cache-control", cache))
                message = dict(message)
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_cache)


def create_admin_app(runtime, cfg, audit, notifier, rules_store, settings_store=None, action_policy=None, reload_fn=None):
    from .actions import ACTION_CATALOG, ActionPolicy
    _actions = action_policy or ActionPolicy(settings_store)
    async def require(request):
        principal = await resolve_principal(request, cfg)
        if principal is None:
            return None, JSONResponse({"error": "unauthorized"}, status_code=401)
        if principal.startswith("apikey-read:") and request.method not in ("GET", "HEAD"):
            return None, JSONResponse({"error": "read-only API key"}, status_code=403)
        return principal, None


    def _key_store_or_404():
        store = getattr(cfg, "api_key_store", None)
        if store is None:
            return None, JSONResponse({"error": "api keys not available"}, status_code=404)
        return store, None

    def _presented_key_record(request):
        """API-key record presented via x-relayarr-admin-key or Bearer, if any."""
        store = getattr(cfg, "api_key_store", None)
        if store is None:
            return None
        candidates = []
        presented = request.headers.get("x-relayarr-admin-key", "")
        if presented:
            candidates.append(presented)
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            candidates.append(auth.split(" ", 1)[1].strip())
        for candidate in candidates:
            rec = store.find_by_hash(hashlib.sha256(candidate.encode()).hexdigest())
            if rec is not None:
                return rec
        return None

    async def api_keys_list(request):
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        return JSONResponse({"keys": store.masked()})

    async def api_key_create(request):
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        try:
            body = await request.json()
        except Exception:
            body = {}
        name = body.get("name") if isinstance(body, dict) else None
        access = body.get("access", "full") if isinstance(body, dict) else "full"
        if not isinstance(name, str) or not name.strip() or access not in ("full", "read"):
            return JSONResponse({"error": "name (non-empty string) and access (full|read) required"}, status_code=400)
        rec, plaintext = store.create(name.strip(), access)
        if audit:
            audit.record("admin-settings", "/admin/api/api-keys", "POST", principal, "", f"api key created ({rec['key_hash'][:16]})", 201)
        return JSONResponse({"id": rec["id"], "name": rec["name"], "fingerprint": rec["key_hash"][:16],
                             "access": rec["access"], "key": plaintext}, status_code=201)

    async def api_key_revoke(request):
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        if not store.revoke(request.path_params.get("key_id", "")):
            return JSONResponse({"error": "api key not found"}, status_code=404)
        if audit:
            audit.record("admin-settings", "/admin/api/api-keys", "DELETE", principal, "", "api key revoked", 200)
        return JSONResponse({"ok": True})

    async def api_key_rotate(request):
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        rec, plaintext = store.rotate(request.path_params.get("key_id", ""))
        if rec is None:
            return JSONResponse({"error": "api key not found"}, status_code=404)
        if audit:
            audit.record("admin-settings", "/admin/api/api-keys", "POST", principal, "", f"api key rotated ({rec['key_hash'][:16]})", 200)
        return JSONResponse({"id": rec["id"], "name": rec["name"], "fingerprint": rec["key_hash"][:16],
                             "access": rec["access"], "key": plaintext})

    async def api_key_current(request):
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        rec = _presented_key_record(request)
        if rec is None:
            return JSONResponse({"error": "current credential is not an API key"}, status_code=403)
        return JSONResponse({"id": rec["id"], "name": rec["name"], "fingerprint": rec["key_hash"][:16],
                             "access": rec["access"], "created_at": rec["created_at"],
                             "last_used_at": rec["last_used_at"], "revoked": rec["revoked"]})

    async def api_key_rotate_current(request):
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        try:
            body = await request.json()
        except Exception:
            body = {}
        # The presenting client may name the key explicitly (MCP HTTP mode,
        # where the AdminClient credential differs from the client's key);
        # only a full-access caller (master key/session/JWT/full apikey) may
        # roll a key that way. Otherwise roll the presented key itself.
        target = None
        named = body.get("key") if isinstance(body, dict) else None
        presented_rec = _presented_key_record(request)
        if isinstance(named, str) and named:
            named_rec = store.find_by_hash(hashlib.sha256(named.encode()).hexdigest())
            if named_rec is not None and presented_rec is not None and named_rec["id"] == presented_rec["id"]:
                target = named_rec  # self-roll naming its own key explicitly
            elif principal.startswith("apikey"):
                return JSONResponse({"error": "an API key caller may only roll its own key"}, status_code=403)
            else:
                target = named_rec
        if target is None:
            target = presented_rec
        if target is None:
            return JSONResponse({"error": "current credential is not an API key"}, status_code=403)
        rec, plaintext = store.rotate(target["id"])
        if rec is None:
            return JSONResponse({"error": "api key not found"}, status_code=404)
        if audit:
            audit.record("admin-settings", "/admin/api/api-keys", "POST", principal, "", f"api key rolled ({rec['key_hash'][:16]})", 200)
        return JSONResponse({"id": rec["id"], "name": rec["name"], "fingerprint": rec["key_hash"][:16],
                             "access": rec["access"], "key": plaintext})

    async def apikey_verify(request):
        """Internal: validate a presented bearer key for the MCP server.

        Authenticated by the caller's own credential (the MCP server's admin
        key); the key under test travels in the body and is never logged.
        """
        principal, err = await require(request)
        if err: return err
        store, err = _key_store_or_404()
        if err: return err
        try:
            body = await request.json()
        except Exception:
            body = {}
        presented = body.get("key") if isinstance(body, dict) else None
        rec = store.find_by_hash(hashlib.sha256(str(presented).encode()).hexdigest()) if isinstance(presented, str) and presented else None
        if rec is None:
            return JSONResponse({"valid": False})
        store.touch(rec)
        label = f"apikey-read:{rec['name']}" if rec["access"] == "read" else f"apikey:{rec['name']}"
        return JSONResponse({"valid": True, "principal": label, "access": rec["access"], "id": rec["id"], "name": rec["name"]})

    async def session_info(request):
        principal = await resolve_principal(request, cfg)
        return JSONResponse({
            "authenticated": principal is not None,
            "setup_required": bool(cfg.setup_required and not cfg.password_enabled and not cfg.oidc_enabled),
            "principal": principal,
            "methods": {
                "password": cfg.password_enabled,
                "oidc": ({"issuer": cfg.oidc_issuer, "client_id": cfg.oidc_client_id,
                         "audience": cfg.oidc_audience, "provider": cfg.oidc_provider or ""} if cfg.oidc_enabled else None),
                "forwardauth": bool(cfg.forwardauth_secret),
                "admin_key": True,
            },
            "notifications_configured": bool(notifier and notifier.enabled),
        })

    async def auth_setup(request):
        """One-time initial admin password setup on a fresh install."""
        if not cfg.setup_required or cfg.password_enabled or cfg.oidc_enabled:
            return JSONResponse({"error": "initial setup already completed"}, status_code=403)
        if settings_store is None:
            return JSONResponse({"error": "settings store unavailable"}, status_code=503)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid json"}, status_code=400)
        pw = body.get("password") if isinstance(body, dict) else None
        if not isinstance(pw, str) or len(pw) < 8 or len(pw) > 256:
            return JSONResponse({"error": "password must be 8–256 characters"}, status_code=400)
        pw_hash = hash_password(pw)
        settings_store.update({"admin": {"password_hash": pw_hash}})
        cfg.password_hash = pw_hash
        cfg.setup_required = False
        if audit:
            audit.record("admin-settings", "/admin/api/auth/setup", "POST", "admin", "", "initial admin password created", 200)
        token = make_session_token(cfg.session_secret, "admin")
        resp = JSONResponse({"ok": True, "principal": "admin"})
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp.set_cookie(COOKIE, token, httponly=True, secure=secure, samesite="lax",
                        path="/", max_age=SESSION_TTL)
        return resp

    async def login(request):
        if not cfg.password_enabled:
            return JSONResponse({"error": "password login not configured"}, status_code=404)
        try:
            body = await request.json()
            password = str(body.get("password") or "")
        except Exception:
            password = ""
        if login_is_limited(request):
            if audit:
                audit.record("auth-failed", "/admin/api/auth/login", "POST", "", "", "password login rate limited", 429)
            resp = JSONResponse({"error": "Too many sign-in attempts. Try again later."}, status_code=429)
            resp.headers["Retry-After"] = str(_LOGIN_WINDOW)
            return resp
        if not password or not verify_password(password, cfg.password_hash):
            login_record_failure(request)
            return JSONResponse({"error": "invalid credentials"}, status_code=401)
        token = make_session_token(cfg.session_secret, "admin")
        resp = JSONResponse({"ok": True, "principal": "admin"})
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp.set_cookie(COOKIE, token, httponly=True, secure=secure, samesite="lax",
                        path="/", max_age=SESSION_TTL)
        if audit:
            audit.record("admin-login", "/admin/api/auth/login", "POST", "admin", "", "password login", 200)
        return resp

    async def logout(request):
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(COOKIE, path="/")
        return resp

    async def status(request):
        principal, err = await require(request)
        if err: return err
        from .version import VERSION, get_revision
        counts = _db_counts(runtime)
        return JSONResponse({
            "principal": principal,
            "version": VERSION,
            "revision": get_revision(),
            "configured_services": {
                "radarr": runtime.radarr is not None,
                "sonarr": runtime.sonarr is not None,
                "tautulli": runtime.tautulli is not None,
                "tmdb": bool(runtime.tmdb_key),
            },
            "counts": counts,
            "rules_count": len(rules_store.all()) if rules_store else 0,
            "notifications_configured": bool(notifier and notifier.enabled),
            "activity_7d": audit.summary(7) if audit else {"days": 7, "total": 0, "upgraded": 0, "kept": 0, "blocked": 0},
        })

    async def setup_check(request):
        principal, err = await require(request)
        if err: return err
        checks = await _probe(runtime)
        # Seerr instance (configured in Settings -> Services -> Seerr):
        # same Online / API key model as the other services.
        _seerr = _seerr_cfg()
        if _seerr["configured"]:
            async def _seerr_req(path, with_key):
                try:
                    async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                        r = await client.get(_seerr["url"] + path,
                                             headers={"x-api-key": _seerr["api_key"]} if with_key else {})
                        return r.status_code, r
                except Exception:
                    return None, None
            _st_online, _r_status = await _seerr_req("/api/v1/status", False)
            _seerr_ver = None
            if _st_online == 200 and _r_status is not None:
                try:
                    _v = _r_status.json().get("version")
                    if isinstance(_v, str) and _v.strip():
                        _seerr_ver = _v.strip()
                except Exception:
                    pass
            _st_auth, _ = await _seerr_req("/api/v1/settings/radarr", True)
            _online_entry = {"name": "seerr backend online", "ok": _st_online is not None,
                             "detail": f"status {_st_online}" if _st_online is not None else "No response",
                             "group": "seerr", "section": "seerr"}
            if _seerr_ver:
                _online_entry["version"] = _seerr_ver
            checks.append(_online_entry)
            checks.append({"name": "seerr api key", "ok": _st_auth == 200,
                           "detail": f"status {_st_auth}", "group": "seerr", "section": "seerr"})
        else:
            checks.append({"name": "seerr backend online", "ok": False, "detail": "Not set up",
                           "group": "seerr", "section": "seerr"})
            checks.append({"name": "seerr api key", "ok": False, "detail": "Not set up",
                           "group": "seerr", "section": "seerr"})
        if rules_store:
            try:
                validate_rules(rules_store.get("radarr"), "radarr")
                validate_rules(rules_store.get("sonarr"), "sonarr")
                checks.append({"name": "rules file valid", "ok": True, "detail": f"{len(rules_store.all())} rules", "group": "gateway", "section": None})
            except Exception as exc:
                checks.append({"name": "rules file valid", "ok": False, "detail": str(exc)[:120], "group": "gateway", "section": None})
        from .version import VERSION
        if settings_store is not None:
            recovered = bool(getattr(settings_store, "load_error", False))
            checks.append({"name": "settings file valid", "ok": not recovered,
                           "detail": "Recovered from backup" if recovered else "Loaded",
                           "group": "gateway", "section": None, "version": VERSION})
        else:
            checks.append({"name": "settings file valid", "ok": False, "detail": "Not configured",
                           "group": "gateway", "section": None, "version": VERSION})
        if audit is not None:
            try:
                total = sum(audit.counts().values())
                checks.append({"name": "audit log readable", "ok": True, "detail": f"{total} events recorded",
                               "group": "gateway", "section": None})
            except Exception as exc:
                checks.append({"name": "audit log readable", "ok": False, "detail": type(exc).__name__,
                               "group": "gateway", "section": None})
        return JSONResponse({"checks": checks, "checked_at": time.time()})

    async def audit_list(request):
        principal, err = await require(request)
        if err: return err
        if audit is None:
            return JSONResponse({"events": []})
        kind = request.query_params.get("kind") or None
        try:
            limit = int(request.query_params.get("limit", "100"))
        except ValueError:
            limit = 100
        try:
            offset = int(request.query_params.get("offset", "0"))
        except ValueError:
            offset = 0

        def _float_param(name):
            raw = request.query_params.get(name)
            if not raw:
                return None
            try:
                return float(raw)
            except ValueError:
                return None

        events = audit.query(
            kind, limit,
            method=request.query_params.get("method") or None,
            caller=request.query_params.get("caller") or None,
            q=request.query_params.get("q") or None,
            since=_float_param("since"), until=_float_param("until"),
            offset=offset,
        )
        # Best-effort requester enrichment for the Activity view: the gateway
        # only ever sees Seerr's service key, so resolve who requested from
        # Seerr's own request list (cached 60s, failures just omit names).
        try:
            await _enrich_seerr_requests(events)
        except Exception:
            pass
        return JSONResponse({"events": events, "counts": audit.counts()})

    async def notify_test(request):
        principal, err = await require(request)
        if err: return err
        if notifier is None:
            return JSONResponse({"ok": False, "error": "notifier not configured"}, status_code=404)
        channel = None
        try:
            body = await request.json()
            if isinstance(body, dict) and isinstance(body.get("channel"), str) and body["channel"]:
                channel = body["channel"]
        except Exception:
            pass
        ok, error = await notifier.send_test(channel) if channel else await notifier.send_test()
        return JSONResponse({"ok": ok, "error": error}, status_code=200 if ok else 502)

    async def _allowed_profiles(service):
        # Both services: live profile ids when reachable, else unrestricted
        # (validated against the live backend list at apply time).
        base = runtime.sonarr if service == "sonarr" else runtime.radarr
        if base is None:
            return None
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                r = await client.get(base.upstream_url + "/qualityProfile",
                                     headers={"X-Api-Key": base.backend_key})
                if r.status_code == 200:
                    return {p.get("id") for p in r.json() if isinstance(p.get("id"), int)}
        except Exception:
            pass
        return None

    async def profiles(request):
        principal, err = await require(request)
        if err: return err
        service = request.query_params.get("service", "radarr")
        base = runtime.sonarr if service == "sonarr" else runtime.radarr
        if base is None:
            return JSONResponse({"profiles": [], "partial": True})
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                r = await client.get(base.upstream_url + "/qualityProfile",
                                     headers={"X-Api-Key": base.backend_key})
                if r.status_code == 200:
                    return JSONResponse({"profiles": [{"id": p.get("id"), "name": p.get("name")} for p in r.json()]})
        except Exception:
            pass
        return JSONResponse({"profiles": [], "partial": True})

    async def root_folders(request):
        principal, err = await require(request)
        if err: return err
        service = request.query_params.get("service", "")
        if service not in ("radarr", "sonarr"):
            return JSONResponse({"error": "service must be radarr or sonarr"}, status_code=400)
        base = runtime.radarr if service == "radarr" else runtime.sonarr
        if base is None:
            return JSONResponse({"folders": [], "partial": True})
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                r = await client.get(base.upstream_url + "/rootfolder",
                                     headers={"X-Api-Key": base.backend_key})
            if r.status_code == 200 and isinstance(r.json(), list):
                folders = [{"path": p["path"], "accessible": p.get("accessible") is not False,
                            "freeSpace": p.get("freeSpace") if type(p.get("freeSpace")) is int else None}
                           for p in r.json() if isinstance(p, dict) and isinstance(p.get("path"), str)]
                return JSONResponse({"folders": folders})
            return JSONResponse({"folders": [], "partial": True, "status": r.status_code})
        except Exception:
            return JSONResponse({"folders": [], "partial": True})

    async def rules_list(request):
        principal, err = await require(request)
        if err: return err
        service = request.query_params.get("service")
        rules = rules_store.all() if rules_store else []
        if service:
            rules = [r for r in rules if r.get("service") == service]
        return JSONResponse({"rules": rules, "stats": audit.rule_stats() if audit else {}})

    def _save_rules(new_rules, service, allowed, caller="admin"):
        others = [r for r in rules_store.all() if r.get("service") != service] if rules_store else []
        combined = others + new_rules
        rules_store.save(combined)
        if audit:
            audit.record("admin-rules", "/admin/api/rules", "PUT", caller, "", f"{service} rules saved ({len(new_rules)})", 200)
        return combined

    async def rules_put(request):
        principal, err = await require(request)
        if err: return err
        service = request.query_params.get("service", "")
        if service not in ("radarr", "sonarr"):
            return JSONResponse({"error": "service must be radarr or sonarr"}, status_code=400)
        try:
            body = await request.json()
            allowed = await _allowed_profiles(service)
            rules = validate_rules(body.get("rules"), service, allowed)
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, status_code=400)
        for r in rules:
            if not r.get("id"):
                r["id"] = uuid.uuid4().hex[:12]
        _save_rules(rules, service, allowed, principal)
        return JSONResponse({"ok": True, "rules": [r for r in rules_store.all() if r.get("service") == service]})

    async def rules_create(request):
        principal, err = await require(request)
        if err: return err
        try:
            body = await request.json()
            service = body.get("service", "")
            allowed = await _allowed_profiles(service)
            rule = validate_rule(body, service, allowed)
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, status_code=400)
        rule["id"] = uuid.uuid4().hex[:12]
        existing = [r for r in rules_store.all() if r.get("service") == service]
        existing.append(rule)
        validated = validate_rules(existing, service, allowed)
        _save_rules(validated, service, allowed, principal)
        return JSONResponse({"ok": True, "rule": rule}, status_code=201)

    async def rules_update(request):
        principal, err = await require(request)
        if err: return err
        rule_id = request.path_params.get("rule_id", "")
        existing = [r for r in rules_store.all() if r.get("id") == rule_id]
        if not existing:
            return JSONResponse({"error": "rule not found"}, status_code=404)
        service = existing[0].get("service")
        try:
            body = await request.json()
            body.setdefault("service", service)
            if body.get("service") != service:
                return JSONResponse({"error": "service cannot be changed; delete and recreate the rule"}, status_code=400)
            allowed = await _allowed_profiles(service)
            updated = validate_rule(body, service, allowed)
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, status_code=400)
        updated["id"] = rule_id
        rules_store.save([updated if r.get("id") == rule_id else r for r in rules_store.all()])
        if audit:
            audit.record("admin-rules", "/admin/api/rules", "PUT", principal, "", f"rule {rule_id} updated", 200)
        return JSONResponse({"ok": True, "rule": updated})

    async def rules_delete(request):
        principal, err = await require(request)
        if err: return err
        rule_id = request.path_params.get("rule_id", "")
        kept = [r for r in rules_store.all() if r.get("id") != rule_id]
        if len(kept) == len(rules_store.all()):
            return JSONResponse({"error": "rule not found"}, status_code=404)
        rules_store.save(kept)
        if audit:
            audit.record("admin-rules", "/admin/api/rules", "DELETE", principal, "", f"rule {rule_id} deleted", 200)
        return JSONResponse({"ok": True})

    async def rules_preview(request):
        principal, err = await require(request)
        if err: return err
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "json body required"}, status_code=400)
        service = body.get("service", "radarr")
        draft_rule = body.get("draft_rule")
        if draft_rule is not None:
            try:
                allowed = await _allowed_profiles(service)
                validated_draft = validate_rule({**draft_rule, "enabled": True}, service, allowed)
                rules = [validated_draft]
            except Exception as exc:
                return JSONResponse({"error": str(exc)[:300]}, status_code=400)
        else:
            rules = rules_store.get(service) if rules_store else []

        def _final_for(hit):
            if not hit:
                return {
                    "profile_id": None,
                    "note": "No rule matched — the profile Seerr submitted (or the title's existing profile) will be kept",
                }
            act = hit["action"]
            if act.get("type") == "keep_default":
                return {
                    "type": "keep_default",
                    "profile_id": None,
                    "root_folder": act.get("root_folder"),
                    "note": f"Matched exclusion rule “{hit['name']}” — submitted/existing profile kept (lower rules skipped)",
                }
            return act

        if service == "radarr":
            tmdb_id = body.get("tmdb_id")
            if not isinstance(tmdb_id, int) or tmdb_id <= 0:
                return JSONResponse({"error": "tmdb_id (positive int) required"}, status_code=400)
            # Reuse the production classifier fetch path, then trace rules ourselves.
            from .metadata import MetadataClassifier

            if runtime.radarr is None or not runtime.tmdb_key:
                return JSONResponse({"error": "Radarr and TMDB must be configured first"}, status_code=503)
            classifier = MetadataClassifier(runtime.policy_path, runtime.radarr.upstream_url,
                                            runtime.radarr.backend_key, runtime.tmdb_key,
                                            upstream_host=runtime.radarr.upstream_host,
                                            tmdb_base_url=getattr(runtime, "tmdb_base_url", "https://api.themoviedb.org/3"))
            try:
                metadata = await classifier.fetch_metadata(tmdb_id)
            except Exception as exc:
                return JSONResponse({"error": f"metadata fetch failed: {type(exc).__name__}"}, status_code=502)
            policy = load_policy(runtime.policy_path)
            context = radarr_context(metadata, policy)
            hit, trace = evaluate(context, rules, "radarr")
            return JSONResponse({
                "service": service, "tmdb_id": tmdb_id, "title": metadata.get("title"),
                "context": {k: context.get(k) for k in ("year", "rating", "votes", "imdb_rating", "runtime", "genre", "in_approved_snapshot", "release_age_days", "is_current_year")},
                "rules_trace": trace,
                "final_profile": _final_for(hit),
                "rule_applied": hit["name"] if hit else None,
            })
        if service == "sonarr":
            tvdb_id = body.get("tvdb_id")
            if not isinstance(tvdb_id, int) or tvdb_id <= 0:
                return JSONResponse({"error": "tvdb_id (positive int) required"}, status_code=400)
            if runtime.sonarr is None:
                return JSONResponse({"error": "Sonarr must be configured first"}, status_code=503)
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
                    r = await client.get(runtime.sonarr.upstream_url + "/series/lookup",
                                         headers={"X-Api-Key": runtime.sonarr.backend_key},
                                         params={"term": f"tvdb:{tvdb_id}"})
                if r.status_code != 200:
                    return JSONResponse({"error": f"lookup status {r.status_code}"}, status_code=502)
                rows = r.json()
                lookup = next((x for x in rows if x.get("tvdbId") == tvdb_id), None)
                if lookup is None:
                    return JSONResponse({"error": "series not found in lookup"}, status_code=404)
            except Exception as exc:
                return JSONResponse({"error": f"lookup failed: {type(exc).__name__}"}, status_code=502)
            tmdb_details = None
            if runtime.tmdb_key and isinstance(lookup.get("tmdbId"), int) and lookup["tmdbId"] > 0:
                from .metadata import fetch_tmdb_tv
                tmdb_details = await fetch_tmdb_tv(
                    lookup["tmdbId"], runtime.tmdb_key,
                    tmdb_base_url=getattr(runtime, "tmdb_base_url", "https://api.themoviedb.org/3"),
                )
            context = sonarr_context(lookup, (), body.get("requested_profile_id") if isinstance(body.get("requested_profile_id"), int) else None, tmdb_details)
            hit, trace = evaluate(context, rules, "sonarr")
            return JSONResponse({
                "service": service, "tvdb_id": tvdb_id, "title": lookup.get("title"),
                "context": {k: context.get(k) for k in ("year", "rating", "votes", "imdb_rating", "imdb_votes", "genre", "network", "seasons_count", "monitored_seasons_count", "requested_profile_id", "is_current_year")},
                "rules_trace": trace,
                "final_profile": _final_for(hit),
                "rule_applied": hit["name"] if hit else None,
                "note": "Preview context comes from Sonarr lookup; monitored seasons come from the add request at apply time.",
            })
        return JSONResponse({"error": "service must be radarr or sonarr"}, status_code=400)

    def _effective():
        return {
            "radarr": {"url": runtime.radarr.upstream_url, "backend_key": runtime.radarr.backend_key, "caller_key": getattr(runtime.radarr, "caller_key", "")} if runtime.radarr else {"url": "", "backend_key": "", "caller_key": ""},
            "sonarr": {"url": runtime.sonarr.upstream_url, "backend_key": runtime.sonarr.backend_key, "caller_key": getattr(runtime.sonarr, "caller_key", "")} if runtime.sonarr else {"url": "", "backend_key": "", "caller_key": ""},
            "tautulli": {"url": runtime.tautulli.upstream_url, "backend_key": runtime.tautulli.backend_key, "caller_key": getattr(runtime.tautulli, "caller_key", "")} if runtime.tautulli else {"url": "", "backend_key": "", "caller_key": ""},
            "tmdb": {"base_url": getattr(runtime, "tmdb_base_url", "https://api.themoviedb.org/3"), "api_key": runtime.tmdb_key or ""},
        }

    def _runtime_effective():
        return {
            "radarr_timeout": getattr(runtime.radarr, "request_timeout", None),
            "sonarr_timeout": getattr(runtime.sonarr, "request_timeout", None),
            "tautulli_timeout": getattr(runtime.tautulli, "request_timeout", None),
        }

    def _admin_public():
        return {
            "password_set": bool(cfg.password_hash),
            "admin_key": {"set": bool(cfg.admin_key), "fp": fingerprint(cfg.admin_key)},
            "oidc_issuer": cfg.oidc_issuer,
            "oidc_audience": cfg.oidc_audience,
            "oidc_client_id": cfg.oidc_client_id,
            "oidc_provider": cfg.oidc_provider or "",
            "oidc_allowed_users": ", ".join(cfg.oidc_allowed_users or ()),
            "oidc_allowed_groups": ", ".join(cfg.oidc_allowed_groups or ()),
        }

    def _restart_pending():
        """True when saved settings differ from what the running process loaded at startup."""
        if settings_store is None:
            return False
        saved = settings_store.data
        eff = _effective()
        for svc, fields in (saved.get("services") or {}).items():
            for field, value in (fields or {}).items():
                if value and eff.get(svc, {}).get(field) != value:
                    return True
        runtime_eff = _runtime_effective()
        for key, value in (saved.get("runtime") or {}).items():
            if runtime_eff.get(key) != value:
                return True
        roots_eff = {
            "radarr": list(getattr(runtime.radarr_policy, "allowed_root_folders", []) or []),
            "sonarr": list(getattr(runtime.sonarr, "allowed_root_folders", []) or []),
        }
        for svc in ("radarr", "sonarr"):
            saved_roots = ((saved.get("roots") or {}).get(svc) or [])
            if saved_roots and list(saved_roots) != roots_eff[svc]:
                return True
        smtp_saved = saved.get("smtp") or {}
        current_smtp = getattr(notifier, "settings", None) if notifier else None
        if current_smtp is not None:
            if smtp_saved.get("password") and smtp_saved["password"] != current_smtp.password:
                return True
            for field, attr in (("host", "host"), ("port", "port"), ("username", "username"), ("from", "from_addr"), ("starttls", "use_tls")):
                val = smtp_saved.get(field)
                if val not in (None, "") and val != getattr(current_smtp, attr, None):
                    return True
            if smtp_saved.get("to") and list(smtp_saved["to"]) != list(current_smtp.to_addrs):
                return True
        admin_saved = saved.get("admin") or {}
        if admin_saved.get("password_hash") and admin_saved["password_hash"] != cfg.password_hash:
            return True
        if admin_saved.get("admin_key") and admin_saved["admin_key"] != cfg.admin_key:
            return True
        for field, attr in (("oidc_issuer", "oidc_issuer"), ("oidc_audience", "oidc_audience"),
                            ("oidc_client_id", "oidc_client_id"), ("oidc_provider", "oidc_provider")):
            val = admin_saved.get(field)
            if val and val.rstrip("/") != (getattr(cfg, attr, "") or "").rstrip("/"):
                return True
        for field, attr in (("oidc_allowed_users", "oidc_allowed_users"), ("oidc_allowed_groups", "oidc_allowed_groups")):
            if field in admin_saved:
                saved_list = tuple(x.strip() for x in str(admin_saved.get(field) or "").split(",") if x.strip())
                if saved_list != tuple(getattr(cfg, attr, ()) or ()):
                    return True
        return False

    def _settings_view(request=None):
        view = settings_store.public_view(_effective(), _admin_public())
        # What the app currently uses as its public URL: the manual setting
        # when set, otherwise the origin detected from this request (same
        # derivation as _seerr_target). Surfaced so the UI can show
        # manual-vs-auto state and the effective value.
        detected = ""
        if request is not None:
            proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
            hostport = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
            detected = f"{proto}://{hostport}" if hostport else ""
        manual_url = str((view.get("app") or {}).get("url") or "").strip().rstrip("/")
        view["app"] = {**(view.get("app") or {}), "detected_url": detected,
                       "effective_url": manual_url or detected}
        view["runtime_effective"] = _runtime_effective()
        view["roots_effective"] = {
            "radarr": list(getattr(runtime.radarr_policy, "allowed_root_folders", []) or []),
            "sonarr": list(getattr(runtime.sonarr, "allowed_root_folders", []) or []),
        }
        view["restart_pending"] = _restart_pending()
        return view

    async def actions_get(request):
        principal, err = await require(request)
        if err: return err
        svc = request.query_params.get("service")
        if svc:
            if svc not in ACTION_CATALOG:
                return JSONResponse({"error": "unknown service"}, status_code=400)
            return JSONResponse({"service": svc, "actions": _actions.public_view(svc)})
        return JSONResponse({"actions": _actions.public_view()})

    async def actions_put(request):
        principal, err = await require(request)
        if err: return err
        if settings_store is None:
            return JSONResponse({"error": "settings store unavailable"}, status_code=404)
        svc = request.path_params.get("service", "")
        if svc not in ACTION_CATALOG:
            return JSONResponse({"error": "unknown service"}, status_code=400)
        try:
            body = await request.json()
            if isinstance(body, dict) and body.get("reset") is True:
                settings_store.update({"actions": {svc: None}})
            else:
                patch = body.get("actions") if isinstance(body, dict) and isinstance(body.get("actions"), dict) else body
                settings_store.update({"actions": {svc: patch}})
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, status_code=400)
        if audit:
            audit.record("admin-settings", f"/admin/api/actions/{svc}", "PUT", principal, "",
                         f"updated {svc} API action policy", 200)
        return JSONResponse({"ok": True, "restart_required": False, "service": svc, "actions": _actions.public_view(svc)})

    async def settings_get(request):
        principal, err = await require(request)
        if err: return err
        if settings_store is None:
            return JSONResponse({"error": "settings store unavailable"}, status_code=404)
        return JSONResponse(_settings_view(request))

    async def settings_put(request):
        nonlocal runtime, cfg
        principal, err = await require(request)
        if err: return err
        if settings_store is None:
            return JSONResponse({"error": "settings store unavailable"}, status_code=404)
        try:
            body = await request.json()
            if isinstance(body, dict) and isinstance(body.get("admin"), dict) and "session_epoch" in body["admin"]:
                return JSONResponse({"error": "admin.session_epoch is managed internally"}, status_code=400)
            settings_store.update(body)
        except Exception as exc:
            return JSONResponse({"error": str(exc)[:300]}, status_code=400)
        if audit:
            audit.record("admin-settings", "/admin/api/settings", "PUT", principal, "", "settings saved", 200)
        reloaded = False
        if reload_fn is not None:
            try:
                new_rt = reload_fn()
                if new_rt is not None:
                    reloaded = True
                    runtime = new_rt
                    if new_rt.admin is not None:
                        cfg = new_rt.admin
            except Exception:
                reloaded = False
        view = _settings_view(request)
        if reloaded:
            view["restart_pending"] = False
        return JSONResponse({"ok": True, "restart_required": False if reloaded else view["restart_pending"],
                             "reloaded": reloaded, "settings": view})

    async def change_password(request):
        principal, err = await require(request)
        if err: return err
        if settings_store is None:
            return JSONResponse({"error": "settings store unavailable"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            body = {}
        current = str(body.get("current_password") or "")
        new = str(body.get("new_password") or "")
        if login_is_limited(request):
            resp = JSONResponse({"error": "Too many sign-in attempts. Try again later."}, status_code=429)
            resp.headers["Retry-After"] = str(_LOGIN_WINDOW)
            return resp
        if cfg.password_hash and not verify_password(current, cfg.password_hash):
            login_record_failure(request)
            return JSONResponse({"error": "current password incorrect"}, status_code=401)
        if len(new) < 8:
            return JSONResponse({"error": "new password must be at least 8 characters"}, status_code=400)
        new_hash = hash_password(new)
        new_epoch = int(cfg.session_epoch or 0) + 1
        settings_store.update({"admin": {"password_hash": new_hash, "session_epoch": new_epoch}})
        base = cfg.session_secret_base or cfg.session_secret
        cfg.password_hash = new_hash
        cfg.session_epoch = new_epoch
        cfg.session_secret_base = base
        cfg.session_secret = derive_session_secret(base, new_epoch)
        if audit:
            audit.record("admin-settings", "/admin/api/settings/password", "POST", principal, "", "password changed", 200)
        token = make_session_token(cfg.session_secret, "admin")
        resp = JSONResponse({"ok": True, "restart_required": False, "sessions_reset": True})
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        resp.set_cookie(COOKIE, token, httponly=True, secure=secure, samesite="lax",
                        path="/", max_age=SESSION_TTL)
        return resp


    # ---------- Seerr connection + server auto-configuration ----------

    def _seerr_cfg():
        data = (settings_store.data.get("seerr") or {}) if settings_store else {}
        url = str(data.get("url") or "").strip().rstrip("/")
        key = str(data.get("api_key") or "")
        return {"url": url, "configured": bool(url and key), "api_key": key}

    def _seerr_target(request, service):
        """Relayarr-as-seen-by-Seerr values for one mount: hostname/port/ssl/
        urlBase from the Application URL setting (or request origin), plus
        the effective caller key (shared Seerr key when set, else legacy)."""
        from urllib.parse import urlsplit as _urlsplit
        app_url = str(((settings_store.data.get("app") or {}).get("url") or "")).strip() if settings_store else ""
        if app_url:
            u = _urlsplit(app_url)
            scheme, host = u.scheme or "https", u.hostname or ""
            port = u.port or (443 if scheme == "https" else 80)
            prefix = u.path.rstrip("/")
        else:
            proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
            hostport = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
            u = _urlsplit(f"{proto}://{hostport}")
            scheme, host, prefix = proto, u.hostname or "", ""
            port = u.port or (443 if scheme == "https" else 80)
        mount = {"radarr": "/radarr", "sonarr": "/sonarr", "tautulli": "/tautulli"}[service]
        shared = getattr(runtime, "seerr_key", "") or ""
        api_key = shared or (getattr(getattr(runtime, service, None), "caller_key", "") or "")
        return {"hostname": host, "port": port, "useSsl": scheme == "https",
                "urlBase": prefix + mount, "apiKey": api_key}

    def _entry_matches(entry, target):
        def norm(v):
            s = str(v or "").strip().strip("/")
            return "/" + s if s else ""
        return (str(entry.get("hostname") or "") == target["hostname"]
                and int(entry.get("port") or 0) == int(target["port"])
                and bool(entry.get("useSsl")) == bool(target["useSsl"])
                and norm(entry.get("urlBase") or entry.get("baseUrl") or "") == norm(target["urlBase"])
                and str(entry.get("apiKey") or "") == target["apiKey"])

    def _entry_points_at_relayarr(entry, target):
        """Same host/port/SSL as Relayarr's mount, even if urlBase/apiKey are
        wrong — i.e. the entry was aimed at Relayarr but misconfigured."""
        try:
            port_ok = int(entry.get("port") or 0) == int(target["port"])
        except (TypeError, ValueError):
            port_ok = False
        return (str(entry.get("hostname") or "").strip().lower()
                == str(target["hostname"] or "").strip().lower()
                and port_ok
                and bool(entry.get("useSsl")) == bool(target["useSsl"]))

    def _entry_summary(entry, target):
        return {"id": entry.get("id"), "name": entry.get("name") or "",
                "hostname": entry.get("hostname") or "", "port": entry.get("port"),
                "useSsl": bool(entry.get("useSsl")),
                "urlBase": str(entry.get("urlBase") or entry.get("baseUrl") or ""),
                "apiKeyFp": fingerprint(str(entry.get("apiKey") or "")) if entry.get("apiKey") else "",
                "isDefault": bool(entry.get("isDefault")),
                "matches": _entry_matches(entry, target),
                "pointsAtRelayarr": _entry_points_at_relayarr(entry, target)}

    def _seerr_client(override=None):
        from .seerr_admin import SeerrAdminClient
        cfg = _seerr_cfg()
        if override:
            url = str(override.get("url") or "").strip().rstrip("/") or cfg["url"]
            key = str(override.get("api_key") or "") or cfg["api_key"]
            cfg = {**cfg, "url": url, "api_key": key, "configured": bool(url and key)}
        return SeerrAdminClient(cfg["url"], cfg["api_key"]), cfg

    _tmdb_details_cache = {}
    _TMDB_CACHE_MAX = 1000

    async def _tmdb_details(media_type, tmdb_id):
        key = (media_type, tmdb_id)
        if key in _tmdb_details_cache:
            return _tmdb_details_cache[key]
        result = (None, None)
        cacheable = False
        tmdb_key = getattr(runtime, "tmdb_key", "") or ""
        if tmdb_key and tmdb_id:
            base = str(getattr(runtime, "tmdb_base_url", "") or "https://api.themoviedb.org/3").rstrip("/")
            kind = "tv" if media_type == "tv" else "movie"
            try:
                async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=5) as client:
                    r = await client.get(f"{base}/{kind}/{tmdb_id}", params={"api_key": tmdb_key})
                if r.status_code == 200:
                    data = r.json()
                    title = data.get("title") or data.get("name")
                    poster = data.get("poster_path")
                    result = (str(title) if isinstance(title, str) and title else None,
                              f"https://image.tmdb.org/t/p/w185{poster}" if isinstance(poster, str) and poster.startswith("/") else None)
                    cacheable = True
                elif r.status_code == 404:
                    cacheable = True
            except Exception:
                result = (None, None)
        if cacheable:
            if len(_tmdb_details_cache) >= _TMDB_CACHE_MAX:
                _tmdb_details_cache.pop(next(iter(_tmdb_details_cache)))
            _tmdb_details_cache[key] = result
        return result

    _seerr_requests_cache = {"at": 0.0, "base": "", "rows": []}
    _arr_item_cache = {}
    _profile_names_cache = {}
    _arr_ext_profile_cache = {}

    async def _profile_names(service):
        now = time.time()
        cached = _profile_names_cache.get(service)
        if cached is not None and now - cached[0] < 300:
            return cached[1]
        base = runtime.radarr if service == "radarr" else runtime.sonarr
        if base is None:
            return {}
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
                r = await client.get(f"{base.upstream_url}/qualityProfile", headers={"X-Api-Key": base.backend_key})
            if r.status_code == 200 and isinstance(r.json(), list):
                pmap = {p["id"]: str(p["name"]) for p in r.json()
                        if isinstance(p, dict) and type(p.get("id")) is int and p.get("name")}
                _profile_names_cache[service] = (now, pmap)
                return pmap
        except Exception:
            pass
        return {}

    async def _arr_ext_profile_id(service, ext_id):
        key = (service, ext_id)
        now = time.time()
        cached = _arr_ext_profile_cache.get(key)
        if cached is not None and now - cached[0] < 300:
            return cached[1]
        base = runtime.radarr if service == "radarr" else runtime.sonarr
        if base is None:
            return None
        endpoint = f"{base.upstream_url}/{'movie' if service == 'radarr' else 'series'}"
        params = {"tmdbId": ext_id} if service == "radarr" else {"tvdbId": ext_id}
        pid = None
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
                r = await client.get(endpoint, params=params, headers={"X-Api-Key": base.backend_key})
            if r.status_code == 200:
                rows = r.json()
                if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                    raw = rows[0].get("qualityProfileId")
                    if type(raw) is int and raw > 0:
                        pid = raw
        except Exception:
            return None
        if len(_arr_ext_profile_cache) >= 500:
            _arr_ext_profile_cache.pop(next(iter(_arr_ext_profile_cache)))
        _arr_ext_profile_cache[key] = (now, pid)
        return pid

    async def _arr_item_details(service, item_id):
        key = (service, item_id)
        cached = _arr_item_cache.get(key)
        if cached is not None and time.time() - cached[0] < 600:
            return cached[1]
        base = runtime.radarr if service == "radarr" else runtime.sonarr
        if base is None:
            return None
        endpoint = f"{base.upstream_url}/{'movie' if service == 'radarr' else 'series'}/{item_id}"
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=5) as client:
                r = await client.get(endpoint, headers={"X-Api-Key": base.backend_key})
            if r.status_code != 200:
                return None
            data = r.json()
            if not isinstance(data, dict):
                return None
            poster = None
            for img in data.get("images") or []:
                if isinstance(img, dict) and img.get("coverType") == "poster":
                    u = img.get("remoteUrl") or ""
                    if isinstance(u, str) and u.startswith(("http://", "https://")):
                        poster = u
                        break
            info = {
                "title": data.get("title") or "",
                "year": data.get("year") if type(data.get("year")) is int else None,
                "tmdb_id": data.get("tmdbId") if type(data.get("tmdbId")) is int else None,
                "tvdb_id": data.get("tvdbId") if type(data.get("tvdbId")) is int else None,
                "poster_url": poster,
                "arr_id": item_id,
            }
            if len(_arr_item_cache) >= 500:
                _arr_item_cache.pop(next(iter(_arr_item_cache)))
            _arr_item_cache[key] = (time.time(), info)
            return info
        except Exception:
            return None

    async def _enrich_seerr_requests(events):
        import asyncio as _asyncio
        from .seerr_admin import match_seerr_request
        if not any(isinstance(e, dict) and (e.get("caller") in ("radarr", "sonarr") or _extract_arr_target(e.get("route"), e.get("reason"))[2] is not None) for e in events):
            return

        # Stage 1: Resolve Radarr/Sonarr internal item IDs (e.g., blocked DELETE /api/v3/movie/42)
        arr_targets = {}
        for idx, e in enumerate(events):
            if not isinstance(e, dict) or (e.get("tmdb_id") and e.get("title")):
                continue
            svc_hint, _, item_id = _extract_arr_target(e.get("route"), e.get("reason"))
            if item_id is not None:
                svc = e.get("caller") if e.get("caller") in ("radarr", "sonarr") else svc_hint
                if svc in ("radarr", "sonarr"):
                    arr_targets[idx] = (svc, item_id)
        if arr_targets:
            unique_pairs = sorted(set(arr_targets.values()))
            fetched_items = await _asyncio.gather(*(_arr_item_details(s, iid) for s, iid in unique_pairs))
            item_map = dict(zip(unique_pairs, fetched_items))
            for idx, pair in arr_targets.items():
                info = item_map.get(pair)
                if not info:
                    continue
                e = events[idx]
                if info["title"] and not e.get("title"):
                    e["title"] = info["title"]
                if info["year"] and not e.get("year"):
                    e["year"] = info["year"]
                if info["tmdb_id"] and not e.get("tmdb_id"):
                    e["tmdb_id"] = info["tmdb_id"]
                if info["tvdb_id"] and not e.get("tvdb_id"):
                    e["tvdb_id"] = info["tvdb_id"]
                if info["poster_url"] and not e.get("poster_url"):
                    e["poster_url"] = info["poster_url"]
                e["arr_id"] = info["arr_id"]

        # Stage 2: Best-effort requester enrichment from Seerr (if configured)
        seerr_profile_ids = {}
        cfg = _seerr_cfg()
        if cfg["configured"]:
            now = time.time()
            cache = _seerr_requests_cache
            if cache["base"] != cfg["url"] or now - cache["at"] > 60:
                rows = []
                try:
                    client, _ = _seerr_client()
                    rows = await client.list_requests(100)
                except Exception:
                    rows = []
                cache.update({"at": now, "base": cfg["url"], "rows": rows})
            if cache["rows"]:
                for idx, e in enumerate(events):
                    req = match_seerr_request(e, cache["rows"])
                    if req:
                        by = req.get("requestedBy") if isinstance(req.get("requestedBy"), dict) else {}
                        e["requested_by"] = str(by.get("displayName") or "")
                        e["seerr_request_id"] = req.get("id")
                        e["seerr_url"] = cfg["url"] + "/requests"
                        if type(by.get("id")) is int:
                            e["seerr_user_url"] = cfg["url"] + f"/users/{by['id']}"
                        if type(req.get("profileId")) is int and req["profileId"] > 0:
                            seerr_profile_ids[idx] = req["profileId"]
                        media = req.get("media") if isinstance(req.get("media"), dict) else {}
                        if not e.get("tmdb_id") and type(media.get("tmdbId")) is int:
                            e["tmdb_id"] = media["tmdbId"]
                        if not e.get("tvdb_id") and type(media.get("tvdbId")) is int:
                            e["tvdb_id"] = media["tvdbId"]
                        if not e.get("seasons") and isinstance(req.get("seasons"), list):
                            e["seasons"] = sorted({s["seasonNumber"] for s in req["seasons"]
                                                    if isinstance(s, dict) and type(s.get("seasonNumber")) is int})

        # Stage 3: Title/poster backfill from TMDB for all rows with tmdb_id
        needed = set()
        for e in events:
            if not isinstance(e, dict) or not e.get("tmdb_id"):
                continue
            svc_hint, _, _ = _extract_arr_target(e.get("route"), e.get("reason"))
            svc = e.get("caller") if e.get("caller") in ("radarr", "sonarr") else svc_hint
            if svc in ("radarr", "sonarr"):
                needed.add((("tv" if svc == "sonarr" else "movie"), e["tmdb_id"]))
        if needed:
            ordered = sorted(needed)
            fetched = await _asyncio.gather(*(_tmdb_details(mt, mid) for mt, mid in ordered))
            details = dict(zip(ordered, fetched))
            for e in events:
                if not isinstance(e, dict) or not e.get("tmdb_id"):
                    continue
                svc_hint, _, _ = _extract_arr_target(e.get("route"), e.get("reason"))
                svc = e.get("caller") if e.get("caller") in ("radarr", "sonarr") else svc_hint
                if svc in ("radarr", "sonarr"):
                    title, poster = details.get((("tv" if svc == "sonarr" else "movie"), e["tmdb_id"]), (None, None))
                    if title and not e.get("title"):
                        e["title"] = title
                    if poster:
                        e["poster_url"] = poster

        # Stage 4: Best-effort profile name resolution for non-upgraded/legacy success rows
        profile_svcs = set()
        ext_lookups = {}
        for idx, e in enumerate(events):
            if not isinstance(e, dict) or e.get("kind") != "success":
                continue
            svc = e.get("caller")
            if svc not in ("radarr", "sonarr"):
                continue
            pa = e.get("profile_applied") or ""
            if pa and not str(pa).startswith("#"):
                continue
            profile_svcs.add(svc)
            if not pa and idx not in seerr_profile_ids:
                ext_id = e.get("tmdb_id") if svc == "radarr" else e.get("tvdb_id")
                if type(ext_id) is int and ext_id > 0:
                    ext_lookups[idx] = (svc, ext_id)
        if profile_svcs:
            svcs_list = sorted(profile_svcs)
            pmaps = dict(zip(svcs_list, await _asyncio.gather(*(_profile_names(s) for s in svcs_list))))
            ext_map = {}
            if ext_lookups:
                unique_ext = sorted(set(ext_lookups.values()))
                ext_pids = await _asyncio.gather(*(_arr_ext_profile_id(s, eid) for s, eid in unique_ext))
                ext_map = dict(zip(unique_ext, ext_pids))
            for idx, e in enumerate(events):
                if not isinstance(e, dict) or e.get("kind") != "success":
                    continue
                svc = e.get("caller")
                if svc not in pmaps:
                    continue
                pmap = pmaps[svc]
                pa = str(e.get("profile_applied") or "")
                pid = None
                if pa.startswith("#") and pa[1:].isdigit():
                    pid = int(pa[1:])
                elif not pa:
                    pid = seerr_profile_ids.get(idx)
                    if pid is None and idx in ext_lookups:
                        pid = ext_map.get(ext_lookups[idx])
                if pid is not None and pid in pmap:
                    e["profile_applied"] = pmap[pid]
                    if not e.get("profile_submitted") or str(e.get("profile_submitted")).startswith("#"):
                        e["profile_submitted"] = pmap[pid]

    async def seerr_servers(request):
        principal, err = await require(request)
        if err: return err
        override = None
        if request.method == "POST":
            try:
                body = await request.json()
            except Exception:
                body = {}
            if isinstance(body, dict) and (body.get("url") or body.get("api_key")):
                override = {k: body[k] for k in ("url", "api_key") if isinstance(body.get(k), str) and body.get(k).strip()}
        cfg = _seerr_cfg()
        if override:
            cfg = {**cfg, "configured": bool((override.get("url") or cfg["url"]) and (override.get("api_key") or cfg["api_key"]))}
        out = {"configured": cfg["configured"],
               "target": {s: {k: v for k, v in _seerr_target(request, s).items() if k != "apiKey"}
                          for s in ("radarr", "sonarr", "tautulli")},
               "error": None, "services": {}}
        if not cfg["configured"]:
            return JSONResponse(out)
        from .seerr_admin import SeerrApiError
        client, _ = _seerr_client(override)
        try:
            radarr_entries = await client.list_radarr()
            out["services"]["radarr"] = {"entries": [_entry_summary(e, _seerr_target(request, "radarr")) for e in (radarr_entries or [])]}
        except Exception as exc:
            out["services"]["radarr"] = {"entries": [], "error": f"{type(exc).__name__}: {getattr(exc, 'message', exc)}"[:200]}
        try:
            sonarr_entries = await client.list_sonarr()
            out["services"]["sonarr"] = {"entries": [_entry_summary(e, _seerr_target(request, "sonarr")) for e in (sonarr_entries or [])]}
        except Exception as exc:
            out["services"]["sonarr"] = {"entries": [], "error": f"{type(exc).__name__}: {getattr(exc, 'message', exc)}"[:200]}
        try:
            tautulli_entry = await client.get_tautulli()
            if tautulli_entry and (tautulli_entry.get("hostname") or tautulli_entry.get("apiKey")):
                out["services"]["tautulli"] = {"entry": _entry_summary(tautulli_entry, _seerr_target(request, "tautulli"))}
            else:
                out["services"]["tautulli"] = {"entry": None}
        except Exception as exc:
            out["services"]["tautulli"] = {"entry": None, "error": f"{type(exc).__name__}: {getattr(exc, 'message', exc)}"[:200]}
        return JSONResponse(out)

    async def seerr_auto_configure(request):
        principal, err = await require(request)
        if err: return err
        cfg = _seerr_cfg()
        if not cfg["configured"]:
            return JSONResponse({"error": "Seerr instance not configured — add its URL and API key first"}, status_code=409)
        try:
            body = await request.json()
        except Exception:
            body = {}
        wanted = body.get("services") if isinstance(body, dict) else None
        services = [s for s in ("radarr", "sonarr", "tautulli") if not wanted or s in wanted]
        from .seerr_admin import SeerrApiError
        client, _ = _seerr_client()
        results = {}
        for service in services:
            target = _seerr_target(request, service)
            try:
                if service == "tautulli":
                    existing = await client.get_tautulli()
                    tautulli_body = {k: target[k] for k in ("hostname", "port", "useSsl", "urlBase", "apiKey")}
                    if existing and (existing.get("hostname") or existing.get("apiKey")):
                        if _entry_matches(existing, target):
                            results[service] = {"action": "exists_match",
                                                "detail": "already points at Relayarr"}
                        elif _entry_points_at_relayarr(existing, target):
                            # Singleton already aimed at Relayarr but with a wrong
                            # urlBase/key (e.g. empty urlBase sends Seerr to the
                            # gateway root, where /api/v2 404s). Repair in place;
                            # entries pointing elsewhere are never touched.
                            await client.update_tautulli(tautulli_body)
                            results[service] = {"action": "repaired",
                                                "detail": "was pointing at Relayarr with the wrong URL base/key; corrected in Seerr"}
                        else:
                            results[service] = {"action": "exists_different",
                                                "detail": "existing Tautulli config points elsewhere; left untouched"}
                    else:
                        await client.update_tautulli(tautulli_body)
                        results[service] = {"action": "created", "detail": "Tautulli pointed at Relayarr"}
                    continue
                entries = await (client.list_radarr() if service == "radarr" else client.list_sonarr())
                match = next((e for e in (entries or []) if _entry_matches(e, target)), None)
                if match is not None:
                    if match.get("isDefault"):
                        results[service] = {"action": "exists_match", "detail": "already points at Relayarr and is the default"}
                    else:
                        promoted = {**match, "isDefault": True}
                        if service == "radarr":
                            await client.update_radarr(match["id"], promoted)
                        else:
                            await client.update_sonarr(match["id"], promoted)
                        results[service] = {"action": "promoted_default", "detail": "was pointing at Relayarr; set as default in Seerr"}
                    continue
                if entries:
                    # Operator rule (2026-12-13): an existing different server is
                    # left untouched — never create a second default alongside it.
                    # Creating is only for the no-entry case below.
                    results[service] = {"action": "exists_different",
                                        "detail": "existing server(s) point elsewhere; left untouched — fix or remove it in Seerr, then Auto-configure"}
                    continue
                test_body = {k: target[k] for k in ("hostname", "port", "useSsl", "urlBase", "apiKey")}
                tested = await (client.test_radarr(test_body) if service == "radarr" else client.test_sonarr(test_body))
                profiles = tested.get("profiles") or []
                folders = tested.get("rootFolders") or []
                if not profiles or not folders:
                    results[service] = {"action": "test_failed", "detail": "Seerr could not read profiles/root folders from Relayarr"}
                    continue
                create_body = {
                    **test_body,
                    "name": "Relayarr",
                    "activeProfileId": profiles[0]["id"],
                    "activeProfileName": profiles[0].get("name", ""),
                    "activeDirectory": folders[0].get("path", ""),
                    "tags": [], "is4k": False, "isDefault": True,
                    "syncEnabled": False, "preventSearch": False, "tagRequests": False,
                    "overrideRule": [],
                }
                if service == "radarr":
                    create_body["minimumAvailability"] = "released"
                else:
                    create_body.update({"seriesType": "standard", "animeSeriesType": "standard",
                                        "enableSeasonFolders": True, "monitorNewItems": "none"})
                await (client.create_radarr(create_body) if service == "radarr" else client.create_sonarr(create_body))
                results[service] = {"action": "created", "detail": "added to Seerr as the default server"}
            except SeerrApiError as exc:
                results[service] = {"action": "error", "detail": f"{exc.message}"[:200]}
            except Exception as exc:
                results[service] = {"action": "error", "detail": f"{type(exc).__name__}: {exc}"[:200]}
        if audit:
            created = [s for s, r in results.items() if r["action"] == "created"]
            audit.record("admin-settings", "/admin/api/seerr/auto-configure", "POST", principal, "",
                         f"seerr auto-configure ({', '.join(results)})", 200)
        return JSONResponse({"results": results})

    async def seerr_key_copy(request):
        """Return the Seerr caller key for `service` (or the shared key) in plaintext.

        Deliberately separate from the masked settings view: fetching it is
        an audited, full-auth-only operation (API-key principals are refused
        so a leaked MCP/script key cannot harvest the Seerr credential).
        """
        principal, err = await require(request)
        if err: return err
        if principal.startswith("apikey"):
            return JSONResponse({"error": "API keys cannot fetch the Seerr key"}, status_code=403)
        try:
            body = await request.json()
        except Exception:
            body = {}
        service = body.get("service", "shared") if isinstance(body, dict) else "shared"
        if service == "shared":
            key = getattr(runtime, "seerr_key", "") or ""
            if not key:
                return JSONResponse({"error": "no shared Seerr key configured"}, status_code=409)
        elif service in ("radarr", "sonarr", "tautulli"):
            key = getattr(getattr(runtime, service, None), "caller_key", "") or ""
            if not key:
                return JSONResponse({"error": f"no caller key configured for {service}"}, status_code=409)
        else:
            return JSONResponse({"error": "service must be shared|radarr|sonarr|tautulli"}, status_code=400)
        if audit:
            audit.record("admin-settings", "/admin/api/settings/seerr-key", "POST", principal, "", f"seerr key copied ({fingerprint(key)})", 200)
        return JSONResponse({"service": service, "key": key, "fingerprint": fingerprint(key)},
                            headers={"Cache-Control": "no-store"})

    async def settings_test(request):
        principal, err = await require(request)
        if err: return err
        try:
            body = await request.json()
        except Exception:
            body = {}
        service = body.get("service", "")
        from .settings_store import _validate_app_url, _validate_url
        if service == "seerr":
            cfg = _seerr_cfg()
            saved_base = cfg["url"].rstrip("/")
            supplied_base = str(body.get("url") or "").strip().rstrip("/")
            base = supplied_base or saved_base
            url_changed = bool(supplied_base and supplied_base != saved_base)
            key = str(body.get("key") or "").strip()
            if not key and not url_changed:
                key = cfg["api_key"]
            if not base:
                return JSONResponse({"ok": False, "status": 0, "error": "Seerr URL required"})
            try:
                base = _validate_app_url(base)
            except ValueError as exc:
                return JSONResponse({"ok": False, "status": 0, "error": str(exc)}, status_code=400)
            if not key:
                msg = "API key required when testing a different URL" if url_changed else "Seerr instance not configured"
                return JSONResponse({"ok": False, "status": 0, "error": msg}, status_code=400 if url_changed else 200)
            try:
                async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                    r = await client.get(base + "/api/v1/settings/radarr", headers={"x-api-key": key})
                detail = ""
                if r.status_code == 200:
                    try:
                        servers = r.json()
                        detail = f"{len(servers)} server(s)"
                    except Exception:
                        pass
                return JSONResponse({"ok": r.status_code == 200, "status": r.status_code, "detail": detail})
            except Exception as exc:
                return JSONResponse({"ok": False, "status": 0, "error": type(exc).__name__})
        eff_all = _effective()
        if service not in eff_all:
            return JSONResponse({"error": "unknown service"}, status_code=400)
        eff = eff_all[service]
        saved_url = (eff.get("url") or eff.get("base_url") or "").rstrip("/")
        supplied_url = str(body.get("url") or "").strip().rstrip("/")
        url = supplied_url or saved_url
        url_changed = bool(supplied_url and supplied_url != saved_url)
        key = str(body.get("key") or "").strip()
        if not key and not url_changed:
            key = eff.get("backend_key") or eff.get("api_key") or ""
        if not url:
            return JSONResponse({"ok": False, "status": 0, "error": f"{service} URL required"}, status_code=400)
        try:
            url = _validate_url(service, url).rstrip("/")
        except ValueError as exc:
            return JSONResponse({"ok": False, "status": 0, "error": str(exc)}, status_code=400)
        if url_changed and not key:
            return JSONResponse({"ok": False, "status": 0, "error": "API key required when testing a different URL"}, status_code=400)
        status, detail = 0, ""
        try:
            async with httpx.AsyncClient(trust_env=False, timeout=8) as client:
                if service in ("radarr", "sonarr"):
                    r = await client.get(url + "/system/status", headers={"X-Api-Key": key})
                    status = r.status_code
                    if status == 200:
                        detail = str(r.json().get("version") or "")
                elif service == "tautulli":
                    r = await client.get(url, params={"cmd": "get_tautulli_info", "apikey": key})
                    status = r.status_code
                    if status == 200:
                        resp = r.json().get("response", {})
                        detail = str((resp.get("data") or {}).get("tautulli_version") or resp.get("result") or "")
                        if resp.get("result") != "success":
                            status = 502
                elif service == "tmdb":
                    r = await client.get(url + "/movie/550", params={"api_key": key})
                    status = r.status_code
                    if status == 200:
                        detail = str(r.json().get("title") or "")
        except Exception as exc:
            return JSONResponse({"ok": False, "status": 0, "error": type(exc).__name__})
        return JSONResponse({"ok": status == 200, "status": status, "detail": detail})

    async def _search(kind, request):
        principal, err = await require(request)
        if err: return err
        q = (request.query_params.get("q") or "").strip()
        if len(q) < 2:
            return JSONResponse({"results": []})
        try:
            if kind == "person":
                rows = await search_person(runtime, q)
            elif kind == "company":
                rows = await search_company(runtime, q)
            elif kind == "series":
                rows = await search_series(runtime, q)
            else:
                rows = await search_movie(runtime, q)
        except Exception as exc:
            return JSONResponse({"error": type(exc).__name__}, status_code=502)
        return JSONResponse({"results": rows})

    async def search_person_ep(request):
        return await _search("person", request)

    async def search_company_ep(request):
        return await _search("company", request)

    async def search_series_ep(request):
        return await _search("series", request)

    async def search_movie_ep(request):
        return await _search("movie", request)

    async def system_restart(request):
        principal, err = await require(request)
        if err: return err
        if audit:
            audit.record("admin-restart", "/admin/api/system/restart", "POST", principal, "", "gateway restart requested", 200)
        import threading
        threading.Timer(0.75, _exec_restart).start()
        return JSONResponse({"ok": True, "restarting": True})

    ui_dir = Path(__file__).resolve().parent.parent / "ui"
    routes = [
        Route("/api/auth/session", session_info, methods=["GET"]),
        Route("/api/auth/setup", auth_setup, methods=["POST"]),
        Route("/api/auth/login", login, methods=["POST"]),
        Route("/api/auth/logout", logout, methods=["POST"]),
        Route("/api/api-keys", api_keys_list, methods=["GET"]),
        Route("/api/api-keys", api_key_create, methods=["POST"]),
        Route("/api/api-keys/current", api_key_current, methods=["GET"]),
        Route("/api/api-keys/current/rotate", api_key_rotate_current, methods=["POST"]),
        Route("/api/api-keys/rotate-current", api_key_rotate_current, methods=["POST"]),
        Route("/api/api-keys/{key_id}", api_key_revoke, methods=["DELETE"]),
        Route("/api/api-keys/{key_id}/rotate", api_key_rotate, methods=["POST"]),
        Route("/api/auth/apikey-verify", apikey_verify, methods=["POST"]),
        Route("/api/status", status, methods=["GET"]),
        Route("/api/setup-check", setup_check, methods=["GET"]),
        Route("/api/audit", audit_list, methods=["GET"]),
        Route("/api/notifications/test", notify_test, methods=["POST"]),
        Route("/api/profiles", profiles, methods=["GET"]),
        Route("/api/root-folders", root_folders, methods=["GET"]),
        Route("/api/rules", rules_list, methods=["GET"]),
        Route("/api/rules", rules_put, methods=["PUT"]),
        Route("/api/rules", rules_create, methods=["POST"]),
        Route("/api/rules/{rule_id}", rules_delete, methods=["DELETE"]),
        Route("/api/rules/{rule_id}", rules_update, methods=["PUT"]),
        Route("/api/rules/preview", rules_preview, methods=["POST"]),
        Route("/api/settings", settings_get, methods=["GET"]),
        Route("/api/settings", settings_put, methods=["PUT"]),
        Route("/api/actions", actions_get, methods=["GET"]),
        Route("/api/actions/{service}", actions_put, methods=["PUT"]),
        Route("/api/settings/test", settings_test, methods=["POST"]),
        Route("/api/settings/seerr-key", seerr_key_copy, methods=["POST"]),
        Route("/api/seerr/servers", seerr_servers, methods=["GET", "POST"]),
        Route("/api/seerr/auto-configure", seerr_auto_configure, methods=["POST"]),
        Route("/api/settings/password", change_password, methods=["POST"]),
        Route("/api/search/person", search_person_ep, methods=["GET"]),
        Route("/api/search/company", search_company_ep, methods=["GET"]),
        Route("/api/search/series", search_series_ep, methods=["GET"]),
        Route("/api/search/movie", search_movie_ep, methods=["GET"]),
        Route("/api/system/restart", system_restart, methods=["POST"]),
    ]
    if ui_dir.is_dir():
        async def ui_files(request):
            # Page paths (/ui, /ui/rules, /ui/settings/...) serve index.html so
            # refresh/deep links restore the right page; real files under ui/
            # (hashed assets, icons) are served as-is. The old StaticFiles
            # mount shadowed the fallback and 404'd every deep link.
            index = ui_dir / "index.html"
            if not index.is_file():
                return JSONResponse({"error": "ui not built"}, status_code=404)
            rel = str(request.path_params.get("path") or "").strip("/")
            if rel:
                candidate = (ui_dir / rel).resolve()
                if candidate.is_relative_to(ui_dir.resolve()) and candidate.is_file():
                    return FileResponse(candidate)
            return FileResponse(index, headers={"Cache-Control": "no-cache"})
        routes.append(Route("/ui", ui_files, methods=["GET"]))
        routes.append(Route("/ui/{path:path}", ui_files, methods=["GET"]))
        routes.append(Route("/", ui_files, methods=["GET"]))
    async def _json_not_found(request, exc):
        return JSONResponse({"error": "Not Found"}, status_code=404)

    async def _json_method_not_allowed(request, exc):
        return JSONResponse({"error": "Method Not Allowed"}, status_code=405)

    return _UiCacheMiddleware(Starlette(routes=routes, exception_handlers={404: _json_not_found, 405: _json_method_not_allowed}))
