"""Opt-in combined runtime; legacy runtime and CLI remain unchanged.

Call load_gateway_runtime(env), then serve create_gateway_app(config).
Configuration loading and imports do no network I/O.
All paths must be absolute; each service has an independent caller credential.
"""
from dataclasses import dataclass, field
import json
from pathlib import Path

from .api_keys import ApiKeyStore
from .metadata import MetadataClassifier
from .policy import load_policy
from .radarr_security import RadarrSecurityPolicy
from .relay import Settings
from .sonarr import SonarrSettings
from .tautulli import TautulliSettings


@dataclass(frozen=True)
class GatewayRuntime:
    radarr: Settings | None
    radarr_policy: RadarrSecurityPolicy | None
    policy_path: Path
    tmdb_key: str = field(default="", repr=False)
    sonarr: SonarrSettings | None = None
    tautulli: TautulliSettings | None = None
    env: dict = field(default_factory=dict, repr=False)
    admin: object = None
    service_settings: object = None
    tmdb_base_url: str = "https://api.themoviedb.org/3"
    # Shared Seerr caller key ("" = unset; per-service caller keys apply).
    seerr_key: str = field(default="", repr=False)
    state_dir: Path | None = None


def load_gateway_runtime(env):
    """Required names are demonstrated in tests; optional *_TIMEOUT is seconds.

    Booleans are literal true/false and roots are JSON arrays.
    Quality is rule-driven for both services: the Seerr-submitted profile
    is kept by default and only a matching visual rule changes it (to the
    rule's profile). IDs must be canonical positive decimal strings.
    """
    import ipaddress
    import math
    import os
    import re
    import stat
    from urllib.parse import urlsplit

    def path(name):
        p = Path(env[name])
        if not p.is_absolute() or '..' in p.parts or any(q.is_symlink() for q in (p, *p.parents)):
            raise ValueError('Absolute non-symlink paths required')
        return p

    def file_identity(p):
        try:
            info = p.stat()
        except FileNotFoundError:
            return ('path', p)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('Unaliased regular state and configuration files required')
        return ('inode', info.st_dev, info.st_ino)

    def secret(name):
        p = path(name)
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'r') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise ValueError('Private owned regular secret files required')
            value = stream.read(4097).strip()
        if not 32 <= len(value) <= 4096 or not value.isascii() or any(not 33 <= ord(c) <= 126 for c in value):
            raise ValueError('Long printable ASCII secrets required')
        return value

    def unique(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError('Duplicate configuration key')
            result[k] = v
        return result

    def data(name):
        return json.loads(env[name], object_pairs_hook=unique)

    def roots(name):
        value = data(name)
        if not isinstance(value, list):
            raise ValueError('Root array required')
        return RadarrSecurityPolicy(tuple(value)).allowed_root_folders

    def boolean(name):
        if env[name] not in ('true', 'false'):
            raise ValueError('Explicit true/false required')
        return env[name] == 'true'

    def number(name, default):
        value = float(env.get(name, str(default)))
        if not math.isfinite(value) or value <= 0:
            raise ValueError('Positive finite duration required')
        return value

    from .settings_store import is_local_http_host

    def url(name, suffix):
        value = env[name]
        u = urlsplit(value)
        if (not u.hostname or u.username is not None or u.password is not None
                or u.path != suffix or any(c in value for c in '?#%\\\\')
                or any(c.isspace() or ord(c) < 32 for c in value)
                or not (u.scheme == 'https' or (u.scheme == 'http' and is_local_http_host(u.hostname)))
                or u.port == 0):
            raise ValueError('Fixed HTTPS or private-LAN/Docker HTTP backend required')
        return value

    try:
        # Quality profile is rule-driven (see relay.py / sonarr.py); no
        # approved-profile whitelist or upgrade-target env.
        # UI-managed service settings override env/file config when present.
        from .settings_store import ServiceSettings
        if env.get('RELAYARR_STATE_DIR'):
            _state_dir = path('RELAYARR_STATE_DIR')
        elif env.get('SONARR_STATE_FILE'):
            _state_dir = path('SONARR_STATE_FILE').parent
        elif env.get('RADARR_STATE_FILE'):
            _state_dir = path('RADARR_STATE_FILE').parent
        elif env.get('RELAYARR_SETTINGS_FILE'):
            _state_dir = path('RELAYARR_SETTINGS_FILE').parent
        else:
            raise KeyError('RELAYARR_STATE_DIR or *_STATE_FILE required')
        _settings_path = path('RELAYARR_SETTINGS_FILE') if env.get('RELAYARR_SETTINGS_FILE') else _state_dir / 'settings.json'
        service_settings = ServiceSettings(_settings_path)

        # Admin / Setup Mode check first so fresh installs can boot into the
        # Admin UI without pre-creating 8 secret files on disk.
        admin_cfg = None
        _adm = service_settings.data.get('admin') or {}
        _env_admin_key = secret('RELAYARR_ADMIN_KEY_FILE') if env.get('RELAYARR_ADMIN_KEY_FILE') else str(env.get('RELAYARR_ADMIN_KEY', '')).strip()
        _eff_admin_key = _adm.get('admin_key') or _env_admin_key
        _eff_pw_hash = _adm.get('password_hash') or env.get('RELAYARR_ADMIN_PASSWORD_HASH', '')
        if not _eff_pw_hash and env.get('RELAYARR_ADMIN_PASSWORD', '').strip():
            from .admin import hash_password
            _eff_pw_hash = hash_password(env['RELAYARR_ADMIN_PASSWORD'].strip())
        _eff_oidc = bool((_adm.get('oidc_issuer') or env.get('RELAYARR_OIDC_ISSUER', '')).strip()
                         and (_adm.get('oidc_audience') or env.get('RELAYARR_OIDC_AUDIENCE', '')).strip())
        _has_auth = bool(_eff_admin_key or _eff_pw_hash or _eff_oidc or env.get('RELAYARR_ADMIN_KEY_FILE') or env.get('RELAYARR_FORWARDAUTH_SECRET_FILE'))
        # Auto-detect first-time boot when RELAYARR_STATE_DIR is set with no
        # auth credentials yet: boot into the UI first-run password setup screen.
        _first_run_setup = bool(env.get('RELAYARR_STATE_DIR') and not _has_auth and not env.get('RADARR_URL') and not env.get('SONARR_URL'))
        _admin_enabled = _has_auth or _first_run_setup

        def _ov(svc, field_name):
            value = ((service_settings.data.get('services') or {}).get(svc) or {}).get(field_name)
            return value if isinstance(value, str) and value.strip() else None

        def _svc_url(svc, env_name, suffix):
            raw = _ov(svc, 'url')
            if raw is None:
                return url(env_name, suffix)
            u = urlsplit(raw)
            if (not u.hostname or u.username is not None or u.password is not None
                    or u.path != suffix or any(c in raw for c in '?#%\\')
                    or any(c.isspace() or ord(c) < 32 for c in raw)
                    or not (u.scheme == 'https' or (u.scheme == 'http' and is_local_http_host(u.hostname)))
                    or u.port == 0):
                raise ValueError('Invalid configured backend URL')
            return raw

        def _backend_key(svc, env_file_name):
            return _ov(svc, 'backend_key') or secret(env_file_name)

        def _tmdb_base_url():
            raw = _ov('tmdb', 'base_url')
            if raw is None:
                return 'https://api.themoviedb.org/3'
            u = urlsplit(raw)
            if u.scheme != 'https' or not u.hostname or u.username or u.password or u.query or u.fragment:
                raise ValueError('Invalid TMDB base URL')
            return raw.rstrip('/')

        _runtime = service_settings.data.get('runtime') or {}

        def _num(env_name, default, runtime_key):
            value = _runtime.get(runtime_key)
            return float(value) if type(value) in (int, float) else number(env_name, default)

        def _caller(svc, env_file_name):
            return _ov(svc, 'caller_key') or secret(env_file_name)

        def _roots(svc, env_name):
            values = ((service_settings.data.get('roots') or {}).get(svc) or [])
            return tuple(values) if values else roots(env_name)

        # Shared Seerr key: one credential Seerr presents to every mount.
        # Settings override wins, then RELAYARR_SEERR_KEY_FILE / RELAYARR_SEERR_KEY.
        _shared_seerr = str((service_settings.data.get('gateway') or {}).get('seerr_key') or '').strip()
        if not _shared_seerr and env.get('RELAYARR_SEERR_KEY_FILE'):
            _shared_seerr = secret('RELAYARR_SEERR_KEY_FILE').strip()
        elif not _shared_seerr and env.get('RELAYARR_SEERR_KEY', '').strip():
            _shared_seerr = env['RELAYARR_SEERR_KEY'].strip()
        elif not _shared_seerr and _admin_enabled and env.get('RELAYARR_STATE_DIR') and not env.get('RADARR_CALLER_KEY_FILE') and not env.get('SONARR_CALLER_KEY_FILE'):
            import secrets as _sec_seerr
            _shared_seerr = _sec_seerr.token_hex(24)
            try:
                service_settings.update({'gateway': {'seerr_key': _shared_seerr}})
            except Exception:
                pass

        def _svc_caller(svc, env_file):
            try:
                return _caller(svc, env_file)
            except Exception:
                if _shared_seerr:
                    return _shared_seerr
                raise

        _radarr_configured = bool(_ov('radarr', 'url') or env.get('RADARR_URL'))
        _sonarr_configured = bool(_ov('sonarr', 'url') or env.get('SONARR_URL'))
        _tautulli_configured = bool(_ov('tautulli', 'url') or env.get('TAUTULLI_URL'))

        radarr = None
        radarr_policy = None
        if _radarr_configured:
            _radarr_state = path('RADARR_STATE_FILE') if env.get('RADARR_STATE_FILE') else _state_dir / 'radarr.db'
            try:
                _r_url = _svc_url('radarr', 'RADARR_URL', '/api/v3')
                _r_caller = _svc_caller('radarr', 'RADARR_CALLER_KEY_FILE')
                _r_backend = _backend_key('radarr', 'RADARR_KEY_FILE')
                _r_roots = _roots('radarr', 'RADARR_ROOT_FOLDERS')
            except (KeyError, ValueError, OSError):
                # In Setup/Admin mode, incomplete incremental saves (e.g. URL saved
                # before picking root folders) must not crash-loop the Admin UI.
                if _admin_enabled and not env.get('RADARR_URL'):
                    _r_url = None
                else:
                    raise
            if _r_url is not None:
                radarr = Settings(_r_url, _r_caller, _r_backend, _radarr_state,
                                  shared_caller_key=_shared_seerr,
                                  request_timeout=_num('RADARR_TIMEOUT', 15, 'radarr_timeout'))
                radarr_policy = RadarrSecurityPolicy(_r_roots)
        elif not _admin_enabled:
            raise KeyError('RADARR_URL')

        sonarr = None
        if _sonarr_configured:
            _sonarr_state = path('SONARR_STATE_FILE') if env.get('SONARR_STATE_FILE') else _state_dir / 'sonarr.db'
            try:
                _s_url = _svc_url('sonarr', 'SONARR_URL', '/api/v3')
                _s_caller = _svc_caller('sonarr', 'SONARR_CALLER_KEY_FILE')
                _s_backend = _backend_key('sonarr', 'SONARR_KEY_FILE')
                _s_roots = _roots('sonarr', 'SONARR_ROOT_FOLDERS')
            except (KeyError, ValueError, OSError):
                if _admin_enabled and not env.get('SONARR_URL'):
                    _s_url = None
                else:
                    raise
            if _s_url is not None:
                sonarr = SonarrSettings(_s_url, _s_caller, _s_backend, _sonarr_state, _s_roots,
                                        shared_caller_key=_shared_seerr,
                                        request_timeout=_num('SONARR_TIMEOUT', 15, 'sonarr_timeout'))
        elif not _admin_enabled:
            raise KeyError('SONARR_URL')

        tautulli = None
        if _tautulli_configured:
            try:
                _t_url = _svc_url('tautulli', 'TAUTULLI_URL', '/api/v2')
                _t_caller = _svc_caller('tautulli', 'TAUTULLI_CALLER_KEY_FILE')
                _t_backend = _backend_key('tautulli', 'TAUTULLI_KEY_FILE')
            except (KeyError, ValueError, OSError):
                if _admin_enabled and not env.get('TAUTULLI_URL'):
                    _t_url = None
                else:
                    raise
            if _t_url is not None:
                tautulli = TautulliSettings(_t_url, _t_caller, _t_backend, shared_caller_key=_shared_seerr,
                                            request_timeout=_num('TAUTULLI_TIMEOUT', 8, 'tautulli_timeout'))

        if _ov('tmdb', 'api_key'):
            tmdb_key = _ov('tmdb', 'api_key')
        elif env.get('TMDB_KEY_FILE'):
            tmdb_key = secret('TMDB_KEY_FILE')
        elif env.get('TMDB_API_KEY', '').strip():
            tmdb_key = env['TMDB_API_KEY'].strip()
        elif _admin_enabled:
            # In Admin/Setup mode, allow booting without TMDB so the UI stays
            # reachable even if Radarr is saved before TMDB is configured.
            tmdb_key = ''
        else:
            raise KeyError('TMDB_KEY_FILE')

        tmdb_base_url = _tmdb_base_url()
        callers = tuple(s.caller_key for s in (radarr, sonarr, tautulli) if s is not None)
        backends = tuple(s.backend_key for s in (radarr, sonarr, tautulli) if s is not None) + ((tmdb_key,) if tmdb_key else ())
        # Caller credentials (per-service legacy keys and/or the one shared
        # Seerr key) must never collide with any backend credential. Shared
        # and per-service callers may coincide with each other (unified mode).
        caller_values = set(callers) | ({_shared_seerr} if _shared_seerr else set())
        if caller_values.intersection(backends):
            raise ValueError('Independent caller credentials required')

        policy_path = path('RADARR_POLICY_FILE') if env.get('RADARR_POLICY_FILE') else (Path(__file__).resolve().parent.parent / 'config' / 'policy.json')
        states = tuple(s.state_path for s in (radarr, sonarr) if s is not None)
        protected = {path(k) for k, v in env.items() if k.endswith('_KEY_FILE') and v} | {policy_path}
        state_ids = [file_identity(p) for p in states]
        protected_ids = {file_identity(p) for p in protected}
        if len(set(state_ids)) != len(states) or set(state_ids).intersection(protected_ids):
            raise ValueError('State and configuration files must be isolated')
        load_policy(policy_path)

        if _shared_seerr and _eff_admin_key and _shared_seerr == _eff_admin_key:
            raise ValueError('Seerr key must differ from the admin key')
        if _admin_enabled:
            import hashlib as _hl
            import secrets as _sec
            from .admin import AdminConfig, derive_session_secret
            if env.get('RELAYARR_ADMIN_SECRET_FILE'):
                _sess = secret('RELAYARR_ADMIN_SECRET_FILE').encode()
            elif _eff_admin_key:
                _sess = _hl.sha256(_eff_admin_key.encode()).digest()
            else:
                # Persist a stable random signing secret in the state dir so
                # Setup Mode restarts with RELAYARR_ADMIN_PASSWORD don't log out the admin.
                _sess_path = _state_dir / '.session-secret'
                try:
                    _sess_raw = _sess_path.read_text().strip()
                    if len(_sess_raw) < 32:
                        raise ValueError('short secret')
                    _sess = _sess_raw.encode()
                except Exception:
                    _sess_raw = _sec.token_hex(32)
                    try:
                        _sess_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        _sess_path.write_text(_sess_raw + '\n')
                        os.chmod(_sess_path, 0o600)
                    except OSError:
                        pass
                    _sess = _sess_raw.encode()
            _epoch = _adm.get('session_epoch') or 0
            _epoch = _epoch if type(_epoch) is int and _epoch >= 0 else 0
            def _csv_tuple(raw_val):
                return tuple(x.strip() for x in str(raw_val or '').split(',') if x.strip())
            _allowed_users = _csv_tuple(_adm.get('oidc_allowed_users') if 'oidc_allowed_users' in _adm else env.get('RELAYARR_OIDC_ALLOWED_USERS', ''))
            _allowed_groups = _csv_tuple(_adm.get('oidc_allowed_groups') if 'oidc_allowed_groups' in _adm else env.get('RELAYARR_OIDC_ALLOWED_GROUPS', ''))
            admin_cfg = AdminConfig(
                admin_key=_eff_admin_key,
                password_hash=_eff_pw_hash,
                setup_required=_first_run_setup,
                session_secret=derive_session_secret(_sess, _epoch),
                session_secret_base=_sess,
                session_epoch=_epoch,
                oidc_issuer=(_adm.get('oidc_issuer') or env.get('RELAYARR_OIDC_ISSUER', '')).rstrip('/'),
                oidc_audience=_adm.get('oidc_audience') or env.get('RELAYARR_OIDC_AUDIENCE', ''),
                oidc_client_id=_adm.get('oidc_client_id') or env.get('RELAYARR_OIDC_CLIENT_ID', ''),
                oidc_provider=(_adm.get('oidc_provider') or env.get('RELAYARR_OIDC_PROVIDER', '')).strip(),
                oidc_allowed_users=_allowed_users,
                oidc_allowed_groups=_allowed_groups,
                forwardauth_secret=secret('RELAYARR_FORWARDAUTH_SECRET_FILE') if env.get('RELAYARR_FORWARDAUTH_SECRET_FILE') else '',
                api_key_store=ApiKeyStore(_settings_path.parent / 'api-keys.json'),
            )
        return GatewayRuntime(radarr, radarr_policy,
                              policy_path, tmdb_key, sonarr, tautulli,
                              env=dict(env), admin=admin_cfg,
                              service_settings=service_settings, tmdb_base_url=tmdb_base_url,
                              seerr_key=_shared_seerr, state_dir=_state_dir)
    except (KeyError, TypeError, OSError, ValueError):
        raise ValueError('Invalid combined gateway configuration') from None


class _ReloadableGateway:
    """Thin ASGI wrapper that atomically hot-swaps the composed gateway on settings save."""

    def __init__(self, initial_app):
        self._app = initial_app

    def swap(self, new_app):
        self._app = new_app

    async def __call__(self, scope, receive, send):
        if scope.get('type') == 'lifespan':
            while True:
                msg = await receive()
                if msg['type'] == 'lifespan.startup':
                    await send({'type': 'lifespan.startup.complete'})
                elif msg['type'] == 'lifespan.shutdown':
                    await send({'type': 'lifespan.shutdown.complete'})
                    return
        await self._app(scope, receive, send)


def create_gateway_app(config: GatewayRuntime):
    """Build all three real adapters wrapped in a live-reloadable ASGI delegate. No network."""
    from .gateway import compose_gateway
    from .radarr_security import create_radarr_gateway
    from .sonarr import create_sonarr_app
    from .tautulli import create_tautulli_app

    from pathlib import Path as _Path
    from .rules import RulesStore, evaluate as _evaluate_rules
    from .actions import ActionPolicy

    _base_dir = (
        config.state_dir
        or (config.sonarr.state_path.parent if config.sonarr else None)
        or (config.radarr.state_path.parent if config.radarr else None)
        or _Path('/var/lib/relayarr')
    )
    _rules_path = _Path(config.env['RELAYARR_RULES_FILE']) if config.env.get('RELAYARR_RULES_FILE') else _base_dir / 'rules.json'
    rules_store = RulesStore(_rules_path)
    audit = None
    if config.admin:
        from .audit import AuditLog
        audit = AuditLog(_base_dir / 'audit.db')

    wrapper = _ReloadableGateway(None)

    def _build_inner(cfg: GatewayRuntime, reload_fn):
        classifier = (
            MetadataClassifier(cfg.policy_path, cfg.radarr.upstream_url,
                               cfg.radarr.backend_key, cfg.tmdb_key,
                               upstream_host=cfg.radarr.upstream_host,
                               tmdb_base_url=getattr(cfg, 'tmdb_base_url', 'https://api.themoviedb.org/3'),
                               rules_provider=lambda: rules_store.get('radarr'))
            if cfg.radarr is not None and cfg.tmdb_key else None
        )

        def _sonarr_rules(ctx):
            hit, _trace = _evaluate_rules(ctx, rules_store.get('sonarr'), 'sonarr')
            if not hit:
                return None
            return {**hit['action'], 'rule_id': hit.get('id'), 'rule_name': hit.get('name')}

        async def _sonarr_tmdb_fetcher(tmdb_id):
            if not cfg.tmdb_key:
                return None
            srules = rules_store.get('sonarr') or []
            needs_tmdb = any(
                r.get('enabled', True) and any(c.get('field') in ('rating', 'votes') for c in (r.get('conditions') or []))
                for r in srules
            )
            if not needs_tmdb:
                return None
            from .metadata import fetch_tmdb_tv
            return await fetch_tmdb_tv(tmdb_id, cfg.tmdb_key,
                                       tmdb_base_url=getattr(cfg, 'tmdb_base_url', 'https://api.themoviedb.org/3'))

        notifier_ref = [None]

        def _mk_audit_fn(label):
            if audit is None:
                return None

            def _fn(route, method, subject, presented, status, meta=None):
                m = meta or {}
                audit.record("success", route, method, label, presented, subject, status, **m)
                ntf = notifier_ref[0]
                if ntf is not None and m.get("upgraded"):
                    title = m.get("title") or subject or label
                    prof = m.get("profile_applied") or "upgraded profile"
                    rname = m.get("rule_name") or "visual rule"
                    try:
                        import asyncio as _aio
                        _aio.get_running_loop().create_task(
                            ntf.notify_event("upgraded", "upgraded",
                                             f"Relayarr upgraded {title} → {prof}",
                                             f"{label.title()} request for {title} matched rule “{rname}” and applied profile {prof}.",
                                             force=True)
                        )
                    except Exception:
                        pass

            return _fn

        action_policy = ActionPolicy(cfg.service_settings)

        inner = compose_gateway(
            radarr=create_radarr_gateway(cfg.radarr, classifier, cfg.radarr_policy, audit_fn=_mk_audit_fn('radarr'), action_policy=action_policy) if cfg.radarr is not None and classifier is not None else None,
            sonarr=create_sonarr_app(cfg.sonarr, rules_fn=_sonarr_rules, audit_fn=_mk_audit_fn('sonarr'), action_policy=action_policy, tmdb_fetcher=_sonarr_tmdb_fetcher) if cfg.sonarr is not None else None,
            tautulli=create_tautulli_app(cfg.tautulli, action_policy=action_policy) if cfg.tautulli is not None else None,
        )
        if cfg.admin:
            from .admin import AuditMiddleware, create_admin_app
            from .audit import fingerprint
            from .notify import Notifier, SmtpSettings
            _env = cfg.env
            _smtp_pw = ''
            if _env.get('RELAYARR_SMTP_PASSWORD_FILE'):
                try:
                    _smtp_pw = _Path(_env['RELAYARR_SMTP_PASSWORD_FILE']).read_text().strip()
                except OSError:
                    _smtp_pw = ''
            elif _env.get('RELAYARR_SMTP_PASSWORD'):
                _smtp_pw = _env['RELAYARR_SMTP_PASSWORD']
            _smtp_store = ((cfg.service_settings.data.get('smtp') or {}) if cfg.service_settings else {})
            if _smtp_store.get('host'):
                notifier = Notifier(SmtpSettings(
                    host=_smtp_store.get('host', ''),
                    port=int(_smtp_store.get('port', 587) or 587),
                    username=_smtp_store.get('username', ''),
                    password=_smtp_store.get('password', ''),
                    from_addr=_smtp_store.get('from', ''),
                    to_addrs=tuple(_smtp_store.get('to') or ()),
                    use_tls=bool(_smtp_store.get('starttls', True)),
                ), settings_store=cfg.service_settings)
            else:
                notifier = Notifier(SmtpSettings(
                    host=_env.get('RELAYARR_SMTP_HOST', ''),
                    port=int(_env.get('RELAYARR_SMTP_PORT', '587') or 587),
                    username=_env.get('RELAYARR_SMTP_USERNAME', ''),
                    password=_smtp_pw,
                    from_addr=_env.get('RELAYARR_SMTP_FROM', ''),
                    to_addrs=tuple(x.strip() for x in _env.get('RELAYARR_SMTP_TO', '').split(',') if x.strip()),
                    use_tls=_env.get('RELAYARR_SMTP_STARTTLS', 'true').lower() not in ('false', '0', 'no'),
                ), settings_store=cfg.service_settings)
            notifier_ref[0] = notifier
            from starlette.responses import RedirectResponse
            inner.add_route('/', lambda _r: RedirectResponse('/admin/ui/', status_code=302), methods=['GET', 'HEAD'])
            inner.mount('/admin', create_admin_app(cfg, cfg.admin, audit, notifier, rules_store,
                                                   settings_store=cfg.service_settings,
                                                   action_policy=action_policy,
                                                   reload_fn=reload_fn))
            _fps = {}
            if cfg.radarr is not None:
                _fps[fingerprint(cfg.radarr.caller_key)] = 'radarr'
            if cfg.sonarr is not None:
                _fps[fingerprint(cfg.sonarr.caller_key)] = 'sonarr'
            if cfg.tautulli is not None:
                _fps[fingerprint(cfg.tautulli.caller_key)] = 'tautulli'
            if cfg.admin.admin_key:
                _fps[fingerprint(cfg.admin.admin_key)] = 'admin'
            inner.add_middleware(AuditMiddleware, audit=audit, notifier=notifier, caller_fps=_fps, action_policy=action_policy)
        return inner

    def _hot_reload():
        if not config.env:
            return None
        new_cfg = load_gateway_runtime(config.env)
        wrapper.swap(_build_inner(new_cfg, _hot_reload))
        return new_cfg

    wrapper.swap(_build_inner(config, _hot_reload if config.admin and config.env else None))
    return wrapper
