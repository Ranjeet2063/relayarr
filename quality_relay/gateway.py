"""Compose service adapters under isolated prefixes; no bare legacy API."""
from contextlib import asynccontextmanager
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route


async def health(request):
    """Startup passed and gateway is ready."""
    return JSONResponse({'status': 'ready'})


def _unconfigured_app(service_name: str):
    async def _not_configured(request):
        return JSONResponse({'error': f'{service_name} is not configured'}, status_code=503)
    return Starlette(routes=[Route('/{path:path}', _not_configured, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'])])


def compose_gateway(*, radarr=None, sonarr=None, tautulli=None):
    # ASGI mounted applications do not automatically receive lifespan events.
    radarr_app = radarr if radarr is not None else _unconfigured_app('Radarr')
    sonarr_app = sonarr if sonarr is not None else _unconfigured_app('Sonarr')
    tautulli_app = tautulli if tautulli is not None else _unconfigured_app('Tautulli')

    @asynccontextmanager
    async def lifespan(app):
        if sonarr is not None:
            async with sonarr.router.lifespan_context(sonarr):
                yield
        else:
            yield

    app = Starlette(lifespan=lifespan, routes=[
        Route('/healthz', health, methods=['GET']),
        Mount('/radarr', app=radarr_app),
        Mount('/sonarr', app=sonarr_app),
        Mount('/tautulli', app=tautulli_app),
    ])
    app.state.sonarr = sonarr_app
    return app
