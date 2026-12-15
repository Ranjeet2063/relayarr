"""No legacy bare API is exposed by the multi-service gateway."""
import importlib.util

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


def adapter(name):
    async def echo(request: Request):
        return JSONResponse({'service': name, 'root': request.scope.get('root_path')})
    return Starlette(routes=[Route('/{path:path}', echo)])


async def test_gateway_routes_only_explicit_service_prefixes():
    assert importlib.util.find_spec('quality_relay.gateway') is not None, 'Gateway composition missing'
    from quality_relay.gateway import compose_gateway
    app = compose_gateway(radarr=adapter('radarr'), sonarr=adapter('sonarr'), tautulli=adapter('tautulli'))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url='http://gateway') as client:
        for service in ['radarr', 'sonarr', 'tautulli']:
            response = await client.get('/'+service+'/api/v3/system/status')
            assert response.status_code == 200
            assert response.json() == {'service': service, 'root': '/'+service}
        assert (await client.get('/api/v3/system/status')).status_code == 404
        assert (await client.get('/unknown/api/v2')).status_code == 404
