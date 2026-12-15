"""Static packaging boundary; actual image build/staging is a separate gate."""
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_combined_image_has_separate_nonroot_entrypoint():
    path = ROOT / 'Dockerfile.gateway'
    assert path.is_file(), 'Combined gateway image must not replace the legacy Dockerfile'
    text = path.read_text()
    assert 'USER 10001:10001' in text
    assert 'quality_relay.gateway_main' in text
    assert '/healthz' in text
    assert 'requirements.lock' in text
    assert '--no-cache-dir' in text
    assert 'COPY . ' not in text
    assert 'COPY secrets' not in text


def test_staging_compose_cannot_expose_or_restart_the_gateway():
    import json
    path = ROOT / 'compose.gateway-staging.yaml'
    assert path.is_file(), 'An isolated staging-only recipe is required'
    config = json.loads(path.read_text())
    service = config['services']['relayarr-staging']
    assert service['network_mode'] == 'none'
    assert service['restart'] == 'no'
    assert service['user'] == '10001:10001'
    assert service['read_only'] is True
    assert service['cap_drop'] == ['ALL']
    assert service['security_opt'] == ['no-new-privileges:true']
    assert 'ports' not in service and 'networks' not in service
    assert service['build']['dockerfile'] == 'Dockerfile.gateway'


def test_hardened_caddyfile_strips_api_keys_from_logs():
    text = (ROOT / 'examples' / 'Caddyfile.hardened').read_text()
    assert 'request>headers>X-Api-Key delete' in text
    assert 'delete apikey' in text
