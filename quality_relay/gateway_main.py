"""Opt-in combined gateway CLI; TLS belongs to the trusted reverse proxy."""
import argparse
import ipaddress
import json
import logging
import os

from .gateway_runtime import create_gateway_app, load_gateway_runtime


def main():
    parser = argparse.ArgumentParser(description='Private combined Relayarr gateway')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--check', action='store_true', help='Validate configuration without network or state writes')
    args = parser.parse_args()
    logging.getLogger('httpx').setLevel(logging.WARNING)
    logging.getLogger('httpcore').setLevel(logging.WARNING)
    try:
        host = os.environ.get('RELAY_BIND', '127.0.0.1')
        if host != 'localhost':
            ipaddress.ip_address(host)
        raw_port = os.environ.get('RELAY_PORT', '8787')
        if not raw_port.isascii() or not raw_port.isdecimal() or raw_port.startswith('0') or len(raw_port) > 5:
            raise ValueError()
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError()
        config = load_gateway_runtime(os.environ)
    except Exception:
        parser.exit(2, 'Combined gateway configuration invalid.\n')
    if args.check:
        print(json.dumps({'status': 'configured'}))
        return
    try:
        app = create_gateway_app(config)
    except Exception:
        parser.exit(2, 'Gateway startup refused; invalid configuration or state.\n')
    import uvicorn
    uvicorn.run(app, host=host, port=port, workers=1,
                access_log=False, log_level='info', server_header=False,
                proxy_headers=False)


if __name__ == '__main__':
    main()
