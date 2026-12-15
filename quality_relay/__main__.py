"""Run/check the private relay, or perform a read-only classification preview."""
import argparse
import asyncio
from dataclasses import asdict
import json
import logging
import os

from .relay import create_app
from .runtime import load_runtime


def main():
    parser = argparse.ArgumentParser(description="Private Seerr-to-Radarr quality relay")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="Validate local configuration without network calls")
    group.add_argument("--preview", type=int, metavar="TMDB_ID", help="Read-only metadata lookup and profile decision; no Radarr writes")
    args = parser.parse_args()
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    try:
        settings, classifier = load_runtime(os.environ)
    except Exception:
        parser.exit(2, "Configuration invalid; check private secret files, policy, and fixed backend URL.\n")
    if args.check:
        print(json.dumps({"status": "configured", "instantApproval": "unchanged"}))
        return
    if args.preview is not None:
        try:
            result = asyncio.run(classifier(args.preview))
        except Exception:
            parser.exit(3, "Read-only metadata classification unavailable.\n")
        print(json.dumps(asdict(result)))
        return
    import uvicorn
    uvicorn.run(create_app(settings, classifier), host=os.environ.get("RELAY_BIND", "127.0.0.1"), port=int(os.environ.get("RELAY_PORT", "8787")), workers=1, access_log=False, log_level="warning", server_header=False)


if __name__ == "__main__":
    main()
