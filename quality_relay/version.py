"""Application version and build revision metadata."""
import os

VERSION = "0.1.2"


def get_revision() -> str:
    rev = (os.environ.get("RELAYARR_REVISION") or "").strip()
    if not rev:
        return "dev"
    return rev[:12]
