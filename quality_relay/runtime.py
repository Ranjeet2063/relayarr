"""Secret-file configuration and application assembly."""
from pathlib import Path
import os
import stat

from .metadata import MetadataClassifier
from .policy import load_policy
from .relay import Settings


def load_runtime(env):
    def secret(name):
        path = Path(env[name])
        info = path.stat()
        if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.geteuid():
            raise ValueError("Secret files must be private regular files owned by the runtime user")
        value = path.read_text().strip()
        if len(value) < 32:
            raise ValueError("Secret value is too short")
        return value
    policy_path = Path(env["POLICY_FILE"])
    load_policy(policy_path)
    settings = Settings(env["RADARR_URL"].rstrip("/"), secret("RELAY_CALLER_KEY_FILE"), secret("RADARR_KEY_FILE"), state_path=Path(env["STATE_FILE"]), upstream_host=env.get("RADARR_HOST_HEADER"))
    classifier = MetadataClassifier(policy_path, settings.upstream_url, settings.backend_key, secret("TMDB_KEY_FILE"), upstream_host=settings.upstream_host)
    return settings, classifier
