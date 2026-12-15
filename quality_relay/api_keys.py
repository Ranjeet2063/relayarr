"""Named, scoped API keys for Admin API / MCP bearer authentication.

Keys are generated server-side (`rly_` + 32 random bytes), shown to the
operator exactly once at creation/rotation, and stored only as SHA-256
hashes (plus a 16-char fingerprint for display). Each key has an access
level: "full" (any admin operation) or "read" (GET endpoints only).
Revocation and rotation are instant: auth checks the hash on every
request, so a rotated/revoked key stops working immediately.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

ACCESS_LEVELS = ("full", "read")


def hash_key(key):
    return hashlib.sha256(str(key).encode()).hexdigest()


def _now():
    return time.time()


class ApiKeyStore:
    def __init__(self, path):
        self.path = Path(path)
        self.load_error = False
        self._records = self._load()

    def _load(self):
        try:
            raw = json.loads(self.path.read_text())
        except FileNotFoundError:
            return []
        except Exception:
            self.load_error = True
            return []
        if not isinstance(raw, list):
            self.load_error = True
            return []
        out = []
        for r in raw:
            if not isinstance(r, dict) or not r.get("id") or not r.get("key_hash"):
                continue
            out.append({
                "id": str(r["id"]),
                "name": str(r.get("name") or "API key")[:60],
                "key_hash": str(r["key_hash"]),
                "access": "read" if r.get("access") == "read" else "full",
                "created_at": float(r.get("created_at") or 0),
                "last_used_at": float(r.get("last_used_at") or 0),
                "revoked": bool(r.get("revoked")),
            })
        return out

    def _save(self):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._records, indent=1, sort_keys=True))
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def masked(self):
        return [{
            "id": r["id"],
            "name": r["name"],
            "fingerprint": r["key_hash"][:16],
            "access": r["access"],
            "created_at": r["created_at"],
            "last_used_at": r["last_used_at"],
            "revoked": r["revoked"],
        } for r in sorted(self._records, key=lambda r: r["created_at"])]

    def _new_key(self):
        return "rly_" + secrets.token_urlsafe(32)

    def create(self, name, access="full"):
        key = self._new_key()
        rec = {
            "id": secrets.token_hex(8),
            "name": (str(name or "MCP key").strip() or "MCP key")[:60],
            "key_hash": hash_key(key),
            "access": "read" if access == "read" else "full",
            "created_at": _now(),
            "last_used_at": 0,
            "revoked": False,
        }
        self._records.append(rec)
        self._save()
        return rec, key

    def find_by_hash(self, key_hash):
        for r in self._records:
            if not r["revoked"] and hmac.compare_digest(r["key_hash"], key_hash):
                return r
        return None

    def get(self, key_id):
        return next((r for r in self._records if r["id"] == key_id), None)

    def touch(self, rec, min_interval=300):
        """Persist last_used_at, throttled so auth checks don't rewrite the file."""
        now = _now()
        if now - (rec.get("last_used_at") or 0) >= min_interval:
            rec["last_used_at"] = now
            try:
                self._save()
            except Exception:
                pass

    def revoke(self, key_id):
        rec = self.get(key_id)
        if not rec:
            return False
        rec["revoked"] = True
        self._save()
        return True

    def rotate(self, key_id):
        rec = self.get(key_id)
        if not rec or rec["revoked"]:
            return None, None
        key = self._new_key()
        rec["key_hash"] = hash_key(key)
        rec["last_used_at"] = 0
        self._save()
        return rec, key
