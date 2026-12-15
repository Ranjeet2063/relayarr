"""Fetch only read-only TMDB details and Radarr's native rating lookup."""
import asyncio
import logging

import httpx

from .policy import Decision, load_policy


async def fetch_tmdb_tv(tmdb_id, tmdb_key, *, tmdb_base_url="https://api.themoviedb.org/3", timeout=5.0):
    """Best-effort read-only TMDB TV lookup for Sonarr rating rules."""
    if not tmdb_key or type(tmdb_id) is not int or tmdb_id <= 0:
        return None
    try:
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=timeout) as client:
            r = await client.get(f"{tmdb_base_url.rstrip('/')}/tv/{tmdb_id}", params={"api_key": tmdb_key})
        if r.status_code != 200:
            return None
        data = r.json()
        return data if isinstance(data, dict) and data.get("id") == tmdb_id else None
    except Exception:
        return None


class MetadataClassifier:
    def __init__(self, policy_path, upstream_url, backend_key, tmdb_key, *, upstream_host=None, tmdb_base_url="https://api.themoviedb.org/3", timeout=8.0, rules_provider=None):
        logging.getLogger("httpx").setLevel(logging.WARNING)
        logging.getLogger("httpcore").setLevel(logging.WARNING)
        self.policy_path = policy_path
        self.upstream_url = upstream_url.rstrip("/")
        self.backend_key = backend_key
        self.tmdb_key = tmdb_key
        self.upstream_host = upstream_host
        self.tmdb_base_url = tmdb_base_url.rstrip("/")
        self.timeout = timeout
        self.rules_provider = rules_provider

    async def fetch_metadata(self, tmdb_id):
        headers = {"X-Api-Key": self.backend_key}
        if self.upstream_host:
            headers["Host"] = self.upstream_host
        async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=self.timeout) as client:
            details, lookup = await asyncio.gather(
                client.get(f"{self.tmdb_base_url}/movie/{tmdb_id}", params={"api_key": self.tmdb_key, "append_to_response": "credits,external_ids"}),
                client.get(f"{self.upstream_url}/movie/lookup", params={"term": f"tmdb:{tmdb_id}"}, headers=headers),
            )
        details.raise_for_status()
        lookup.raise_for_status()
        metadata = details.json()
        if not isinstance(metadata, dict) or type(metadata.get("id")) is not int or metadata["id"] != tmdb_id:
            raise ValueError("TMDB identity mismatch")
        rows = [m for m in lookup.json() if m.get("tmdbId") == tmdb_id]
        metadata["imdb_rating_status"] = "unknown"
        if len(rows) == 1:
            imdb = rows[0].get("ratings", {}).get("imdb")
            if isinstance(imdb, dict):
                metadata.update(imdb_rating=imdb.get("value"), imdb_votes=imdb.get("votes"), imdb_rating_status="ok")
        return metadata

    async def __call__(self, tmdb_id):
        """Rules are the only determiner of quality.

        A matching visual rule decides the profile (id + name from the rule
        action). No match returns profile_id=None, and the caller keeps the
        Seerr-submitted (or existing movie's) profile as the default.
        The frozen snapshot policy is context only (approved-snapshot
        membership for rule conditions), never an automatic upgrade.
        """
        metadata = await self.fetch_metadata(tmdb_id)
        policy = load_policy(self.policy_path)
        # Fail closed: a rules-provider or evaluation failure propagates (the
        # relay turns it into 503) instead of silently keeping the submitted
        # profile with rules effectively disabled.
        rules = (self.rules_provider() or []) if self.rules_provider is not None else []
        if rules:
            from .rules import evaluate, radarr_context
            hit, _trace = evaluate(radarr_context(metadata, policy), rules, "radarr")
            if hit:
                label = hit.get("id") or hit.get("name")
                act = hit["action"]
                if act.get("type") == "keep_default":
                    return Decision(None, (f"rule:{label}",), policy["version"], None,
                                    rule_id=hit.get("id"), rule_name=hit.get("name"),
                                    root_folder=act.get("root_folder"))
                return Decision(act["profile_id"], (f"rule:{label}",), policy["version"],
                                act["profile_name"],
                                rule_id=hit.get("id"), rule_name=hit.get("name"),
                                root_folder=act.get("root_folder"))
        return Decision(None, ("no_matching_rule",), policy["version"])
