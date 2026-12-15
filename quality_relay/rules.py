"""Visual upgrade rules for Radarr (movie quality) and Sonarr (series profile).

Rules are operator-authored JSON in the state directory and are the only
determiner of quality for both services: no match keeps the
Seerr-submitted profile; a match applies the rule's own profile (Radarr
and Sonarr both verify id+name against the live backend profile list at
apply time). First enabled match by priority wins (lower priority number
first); all conditions in a rule must pass (AND). Evaluation is pure and
produces a trace for the UI preview.
"""
import datetime as _dt
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import time

# field -> (kind, allowed ops)   kind: int/float/str/bool/list_str/list_int
RADARR_FIELDS = {
    "tmdb_id": ("int", {"eq", "ne", "in_list"}),
    "title": ("str", {"eq", "ne", "contains"}),
    "year": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "rating": ("float", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "votes": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "imdb_rating": ("float", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "imdb_votes": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "runtime": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "popularity": ("float", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "original_language": ("str", {"eq", "ne", "in_list"}),
    "genre": ("list_str", {"contains", "not_contains", "contains_any", "contains_all"}),
    "studio_id": ("list_int", {"contains", "not_contains", "contains_any", "contains_all"}),
    "studio": ("list_str", {"contains", "not_contains", "contains_any", "contains_all"}),
    "collection_id": ("int", {"eq", "ne", "in_list"}),
    "director": ("list_str", {"contains", "not_contains", "contains_any", "contains_all"}),
    "cast": ("list_str", {"contains", "not_contains", "contains_any", "contains_all"}),
    "in_approved_snapshot": ("bool", {"is_true", "is_false"}),
    "adult": ("bool", {"is_true", "is_false"}),
    "release_age_days": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "is_current_year": ("bool", {"is_true", "is_false"}),
}
SONARR_FIELDS = {
    "tvdb_id": ("int", {"eq", "ne", "in_list"}),
    "tmdb_id": ("int", {"eq", "ne", "in_list"}),
    "title": ("str", {"eq", "ne", "contains"}),
    "year": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "rating": ("float", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "votes": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "imdb_rating": ("float", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "imdb_votes": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "genre": ("list_str", {"contains", "not_contains", "contains_any", "contains_all"}),
    "network": ("str", {"eq", "ne", "contains"}),
    "seasons_count": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "monitored_seasons_count": ("int", {"eq", "ne", "gt", "gte", "lt", "lte"}),
    "requested_profile_id": ("int", {"eq", "ne", "in_list"}),
    "is_current_year": ("bool", {"is_true", "is_false"}),
}
SCHEMAS = {"radarr": RADARR_FIELDS, "sonarr": SONARR_FIELDS}
OPS = {"eq", "ne", "gt", "gte", "lt", "lte", "contains", "not_contains", "contains_any", "contains_all", "in_list", "is_true", "is_false"}


def _is_int(v):
    return type(v) is int


def _is_num(v):
    return type(v) in (int, float)


def validate_rule(raw, service, allowed_profile_ids=None):
    if service not in SCHEMAS:
        raise ValueError(f"unknown service {service!r}")
    if not isinstance(raw, dict):
        raise ValueError("rule must be an object")
    rule_id = raw.get("id")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 100:
        raise ValueError("rule name required (max 100 chars)")
    priority = raw.get("priority", 100)
    if not _is_int(priority):
        raise ValueError("priority must be an integer")
    conditions = raw.get("conditions")
    if not isinstance(conditions, list) or not conditions or len(conditions) > 20:
        raise ValueError("conditions must be a non-empty list (max 20)")
    schema = SCHEMAS[service]
    checked = []
    for cond in conditions:
        if not isinstance(cond, dict):
            raise ValueError("condition must be an object")
        field, op, value = cond.get("field"), cond.get("op"), cond.get("value")
        if field not in schema:
            raise ValueError(f"unknown {service} field {field!r}")
        kind, allowed_ops = schema[field]
        if op not in OPS or op not in allowed_ops:
            raise ValueError(f"op {op!r} not allowed for field {field!r}")
        if op in ("is_true", "is_false"):
            pass
        elif op == "in_list" and kind in ("int", "str"):
            if not isinstance(value, list) or not value:
                raise ValueError(f"field {field} in_list expects a non-empty list")
            if kind == "int" and not all(_is_int(v) for v in value):
                raise ValueError(f"field {field} in_list expects integers")
            if kind == "str" and not all(isinstance(v, str) for v in value):
                raise ValueError(f"field {field} in_list expects strings")
        elif kind == "int" and not _is_int(value):
            raise ValueError(f"field {field} expects integer value")
        elif kind == "float" and not _is_num(value):
            raise ValueError(f"field {field} expects numeric value")
        elif kind == "str" and not isinstance(value, str):
            raise ValueError(f"field {field} expects string value")
        elif kind == "list_int":
            if op in ("contains_any", "contains_all"):
                if not isinstance(value, list) or not value or len(value) > 50 or not all(_is_int(v) for v in value):
                    raise ValueError(f"field {field} {op} expects a non-empty list of integers (max 50)")
            else:
                vals = value if op == "in_list" else [value]
                if not isinstance(value, list) and op == "in_list":
                    raise ValueError(f"field {field} in_list expects a list")
                if not all(_is_int(v) for v in vals):
                    raise ValueError(f"field {field} expects integer value(s)")
        elif kind == "list_str":
            if op in ("contains_any", "contains_all"):
                if not isinstance(value, list) or not value or len(value) > 50 or not all(isinstance(v, str) and v.strip() for v in value):
                    raise ValueError(f"field {field} {op} expects a non-empty list of strings (max 50)")
            elif not isinstance(value, str):
                raise ValueError(f"field {field} expects string value")
        elif kind == "bool" and op not in ("is_true", "is_false"):
            raise ValueError(f"field {field} only supports is_true/is_false")
        checked.append({"field": field, "op": op, "value": value})
    action = raw.get("action")
    if not isinstance(action, dict):
        raise ValueError("action required")
    match_mode = raw.get("match", "all")
    if match_mode not in ("all", "any"):
        raise ValueError("match must be 'all' or 'any'")
    action_type = action.get("type") or "apply_profile"
    if action_type not in ("apply_profile", "keep_default"):
        raise ValueError("action.type must be 'apply_profile' or 'keep_default'")
    clean_action = {}
    if action_type == "keep_default":
        clean_action["type"] = "keep_default"
    else:
        pid, pname = action.get("profile_id"), action.get("profile_name")
        if not _is_int(pid) or pid <= 0 or not isinstance(pname, str) or not pname.strip():
            raise ValueError("action needs positive profile_id and profile_name")
        if allowed_profile_ids is not None and pid not in allowed_profile_ids:
            raise ValueError(f"profile_id {pid} not in allowed profiles {sorted(allowed_profile_ids)}")
        clean_action["profile_id"] = pid
        clean_action["profile_name"] = pname.strip()
    rf = action.get("root_folder")
    if rf is not None and rf != "":
        if (not isinstance(rf, str) or not rf.startswith("/") or rf == "/"
                or str(PurePosixPath(rf)) != rf or ".." in PurePosixPath(rf).parts
                or "\\" in rf or "\x00" in rf):
            raise ValueError("action.root_folder must be a clean canonical absolute path")
        clean_action["root_folder"] = rf
    out = {
        "id": rule_id if isinstance(rule_id, str) and rule_id else None,
        "service": service,
        "name": name.strip(),
        "enabled": raw.get("enabled", True) is True,
        "priority": priority,
        "conditions": checked,
        "action": clean_action,
    }
    if match_mode != "all":
        out["match"] = match_mode
    return out


def validate_rules(raw_list, service, allowed_profile_ids=None):
    if not isinstance(raw_list, list):
        raise ValueError("rules must be a list")
    rules, seen = [], set()
    for raw in raw_list:
        rule = validate_rule(raw, service, allowed_profile_ids)
        if rule["name"] in seen:
            raise ValueError(f"duplicate rule name {rule['name']!r}")
        seen.add(rule["name"])
        rules.append(rule)
    return rules


def _contains_one(actual, expected):
    if isinstance(actual, list):
        if isinstance(expected, str):
            return any(isinstance(x, str) and x.casefold() == expected.casefold() for x in actual)
        return expected in actual
    return isinstance(actual, str) and isinstance(expected, str) and expected.casefold() in actual.casefold()


def _check(cond, actual):
    op, expected = cond["op"], cond.get("value")
    try:
        if op == "is_true":
            return actual is True
        if op == "is_false":
            return actual is False
        if actual is None:
            return False
        if op == "eq":
            return actual == expected
        if op == "ne":
            return actual != expected
        if op == "gt":
            return actual > expected
        if op == "gte":
            return actual >= expected
        if op == "lt":
            return actual < expected
        if op == "lte":
            return actual <= expected
        if op == "contains":
            return _contains_one(actual, expected)
        if op == "not_contains":
            return not _contains_one(actual, expected)
        if op == "contains_any":
            return any(_contains_one(actual, e) for e in expected)
        if op == "contains_all":
            return all(_contains_one(actual, e) for e in expected)
        if op == "in_list":
            return actual in expected
    except TypeError:
        return False
    return False


def evaluate(context, rules, service):
    """Return (matched_rule_or_None, trace). Disabled rules are traced as skipped."""
    ordered = sorted([r for r in rules if r.get("service", service) == service],
                       key=lambda r: (r.get("priority", 100), str(r.get("name", ""))))
    trace = []
    for rule in ordered:
        if not rule.get("enabled", True):
            trace.append({"rule": rule.get("name"), "id": rule.get("id"), "matched": False, "skipped": True, "checks": []})
            continue
        mode = "any" if rule.get("match") == "any" else "all"
        checks = []
        for cond in rule.get("conditions", []):
            actual = context.get(cond["field"])
            passed = _check(cond, actual)
            checks.append({"field": cond["field"], "op": cond["op"], "expected": cond.get("value"),
                           "actual": actual, "pass": passed})
        matched = (any(c["pass"] for c in checks) if mode == "any" else all(c["pass"] for c in checks)) if checks else False
        trace.append({"rule": rule.get("name"), "id": rule.get("id"), "match": mode, "matched": matched, "checks": checks})
        if matched:
            return rule, trace
    return None, trace


def radarr_context(metadata, policy):
    def names(items, key="name"):
        out = []
        for it in items or []:
            if isinstance(it, dict) and isinstance(it.get(key), str):
                out.append(it[key])
            elif isinstance(it, str):
                out.append(it)
        return out
    companies = metadata.get("production_companies") or []
    crew = (metadata.get("credits") or {}).get("crew") or []
    cast = (metadata.get("credits") or {}).get("cast") or []
    year = None
    release_age_days = None
    release = metadata.get("release_date") or ""
    now_utc = _dt.datetime.now(_dt.timezone.utc).date()
    if isinstance(release, str) and len(release) >= 4 and release[:4].isdigit():
        year = int(release[:4])
        if len(release) >= 10:
            try:
                rel_date = _dt.date.fromisoformat(release[:10])
                release_age_days = (now_utc - rel_date).days
            except ValueError:
                release_age_days = None
    coll = metadata.get("belongs_to_collection") or {}
    return {
        "tmdb_id": metadata.get("id"),
        "title": metadata.get("title"),
        "year": year,
        "rating": metadata.get("vote_average"),
        "votes": metadata.get("vote_count"),
        "imdb_rating": metadata.get("imdb_rating"),
        "imdb_votes": metadata.get("imdb_votes"),
        "runtime": metadata.get("runtime"),
        "popularity": metadata.get("popularity"),
        "original_language": metadata.get("original_language"),
        "genre": names(metadata.get("genres")),
        "studio_id": [c["id"] for c in companies if isinstance(c, dict) and _is_int(c.get("id"))],
        "studio": names(companies),
        "collection_id": coll.get("id") if isinstance(coll, dict) else None,
        "director": [c["name"] for c in crew if isinstance(c, dict) and c.get("job") == "Director" and isinstance(c.get("name"), str)],
        "cast": [c["name"] for c in cast[:10] if isinstance(c, dict) and isinstance(c.get("name"), str)],
        "in_approved_snapshot": metadata.get("id") in set(policy.get("approved_4k_tmdb_ids") or []),
        "adult": metadata.get("adult") is True,
        "release_age_days": release_age_days,
        "is_current_year": (year is not None and year >= now_utc.year),
    }


def sonarr_context(lookup, monitored_seasons, requested_profile_id, tmdb_details=None):
    def names(items):
        out = []
        for it in items or []:
            if isinstance(it, dict) and isinstance(it.get("name"), str):
                out.append(it["name"])
            elif isinstance(it, str):
                out.append(it)
        return out
    year = lookup.get("year") if _is_int(lookup.get("year")) else None
    if year is None and isinstance(lookup.get("firstAired"), str) and len(lookup["firstAired"]) >= 4:
        try:
            year = int(lookup["firstAired"][:4])
        except ValueError:
            year = None
    network = lookup.get("network")
    if isinstance(network, dict):
        network = network.get("name")
    ratings = lookup.get("ratings") if isinstance(lookup.get("ratings"), dict) else {}
    imdb_rating = float(ratings["value"]) if _is_num(ratings.get("value")) and ratings["value"] > 0 else None
    imdb_votes = int(ratings["votes"]) if _is_int(ratings.get("votes")) and ratings["votes"] > 0 else None
    tmdb = tmdb_details if isinstance(tmdb_details, dict) else {}
    tmdb_rating = float(tmdb["vote_average"]) if _is_num(tmdb.get("vote_average")) and tmdb["vote_average"] > 0 else None
    tmdb_votes = int(tmdb["vote_count"]) if _is_int(tmdb.get("vote_count")) and tmdb["vote_count"] > 0 else None
    return {
        "tvdb_id": lookup.get("tvdbId"),
        "tmdb_id": lookup.get("tmdbId"),
        "title": lookup.get("title"),
        "year": year,
        "rating": tmdb_rating,
        "votes": tmdb_votes,
        "imdb_rating": imdb_rating,
        "imdb_votes": imdb_votes,
        "genre": names(lookup.get("genres")),
        "network": network if isinstance(network, str) else "",
        "seasons_count": len(lookup.get("seasons") or []),
        "monitored_seasons_count": len(monitored_seasons or ()),
        "requested_profile_id": requested_profile_id,
        "is_current_year": (year is not None and year >= _dt.datetime.now(_dt.timezone.utc).year),
    }


def _parse_rules_file(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, list):
        raise ValueError("rules file must contain a list")
    # light validation only at load; strict validation happens on save via admin API
    return [r for r in data if isinstance(r, dict) and r.get("service") in SCHEMAS]


class RulesStore:
    """JSON rules file with mtime-based reload.

    Fail closed: a corrupt live file (or a missing live file when a `.bak`
    exists) recovers from the backup of the last successful save, and if no
    valid backup exists the load raises instead of silently serving zero
    rules. A rules file that was never created (no `.bak` either) is the
    legitimate fresh-install empty set.
    """

    def __init__(self, path):
        self.path = Path(path)
        self._cache, self._mtime = [], None
        self.load_error = False

    def _bak(self):
        return self.path.with_suffix(".json.bak")

    def _load(self):
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            if self._bak().exists():
                try:
                    rules = _parse_rules_file(self._bak())
                except Exception:
                    raise ValueError("rules file missing/corrupt and no valid backup") from None
                self.load_error = True
                return rules
            return []
        if self._cache and mtime == self._mtime:
            return self._cache
        try:
            rules = _parse_rules_file(self.path)
            self.load_error = False
        except Exception:
            try:
                rules = _parse_rules_file(self._bak())
                self.load_error = True
            except Exception:
                raise ValueError("rules file corrupt and no valid backup") from None
        self._cache, self._mtime = rules, mtime
        return rules

    def get(self, service):
        return [r for r in self._load() if r.get("service") == service]

    def all(self):
        return list(self._load())

    def save(self, rules):
        # Atomic replace-in-place: the live file always exists and is complete;
        # .bak is refreshed afterwards from the just-saved file.
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(rules, indent=1, sort_keys=True))
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)
        try:
            bak = self._bak()
            shutil.copyfile(self.path, bak)
            os.chmod(bak, 0o600)
        except OSError:
            pass
        self._cache, self._mtime = [], None
        self.load_error = False
        return self._load()
