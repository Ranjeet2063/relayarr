"""Tests for Wave 3: multi-channel notifications and audit pagination."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

from quality_relay.audit import AuditLog
from quality_relay.notify import Notifier, SmtpSettings
from quality_relay.settings_store import ServiceSettings


async def test_webhook_notifications_and_channel_tests(tmp_path):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            received.append((self.path, dict(self.headers), raw.decode("utf-8", "replace")))
            self.send_response(200)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        store = ServiceSettings(tmp_path / "settings.json")
        store.update({
            "notifications": {
                "discord_url": f"{base}/discord",
                "ntfy_url": base,
                "ntfy_topic": "relayarr-dev",
                "ntfy_token": "tk_secret_1234567890",
                "webhook_url": f"{base}/hook",
                "events": {"blocked": True, "upgraded": True},
            }
        })
        view = store.public_view({})["notifications"]
        assert view["discord_url"]["set"] is True
        assert view["ntfy_token"]["set"] is True
        assert view["webhook_url"]["set"] is True
        assert "tk_secret" not in json.dumps(view)
        assert f"{base}/discord" not in json.dumps(view)

        notifier = Notifier(SmtpSettings(), settings_store=store)
        assert notifier.enabled is True
        assert notifier.event_enabled("upgraded") is True

        for ch in ("discord", "ntfy", "webhook"):
            ok, err = await notifier.send_test(ch)
            assert ok is True and err == ""
        paths = [p for p, _, _ in received]
        assert "/discord" in paths and "/relayarr-dev" in paths and "/hook" in paths
    finally:
        srv.shutdown()


def test_audit_query_pagination_offset(tmp_path):
    audit = AuditLog(tmp_path / "audit.db")
    for i in range(1, 8):
        audit.record("success", "movie", "POST", "radarr", "k", f"tmdb:{i}", 201, title=f"Movie {i}", tmdb_id=i)
    p1 = audit.query(kind="success", limit=3, offset=0)
    p2 = audit.query(kind="success", limit=3, offset=3)
    p3 = audit.query(kind="success", limit=3, offset=6)
    assert [e["title"] for e in p1] == ["Movie 7", "Movie 6", "Movie 5"]
    assert [e["title"] for e in p2] == ["Movie 4", "Movie 3", "Movie 2"]
    assert [e["title"] for e in p3] == ["Movie 1"]
