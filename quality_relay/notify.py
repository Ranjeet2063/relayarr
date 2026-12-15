"""Notifications for denied API calls, upgrades, and admin events (SMTP + Discord/Ntfy/Webhook).

Fire-and-forget: failures are swallowed by callers (logged nowhere with
secret material), sends run asynchronously and never block requests.
Identical (kind, subject) sends are throttled in memory.
"""
import asyncio
import smtplib
import time
from dataclasses import dataclass
from email.message import EmailMessage

import httpx


@dataclass(frozen=True)
class SmtpSettings:
    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""  # repr hidden by callers; never logged
    from_addr: str = ""
    to_addrs: tuple = ()
    use_tls: bool = True

    @property
    def enabled(self):
        return bool(self.host and self.from_addr and self.to_addrs)


class Notifier:
    def __init__(self, settings, throttle_seconds=300, settings_store=None):
        self.settings = settings
        self.throttle = throttle_seconds
        self.settings_store = settings_store
        self._last = {}

    def _notif_cfg(self):
        if self.settings_store is None:
            return {}
        return (self.settings_store.data or {}).get("notifications") or {}

    def _webhook_channels_enabled(self):
        cfg = self._notif_cfg()
        return bool(
            cfg.get("discord_url")
            or (cfg.get("ntfy_url") and cfg.get("ntfy_topic"))
            or cfg.get("webhook_url")
        )

    @property
    def enabled(self):
        return self.settings.enabled or self._webhook_channels_enabled()

    def event_enabled(self, event_type: str) -> bool:
        defaults = {"blocked": True, "upgraded": False}
        events = (self._notif_cfg().get("events") or {})
        val = events.get(event_type)
        return val if isinstance(val, bool) else defaults.get(event_type, True)

    def _allow(self, key):
        now = time.time()
        if now - self._last.get(key, 0) < self.throttle:
            return False
        self._last[key] = now
        return True

    def _send(self, subject, body):
        s = self.settings
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = s.from_addr
        msg["To"] = ", ".join(s.to_addrs)
        msg.set_content(body)
        with smtplib.SMTP(s.host, s.port, timeout=15) as smtp:
            if s.use_tls:
                smtp.starttls()
            if s.username:
                smtp.login(s.username, s.password)
            smtp.send_message(msg)

    def _send_discord(self, url, subject, body):
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=10) as client:
            r = client.post(url, json={"content": f"**{subject}**\n{body}"[:1900]})
            r.raise_for_status()

    def _send_ntfy(self, url, topic, token, subject, body):
        headers = {"Title": subject[:120]}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        target = f"{url.rstrip('/')}/{topic.lstrip('/')}"
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=10) as client:
            r = client.post(target, content=body.encode("utf-8"), headers=headers)
            r.raise_for_status()

    def _send_webhook(self, url, kind, subject, body):
        payload = {"event": kind, "subject": subject, "body": body, "ts": time.time()}
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=10) as client:
            r = client.post(url, json=payload)
            r.raise_for_status()

    def _send_all(self, kind, subject, body):
        if self.settings.enabled:
            try:
                self._send(subject, body)
            except Exception:
                pass
        cfg = self._notif_cfg()
        if cfg.get("discord_url"):
            try:
                self._send_discord(cfg["discord_url"], subject, body)
            except Exception:
                pass
        if cfg.get("ntfy_url") and cfg.get("ntfy_topic"):
            try:
                self._send_ntfy(cfg["ntfy_url"], cfg["ntfy_topic"], cfg.get("ntfy_token", ""), subject, body)
            except Exception:
                pass
        if cfg.get("webhook_url"):
            try:
                self._send_webhook(cfg["webhook_url"], kind, subject, body)
            except Exception:
                pass

    async def notify(self, kind, subject, body, force=False):
        """Schedule a throttled send across all configured channels."""
        if not self.enabled:
            return False
        if not force and not self._allow((kind, subject)):
            return False
        if force:
            self._last[(kind, subject)] = time.time()
        asyncio.get_running_loop().run_in_executor(None, self._safe_send, kind, subject, body)
        return True

    async def notify_event(self, event_type, kind, subject, body, force=False):
        if not self.event_enabled(event_type):
            return False
        return await self.notify(kind, subject, body, force=force)

    def _safe_send(self, kind, subject, body):
        try:
            self._send_all(kind, subject, body)
        except Exception:
            pass  # notification failure must never affect serving

    async def send_test(self, channel=None):
        """Send a test message now; returns (ok, error-class-or-empty)."""
        ch = (channel or "smtp").lower()
        subject = "[Relayarr] test notification"
        body = f"Relayarr {ch} notification test. Alerts will use this channel."
        cfg = self._notif_cfg()
        try:
            if ch == "smtp":
                if not self.settings.enabled:
                    return False, "smtp-not-configured"
                await asyncio.to_thread(self._send, subject, body)
                return True, ""
            if ch == "discord":
                if not cfg.get("discord_url"):
                    return False, "discord-not-configured"
                await asyncio.to_thread(self._send_discord, cfg["discord_url"], subject, body)
                return True, ""
            if ch == "ntfy":
                if not (cfg.get("ntfy_url") and cfg.get("ntfy_topic")):
                    return False, "ntfy-not-configured"
                await asyncio.to_thread(self._send_ntfy, cfg["ntfy_url"], cfg["ntfy_topic"], cfg.get("ntfy_token", ""), subject, body)
                return True, ""
            if ch == "webhook":
                if not cfg.get("webhook_url"):
                    return False, "webhook-not-configured"
                await asyncio.to_thread(self._send_webhook, cfg["webhook_url"], "test", subject, body)
                return True, ""
            return False, "unknown-channel"
        except Exception as exc:  # class name only; message may carry host/secret details
            return False, type(exc).__name__
