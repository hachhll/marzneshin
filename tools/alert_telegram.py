#!/usr/bin/env python3
"""Pure-stdlib workstation Telegram alert hook for tools/cluster_watch.py.

Reads sanitized alert text from stdin (or sends a one-shot --test message),
loads MARZNESHIN_TG_BOT_TOKEN, MARZNESHIN_TG_CHAT_ID, and optional
MARZNESHIN_TG_PROXY strictly from process environment or gitignored tools/.env
(never CLI arguments), enforces the Zero-Emission bridge guard, uses a single
10s timeout with zero retries, truncates to 4096 chars, and redacts the token
from all error output.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.cluster_watch import (  # noqa: E402
    DEFAULT_BRIDGE_STATE_PATH,
    DEFAULT_TOOLS_ENV_PATH,
    is_running_on_bridge,
    load_tools_env,
    sanitize_alert_text,
)

TELEGRAM_MAX_MESSAGE_LEN = 4096
TELEGRAM_TRUNCATE_SUFFIX = "\n...[truncated]"
DEFAULT_TELEGRAM_TIMEOUT = 10
TEST_ALERT_MESSAGE = "[TEST] marzneshin passive cluster watchdog alert channel OK"


class TelegramAlertError(RuntimeError):
    """Raised when Telegram alert delivery fails (message always token-redacted)."""


@dataclass(frozen=True)
class TelegramConfig:
    bot_token: str
    chat_id: str
    proxy_url: str | None = None


def redact_secret(text: str, secret: str) -> str:
    """Strip any occurrence of the bot token as well as IPv4/UUID patterns."""
    cleaned = text
    if secret:
        cleaned = cleaned.replace(secret, "<REDACTED_TOKEN>")
    return sanitize_alert_text(cleaned)


def truncate_telegram_message(
    text: str, *, max_len: int = TELEGRAM_MAX_MESSAGE_LEN
) -> str:
    """Sanitize and safely truncate text to Telegram's 4096-character limit."""
    cleaned = sanitize_alert_text(text).strip()
    if len(cleaned) <= max_len:
        return cleaned
    keep = max(0, max_len - len(TELEGRAM_TRUNCATE_SUFFIX))
    return cleaned[:keep] + TELEGRAM_TRUNCATE_SUFFIX


def resolve_telegram_config(
    *,
    env_file: Path | None = DEFAULT_TOOLS_ENV_PATH,
    environ: Mapping[str, str] | None = None,
) -> TelegramConfig:
    """Load Telegram credentials with precedence: process env > tools/.env."""
    env_map = os.environ if environ is None else environ
    file_env = load_tools_env(env_file)

    def _get(key: str) -> str:
        if env_map.get(key, "").strip():
            return env_map[key].strip()
        if file_env.get(key, "").strip():
            return file_env[key].strip()
        return ""

    bot_token = _get("MARZNESHIN_TG_BOT_TOKEN")
    chat_id = _get("MARZNESHIN_TG_CHAT_ID")
    proxy_url = _get("MARZNESHIN_TG_PROXY") or None

    missing = []
    if not bot_token:
        missing.append("MARZNESHIN_TG_BOT_TOKEN")
    if not chat_id:
        missing.append("MARZNESHIN_TG_CHAT_ID")
    if missing:
        raise ValueError(
            f"Missing required Telegram configuration in environment or tools/.env: {', '.join(missing)}"
        )
    return TelegramConfig(bot_token=bot_token, chat_id=chat_id, proxy_url=proxy_url)


def send_telegram_message(
    text: str,
    config: TelegramConfig,
    *,
    timeout: int = DEFAULT_TELEGRAM_TIMEOUT,
    bridge_state_path: Path = DEFAULT_BRIDGE_STATE_PATH,
    opener: Any = None,
) -> dict[str, Any]:
    """Send a single Telegram sendMessage request (zero retries, forbidden on bridge)."""
    if is_running_on_bridge(bridge_state_path):
        raise RuntimeError(
            "Zero-Emission violation: external Telegram alerting is strictly prohibited on a domestic bridge node"
        )

    message = truncate_telegram_message(text)
    if not message:
        raise ValueError("Refusing to send empty Telegram alert message")

    url = f"https://api.telegram.org/bot{config.bot_token}/sendMessage"
    body = json.dumps(
        {
            "chat_id": config.chat_id,
            "text": message,
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    if opener is None:
        handlers: list[urllib.request.BaseHandler] = []
        if config.proxy_url:
            handlers.append(
                urllib.request.ProxyHandler(
                    {"https": config.proxy_url, "http": config.proxy_url}
                )
            )
        opener = urllib.request.build_opener(*handlers)

    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            raw_resp = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        detail = f"Telegram API HTTP {exc.code}"
        if err_body:
            detail += f": {err_body[:200]}"
        raise TelegramAlertError(redact_secret(detail, config.bot_token)) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise TelegramAlertError(
            redact_secret(f"Telegram network error: {reason}", config.bot_token)
        ) from None

    if status != 200:
        raise TelegramAlertError(
            redact_secret(f"Telegram API unexpected HTTP {status}", config.bot_token)
        )
    try:
        parsed = json.loads(raw_resp) if raw_resp else {}
    except json.JSONDecodeError:
        raise TelegramAlertError("Telegram API returned invalid JSON") from None
    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        desc = parsed.get("description", "unknown error") if isinstance(parsed, dict) else "invalid response"
        raise TelegramAlertError(
            redact_secret(f"Telegram API rejected message: {desc}", config.bot_token)
        )
    return parsed


def main(
    argv: list[str] | None = None,
    *,
    env_file: Path | None = DEFAULT_TOOLS_ENV_PATH,
    environ: Mapping[str, str] | None = None,
    stdin_text: str | None = None,
    bridge_state_path: Path = DEFAULT_BRIDGE_STATE_PATH,
    opener: Any = None,
) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Pure-stdlib Telegram alert hook for marzneshin passive cluster watchdog. "
            "Credentials are read strictly from environment or tools/.env (never CLI flags)."
        )
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Send a single anonymized verification alert without reading stdin or querying VPN servers",
    )
    args = parser.parse_args(argv)

    if is_running_on_bridge(bridge_state_path):
        print(
            "[ERR] Zero-Emission violation: external Telegram alerting is strictly prohibited on a domestic bridge node",
            file=sys.stderr,
        )
        return 2

    try:
        config = resolve_telegram_config(env_file=env_file, environ=environ)
    except ValueError as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        return 1

    if args.test:
        payload_text = TEST_ALERT_MESSAGE
    else:
        payload_text = stdin_text if stdin_text is not None else sys.stdin.read()
        if not payload_text.strip():
            print("[ERR] Empty alert payload on stdin.", file=sys.stderr)
            return 1

    try:
        send_telegram_message(
            payload_text,
            config,
            bridge_state_path=bridge_state_path,
            opener=opener,
        )
    except (TelegramAlertError, RuntimeError, ValueError) as exc:
        print(f"[ERR] {redact_secret(str(exc), config.bot_token)}", file=sys.stderr)
        return 1

    if args.test:
        print("[OK] Telegram test alert sent.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
