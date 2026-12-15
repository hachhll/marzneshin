"""Unit tests for tools/alert_telegram.py (pure stdlib, mocked HTTP transport)."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tools.alert_telegram import (
    DEFAULT_TELEGRAM_TIMEOUT,
    TELEGRAM_MAX_MESSAGE_LEN,
    TEST_ALERT_MESSAGE,
    TelegramAlertError,
    TelegramConfig,
    main,
    resolve_telegram_config,
    send_telegram_message,
    truncate_telegram_message,
)


class _FakeHTTPResponse:
    def __init__(self, body: dict, status: int = 200) -> None:
        self._raw = json.dumps(body).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_exc) -> None:
        return None


def test_telegram_config_precedence_and_missing(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'MARZNESHIN_TG_BOT_TOKEN="111:file_secret_token"',
                'MARZNESHIN_TG_CHAT_ID="12345"',
                'MARZNESHIN_TG_PROXY="http://proxy.example:8080"',
            ]
        ),
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    cfg_file = resolve_telegram_config(env_file=env_file, environ={})
    assert cfg_file == TelegramConfig(
        bot_token="111:file_secret_token",
        chat_id="12345",
        proxy_url="http://proxy.example:8080",
    )

    cfg_env = resolve_telegram_config(
        env_file=env_file,
        environ={
            "MARZNESHIN_TG_BOT_TOKEN": "222:env_secret_token",
            "MARZNESHIN_TG_CHAT_ID": "99999",
        },
    )
    assert cfg_env.bot_token == "222:env_secret_token"
    assert cfg_env.chat_id == "99999"
    assert cfg_env.proxy_url == "http://proxy.example:8080"

    with pytest.raises(ValueError, match="MARZNESHIN_TG_BOT_TOKEN"):
        resolve_telegram_config(env_file=tmp_path / "missing.env", environ={})


def test_send_sanitized_and_truncated_alert_from_stdin(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        'MARZNESHIN_TG_BOT_TOKEN="555:SUPER_SECRET_TOKEN_XYZ"\nMARZNESHIN_TG_CHAT_ID="777"\n',
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    captured: list[tuple[urllib.request.Request, int]] = []

    class FakeOpener:
        def open(self, req: urllib.request.Request, timeout: int = 0):
            captured.append((req, timeout))
            return _FakeHTTPResponse({"ok": True, "result": {"message_id": 1}})

    huge_payload = (
        "WARN 198.51.100.42 uuid 11111111-1111-4111-8111-111111111111 " + ("A" * 5000)
    )
    rc = main(
        [],
        env_file=env_file,
        environ={},
        stdin_text=huge_payload,
        bridge_state_path=tmp_path / "no-bridge.json",
        opener=FakeOpener(),
    )
    assert rc == 0
    assert len(captured) == 1  # strictly 1 request, 0 retries
    req, timeout = captured[0]
    assert timeout == DEFAULT_TELEGRAM_TIMEOUT == 10
    assert req.full_url == "https://api.telegram.org/bot555:SUPER_SECRET_TOKEN_XYZ/sendMessage"
    body = json.loads(req.data.decode("utf-8"))
    assert body["chat_id"] == "777"
    assert body["disable_web_page_preview"] is True
    assert len(body["text"]) <= TELEGRAM_MAX_MESSAGE_LEN
    assert body["text"].endswith("...[truncated]")
    assert "198.51.100.42" not in body["text"]
    assert "11111111-1111-4111-8111-111111111111" not in body["text"]


def test_error_handling_redacts_token_and_never_retries(tmp_path: Path, capsys) -> None:
    secret = "999:VERY_SECRET_BOT_TOKEN_12345"
    env_file = tmp_path / ".env"
    env_file.write_text(
        f'MARZNESHIN_TG_BOT_TOKEN="{secret}"\nMARZNESHIN_TG_CHAT_ID="42"\n',
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    # 1. HTTP error containing token in URL & body
    attempts: list[int] = []

    class FailingHTTPOpener:
        def open(self, req: urllib.request.Request, timeout: int = 0):
            attempts.append(1)
            raise urllib.error.HTTPError(
                url=req.full_url,
                code=401,
                msg="Unauthorized",
                hdrs=None,
                fp=io.BytesIO(f"bad token {secret}".encode("utf-8")),
            )

    rc_http = main(
        [],
        env_file=env_file,
        environ={},
        stdin_text="WARN test",
        bridge_state_path=tmp_path / "missing.json",
        opener=FailingHTTPOpener(),
    )
    err_http = capsys.readouterr().err
    assert rc_http == 1
    assert len(attempts) == 1
    assert secret not in err_http
    assert "<REDACTED_TOKEN>" in err_http
    assert "401" in err_http

    # 2. Network timeout containing token in exception text
    attempts.clear()

    class FailingTimeoutOpener:
        def open(self, req: urllib.request.Request, timeout: int = 0):
            attempts.append(1)
            raise urllib.error.URLError(f"timed out calling {req.full_url}")

    rc_net = main(
        [],
        env_file=env_file,
        environ={},
        stdin_text="WARN test",
        bridge_state_path=tmp_path / "missing.json",
        opener=FailingTimeoutOpener(),
    )
    err_net = capsys.readouterr().err
    assert rc_net == 1
    assert len(attempts) == 1
    assert secret not in err_net
    assert "<REDACTED_TOKEN>" in err_net


def test_bridge_guard_aborts_before_network_call(tmp_path: Path, capsys) -> None:
    bstate = tmp_path / "state.json"
    bstate.write_text(json.dumps({"mode": "bridge"}), encoding="utf-8")

    env_file = tmp_path / ".env"
    env_file.write_text(
        'MARZNESHIN_TG_BOT_TOKEN="111:tok"\nMARZNESHIN_TG_CHAT_ID="222"\n',
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    called: list[bool] = []

    class ShouldNotRunOpener:
        def open(self, req, timeout=0):
            called.append(True)
            return _FakeHTTPResponse({"ok": True})

    rc = main(
        ["--test"],
        env_file=env_file,
        environ={},
        bridge_state_path=bstate,
        opener=ShouldNotRunOpener(),
    )
    err = capsys.readouterr().err
    assert rc == 2
    assert "Zero-Emission" in err
    assert called == []

    with pytest.raises(RuntimeError, match="Zero-Emission"):
        send_telegram_message(
            "hello",
            TelegramConfig(bot_token="111:tok", chat_id="222"),
            bridge_state_path=bstate,
            opener=ShouldNotRunOpener(),
        )
    assert called == []


def test_one_shot_test_mode_and_proxy_handler(tmp_path: Path, monkeypatch, capsys) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        'MARZNESHIN_TG_BOT_TOKEN="111:tok"\nMARZNESHIN_TG_CHAT_ID="222"\nMARZNESHIN_TG_PROXY="http://proxy.example:8080"\n',
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    # Verify --test sends TEST_ALERT_MESSAGE without touching stdin
    sent_bodies: list[dict] = []

    class FakeOpener:
        def open(self, req: urllib.request.Request, timeout: int = 0):
            sent_bodies.append(json.loads(req.data.decode("utf-8")))
            return _FakeHTTPResponse({"ok": True})

    rc = main(
        ["--test"],
        env_file=env_file,
        environ={},
        bridge_state_path=tmp_path / "missing.json",
        opener=FakeOpener(),
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "[OK]" in out
    assert len(sent_bodies) == 1
    assert sent_bodies[0]["text"] == TEST_ALERT_MESSAGE

    # Verify ProxyHandler is constructed when proxy_url is provided
    captured_handlers: list = []

    def fake_build_opener(*handlers):
        captured_handlers.extend(handlers)
        return FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    cfg = resolve_telegram_config(env_file=env_file, environ={})
    send_telegram_message("ping", cfg, bridge_state_path=tmp_path / "missing.json")
    assert any(isinstance(h, urllib.request.ProxyHandler) for h in captured_handlers)
    assert len(truncate_telegram_message("x" * 6000)) == TELEGRAM_MAX_MESSAGE_LEN

    # Verify ok: false from Telegram raises TelegramAlertError
    class RejectOpener:
        def open(self, req, timeout=0):
            return _FakeHTTPResponse({"ok": False, "description": "chat not found"})

    with pytest.raises(TelegramAlertError, match="chat not found"):
        send_telegram_message(
            "ping",
            TelegramConfig(bot_token="111:tok", chat_id="222"),
            bridge_state_path=tmp_path / "missing.json",
            opener=RejectOpener(),
        )
