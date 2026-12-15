# Tasks

## 1. Watchdog Alert Triggers, Bounded Incident Log, and `tools/.env` Threshold (`tools/cluster_watch.py`)

- [x] 1.1 Add `evaluate_alert_triggers()`, `--user-warn-gb` / `MARZNESHIN_USER_WARN_GB` precedence (`CLI > env > tools/.env > 15.0`), and aligned exit codes (`0` OK, `1` WARN/`RESTARTED`/user-traffic warn/`StatsService` error, `2` CRIT/`UNREACHABLE`) in `tools/cluster_watch.py`; verify trigger and exit-code scenarios (including updating the `RESTARTED` exit-code assertion) via `.venv/bin/python -m pytest tests/test_passive_cluster_watchdog.py -v`.
- [x] 1.2 Add atomic bounded incident logging (`DEFAULT_ALERT_LOG_PATH = ~/.cache/marzneshin-watch/alerts.log`, `--alert-log`, cap 20 incidents, mode `0600`) written with IPv4/UUID-redacted report text before invoking `--alert-cmd`, plus non-retrying failure handling if `--alert-cmd` exits non-zero or times out; verify persistence-on-failure, 20-entry cap, and silent-on-OK behavior via unit tests in `tests/test_passive_cluster_watchdog.py`.
- [x] 1.3 Update `SYSTEMD_TIMER_EXAMPLE` in `tools/cluster_watch.py` (`--reset-stats`, `Wants=network-online.target`, `After=network-online.target`, `SuccessExitStatus=0 1 2`, `OnUnitActiveSec=3h30m`, `RandomizedDelaySec=15m`, `Persistent=true`) and placeholder keys in `tools/.env.example` (`MARZNESHIN_USER_WARN_GB`, `MARZNESHIN_TG_BOT_TOKEN`, `MARZNESHIN_TG_CHAT_ID`, `MARZNESHIN_TG_PROXY`); verify `python3 tools/cluster_watch.py --print-systemd-example` output and `.env` tests pass.

## 2. Pure-Stdlib Telegram Alert Hook (`tools/alert_telegram.py`)

- [x] 2.1 Implement executable `tools/alert_telegram.py` using Python stdlib only: read sanitized text from `stdin`, load `MARZNESHIN_TG_BOT_TOKEN`, `MARZNESHIN_TG_CHAT_ID`, and optional `MARZNESHIN_TG_PROXY` strictly from process env or `tools/.env` (never CLI args), enforce `is_running_on_bridge()` Zero-Emission guard, send a single `10s`-timeout `sendMessage` request with zero retries and `4096`-char truncation, redact the bot token from all error messages, and support `--test`; verify all behaviors with mocked HTTP transport in new `tests/test_alert_telegram.py` via `.venv/bin/python -m pytest tests/test_alert_telegram.py -v`.

## 3. Admin Console Alert Inspection & Documentation (`tools/vpn_admin.py`, `README.md`)

- [x] 3.1 Extend `[11] Diagnostics` in `tools/vpn_admin.py` with options to view recent entries from `alerts.log` (handling empty/missing files cleanly) and trigger the one-shot Telegram alert `--test` check while keeping manual watch (`11 -> 1`) non-resetting; verify menu flows via mocked unit tests in `tests/test_vpn_admin.py` (`.venv/bin/python -m pytest tests/test_vpn_admin.py -v`).
- [x] 3.2 Update Phase 2 scheduled monitoring instructions in `README.md` (configuring `tools/.env`, `alert_telegram.py --test`, `systemd --user` installation, `SSH_AUTH_SOCK` / `BatchMode=yes` note, and `alerts.log` inspection) and verify all documented commands match actual CLI flags (`--help`).

## 4. End-to-End Local Verification

- [x] 4.1 Run the full local test suite (`.venv/bin/python -m pytest tests/ -v`), check `python3 tools/cluster_watch.py --help`, `python3 tools/alert_telegram.py --help`, and `python3 tools/vpn_admin.py --help` with zero third-party dependencies, and confirm `git check-ignore tools/.env` and zero live secrets in tracked files.
