# Design

## Context

See [proposal.md](./proposal.md) for motivation and scope. `tools/cluster_watch.py` already implements Phase 1 passive SSH polling (`flock`, `8s`/`15s` timeouts, zero retries, atomic local `snapshot.json`, `tools/.env` loading, IPv4/UUID redaction, and the `is_running_on_bridge()` Zero-Emission guard). `tools/vpn_admin.py` delegates its `[11] Diagnostics` submenu directly to `cluster_watch.main()`.

This change completes Phase 2 (scheduled workstation `--reset-stats` polling with silent-on-OK Telegram alerting and local incident persistence) purely in workstation Python stdlib tooling with zero server-side edits, zero outbound emission on `mos`, and zero changes to the local workstation VPN configuration.

```text
Workstation (systemd --user timer: 3h30m + 15m jitter, Persistent=true)
  |  Wants/After=network-online.target | SuccessExitStatus=0 1 2
  v
tools/cluster_watch.py --reset-stats  [flock -> skip if already running]
  |
  +--> SSH (BatchMode=yes, 8s/15s, 0 retries) --> mos:bridge (+ StatsService -reset=true)
  +--> SSH (BatchMode=yes, 8s/15s, 0 retries) --> exit-*     (passive OS/Docker only)
  |
  v
evaluate_alert_triggers(assessments, bridge_metrics, thresholds)
  |- Node status in (RESTARTED, WARN, CRIT, UNREACHABLE)
  |- Any bridge user total >= user_warn_gb (default 15.0, MARZNESHIN_USER_WARN_GB)
  |- Bridge user_stats_status not in ("ok", "skipped")
  |
  +--> Atomic save: ~/.cache/marzneshin-watch/snapshot.json
  |
  +--> IF triggered (silent on OK):
         |
         +--> 1) sanitize_alert_text() [strip IPv4 & UUID]
         +--> 2) record_incident_atomic() -> ~/.cache/marzneshin-watch/alerts.log (cap 20, chmod 0600)
         +--> 3) dispatch_alert_if_needed() -> MARZNESHIN_ALERT_CMD (tools/alert_telegram.py)
                   |
                   +--> stdin -> load MARZNESHIN_TG_BOT_TOKEN/CHAT_ID/(PROXY) from tools/.env
                   +--> guard: refuse on bridge node
                   +--> single HTTPS POST sendMessage (timeout 10s, 0 retries, <= 4096 chars)
                   +--> redact token from any exception/stderr
```

## Goals / Non-Goals

**Goals:**
- Ensure every scheduled `--reset-stats` anomaly (node issues, unexpected `RESTARTED`, per-user traffic `>= user_warn_gb`, or `StatsService` error) is persisted locally before resetting visibility and forwarded to Telegram.
- Keep all workstation tooling pure Python stdlib with strict `0600` secret isolation in gitignored `tools/.env`, zero retry storms, and zero token leaks.
- Make `systemd --user` operation predictable (`SuccessExitStatus=0 1 2`, `network-online.target`) and allow inspecting recent incidents and testing alerts from `tools/vpn_admin.py`.

**Non-Goals:**
- Deploying any changes to `mos` or German `exit-*` servers.
- Sending periodic "all OK" heartbeat messages or enabling Phase 3 `--auto-quarantine`.
- Auto-detecting, reading, or modifying the workstation's `/etc/sing-box/config.json` or local proxy listeners.
- Adding third-party Python dependencies (`requests`, `python-telegram-bot`, etc.).

## Decisions

### 1. Unified Alert Trigger Evaluation & Aligned Exit Codes (`tools/cluster_watch.py`)
- **Decision:** Introduce a focused helper (`evaluate_alert_triggers(assessments, bridge_metrics, thresholds) -> list[str]`) that returns non-empty trigger reasons whenever:
  1. any node `assessment.status` is in `("RESTARTED", "WARN", "CRIT", "UNREACHABLE")`,
  2. `bridge_metrics` is reachable and `user_stats_status` is not in `("ok", "skipped")`, or
  3. any bridge user's `uplink + downlink` bytes meet or exceed `thresholds.user_warn_gb` (configurable via `--user-warn-gb` > `MARZNESHIN_USER_WARN_GB` > `15.0`).
  Align exit codes to `2` (`CRIT`/`UNREACHABLE`), `1` (`WARN`/`RESTARTED`/user-traffic warn/`StatsService` error), and `0` (all OK).
- **Rationale:** Currently `dispatch_alert_if_needed()` only inspects `assessment.status in ("WARN", "CRIT", "UNREACHABLE")`, allowing per-user traffic spikes, `StatsService` failures, and unexpected restarts to be silently erased on `--reset-stats`. Returning `1` on all warning-level conditions gives callers and `systemd` a consistent severity contract (paired with `SuccessExitStatus=0 1 2`).
- **Alternatives Considered:** Keeping `exit_code == 0` for `RESTARTED` while still firing alerts. Rejected because diverging exit codes from alert triggers confuses manual/cron diagnostics; updating the single unit-test expectation for `RESTARTED` makes the contract uniform.

### 2. Built-In Bounded Local Incident Log Before External Dispatch (`~/.cache/marzneshin-watch/alerts.log`)
- **Decision:** Persist each triggered, already-sanitized (`sanitize_alert_text`) report into `~/.cache/marzneshin-watch/alerts.log` (overwritable via `--alert-log`, mode `0600`, max `20` incidents separated by a clear entry marker) using temp-file + `os.replace()` **before** running `--alert-cmd`. If `--alert-cmd` fails (non-zero exit, missing executable, or `10s` timeout), print a concise warning to `stderr` without retrying and without aborting snapshot persistence.
- **Rationale:** Because `--reset-stats` clears Xray's in-memory counters during the SSH read, persisting the incident report inside `cluster_watch.py` before invoking an external hook guarantees that pre-reset metrics survive Telegram outages, misconfigured tokens, or offline workstation states. Capping at 20 incidents guarantees bounded local disk usage (`< 100 KB`).
- **Alternatives Considered:** Letting `tools/alert_telegram.py` write `alerts.log`. Rejected because if `MARZNESHIN_ALERT_CMD` is unset, broken, or times out, no incident record would be saved.

### 3. Pure-Stdlib Telegram Hook with Strict Secret Hygiene (`tools/alert_telegram.py`)
- **Decision:** Implement `tools/alert_telegram.py` using only Python stdlib (`argparse`, `json`, `os`, `sys`, `urllib.request`, `urllib.error`), reusing `load_tools_env()` and `is_running_on_bridge()` from `tools/cluster_watch.py`.
  - Load `MARZNESHIN_TG_BOT_TOKEN`, `MARZNESHIN_TG_CHAT_ID`, and optional `MARZNESHIN_TG_PROXY` from process env > `tools/.env` (`chmod 600` check), with **zero** CLI flags for secrets (preventing exposure in `ps`).
  - Send a single `POST https://api.telegram.org/bot<TOKEN>/sendMessage` JSON payload with `timeout=10`, zero retries, `disable_web_page_preview=True`, and plain text truncated to `<= 4096` characters (appending `\n...[truncated]` when trimmed).
  - If `MARZNESHIN_TG_PROXY` is set (explicitly by the user), attach `urllib.request.ProxyHandler({"https": proxy, "http": proxy})`; otherwise use default OS/env networking without probing local ports.
  - Sanitize every caught `HTTPError`, `URLError`, or generic exception by replacing any occurrence of the bot token with `<REDACTED_TOKEN>` before writing to `stderr`.
  - Support `--test` to send a single anonymized workstation verification message (`[TEST] marzneshin passive cluster watchdog alert channel OK`).
- **Rationale:** Zero third-party dependencies keeps workstation maintenance trivial and matches `tools/cluster_watch.py` and `tools/vpn_admin.py`. Plain text (no fragile Markdown escaping) prevents Telegram HTTP 400 errors on characters like `_`, `[`, `]`, `*` present in status tables.
- **Alternatives Considered:** Shell script using `curl`. Rejected because `curl` arguments/verbose errors risk leaking the bot token, lacks clean unit testability in `pytest`, and duplicates `.env` parsing and bridge-guard logic.

### 4. Hardened `systemd --user` Template & `tools/vpn_admin.py` Diagnostics Integration
- **Decision:** Update `SYSTEMD_TIMER_EXAMPLE` in `tools/cluster_watch.py` to:
  - rely on `tools/.env` (no hardcoded `--nodes` or `--alert-cmd` flags in the unit file) and run `python3 /path/to/marzneshin/tools/cluster_watch.py --reset-stats`,
  - declare `Wants=network-online.target`, `After=network-online.target`, and `SuccessExitStatus=0 1 2`,
  - keep `OnBootSec=15m`, `OnUnitActiveSec=3h30m`, `RandomizedDelaySec=15m`, and `Persistent=true`.
  In `tools/vpn_admin.py` `[11] Diagnostics`, add:
  - `4. View recent alerts (alerts.log)` (reads local `DEFAULT_ALERT_LOG_PATH`, prints recent incidents or an empty-state note),
  - `5. Test Telegram alert hook (--test)` (invokes `alert_telegram.py --test` or configured alert test cleanly without SSH calls).
  Keep option `1. Passive cluster watch` strictly non-resetting so ad-hoc manual checks never fragment the scheduled 3.5h stats windows.
- **Rationale:** Consolidates routine inspection and alert verification in the same console already used by the administrator, while keeping `tools/cluster_watch.py` standalone for `systemd --user`.
- **Alternatives Considered:** Running a timer on a foreign exit node. Rejected because it would require distributing SSH private keys capable of reaching `mos` onto an exit server.

## Risks / Trade-offs

- **[Workstation wake-from-sleep race with `Persistent=true`] -> Mitigation:** `Wants/After=network-online.target` delays execution during normal boot, and if a single resume tick fires before Wi-Fi/VPN reconnects, `ConnectTimeout=8s` with 0 retries fails fast once, records the event in `alerts.log`, and resumes normally on the next tick without creating reconnect storms.
- **[Passphrase-protected SSH key in `systemd --user` session] -> Mitigation:** Document in `README.md` that `BatchMode=yes` requires either a dedicated unencrypted workstation SSH key or a user-level `ssh-agent` (`SSH_AUTH_SOCK`) visible to `systemd --user`, and verify via `systemctl --user start marzneshin-watch.service` before enabling the timer.
- **[Single `[RESTARTED]` alert after intentional admin deploy] -> Mitigation:** Expected and useful as an end-to-end confirmation that alerting works; because the timer runs every `3h30m`, it produces at most one notification per restart with zero spam loops.
- **[Telegram API blocked or unreachable without proxy] -> Mitigation:** `alerts.log` is always written first so pre-reset metrics are preserved locally; `MARZNESHIN_TG_PROXY` in `tools/.env` allows explicit user-configured proxy routing without touching or probing host VPN configs.
- **[Token leakage in `urllib` exceptions] -> Mitigation:** Dedicated token-redaction helper strips the raw token from any error text before printing to `stderr`, covered by dedicated unit tests.

## Migration Plan

1. Implement code and unit tests locally via `/openspec-apply` and verify `.venv/bin/python -m pytest tests/ -v`.
2. On the workstation, add `MARZNESHIN_ALERT_CMD`, `MARZNESHIN_TG_BOT_TOKEN`, `MARZNESHIN_TG_CHAT_ID` (and optional `MARZNESHIN_USER_WARN_GB` / `MARZNESHIN_TG_PROXY`) to `tools/.env` (`chmod 600`).
3. Verify one-shot Telegram delivery via `python3 tools/alert_telegram.py --test` (or `vpn_admin.py` -> `[11] -> 5`).
4. Install `~/.config/systemd/user/marzneshin-watch.service` and `.timer` from `python3 tools/cluster_watch.py --print-systemd-example`, run `systemctl --user daemon-reload`, execute one manual trigger (`systemctl --user start marzneshin-watch.service`), verify `journalctl --user -u marzneshin-watch.service`, and enable the timer (`systemctl --user enable --now marzneshin-watch.timer`).
5. **Rollback:** `systemctl --user disable --now marzneshin-watch.timer`, remove the user unit files, and unset `MARZNESHIN_ALERT_CMD` in `tools/.env`. Zero server rollback is needed.
