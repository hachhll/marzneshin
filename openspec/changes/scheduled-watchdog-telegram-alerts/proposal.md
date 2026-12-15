# Proposal

## Why

Running `tools/cluster_watch.py --reset-stats` on a recurring schedule currently resets in-memory `StatsService` traffic counters and updates `nstat` baselines without guaranteeing visibility into every anomaly: `dispatch_alert_if_needed()` only triggers on node `WARN`/`CRIT`/`UNREACHABLE` statuses and stays silent on per-user traffic spikes (`>= 15 GB`), `StatsService` failures, and unexpected `RESTARTED` events, while no local incident log preserves pre-reset metrics if external notification fails. Implementing Phase 2 workstation alerting with a stdlib Telegram hook, bounded local incident log, and hardened `systemd --user` timer makes scheduled `--reset-stats` monitoring safe and actionable without touching any server.

## What Changes

- **Complete Phase 2 alert triggers in `tools/cluster_watch.py`:**
  - Trigger silent-on-OK alerting when any node is `WARN`, `CRIT`, `UNREACHABLE`, or `RESTARTED`, when any bridge user exceeds `user_warn_gb` (default `15.0 GB`, overridable via `MARZNESHIN_USER_WARN_GB` in `tools/.env`), or when bridge `StatsService` returns an error/unavailable status.
  - Align watchdog exit codes (`0` = OK, `1` = WARN / `RESTARTED` / per-user traffic warn / `StatsService` error, `2` = CRIT / UNREACHABLE) and surface alert-hook execution failures cleanly without retry loops or blocking snapshot updates.
- **Bounded local incident log (`~/.cache/marzneshin-watch/alerts.log`):**
  - Before invoking `--alert-cmd`, atomically record each sanitized incident report (IPv4 and UUID redacted) in a bounded local log keeping the most recent 20 incidents so pre-reset metrics are preserved even during Telegram or network outages.
- **Pure-stdlib Telegram alert hook (`tools/alert_telegram.py`):**
  - Read sanitized report text from `stdin` and load `MARZNESHIN_TG_BOT_TOKEN`, `MARZNESHIN_TG_CHAT_ID`, and optional `MARZNESHIN_TG_PROXY` strictly from process env or gitignored `tools/.env` (`chmod 600`), never from CLI arguments.
  - Enforce Zero-Emission guard (refuse execution on bridge nodes), 10s request timeout, zero retries, Telegram 4096-character truncation, token redaction in all error output, and a `--test` mode for one-shot verification.
- **Hardened workstation `systemd --user` template & `vpn_admin.py` integration:**
  - Update `cluster_watch.py --print-systemd-example` to run `--reset-stats` using `tools/.env` defaults, `Wants/After=network-online.target`, `SuccessExitStatus=0 1 2`, `OnUnitActiveSec=3h30m`, `RandomizedDelaySec=15m`, and `Persistent=true`.
  - Add recent `alerts.log` viewing and one-shot Telegram alert test actions under `[11] Diagnostics` in `tools/vpn_admin.py`.
  - Document placeholder variables in `tools/.env.example` and operational setup in `README.md`.

## Capabilities

### New Capabilities
<!-- None: Phase 2 scheduled alerting, bounded incident logging, and workstation Telegram alert dispatch extend the existing passive-cluster-watchdog capability. -->

### Modified Capabilities
- `passive-cluster-watchdog`: Expand Phase 2 alerting triggers (`RESTARTED`, per-user byte threshold, `StatsService` error), add bounded local incident persistence prior to alert dispatch, define the pure-stdlib workstation Telegram alert hook (`tools/alert_telegram.py`) with token-safe error handling and `tools/.env` configuration, and expose incident log viewing/testing in `tools/vpn_admin.py`.

## Impact

- **Server nodes (`mos`, `exit-*`):** Zero changes (no deployments, no outbound connections, zero disk writes on servers).
- **Workstation tools:** Updates to `tools/cluster_watch.py`, `tools/vpn_admin.py`, `tools/.env.example`; new executable stdlib script `tools/alert_telegram.py`.
- **Tests & Docs:** Expanded unit tests in `tests/test_passive_cluster_watchdog.py`, `tests/test_vpn_admin.py`, and new unit tests `tests/test_alert_telegram.py`; updated Phase 2 instructions in `README.md`.
- **Non-goals:** Daily "all OK" heartbeat notifications and Phase 3 `--auto-quarantine` remain disabled/unchanged.
