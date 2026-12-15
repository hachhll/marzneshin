# Spec Delta

## MODIFIED Requirements

### Requirement: Gitignored workstation `tools/.env` configuration for cluster aliases
The workstation watchdog (`tools/cluster_watch.py`) SHALL support loading cluster node aliases (`MARZNESHIN_WATCH_NODES`), protected user aliases (`MARZNESHIN_PROTECT_USERS`), optional alert command (`MARZNESHIN_ALERT_CMD`), and optional per-user warning threshold (`MARZNESHIN_USER_WARN_GB`, defaulting to `15.0`) from a local gitignored `tools/.env` file using stdlib parsing only, with precedence `CLI flags > process environment > tools/.env > fallback defaults`.

#### Scenario: `tools/.env` configures multi-exit node list without CLI flags
- **WHEN** `tools/.env` defines `MARZNESHIN_WATCH_NODES` with a bridge alias and multiple exit aliases and the administrator runs `tools/cluster_watch.py` without `--nodes`
- **THEN** the watchdog inspects all nodes listed in `tools/.env` instead of only the two-node fallback

#### Scenario: CLI flags and process environment override `tools/.env`
- **WHEN** `tools/.env` defines `MARZNESHIN_WATCH_NODES` or `MARZNESHIN_PROTECT_USERS` and the caller passes `--nodes`, `--protect-user`, or process environment variables
- **THEN** CLI flags take highest precedence over process environment variables, which take precedence over `tools/.env`

#### Scenario: Per-user traffic warning threshold is configurable via `tools/.env` or CLI
- **WHEN** `tools/.env` sets `MARZNESHIN_USER_WARN_GB=10` (or the caller passes `--user-warn-gb 10`) and a bridge user transfers `11 GB` in the active window
- **THEN** the watchdog flags that user as `[WARN]` using the configured `10 GB` threshold rather than the `15.0 GB` fallback

#### Scenario: Missing `tools/.env` falls back safely and unit tests stay isolated
- **WHEN** `tools/.env` does not exist or tests invoke the watchdog with an isolated `env_file` path
- **THEN** the watchdog falls back to default parameters without error and tests never read the workstation's live `tools/.env`

## ADDED Requirements

### Requirement: Complete anomaly alert triggers and exit codes
The workstation watchdog SHALL evaluate alert conditions across node health and bridge per-user statistics, staying silent when all checks are `[OK]` and triggering alerting on any node `WARN`, `CRIT`, `UNREACHABLE`, or `RESTARTED` status, any bridge user exceeding `user_warn_gb`, or any bridge `StatsService` error. It SHALL exit `0` on OK, `1` on warning-level findings (including `RESTARTED`, per-user traffic warning, or `StatsService` error), and `2` on `CRIT` or `UNREACHABLE`.

#### Scenario: Per-user traffic spike triggers alert even when all nodes are healthy
- **WHEN** all monitored nodes report `[OK]` and a bridge user's window traffic meets or exceeds `user_warn_gb`
- **THEN** the watchdog marks the user `[WARN]` in the report, triggers alerting, and exits with code `1`

#### Scenario: Unexpected container or host restart triggers alert
- **WHEN** a monitored node transitions to `[RESTARTED]` due to a changed container start timestamp or reset kernel counters
- **THEN** the watchdog triggers alerting with the restart reason and exits with code `1`

#### Scenario: Bridge `StatsService` failure triggers alert without failing passive OS checks
- **WHEN** the bridge loopback stats query times out or returns an error status while passive OS/Docker checks succeed
- **THEN** the watchdog keeps passive node assessments intact, triggers alerting for the stats failure, and exits with code `1`

#### Scenario: Healthy run remains silent on alert channels
- **WHEN** all nodes are `[OK]`, bridge `StatsService` succeeds, and all users are below `user_warn_gb`
- **THEN** the watchdog writes nothing to the incident log, does not invoke the alert command, and exits with code `0`

### Requirement: Bounded local incident log prior to alert dispatch
Whenever an alert condition is detected, the watchdog SHALL sanitize the report (redacting IPv4 addresses and UUIDs) and atomically persist it to a bounded local incident log (`~/.cache/marzneshin-watch/alerts.log`, retaining at most the latest 20 incidents) before invoking any external alert command, so pre-reset metrics from `--reset-stats` runs are preserved even when external delivery fails or is unconfigured.

#### Scenario: Pre-reset metrics are preserved locally when Telegram delivery fails
- **WHEN** a `--reset-stats` run detects an anomaly and the configured alert command returns a non-zero exit code or times out
- **THEN** the sanitized report with the pre-reset window counters is already persisted in `alerts.log`, the delivery failure is reported to stderr without retry loops, and the snapshot update remains intact

#### Scenario: Incident log size stays strictly bounded across repeated anomalies
- **WHEN** more than 20 anomaly incidents are recorded over time
- **THEN** `alerts.log` atomically retains only the 20 most recent incidents without unbounded disk growth

### Requirement: Pure-stdlib workstation Telegram alert hook
The repository SHALL provide a pure-stdlib alert script (`tools/alert_telegram.py`) that reads sanitized report text from `stdin`, loads `MARZNESHIN_TG_BOT_TOKEN`, `MARZNESHIN_TG_CHAT_ID`, and optional `MARZNESHIN_TG_PROXY` only from process env or `tools/.env`, refuses execution on `bridge` nodes, sends a single `10s`-timeout `sendMessage` request truncated to `4096` chars with zero retries and token-redacted errors, and supports `--test`.

#### Scenario: Telegram hook sends sanitized alert using `tools/.env` credentials
- **WHEN** `tools/alert_telegram.py` receives a sanitized report on `stdin` with valid `MARZNESHIN_TG_BOT_TOKEN` and `MARZNESHIN_TG_CHAT_ID` in `tools/.env`
- **THEN** it issues a single HTTPS `sendMessage` request with a `10s` timeout, truncates payloads exceeding `4096` characters safely, and exits `0`

#### Scenario: Telegram hook never leaks bot token in error messages and never retries
- **WHEN** the Telegram API returns an HTTP error or network timeout
- **THEN** `tools/alert_telegram.py` exits non-zero immediately without retrying and prints an error message that contains no bot token characters

#### Scenario: Telegram hook refuses execution on a domestic bridge node
- **WHEN** `tools/alert_telegram.py` is invoked on a host whose `/var/lib/marzneshin/state.json` has `mode: "bridge"`
- **THEN** it aborts with a Zero-Emission error before opening any outbound network socket

#### Scenario: One-shot `--test` mode verifies bot configuration safely
- **WHEN** the administrator runs `python3 tools/alert_telegram.py --test` on the workstation
- **THEN** it sends a single anonymized test notification confirming delivery without querying VPN servers

### Requirement: Hardened workstation systemd user timer template
`tools/cluster_watch.py --print-systemd-example` SHALL emit a workstation-only `systemd --user` service and timer template invoking `--reset-stats` with `tools/.env` defaults, `Wants=network-online.target`, `After=network-online.target`, `SuccessExitStatus=0 1 2`, `OnUnitActiveSec=3h30m`, `RandomizedDelaySec=15m`, and `Persistent=true`.

#### Scenario: Systemd template handles scheduled reset and non-zero watchdog exit codes cleanly
- **WHEN** the administrator inspects `python3 tools/cluster_watch.py --print-systemd-example`
- **THEN** the printed service unit runs `cluster_watch.py --reset-stats`, waits for `network-online.target`, treats exit codes `0`, `1`, and `2` as expected completion statuses, and includes zero hardcoded secrets or server IPs

### Requirement: Admin console incident log viewing and alert testing
`tools/vpn_admin.py` SHALL expose viewing recent `alerts.log` entries and running a one-shot Telegram alert `--test` check under its Diagnostics submenu while keeping manual read-only cluster watch non-resetting.

#### Scenario: Admin console displays recent alerts and runs test notification
- **WHEN** the administrator opens `[11] Diagnostics` in `tools/vpn_admin.py` and chooses to inspect recent alerts or test alerting
- **THEN** the console displays recent sanitized entries from `alerts.log` (or a clear message when empty) or executes the configured alert hook's `--test` check without mutating server state
