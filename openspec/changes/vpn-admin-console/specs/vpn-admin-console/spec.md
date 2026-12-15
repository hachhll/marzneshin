# Spec: vpn-admin-console

## Purpose

Provides an interactive, pure-stdlib workstation administration console (`tools/vpn_admin.py`) that unifies bridge user/device lifecycle management, centralized local bundle distribution (`~/vpn-distrib/`), upstream migration, and passive cluster diagnostics via `tools/cluster_watch.py` over SSH without breaking Zero-Emission or Zero-Surface invariants.

## ADDED Requirements

### Requirement: Interactive pure-stdlib workstation admin console (`tools/vpn_admin.py`)
The workstation SHALL provide an interactive console `tools/vpn_admin.py` using strictly the Python standard library, sharing `tools/.env` (`MARZNESHIN_WATCH_NODES`, `MARZNESHIN_PROTECT_USERS`, `MARZNESHIN_EXPORT_DIR` defaulting to `~/vpn-distrib`) with precedence `CLI flags > env > tools/.env > defaults`, and supporting `--dry-run`.

#### Scenario: Console starts with shared `tools/.env` configuration and zero external dependencies
- **WHEN** the administrator launches `python3 tools/vpn_admin.py` on a workstation with Python 3 and `tools/.env` configured
- **THEN** the console parses the bridge SSH alias and exit aliases from `MARZNESHIN_WATCH_NODES`, protected users from `MARZNESHIN_PROTECT_USERS`, and export root from `MARZNESHIN_EXPORT_DIR`, displaying the main menu without requiring any `pip`-installed UI libraries

#### Scenario: Dry-run mode previews mutations without side effects
- **WHEN** the administrator runs `tools/vpn_admin.py --dry-run` and walks through a mutating action
- **THEN** the console displays the exact SSH command and target export directory it would use without executing remote mutations or writing local files

### Requirement: Role-aware interactive account and device management over SSH
All mutations in `tools/vpn_admin.py` SHALL execute exclusively via SSH calls to the bridge's `sudo ./script.sh` CLI. The interactive add wizard SHALL filter selectable profiles by the chosen upstream's role and suggest `kind`/`export_folder` defaults, and `disable`/`remove` on protected accounts (`MARZNESHIN_PROTECT_USERS` + `owner`) SHALL require typing the exact account name.

#### Scenario: Add wizard filters profiles by upstream role and suggests router defaults
- **WHEN** the administrator selects `kind=router` and picks a `media` upstream in the interactive add wizard
- **THEN** the wizard offers only `media`-compatible profiles (`media-router` as default, `media-selective`) and pre-fills `export_folder` as `routers/<name>`

#### Scenario: Protected account cannot be disabled or removed by accidental keypress
- **WHEN** the administrator attempts to `disable` or `remove` `owner` (or any alias in `MARZNESHIN_PROTECT_USERS`)
- **THEN** the console refuses a simple `y/N` confirmation and requires typing the exact account name before issuing the SSH command

### Requirement: Centralized dual storage and pluggable local bundle exporter
`mos:/root/vpn-credentials/users/<name>/` SHALL remain the authoritative source of truth. After `add`, `refresh`, `rotate`, or `sync-all`, `tools/vpn_admin.py` SHALL stream the bundle over SSH stdout through a `BundleExporter` interface whose `LocalExporter` validates against path traversal/symlinks, writes to `$MARZNESHIN_EXPORT_DIR/<export_folder>/` (`0700`/`0600`, outside Git), and generates a secret-free `README.md`.

#### Scenario: Local export rejects paths inside the Git repository or with path traversal
- **WHEN** `MARZNESHIN_EXPORT_DIR` resolves inside the repository working tree or a streamed archive member attempts `../` path traversal
- **THEN** `LocalExporter` aborts the export with an error and writes zero files to disk

#### Scenario: Account creation exports bundle locally with `README.md` and `0600` permissions
- **WHEN** the administrator creates `mather` (`profile=media-router`, `export_folder=routers/mather`)
- **THEN** `tools/vpn_admin.py` streams the bundle from `mos` into `~/vpn-distrib/routers/mather/` with `0700` directory and `0600` file permissions and writes a secret-free `README.md` summarizing `openwrt-outbound.json` and `openwrt-singbox.json`

### Requirement: Integrated upstream overview, migration, and passive cluster diagnostics
`tools/vpn_admin.py` SHALL include an upstreams view (`upstream list` and `upstream migrate`) and a passive diagnostics section reusing `tools/cluster_watch.py` (`watch`, `watch --reset-stats`) plus passive `sudo ./script.sh self-test` on a selected node, without altering `tools/cluster_watch.py`'s standalone CLI behavior or introducing active probes.

#### Scenario: Administrator runs passive cluster watch from inside the admin console
- **WHEN** the administrator chooses the passive cluster diagnostics action in `tools/vpn_admin.py`
- **THEN** the console invokes `cluster_watch` collection and assessment using the shared `tools/.env` nodes and prints the status table (`[OK]`/`[WARN]`/`[CRIT]` and per-user byte deltas) without leaving the console
