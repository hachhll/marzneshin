# Design: Interactive VPN Admin Console & Extended Client Profiles

## Context

See `proposal.md` for motivation. The bridge (`mos`) already manages multi-exit routing and per-user UUIDs atomically via `app/cli.py`, `app/bridge_state.py`, and `app/client/profile_generator.py` under `/opt/marzneshin`, while `tools/cluster_watch.py` performs passive zero-emission SSH health checks from the admin workstation using `tools/.env`.

Hard constraints shaping this design:
- **Zero-Emission on `mos`**: `mos` must never initiate outbound internet requests (including Google Drive uploads or package installs). All bundle export happens by pulling from `mos` to the workstation over SSH.
- **Zero-Surface**: No web UI, HTTP API, or `/sub/` endpoints; SSH CLI + workstation console only.
- **Repository Hygiene**: No secrets, UUIDs, live IPs, or generated client JSONs inside the Git repository.
- **Hard Security Invariants**: `ai-isolated` exits never host `media-selective` or `media-router` accounts; all generated profiles keep `fp=firefox`, manual `selector` (zero `urltest`), and unconditional QUIC/STUN/BitTorrent/`::/0`/HTTPS-DNS/telemetry blocks.

```text
+-------------------------------------------------------------------+
|  Workstation: tools/vpn_admin.py (Pure Python stdlib)             |
|  Config: tools/.env (MARZNESHIN_WATCH_NODES, PROTECT_USERS,       |
|                      MARZNESHIN_EXPORT_DIR=~/vpn-distrib)         |
+-------------------------------------------------------------------+
   |                          |                          |
   | BridgeSSHClient          | DiagnosticsBridge        | BundleExporter
   | (sudo ./script.sh ...)   | (cluster_watch.py API)   | (LocalExporter)
   v                          v                          v
+----------------------+   +----------------------+   +------------------+
| mos (Cascade Bridge) |   | mos + exit-* nodes   |   | ~/vpn-distrib/   |
| - /var/lib/marzneshin|   | - passive nstat/ss   |   | (chmod 700/600,  |
|   /state.json        |   | - docker/RAM/NTP     |   |  outside Git)    |
| - /root/vpn-         |   | - StatsService RAM   |   |  |- owner/       |
|   credentials/users/ |   |   deltas             |   |  |- fam/<user>/  |
| - stream tar stdout  |   +----------------------+   |  |- routers/<u>/ |
+----------------------+                              |  |- ai-users/<u>/|
                                                      |  `- README.md    |
                                                      +------------------+
```

## Goals / Non-Goals

**Goals:**
- Extend the server core (`app/bridge_state.py`, `app/client/profile_generator.py`, `app/cli.py`) with flat `kind` + `export_folder` metadata, `media-router` (OpenWrt `podkop` + `tproxy`), `macos` (`ai-owner` + `ai-user`) profiles, and `user rotate`.
- Provide an interactive, zero-dependency Python stdlib console (`tools/vpn_admin.py`) that manages accounts/devices, streams bundles to `~/vpn-distrib/`, generates `README.md`, migrates upstreams, and runs passive diagnostics via `tools/cluster_watch.py`.
- Keep `BundleExporter` abstracted so Google Drive (`rclone` / API) can be added later without changing the console or server core.

**Non-Goals:**
- Direct Google Drive / `rclone` upload implementation (deferred to a follow-up change).
- Hierarchical `user -> devices[]` nesting in `state.json` (explicitly using a flat user/device model).
- Automated `upstream add` / `upstream remove` provisioning from `vpn_admin.py` (upstreams are listed and migrated; initial server bootstrap remains via `./script.sh`).
- Modifying `tools/cluster_watch.py`'s standalone CLI interface or `systemd` timer behavior.

## Decisions

### 1. Flat Account Model with `kind` and `export_folder` (`app/bridge_state.py`)
- **Decision:** Keep every person, router, and standalone device as a flat entry under `state["users"][name]` with optional `kind` (`"person"` | `"router"` | `"device"`, default `"person"`) and `export_folder` (safe relative path, validated against leading `/`, `~`, `..`, and control characters; defaults to `owner`, `fam/<name>`, `routers/<name>`, or `ai-users/<name>`).
- **Rationale:** Preserves 1:1 compatibility with Xray `email` routing, `StatsService` per-user byte counters, `cluster_watch.py`, and `user disable/enable/assign/migrate`.
- **Alternatives Considered:** Nested `owner -> devices[]` schema—rejected because it complicates Xray stat correlation, isolation validation, and backward-compatible v2 state normalization.

### 2. `media-router` & `macos` Profile Generation (`app/client/profile_generator.py`)
- **Decision:**
  - Add `"media-router"` to `USER_PROFILES` (`app/bridge_state.py`) and `default_platforms_for_profile("media-router") -> ["openwrt"]`. `validate_bridge_isolation()` rejects `media-router` on `ai-isolated` upstreams identically to `media-selective`.
  - In `write_user_bundle()`, `media-router` writes `openwrt-outbound.json` (via `build_openwrt_outbound_profile`) and `openwrt-singbox.json` (via `build_media_router_singbox_profile`, reusing `build_singbox_profile(..., platform="openwrt", routing_mode="selective")` with `MEDIA_SELECTIVE_DOMAIN_SUFFIXES` and `TELEGRAM_DC_CIDRS`, no `links.txt`, no `.srs` overload).
  - Add `"macos"` to `SUPPORTED_SINGBOX_PLATFORMS`. `_build_singbox_inbounds("macos")` mirrors desktop `tun` + `mixed-in` (`127.0.0.1:2080`) while omitting `interface_name` (macOS `utun` interfaces are kernel-assigned) and omitting `override_android_vpn`/`package_name`.
  - `write_client_bundle()` (`ai-owner`) adds `macos-singbox.json` and `macos-singbox-selective.json`. `write_user_bundle()` (`ai-user`) adds `macos-ai-user.json` using `build_ai_user_profile(..., platform="macos", cache_file_path="cache.db")`.
- **Rationale:** Reuses existing hardened `build_singbox_profile` and `build_openwrt_outbound_profile` builders so all anti-leak invariants (`fp=firefox`, `selector`, QUIC/STUN/HTTPS-DNS/`::/0`/telemetry blocks) are inherited automatically.

### 3. Atomic UUID Rotation (`app/cli.py`)
- **Decision:** Add `user_rotate(state_path, *, name, data_dir, credentials_dir, fingerprint, xray_test_fn)` and CLI subcommand `user rotate <name> [--fp ...] [--json]`.
- **Execution order:** Snapshot current `state.json` and backup existing `users/<name>/` in memory/temp -> generate new `uuid.uuid4()` -> re-render bundle -> run `_atomic_apply_bridge_xray_and_save()` (`xray -test` pre-flight + reload) -> on any failure, restore previous bundle directory and raise without modifying `state.json`.
- **Rationale:** Prevents leaving mismatched UUIDs between `mos` Xray config and `/root/vpn-credentials/users/<name>/`.

### 4. Pure-Stdlib Console & SSH Archive Streaming (`tools/vpn_admin.py`)
- **Decision:** Implement `tools/vpn_admin.py` using only Python stdlib (`argparse`, `subprocess`, `tarfile`, `io`, `json`, `shlex`, `pathlib`, `os`, `sys`). Reuse `load_tools_env`, `parse_watch_nodes`, `parse_protected_users`, `collect_node_metrics`, and `assess_cluster` from `tools/cluster_watch.py`.
- **Bundle Transfer:** `BridgeSSHClient.stream_user_bundle(name)` executes a single read-only SSH command `sudo tar -C /root/vpn-credentials/users/<name> -cf - .` with `ConnectTimeout=8` and `timeout=15`, reading the tar stream in memory (`io.BytesIO`) without creating temporary files on `mos`.
- **Local Export Safety (`LocalExporter`):**
  - Verifies `MARZNESHIN_EXPORT_DIR` (expanded from `~/vpn-distrib`) resolves outside the Git repository root (`Path(__file__).resolve().parents[1]`).
  - Validates every tar member (`isfile()`, no symlinks/hardlinks/devices, normalized relative name with no `..` or leading `/`) before writing atomically into `<export_root>/<export_folder>/` (`0700` dirs, `0600` files).
  - Generates a secret-free `README.md` from `bundle-manifest.json` / filenames (describing each file's OS/role, never printing UUIDs, IPs, or keys).
- **Alternatives Considered:** `scp`/`rsync` subprocesses (harder to test cleanly and enforce per-member traversal/symlink rejection) or `questionary`/`rich` TUI (adds external `pip` dependencies absent from `requirements.txt`).

## Risks / Trade-offs

- **[Risk] `script.sh` CLI wrapper might filter or intercept new `user` subcommands (`rotate`, `--kind`, `--export-folder`)** -> **Mitigation:** Verify `script.sh` forwards `user` subcommands directly to `python3 -m app.cli` and add a passthrough check in Phase 3 tasks.
- **[Risk] Exporting bundles to `~/vpn-distrib/` stores client secrets on the workstation filesystem** -> **Mitigation:** Enforce `0700` directory and `0600` file permissions, refuse export targets inside the Git repo, and prompt to delete local exported folders when removing a user.
- **[Risk] SSH timeout or unreachable `mos` during `add` / `rotate` followed by export** -> **Mitigation:** Keep single-attempt `ConnectTimeout=8` (zero retry storms); if SSH export fails after a successful `mos` mutation, report clearly that `mos` succeeded and offer `sync-all` / retry manually.
- **[Risk] `tarfile` path traversal or symlink attacks from unexpected archive entries** -> **Mitigation:** Reject all non-regular tar members and any path containing `..` or resolving outside the target export directory before opening any output file.

## Migration Plan

1. Deploy updated `app/` code to `mos` via the standard `git`/tar deploy workflow and run `sudo ./script.sh self-test` (existing v2 `state.json` normalizes automatically with `kind: "person"` and inferred `export_folder` on first read/write).
2. Copy `tools/.env.example` keys (`MARZNESHIN_EXPORT_DIR`) into workstation `tools/.env` if overriding the default `~/vpn-distrib`.
3. Run `python3 tools/vpn_admin.py` on the workstation and execute `sync-all` to populate `~/vpn-distrib/` for existing accounts, then create `mather` (`media-router`, `router`) via the add wizard.
4. Rollback: `state.json` changes are purely additive (`kind`, `export_folder`); reverting `app/` and `tools/` leaves existing UUIDs and Xray configs functional.
