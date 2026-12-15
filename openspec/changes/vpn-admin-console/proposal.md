# Proposal: Interactive VPN Admin Console & Extended Client Profiles

## Why

Managing multi-exit bridge accounts, new router profiles (`media-router` for OpenWrt `podkop`/`sing-box` on `media` exits, e.g. `mather`), macOS `sing-box` profiles, UUID rotation, centralized local profile distribution (`~/vpn-distrib/`), and passive cluster health checks currently requires manual SSH invocations of `./script.sh` and separate runs of `tools/cluster_watch.py`. Unifying account lifecycle, bundle export, and passive cluster diagnostics behind an interactive pure-stdlib workstation console—while extending the server core with `media-router`, `macos` profiles, flat device metadata, and `user rotate`—eliminates manual drift and keeps `mos` strictly Zero-Emission.

## What Changes

- **Flat account & device metadata (`app/bridge_state.py`)**: Add optional, backward-compatible `kind` (`person` | `router` | `device`) and `export_folder` fields to each user entry in `state.json` without breaking existing v1/v2 bridge states or Xray routing.
- **New `media-router` profile (`app/bridge_state.py`, `app/client/profile_generator.py`)**: Support OpenWrt routers (`openwrt-outbound.json` for `podkop` + `openwrt-singbox.json` for `tproxy`) strictly on `media` upstreams, rejected on `ai-isolated`, using selective media/blocked-AI routing, mandatory anti-leak blocks, and omitting `links.txt`.
- **macOS `sing-box` (>= 1.14) profiles (`app/client/profile_generator.py`)**: Add `macos-singbox.json` and `macos-singbox-selective.json` to `ai-owner`, and `macos-ai-user.json` to `ai-user`, using `tun` (without `interface_name` or Android-only fields) + local `mixed-in` (`127.0.0.1:2080`).
- **UUID rotation command (`app/cli.py`)**: Add `user rotate <name>` to atomically issue a new UUID for an existing user/device and re-render its credential bundle with `xray -test` pre-flight validation while preserving `upstream`, `profile`, `kind`, `export_folder`, `note`, and `disabled` state.
- **Interactive pure-stdlib workstation console (`tools/vpn_admin.py`)**:
  - Shares `tools/.env` with `tools/cluster_watch.py` (`MARZNESHIN_WATCH_NODES`, `MARZNESHIN_PROTECT_USERS`, plus new `MARZNESHIN_EXPORT_DIR` defaulting to `~/vpn-distrib`).
  - Provides an interactive menu and wizard for account/device lifecycle (`add`, `disable`, `enable`, `assign`, `refresh`, `rotate`, `show`, `remove`) executing exclusively via `mos` SSH CLI (`sudo ./script.sh`) with upstream-role-filtered profiles and typed-name confirmation for protected users (`owner`).
  - Implements centralized dual storage: `mos:/root/vpn-credentials/users/<name>/` as source of truth plus SSH-streamed export into `~/vpn-distrib/<export_folder>/` (`0700`/`0600`, strictly outside Git) with auto-generated secret-free `README.md` and a pluggable `BundleExporter` abstraction (`LocalExporter` now; Google Drive / `rclone` deferred to a follow-up change).
  - Provides `upstream list` / `upstream migrate` and integrated passive cluster diagnostics reusing `tools/cluster_watch.py` (`watch`, `watch --reset-stats`) and passive `sudo ./script.sh self-test`.

## Capabilities

### New Capabilities
- `vpn-admin-console`: Interactive pure-stdlib workstation console for managing bridge users/devices, streaming credential bundles to `~/vpn-distrib/`, migrating upstreams, and running passive cluster diagnostics via `tools/cluster_watch.py`.

### Modified Capabilities
- `multi-exit-cluster-routing`: Enforce `ai-isolated` rejection of `media-router`, add `user rotate` and `--kind`/`--export-folder` CLI options, and store backward-compatible flat `kind`/`export_folder` metadata per user.
- `minimal-profile-constructor`: Add `media-router` OpenWrt bundle (`openwrt-outbound.json` + `openwrt-singbox.json`), extend `ai-owner` with macOS Full/Selective profiles, and extend `ai-user` with `macos-ai-user.json`.

## Impact

- **Server core**: `app/bridge_state.py`, `app/cli.py`, `app/client/profile_generator.py` (no changes to `script.sh` passthrough unless needed; Xray v26.6.27, Nginx >= 1.30.7, `fp=firefox`, no `urltest`, Zero-Emission on `mos`, and all unconditional blocks remain intact).
- **Workstation tools**: New `tools/vpn_admin.py`, updated `tools/.env.example`, read-only reuse of `tools/cluster_watch.py` functions (standalone `cluster_watch.py` CLI remains unchanged).
- **Tests & Docs**: Unit tests for new state fields, `media-router`/`macos` profiles, `user rotate`, and `tools/vpn_admin.py` (mocked SSH/input/exporter); updates to `SINGBOX_CLIENT_REQUIREMENTS.md` and `README.md`.
- **Deferred**: Direct Google Drive (`rclone` / API) upload is intentionally excluded from this change and deferred behind the `BundleExporter` interface.
