# Tasks

## 1. Bridge State Model & Isolation Rules

- [x] 1.1 Add `"media-router"` to `USER_PROFILES`, add `USER_KINDS = ("person", "router", "device")`, `validate_user_kind()`, `validate_export_folder()`, `default_export_folder()`, and update `default_platforms_for_profile()` in `app/bridge_state.py`; verify via unit tests that invalid kinds, absolute paths, and `..` traversal are rejected.
- [x] 1.2 Update `migrate_bridge_state_v1_to_v2()` and `validate_bridge_isolation()` in `app/bridge_state.py` to normalize missing `kind`/`export_folder` safely on legacy v1/v2 states and reject `media-router` on `ai-isolated` upstreams; verify via `.venv/bin/python -m pytest tests/test_bridge_state.py -v`.

## 2. Profile Generator Extensions (`media-router` & `macos`)

- [x] 2.1 Add `"macos"` to `SUPPORTED_SINGBOX_PLATFORMS` and update `_build_singbox_inbounds("macos")` in `app/client/profile_generator.py` (`tun` without `interface_name` + `mixed-in` on `127.0.0.1:2080`, zero `override_android_vpn`/`package_name`); verify generated JSON schema in unit tests.
- [x] 2.2 Implement `build_media_router_singbox_profile()` and extend `write_client_bundle()` (`ai-owner` += `macos-singbox.json`, `macos-singbox-selective.json`) and `write_user_bundle()` (`ai-user` += `macos-ai-user.json` with `cache_file_path="cache.db"`, `media-router` -> `openwrt-outbound.json` + `openwrt-singbox.json`, zero `links.txt`); verify all anti-leak invariants (`fp=firefox`, `selector`, QUIC/STUN/BitTorrent/HTTPS-DNS/`::/0`/telemetry blocks) via `.venv/bin/python -m pytest tests/ -k profile -v`.
- [x] 2.3 Update `SINGBOX_CLIENT_REQUIREMENTS.md` to document `media-router` OpenWrt profiles and `macos` profiles for `ai-owner`/`ai-user`; verify all file names and constraints match `app/client/profile_generator.py`.

## 3. Server CLI (`user rotate` & Metadata Flags)

- [x] 3.1 Add `user_rotate()` in `app/cli.py` (atomic UUID rotation, bundle re-render, `xray -test` pre-flight, and rollback of credential directory on failure) and `--kind`/`--export-folder` options on `user add`; verify `script.sh` passes `user rotate` and new flags through cleanly.
- [x] 3.2 Add unit tests in `tests/` covering `user rotate` success, `xray -test` rollback preservation of old UUID/bundle, and `user add --kind router --export-folder routers/mather`; verify via `.venv/bin/python -m pytest tests/ -k cli -v`.

## 4. Interactive Workstation Console (`tools/vpn_admin.py`)

- [x] 4.1 Add `MARZNESHIN_EXPORT_DIR=~/vpn-distrib` to `tools/.env.example` and create `tools/vpn_admin.py` (pure Python stdlib) loading shared `tools/.env` (`MARZNESHIN_WATCH_NODES`, `MARZNESHIN_PROTECT_USERS`, `MARZNESHIN_EXPORT_DIR`) with precedence `CLI > env > tools/.env > defaults` and `--dry-run` support; verify startup and `.env` precedence via unit tests.
- [x] 4.2 Implement `BridgeSSHClient`, `BundleExporter` / `LocalExporter` (in-memory SSH `tar` stream extraction, path-traversal/symlink rejection, rejecting export paths inside the Git repository, `0700`/`0600` permissions, and secret-free `README.md` generation), and `sync-all`; verify security checks via unit tests with crafted malicious tar streams and repo-inside paths.
- [x] 4.3 Implement interactive menus and wizards in `tools/vpn_admin.py`: account overview, role-filtered `add` wizard, `disable`/`enable` (with typed-name confirmation for protected users), `assign`, `refresh`, `rotate`, `show`, `remove` (with local cleanup prompt), `upstream list`/`migrate`, and passive diagnostics delegating to `tools/cluster_watch.py` (`watch`, `watch --reset-stats`, remote `self-test`); verify all menu flows via mocked SSH/input unit tests (`tests/test_vpn_admin.py`) and document usage in `README.md`.

## 5. End-to-End Verification

- [x] 5.1 Run the full local test suite (`.venv/bin/python -m pytest tests/ -v`) and verify `python3 tools/vpn_admin.py --help` and `python3 tools/cluster_watch.py --help` succeed with zero third-party UI dependencies.
