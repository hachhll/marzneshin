# Design

## Context

See `proposal.md` for motivation. Passive preflight checks on `mos` confirmed:
- Five upstreams are currently registered on `mos`: `default` (`ai-isolated`, `owner` + 1 `ai-user`), `oblako-fam1` (`media`, 5 users), `server-de-fam1` (`media`, 3 users), `eternity-fam2` (`media`, 0 users), and `server-de-fam2` (`media`, 0 users).
- Live `/var/lib/marzneshin/xray/config.json` on `mos` contains `proxy-eternity-fam2` only in `outbounds[]`; zero `routing.rules` target `proxy-eternity-fam2`.
- `default` remains present as the primary upstream in `sync_legacy_bridge_fields` (`app/bridge_state.py`), so removing `eternity-fam2` does not alter legacy mirror fields or any client profile/UUID.
- `script.sh upstream remove` executes via `docker exec marzneshin-xray python3 -m app.cli ...` (Zero-Emission on `mos`), snapshots `xray/config.json.bak`, runs `xray run -test`, atomically writes `xray/config.json` and `state.json`, and reloads via `reload_services_if_running` (`docker restart marzneshin-xray` + graceful `nginx -s reload`).

## Goals / Non-Goals

**Goals:**
- Remove `eternity-fam2` cleanly from `mos` using the standard tested CLI command (`script.sh upstream remove eternity-fam2`) with immediate cold-start verification of the rendered `xray/config.json`.
- Remove `eternity-fam2:exit` from workstation `tools/.env` so `tools/cluster_watch.py` monitors only the 5 remaining cluster nodes and automatically prunes the removed entry from `~/.cache/marzneshin-watch/snapshot.json`.
- Preserve 100% of host networking, SSH (`22222`), UFW/`iptables`, Nginx TLS state, active user bindings/UUIDs, and local workstation VPN untouched.

**Non-Goals:**
- Zero-restart hot outbound removal via Xray `HandlerService` (`xray api rmo`) or modifying `script.sh` / `app/` code.
- Stopping containers, wiping `/var/lib/marzneshin` or `/root/vpn-credentials` on `eternity-fam2`, editing `~/.ssh/config`, or deleting DNS records.
- Migrating or modifying any users on `default`, `oblako-fam1`, `server-de-fam1`, or `server-de-fam2`.

## Decisions

- **Use standard `script.sh upstream remove eternity-fam2` instead of manual hot-removal (`xray api rmo`):**
  - *Rationale:* Guarantees zero drift between on-disk `xray/config.json` and live Xray runtime memory, immediately verifies clean cold startup of `marzneshin-xray`, relies on the tested backup/rollback path in `script.sh`, and requires zero code changes.
  - *Alternative considered:* Running `app.cli upstream remove` directly + `xray api rmo --server=127.0.0.1:10085 proxy-eternity-fam2` for 0 ms downtime. Rejected by operator preference in favor of the simpler, standard restart path that validates live startup immediately.
- **Leave `eternity-fam2` VPS and `~/.ssh/config` untouched:**
  - *Rationale:* Detaching from `mos` and `tools/.env` completely isolates the node from production VPN routing and monitoring while keeping SSH access intact if the operator wants to inspect, repurpose, or decommission the VPS at the hoster later.
- **Pre-removal state backup on `mos`:**
  - *Rationale:* `script.sh` automatically copies `xray/config.json` to `xray/config.json.bak`; taking an explicit copy of `/var/lib/marzneshin/state.json` to `/var/lib/marzneshin/state.json.bak` before removal ensures instant rollback of both state and Xray config if ever needed.

## Risks / Trade-offs

- **[Brief ~1–3s interruption of active VPN tunnels during `docker restart marzneshin-xray`] → Mitigation:** `script.sh` validates the rendered config via `xray run -test` before restarting; active `sing-box` clients reconnect automatically within seconds, and SSH (`22222`), UFW, `iptables`, and Nginx stay unaffected.
- **[In-memory `StatsService` byte counters on `mos` reset on container restart] → Mitigation:** Expected behavior; the next `cluster_watch.py` run cleanly establishes a fresh baseline window with zero impact on routing.
- **[Accidentally removing an upstream with bound users] → Mitigation:** Pre-check `script.sh upstream list` confirms `users=[none]` for `eternity-fam2`, and `app/cli.py` `upstream_remove` enforces a hard guard refusing deletion if any user is still bound.

## Migration Plan

1. **Preflight on `mos`:** Confirm `eternity-fam2` shows `users=[none]` via `script.sh upstream list`, and save a timestamped/backup copy of `/var/lib/marzneshin/state.json`.
2. **Remove upstream on `mos`:** Execute `sudo /opt/marzneshin/script.sh upstream remove eternity-fam2`, then verify `marzneshin-xray` & `marzneshin-nginx` container status, `script.sh upstream list` (4 upstreams), `script.sh user list` (10 active users intact), and `sudo /opt/marzneshin/script.sh self-test` (`[PASS]`).
3. **Update workstation monitoring:** Remove `eternity-fam2:exit` from `MARZNESHIN_WATCH_NODES` in `tools/.env` (keeping `chmod 600`), then run `python3 tools/cluster_watch.py` to confirm all 5 remaining nodes report healthy.
4. **Rollback (if ever needed):** Restore `/var/lib/marzneshin/state.json.bak` and `/var/lib/marzneshin/xray/config.json.bak` on `mos`, validate via `xray run -test`, restart `marzneshin-xray`, and restore `eternity-fam2:exit` in `tools/.env`.
