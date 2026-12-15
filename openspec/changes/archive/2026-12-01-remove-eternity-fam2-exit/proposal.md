# Proposal

## Why

The `eternity-fam2` media exit node currently carries zero bound users (previously migrated media users are already routed through `server-de-fam1`, and `proxy-eternity-fam2` is unreferenced in `mos` `routing.rules`) and should be cleanly detached from the `mos` Cascade Bridge cluster and passive workstation monitoring without disrupting host networking, SSH access, active client profiles, or the `eternity-fam2` VPS itself.

## What Changes

- **Detach `eternity-fam2` from `mos` via standard CLI workflow:**
  - Verify `eternity-fam2` has zero bound users on `mos` (`script.sh upstream list`).
  - Run `sudo /opt/marzneshin/script.sh upstream remove eternity-fam2` on `mos`, using the built-in `config.json.bak` snapshot, double `xray run -test` validation, and standard `reload_services_if_running` (`docker restart marzneshin-xray` ~1–3s + graceful `nginx -s reload`).
  - Verify remaining 4 upstreams (`default`, `oblako-fam1`, `server-de-fam1`, `server-de-fam2`), active users (`10` users untouched), and passive bridge safety via `sudo /opt/marzneshin/script.sh self-test`.
- **Update workstation passive monitoring:**
  - Remove `eternity-fam2:exit` from workstation gitignored `tools/.env` (`MARZNESHIN_WATCH_NODES`), leaving the 5 active cluster nodes (`mos:bridge`, `server-de:exit`, `oblako-fam1:exit`, `server-de-fam1:exit`, `server-de-fam2:exit`).
  - Run `python3 tools/cluster_watch.py` to confirm all 5 remaining nodes report healthy and allow `~/.cache/marzneshin-watch/snapshot.json` to drop the removed node automatically.
- **Explicitly untouched:**
  - The `eternity-fam2` VPS itself (containers, files) and workstation `~/.ssh/config` remain untouched so the host stays accessible as an isolated standalone VPS until the operator chooses to retire it at the hoster.
  - Repository code (`script.sh`, `app/`, `tools/`) and local workstation VPN (`/etc/sing-box/config.json`) remain untouched.

## Capabilities

### New Capabilities
- *(none)*

### Modified Capabilities
- *(none — pure operational removal using existing `multi-exit-cluster-routing` and `passive-cluster-watchdog` capabilities; `skip_specs: true` is declared in `.openspec.yaml`)*

## Impact

- **Repository code:** None.
- **Live infrastructure:** `mos` (`/var/lib/marzneshin/state.json`, `/var/lib/marzneshin/xray/config.json`, brief ~1–3s `marzneshin-xray` container restart), workstation gitignored `tools/.env` and `~/.cache/marzneshin-watch/snapshot.json`.
- **Clients & access:** Zero changes to client UUIDs or `sing-box` profiles; all 10 active users reconnect automatically after the ~1–3s Xray restart; host SSH (`22222`), UFW, `iptables`, Nginx certificates, `eternity-fam2` VPS, and workstation `~/.ssh/config` are untouched.
