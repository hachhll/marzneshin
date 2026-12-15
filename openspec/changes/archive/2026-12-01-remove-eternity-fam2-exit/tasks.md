# Tasks

## 1. Remove `eternity-fam2` Upstream on `mos`

- [x] 1.1 Run `sudo /opt/marzneshin/script.sh upstream list` on `mos` to verify `eternity-fam2` still has `users=[none]`, and back up `/var/lib/marzneshin/state.json` to `/var/lib/marzneshin/state.json.bak` (`chmod 600`) verifying the backup file exists and is non-empty.
- [x] 1.2 Run `sudo /opt/marzneshin/script.sh upstream remove eternity-fam2` on `mos` and verify exit code `0`, `marzneshin-xray` and `marzneshin-nginx` are `Up` via `sudo docker ps`, and `sudo /opt/marzneshin/script.sh upstream list` shows the 4 remaining upstreams (`default`, `oblako-fam1`, `server-de-fam1`, `server-de-fam2`) with `eternity-fam2` absent.
- [x] 1.3 Run `sudo /opt/marzneshin/script.sh user list` and `sudo /opt/marzneshin/script.sh self-test` on `mos` and verify all 10 active users remain bound to their expected upstreams (`default`, `oblako-fam1`, `server-de-fam1`) and all passive safety checks report `[PASS]`.

## 2. Remove `eternity-fam2` from Workstation Cluster Watchdog

- [x] 2.1 Remove `eternity-fam2:exit` from `MARZNESHIN_WATCH_NODES` in local gitignored `tools/.env` (preserving `chmod 600` permissions) and verify `tools/.env` lists only the 5 remaining nodes (`mos:bridge`, `server-de:exit`, `oblako-fam1:exit`, `server-de-fam1:exit`, `server-de-fam2:exit`) while remaining untracked by `git status`.
- [x] 2.2 Run `python3 tools/cluster_watch.py` from the workstation and verify all 5 remaining nodes report healthy with `eternity-fam2` absent from both the report and `~/.cache/marzneshin-watch/snapshot.json`, while `eternity-fam2` VPS and `~/.ssh/config` remain untouched.
