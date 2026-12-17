"""Unit tests for tools/vpn_admin.py (pure stdlib, mocked SSH/input)."""

from __future__ import annotations

import io
import json
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from tools.vpn_admin import (
    REPO_ROOT,
    AdminConfig,
    AdminConsole,
    BridgeSSHClient,
    LocalExporter,
    resolve_admin_config,
)


def _make_tar_bytes(entries: dict[str, bytes], *, symlink: tuple[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if symlink is not None:
            link_name, target = symlink
            sinfo = tarfile.TarInfo(name=link_name)
            sinfo.type = tarfile.SYMTYPE
            sinfo.linkname = target
            tf.addfile(sinfo)
    return buf.getvalue()


def test_resolve_admin_config_precedence(tmp_path: Path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        'MARZNESHIN_WATCH_NODES="mos-env:bridge exit-1:exit"\n'
        'MARZNESHIN_PROTECT_USERS="owner admin2"\n'
        f'MARZNESHIN_EXPORT_DIR="{tmp_path / "from-file"}"\n',
        encoding="utf-8",
    )
    cfg = resolve_admin_config(env_file=env_file, environ={})
    assert cfg.bridge_alias == "mos-env"
    assert cfg.export_dir == (tmp_path / "from-file").resolve()
    assert "admin2" in cfg.protected_users

    cfg_env = resolve_admin_config(
        env_file=env_file,
        environ={
            "MARZNESHIN_WATCH_NODES": "mos-proc:bridge",
            "MARZNESHIN_EXPORT_DIR": str(tmp_path / "from-proc"),
        },
    )
    assert cfg_env.bridge_alias == "mos-proc"
    assert cfg_env.export_dir == (tmp_path / "from-proc").resolve()

    cfg_cli = resolve_admin_config(
        bridge="mos-cli",
        export_dir=tmp_path / "from-cli",
        protect_users=["custom"],
        dry_run=True,
        env_file=env_file,
        environ={"MARZNESHIN_EXPORT_DIR": str(tmp_path / "from-proc")},
    )
    assert cfg_cli.bridge_alias == "mos-cli"
    assert cfg_cli.export_dir == (tmp_path / "from-cli").resolve()
    assert cfg_cli.protected_users == {"owner", "custom"}
    assert cfg_cli.dry_run is True


def test_local_exporter_security_and_permissions(tmp_path: Path):
    # Reject export root inside Git repo
    with pytest.raises(ValueError, match="outside Git repo"):
        LocalExporter(REPO_ROOT / "vpn-distrib")

    export_root = tmp_path / "vpn-distrib"
    exporter = LocalExporter(export_root)

    # Reject traversal and symlinks
    bad_tar = _make_tar_bytes({"../escape.txt": b"nope"})
    with pytest.raises(ValueError, match="unsafe tar path"):
        exporter.export_bundle(
            username="mather",
            profile="media-router",
            export_folder="routers/mather",
            tar_bytes=bad_tar,
        )

    sym_tar = _make_tar_bytes({"ok.json": b"{}"}, symlink=("link.json", "/etc/passwd"))
    with pytest.raises(ValueError, match="non-regular tar entry"):
        exporter.export_bundle(
            username="mather",
            profile="media-router",
            export_folder="routers/mather",
            tar_bytes=sym_tar,
        )

    # Valid export writes 0700 dirs, 0600 files, and secret-free README.md
    good_tar = _make_tar_bytes(
        {
            "./openwrt-outbound.json": b'{"outbounds": []}\n',
            "./openwrt-singbox.json": b'{"inbounds": []}\n',
        }
    )
    dest = exporter.export_bundle(
        username="mather",
        profile="media-router",
        export_folder="routers/mather",
        tar_bytes=good_tar,
    )
    assert dest == export_root / "routers" / "mather"
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert stat.S_IMODE((dest / "openwrt-outbound.json").stat().st_mode) == 0o600
    readme = (dest / "README.md").read_text(encoding="utf-8")
    assert "openwrt-outbound.json" in readme
    assert "openwrt-singbox.json" in readme


def test_admin_console_wizard_protected_guard_and_dry_run(tmp_path: Path):
    calls: list[tuple[str, str]] = []
    sample_tar = _make_tar_bytes({"openwrt-outbound.json": b"{}\n"})

    def fake_runner(alias: str, cmd: str, *, timeout: int = 15):
        calls.append((alias, cmd))
        if "upstream list --json" in cmd:
            return subprocess.CompletedProcess(
                ["ssh"], 0, stdout=json.dumps({"exit-m": {"role": "media"}}).encode(), stderr=b""
            )
        if "user list --json" in cmd:
            return subprocess.CompletedProcess(
                ["ssh"], 0, stdout=json.dumps({"owner": {"profile": "ai-owner", "upstream": "exit-ai"}}).encode(), stderr=b""
            )
        if "tar -C" in cmd:
            return subprocess.CompletedProcess(["ssh"], 0, stdout=sample_tar, stderr=b"")
        return subprocess.CompletedProcess(["ssh"], 0, stdout=b'{"status":"ok"}', stderr=b"")

    cfg = AdminConfig(
        bridge_alias="mos",
        watch_nodes=[("mos", "bridge"), ("de1", "exit")],
        protected_users={"owner"},
        export_dir=tmp_path / "vpn-distrib",
        dry_run=False,
    )
    ssh = BridgeSSHClient("mos", runner=fake_runner)
    exporter = LocalExporter(cfg.export_dir)

    # 1. Add wizard creates router 'mather' -> exports to routers/mather
    answers = iter(["router", "mather", "1", "media-router", "Mom router", "routers/mather", "y"])
    out_lines: list[str] = []
    console = AdminConsole(
        cfg, ssh, exporter, input_fn=lambda _p: next(answers), print_fn=out_lines.append
    )
    console.wizard_add()
    assert any("user add mather --upstream exit-m --profile media-router --kind router --export-folder routers/mather" in c[1] for c in calls)
    assert (cfg.export_dir / "routers" / "mather" / "openwrt-outbound.json").exists()

    # 2. Protected user 'owner' cannot be disabled with simple 'y'
    calls.clear()
    answers_fail = iter(["owner", "y"])
    console2 = AdminConsole(
        cfg, ssh, exporter, input_fn=lambda _p: next(answers_fail), print_fn=out_lines.append
    )
    console2.action_toggle(enable=False)
    assert calls == []

    # 3. Dry-run does not execute mutating SSH or write files
    dry_cfg = AdminConfig(
        bridge_alias="mos",
        watch_nodes=[("mos", "bridge")],
        protected_users={"owner"},
        export_dir=tmp_path / "dry-distrib",
        dry_run=True,
    )
    dry_ssh = BridgeSSHClient("mos", dry_run=True, runner=fake_runner)
    dry_exp = LocalExporter(dry_cfg.export_dir, dry_run=True)
    dry_ans = iter(["person", "alice", "1", "media-selective", "", "fam/alice", "y"])
    dry_console = AdminConsole(
        dry_cfg, dry_ssh, dry_exp, input_fn=lambda _p: next(dry_ans), print_fn=out_lines.append
    )
    dry_console.wizard_add()
    assert not dry_cfg.export_dir.exists()


def test_diagnostics_alerts_log_view_test_hook_and_non_reset_watch(tmp_path: Path):
    from tools.cluster_watch import record_incident_atomic

    ssh_calls: list[tuple[str, str]] = []

    def fake_runner(alias: str, cmd: str, *, timeout: int = 15):
        ssh_calls.append((alias, cmd))
        return subprocess.CompletedProcess(["ssh"], 0, stdout=b"ok", stderr=b"")

    alert_log = tmp_path / "alerts.log"
    cfg = AdminConfig(
        bridge_alias="mos",
        watch_nodes=[("mos", "bridge"), ("de1", "exit")],
        protected_users={"owner"},
        export_dir=tmp_path / "vpn-distrib",
        alert_log_path=alert_log,
    )
    ssh = BridgeSSHClient("mos", runner=fake_runner)
    exporter = LocalExporter(cfg.export_dir)

    watch_calls: list[list[str]] = []
    alert_tests: list[int] = []

    def make_console(choice: str, *, alert_rc: int = 0, dry_run: bool = False):
        c_cfg = AdminConfig(
            bridge_alias=cfg.bridge_alias,
            watch_nodes=cfg.watch_nodes,
            protected_users=cfg.protected_users,
            export_dir=cfg.export_dir,
            dry_run=dry_run,
            alert_log_path=alert_log,
        )
        lines: list[str] = []
        ans = iter([choice])
        con = AdminConsole(
            c_cfg,
            ssh,
            exporter,
            input_fn=lambda _p: next(ans),
            print_fn=lines.append,
            watch_fn=lambda argv: (watch_calls.append(argv) or 0),
            alert_test_fn=lambda: (alert_tests.append(1) or alert_rc),
        )
        return con, lines

    # 1. Option 1 keeps manual watch non-resetting
    con1, _ = make_console("1")
    con1.action_diagnostics()
    assert watch_calls[-1] == ["--nodes", "mos:bridge", "de1:exit"]
    assert "--reset-stats" not in watch_calls[-1]

    # 2. Option 2 passes --reset-stats
    con2, _ = make_console("2")
    con2.action_diagnostics()
    assert "--reset-stats" in watch_calls[-1]

    # 3. Option 4 handles missing alerts.log cleanly
    con4_empty, lines4_empty = make_console("4")
    con4_empty.action_diagnostics()
    assert any("No recorded alerts" in line for line in lines4_empty)

    # 4. Option 4 renders recent alerts when present
    record_incident_atomic(alert_log, "WARN on mos user alice 18.0 GB")
    con4_full, lines4_full = make_console("4")
    con4_full.action_diagnostics()
    assert any("RECENT ALERTS" in line for line in lines4_full)
    assert any("alice" in line for line in lines4_full)

    # 5. Option 5 invokes one-shot alert test without SSH calls
    con5, lines5 = make_console("5", alert_rc=0)
    con5.action_diagnostics()
    assert len(alert_tests) == 1
    assert ssh_calls == []
    assert not any("[ERR]" in line for line in lines5)

    # 6. Option 5 surfaces error exit code cleanly and respects dry-run
    con5_err, lines5_err = make_console("5", alert_rc=1)
    con5_err.action_diagnostics()
    assert any("exited with code 1" in line for line in lines5_err)

    con5_dry, lines5_dry = make_console("5", dry_run=True)
    con5_dry.action_diagnostics()
    assert len(alert_tests) == 2  # dry-run did not call alert_test_fn
    assert any("[DRY-RUN]" in line for line in lines5_dry)


def test_self_test_preserves_stdout_on_failure_and_uses_extended_timeout(tmp_path: Path):
    from tools.vpn_admin import DEFAULT_SELF_TEST_TIMEOUT

    seen_timeouts: list[int] = []

    def fake_fail_self_test(alias: str, cmd: str, *, timeout: int = 15):
        seen_timeouts.append(timeout)
        return subprocess.CompletedProcess(
            ["ssh"],
            1,
            stdout=b"[FAIL] xray_config_safety: sample failure\n[PASS] nginx_zero_log\n",
            stderr=b"Container marzneshin-xray-run-abc Creating\nContainer marzneshin-xray-run-abc Created\n",
        )

    ssh = BridgeSSHClient("mos", runner=fake_fail_self_test)
    with pytest.raises(RuntimeError) as exc_info:
        ssh.self_test("mos")
    msg = str(exc_info.value)
    assert "[FAIL] xray_config_safety: sample failure" in msg
    assert seen_timeouts == [DEFAULT_SELF_TEST_TIMEOUT]
    assert DEFAULT_SELF_TEST_TIMEOUT >= 30

    # Console.run exits 0 cleanly on EOF instead of raising EOFError
    cfg = AdminConfig(
        bridge_alias="mos",
        watch_nodes=[("mos", "bridge")],
        protected_users={"owner"},
        export_dir=tmp_path / "vpn-distrib",
    )
    ok_ssh = BridgeSSHClient(
        "mos",
        runner=lambda a, c, *, timeout=15: subprocess.CompletedProcess(
            ["ssh"], 0, stdout=b"{}", stderr=b""
        ),
    )

    def raise_eof(_prompt: str) -> str:
        raise EOFError

    con = AdminConsole(cfg, ok_ssh, LocalExporter(cfg.export_dir), input_fn=raise_eof, print_fn=lambda *_: None)
    assert con.run() == 0

