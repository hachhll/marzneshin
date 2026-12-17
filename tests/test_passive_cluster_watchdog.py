import fcntl
import json
import subprocess
from pathlib import Path

import pytest

from app.cli import (
    load_or_init_bridge_state,
    query_xray_user_stats,
    set_user_disabled,
)
from app.utils.self_test import check_xray_config_safety
from app.xray.config_builder import (
    LocalXrayConfigBuilder,
    generate_reality_keypair,
    generate_short_id,
    validate_xray_config,
)
from tools.cluster_watch import (
    NodeAssessment,
    NodeMetrics,
    WatchThresholds,
    assess_node,
    collect_node,
    dispatch_alert_if_needed,
    evaluate_alert_triggers,
    evaluate_quarantine_candidates,
    parse_node_output,
    read_recent_incidents,
    record_incident_atomic,
    run_watch,
    sanitize_alert_text,
)


def _sample_bridge_cfg():
    priv, _ = generate_reality_keypair()
    _, up_pub = generate_reality_keypair()
    return LocalXrayConfigBuilder.build_bridge(
        bridge_sni="mos.example.com",
        reality_private_key=priv,
        reality_short_ids=[generate_short_id()],
        clients=[{"id": "11111111-1111-4111-8111-111111111111", "email": "owner"}],
        upstream_ip="203.0.113.10",
        upstream_domain="de.example.com",
        upstream_uuid="22222222-2222-4222-8222-222222222222",
        upstream_public_key=up_pub,
        upstream_short_id=generate_short_id(),
        upstream_transport="xhttp",
        upstream_xhttp_path="a" * 64,
    )


def _sample_exit_cfg():
    priv, _ = generate_reality_keypair()
    return LocalXrayConfigBuilder.build(
        domain="de.example.com",
        reality_private_key=priv,
        reality_short_ids=[generate_short_id()],
        clients=[{"id": "22222222-2222-4222-8222-222222222222", "email": "owner"}],
    )


def test_bridge_enables_loopback_stats_while_exit_forbids_it():
    bcfg = _sample_bridge_cfg()
    assert "StatsService" in bcfg["api"]["services"]
    assert bcfg["stats"] == {}
    assert bcfg["policy"]["levels"]["0"] == {
        "statsUserUplink": True,
        "statsUserDownlink": True,
    }
    assert bcfg["log"] == {"access": "none", "error": "none", "loglevel": "none"}

    # Non-loopback API listen must be rejected even on bridge
    bad_bridge = json.loads(json.dumps(bcfg))
    bad_bridge["inbounds"][0]["listen"] = "0.0.0.0"
    with pytest.raises(ValueError, match="loopback 127.0.0.1"):
        validate_xray_config(bad_bridge, expected_ipv6=False, mode="bridge")

    # Exit mode must remain strictly stats-free
    ecfg = _sample_exit_cfg()
    assert "stats" not in ecfg
    assert "policy" not in ecfg
    assert "StatsService" not in ecfg["api"]["services"]

    bad_exit = json.loads(json.dumps(ecfg))
    bad_exit["stats"] = {}
    with pytest.raises(ValueError, match="prohibited"):
        validate_xray_config(bad_exit, expected_ipv6=False, mode="exit")


def test_self_test_allows_bridge_loopback_stats_and_rejects_exit_stats(tmp_path: Path):
    bpath = tmp_path / "bridge.json"
    bpath.write_text(json.dumps(_sample_bridge_cfg()), encoding="utf-8")
    res_b = check_xray_config_safety(str(bpath), expected_ipv6=False, mode="bridge")
    assert res_b.passed is True
    assert "stats=in-memory(127.0.0.1)" in res_b.detail

    ecfg = _sample_exit_cfg()
    ecfg["api"]["services"].append("StatsService")
    epath = tmp_path / "exit.json"
    epath.write_text(json.dumps(ecfg), encoding="utf-8")
    res_e = check_xray_config_safety(str(epath), expected_ipv6=False, mode="exit")
    assert res_e.passed is False


def test_query_xray_user_stats_ok_and_timeout():
    captured_cmds = []

    def fake_ok(cmd, **kwargs):
        captured_cmds.append((cmd, kwargs))
        out = json.dumps(
            {
                "stat": [
                    {"name": "user>>>owner>>>traffic>>>uplink", "value": "1024"},
                    {"name": "user>>>owner>>>traffic>>>downlink", "value": "2048"},
                    {"name": "user>>>alice>>>traffic>>>downlink", "value": "4096"},
                ]
            }
        )
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    res = query_xray_user_stats(reset=True, timeout_sec=3.0, runner=fake_ok)
    assert res["status"] == "ok"
    assert res["users"]["owner"] == {"uplink": 1024, "downlink": 2048}
    assert res["users"]["alice"] == {"uplink": 0, "downlink": 4096}
    assert "-reset=true" in captured_cmds[0][0]
    assert captured_cmds[0][1]["timeout"] == 3.0

    def fake_timeout(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 3.0))

    res_to = query_xray_user_stats(timeout_sec=3.0, runner=fake_timeout)
    assert res_to["status"] == "timeout"
    assert res_to["users"] == {}


def test_set_user_disabled_protects_ai_owner_and_rolls_back_on_xray_test_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    data_dir = tmp_path / "data"
    creds_dir = tmp_path / "creds"
    state_path = data_dir / "state.json"
    xray_cfg_path = data_dir / "xray" / "config.json"
    monkeypatch.setenv("XRAY_CONFIG_PATH", str(xray_cfg_path))

    _, up_pub = generate_reality_keypair()
    state = load_or_init_bridge_state(
        state_path,
        upstream_ip="203.0.113.10",
        upstream_domain="de.example.com",
        upstream_uuid="22222222-2222-4222-8222-222222222222",
        upstream_public_key=up_pub,
        upstream_short_id=generate_short_id(),
        bridge_sni="mos.example.com",
        bridge_ip="198.51.100.10",
        upstream_transport="xhttp",
        upstream_xhttp_path="b" * 64,
    )
    state["users"] = {
        "owner": {
            "uuid": state["user_uuid"],
            "profile": "ai-owner",
            "disabled": False,
        },
        "alice": {
            "uuid": "33333333-3333-4333-8333-333333333333",
            "profile": "media-selective",
            "disabled": False,
        },
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")
    xray_cfg_path.parent.mkdir(parents=True, exist_ok=True)
    original_live = '{"marker": "untouched-live-config"}\n'
    xray_cfg_path.write_text(original_live, encoding="utf-8")

    # 1. Automated disable of ai-owner MUST be rejected
    with pytest.raises(ValueError, match="protected ai-owner"):
        set_user_disabled(
            state_path,
            name="owner",
            disabled=True,
            automated=True,
            data_dir=data_dir,
            credentials_dir=creds_dir,
            xray_test_fn=lambda p: (True, "ok"),
        )

    # 2. Failed xray -test MUST roll back and leave live config & state untouched
    with pytest.raises(RuntimeError, match="rolled back"):
        set_user_disabled(
            state_path,
            name="alice",
            disabled=True,
            automated=True,
            data_dir=data_dir,
            credentials_dir=creds_dir,
            xray_test_fn=lambda p: (False, "simulated xray syntax error"),
        )
    assert xray_cfg_path.read_text(encoding="utf-8") == original_live
    assert json.loads(state_path.read_text(encoding="utf-8"))["users"]["alice"]["disabled"] is False

    # 3. Passing xray -test disables alice cleanly (candidate path must end with .json for Xray), and enable restores her
    seen_candidates = []

    def _assert_json_and_ok(p: Path):
        seen_candidates.append(p.name)
        assert p.suffix == ".json"
        return True, "Configuration OK"

    st_dis = set_user_disabled(
        state_path,
        name="alice",
        disabled=True,
        automated=True,
        data_dir=data_dir,
        credentials_dir=creds_dir,
        xray_test_fn=_assert_json_and_ok,
    )
    assert seen_candidates == ["config.candidate.json"]
    assert st_dis["users"]["alice"]["disabled"] is True
    rendered = json.loads(xray_cfg_path.read_text(encoding="utf-8"))
    emails = [c["email"] for c in rendered["inbounds"][1]["settings"]["clients"]]
    assert emails == ["owner"]

    st_en = set_user_disabled(
        state_path,
        name="alice",
        disabled=False,
        data_dir=data_dir,
        credentials_dir=creds_dir,
        xray_test_fn=lambda p: (True, "Configuration OK"),
    )
    assert st_en["users"]["alice"]["disabled"] is False
    rendered2 = json.loads(xray_cfg_path.read_text(encoding="utf-8"))
    emails2 = [c["email"] for c in rendered2["inbounds"][1]["settings"]["clients"]]
    assert set(emails2) == {"owner", "alice"}


def _sample_ssh_output(syn=100, to=200, rst=50, started="2026-11-18T18:00:00Z", stats_json=None):
    base = f"""1795150000
---NSTAT---
#kernel
TcpExtEmbryonicRsts {rst} 0.0
TcpExtTCPTimeouts {to} 0.0
TcpExtTCPSynRetrans {syn} 0.0
TcpExtTCPAbortOnTimeout 5 0.0
---SS---
TCP:   18 (estab 10, closed 2, orphaned 0, timewait 2)
---DOCKER---
/marzneshin-xray|running|0|false|{started}
/marzneshin-nginx|running|0|false|{started}
---MEM---
MEM 955 640
SWAP 511 480
---DISK---
42%
---NTP---
System clock synchronized: yes
---TCPMSS---
2
"""
    if stats_json is not None:
        base += f"---USERSTATS---\n{stats_json}\n"
    return base


def test_cluster_watch_deltas_restart_unreachable_and_flock(tmp_path: Path):
    snap = tmp_path / "snapshot.json"
    lock = tmp_path / "watch.lock"
    calls = []

    def runner_run1(cmd, **kwargs):
        calls.append(cmd)
        if "mos" in cmd:
            out = _sample_ssh_output(
                syn=100,
                to=200,
                rst=50,
                stats_json=json.dumps(
                    {"stat": [{"name": "user>>>owner>>>traffic>>>downlink", "value": "1073741824"}]}
                ),
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 255, stdout="", stderr="Connection timed out")

    code1, rep1 = run_watch(
        ["mos:bridge", "server-de:exit"],
        snapshot_path=snap,
        lock_path=lock,
        runner=runner_run1,
    )
    assert code1 == 2  # server-de unreachable
    assert len(calls) == 2  # strictly 1 attempt per node, zero retries
    assert "[UNREACHABLE]" in rep1
    assert "owner" in rep1
    assert snap.exists()

    # Second run: normal delta + restart detection on mos
    def runner_run2(cmd, **kwargs):
        if "mos" in cmd:
            out = _sample_ssh_output(syn=125, to=250, rst=55, started="2026-11-20T01:00:00Z")
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=_sample_ssh_output(syn=10, to=20, rst=5), stderr="")

    code2, rep2 = run_watch(
        ["mos:bridge", "server-de:exit"],
        snapshot_path=snap,
        lock_path=lock,
        runner=runner_run2,
    )
    assert code2 == 1
    assert "[RESTARTED ]" in rep2

    # Held flock skips immediately without SSH calls
    ssh_called = []
    with open(lock, "w", encoding="utf-8") as held:
        fcntl.flock(held.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        code3, rep3 = run_watch(
            ["mos:bridge"],
            snapshot_path=snap,
            lock_path=lock,
            runner=lambda *a, **kw: ssh_called.append(a),
        )
        fcntl.flock(held.fileno(), fcntl.LOCK_UN)
    assert code3 == 0
    assert "[SKIP]" in rep3
    assert ssh_called == []


def test_alert_dispatcher_silent_on_ok_sanitized_and_forbidden_on_bridge(tmp_path: Path):
    sent = []

    def fake_alert(cmd, **kwargs):
        sent.append(kwargs.get("input", ""))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    ok_list = [NodeAssessment(alias="mos", role="bridge", status="OK")]
    assert (
        dispatch_alert_if_needed(
            ok_list,
            "all good",
            alert_cmd="/bin/true",
            bridge_state_path=tmp_path / "missing.json",
            runner=fake_alert,
        )
        is False
    )
    assert sent == []

    warn_list = [NodeAssessment(alias="mos", role="bridge", status="WARN")]
    raw_msg = "WARN on 198.51.100.10 uuid 11111111-1111-4111-8111-111111111111"
    assert (
        dispatch_alert_if_needed(
            warn_list,
            raw_msg,
            alert_cmd="/bin/true",
            bridge_state_path=tmp_path / "missing.json",
            runner=fake_alert,
        )
        is True
    )
    assert "198.51.100.10" not in sent[0]
    assert "11111111-1111-4111-8111-111111111111" not in sent[0]
    assert "<REDACTED_IP>" in sent[0]
    assert "<REDACTED_UUID>" in sent[0]

    # Running alert dispatch on a bridge node MUST raise
    bstate = tmp_path / "state.json"
    bstate.write_text(json.dumps({"mode": "bridge"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Zero-Emission"):
        dispatch_alert_if_needed(
            warn_list,
            raw_msg,
            alert_cmd="/bin/true",
            bridge_state_path=bstate,
            runner=fake_alert,
        )


def test_quarantine_circuit_breaker_branches():
    th = WatchThresholds(user_quarantine_gb=25.0)
    gb30 = int(30 * (1024**3))
    gb40 = int(40 * (1024**3))

    ok_nodes = [
        NodeAssessment(alias="mos", role="bridge", status="OK"),
        NodeAssessment(alias="server-de", role="exit", status="OK"),
    ]

    # 1. ai-owner is permanently whitelisted
    bm_owner = NodeMetrics(
        alias="mos",
        role="bridge",
        user_stats_status="ok",
        user_bytes={"owner": {"uplink": 0, "downlink": gb40}},
    )
    target, notes = evaluate_quarantine_candidates(ok_nodes, bm_owner, th)
    assert target is None
    assert any("whitelisted" in n for n in notes)

    # 2. Blast-radius cap: max 1 media user disabled per run (picks worst)
    bm_two = NodeMetrics(
        alias="mos",
        role="bridge",
        user_stats_status="ok",
        user_bytes={
            "user-01": {"uplink": 0, "downlink": gb30},
            "user-07": {"uplink": 0, "downlink": gb40},
        },
    )
    target2, notes2 = evaluate_quarantine_candidates(ok_nodes, bm_two, th)
    assert target2 == "user-07"
    assert any("max 1/run" in n for n in notes2)

    # 3. Outage guard: CRIT / UNREACHABLE node aborts quarantine completely
    crit_nodes = [
        NodeAssessment(alias="mos", role="bridge", status="CRIT"),
        NodeAssessment(alias="server-de", role="exit", status="OK"),
    ]
    target3, notes3 = evaluate_quarantine_candidates(crit_nodes, bm_two, th)
    assert target3 is None
    assert any("aborted by circuit breaker" in n for n in notes3)


def test_load_tools_env_parsing_and_permission_warning(tmp_path: Path, capsys) -> None:
    import tools.cluster_watch as cluster_watch

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "# Leading comment",
                "   ",
                'export MARZNESHIN_WATCH_NODES="bridge-1:bridge exit-1:exit exit-2:exit"',
                "MARZNESHIN_PROTECT_USERS='owner, backup-admin'",
                "MARZNESHIN_ALERT_CMD=/usr/local/bin/alert-hook # inline comment",
                "INVALID_LINE_WITHOUT_EQUALS",
            ]
        ),
        encoding="utf-8",
    )
    env_file.chmod(0o644)

    parsed = cluster_watch.load_tools_env(env_file)
    captured = capsys.readouterr()
    assert "chmod 600" in captured.err
    assert parsed == {
        "MARZNESHIN_WATCH_NODES": "bridge-1:bridge exit-1:exit exit-2:exit",
        "MARZNESHIN_PROTECT_USERS": "owner, backup-admin",
        "MARZNESHIN_ALERT_CMD": "/usr/local/bin/alert-hook",
    }

    env_file.chmod(0o600)
    parsed_quiet = cluster_watch.load_tools_env(env_file)
    assert capsys.readouterr().err == ""
    assert parsed_quiet == parsed
    assert cluster_watch.load_tools_env(tmp_path / "missing.env") == {}
    assert cluster_watch.load_tools_env(None) == {}


def test_main_env_precedence_and_isolation(tmp_path: Path, monkeypatch) -> None:
    import tools.cluster_watch as cluster_watch

    calls: list[dict] = []

    def fake_run_watch(nodes, **kwargs):
        calls.append({"nodes": list(nodes), **kwargs})
        return 0, "OK"

    monkeypatch.setattr(cluster_watch, "run_watch", fake_run_watch)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                'MARZNESHIN_WATCH_NODES="bridge-1:bridge exit-1:exit exit-2:exit"',
                'MARZNESHIN_PROTECT_USERS="owner admin-2"',
                'MARZNESHIN_ALERT_CMD="/from-file"',
            ]
        ),
        encoding="utf-8",
    )
    env_file.chmod(0o600)

    # 1. File values used when CLI and environ omit them
    assert cluster_watch.main([], env_file=env_file, environ={}) == 0
    assert calls[-1]["nodes"] == ["bridge-1:bridge", "exit-1:exit", "exit-2:exit"]
    assert calls[-1]["protected_users"] == {"owner", "admin-2"}
    assert calls[-1]["alert_cmd"] == "/from-file"

    # 2. Process environ overrides tools/.env
    assert (
        cluster_watch.main(
            [],
            env_file=env_file,
            environ={
                "MARZNESHIN_WATCH_NODES": "env-bridge:bridge,env-exit:exit",
                "MARZNESHIN_PROTECT_USERS": "env-user",
                "MARZNESHIN_ALERT_CMD": "/from-env",
            },
        )
        == 0
    )
    assert calls[-1]["nodes"] == ["env-bridge:bridge", "env-exit:exit"]
    assert calls[-1]["protected_users"] == {"env-user"}
    assert calls[-1]["alert_cmd"] == "/from-env"

    # 3. CLI flags override both environ and tools/.env
    assert (
        cluster_watch.main(
            [
                "--nodes",
                "cli-bridge:bridge",
                "cli-exit:exit",
                "--protect-user",
                "cli-user",
                "--alert-cmd",
                "/from-cli",
            ],
            env_file=env_file,
            environ={
                "MARZNESHIN_WATCH_NODES": "env-bridge:bridge",
                "MARZNESHIN_PROTECT_USERS": "env-user",
                "MARZNESHIN_ALERT_CMD": "/from-env",
            },
        )
        == 0
    )
    assert calls[-1]["nodes"] == ["cli-bridge:bridge", "cli-exit:exit"]
    assert calls[-1]["protected_users"] == {"cli-user"}
    assert calls[-1]["alert_cmd"] == "/from-cli"

    # 4. Missing env_file falls back to built-in defaults
    assert cluster_watch.main([], env_file=tmp_path / "nonexistent.env", environ={}) == 0
    assert calls[-1]["nodes"] == ["mos:bridge", "server-de:exit"]
    assert calls[-1]["protected_users"] == set()
    assert calls[-1]["alert_cmd"] is None
    assert calls[-1]["thresholds"].user_warn_gb == WatchThresholds.user_warn_gb


def test_alert_triggers_user_spike_restart_stats_error_and_env_threshold(tmp_path: Path, monkeypatch) -> None:
    import tools.cluster_watch as cluster_watch

    ok_nodes = [
        NodeAssessment(alias="mos", role="bridge", status="OK"),
        NodeAssessment(alias="server-de", role="exit", status="OK"),
    ]
    th10 = WatchThresholds(user_warn_gb=10.0)
    gb11 = int(11 * (1024**3))
    gb2 = int(2 * (1024**3))

    # Healthy below threshold -> no triggers
    bm_ok = NodeMetrics(
        alias="mos",
        role="bridge",
        user_stats_status="ok",
        user_bytes={"alice": {"uplink": 0, "downlink": gb2}},
    )
    assert evaluate_alert_triggers(ok_nodes, bm_ok, th10) == []

    # User traffic spike triggers even when all nodes are OK
    bm_spike = NodeMetrics(
        alias="mos",
        role="bridge",
        user_stats_status="ok",
        user_bytes={"alice": {"uplink": 0, "downlink": gb11}},
    )
    spike_triggers = evaluate_alert_triggers(ok_nodes, bm_spike, th10)
    assert len(spike_triggers) == 1
    assert "alice" in spike_triggers[0]

    # StatsService failure triggers alert
    bm_err = NodeMetrics(alias="mos", role="bridge", user_stats_status="unavailable")
    err_triggers = evaluate_alert_triggers(ok_nodes, bm_err, th10)
    assert any("stats: unavailable" in t for t in err_triggers)

    # RESTARTED node triggers alert
    restarted_nodes = [NodeAssessment(alias="mos", role="bridge", status="RESTARTED")]
    assert any("RESTARTED" in t for t in evaluate_alert_triggers(restarted_nodes, bm_ok, th10))

    # End-to-end run_watch: user spike -> exit 1 & alert dispatched
    sent_alerts: list[str] = []

    def runner_spike(cmd, **kwargs):
        if cmd == ["/fake-alert"]:
            sent_alerts.append(kwargs.get("input", ""))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "mos" in cmd:
            out = _sample_ssh_output(
                stats_json=json.dumps(
                    {"stat": [{"name": "user>>>alice>>>traffic>>>downlink", "value": str(gb11)}]}
                )
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=_sample_ssh_output(), stderr="")

    code_spike, rep_spike = run_watch(
        ["mos:bridge", "server-de:exit"],
        snapshot_path=tmp_path / "snap1.json",
        lock_path=tmp_path / "lock1.lock",
        alert_cmd="/fake-alert",
        thresholds=th10,
        runner=runner_spike,
    )
    assert code_spike == 1
    assert "[WARN]" in rep_spike
    assert len(sent_alerts) == 1
    assert "alice" in sent_alerts[0]

    # End-to-end run_watch: StatsService unavailable -> exit 1 & alert dispatched
    sent_alerts.clear()

    def runner_stats_err(cmd, **kwargs):
        if cmd == ["/fake-alert"]:
            sent_alerts.append(kwargs.get("input", ""))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "mos" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=_sample_ssh_output(stats_json="__STATS_UNAVAILABLE__"), stderr=""
            )
        return subprocess.CompletedProcess(cmd, 0, stdout=_sample_ssh_output(), stderr="")

    code_err, rep_err = run_watch(
        ["mos:bridge", "server-de:exit"],
        snapshot_path=tmp_path / "snap2.json",
        lock_path=tmp_path / "lock2.lock",
        alert_cmd="/fake-alert",
        thresholds=th10,
        runner=runner_stats_err,
    )
    assert code_err == 1
    assert "status=unavailable" in rep_err
    assert len(sent_alerts) == 1

    # Precedence for MARZNESHIN_USER_WARN_GB / --user-warn-gb: CLI > env > file > default
    calls: list[dict] = []
    monkeypatch.setattr(
        cluster_watch,
        "run_watch",
        lambda nodes, **kw: (calls.append(kw) or 0, "OK"),
    )
    env_file = tmp_path / ".env"
    env_file.write_text("MARZNESHIN_USER_WARN_GB=12.5\n", encoding="utf-8")
    env_file.chmod(0o600)

    assert cluster_watch.main([], env_file=env_file, environ={}) == 0
    assert calls[-1]["thresholds"].user_warn_gb == 12.5

    assert cluster_watch.main([], env_file=env_file, environ={"MARZNESHIN_USER_WARN_GB": "8.0"}) == 0
    assert calls[-1]["thresholds"].user_warn_gb == 8.0

    assert (
        cluster_watch.main(
            ["--user-warn-gb", "5.5"],
            env_file=env_file,
            environ={"MARZNESHIN_USER_WARN_GB": "8.0"},
        )
        == 0
    )
    assert calls[-1]["thresholds"].user_warn_gb == 5.5


def test_bounded_incident_log_persistence_on_alert_failure_and_silent_on_ok(tmp_path: Path, capsys) -> None:
    import stat

    snap = tmp_path / "snap.json"
    lock = tmp_path / "watch.lock"
    alert_log = tmp_path / "alerts.log"

    # 1. Healthy run stays silent: no alerts.log written, no alert command called
    alert_calls: list[list[str]] = []

    def runner_ok(cmd, **kwargs):
        if cmd == ["/fake-alert"]:
            alert_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if "mos" in cmd:
            out = _sample_ssh_output(
                stats_json=json.dumps(
                    {"stat": [{"name": "user>>>alice>>>traffic>>>downlink", "value": "1048576"}]}
                )
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=_sample_ssh_output(), stderr="")

    code_ok, _ = run_watch(
        ["mos:bridge", "server-de:exit"],
        snapshot_path=snap,
        lock_path=lock,
        alert_log_path=alert_log,
        alert_cmd="/fake-alert",
        runner=runner_ok,
    )
    assert code_ok == 0
    assert not alert_log.exists()
    assert alert_calls == []

    # 2. Anomaly with failing alert_cmd: alerts.log written BEFORE dispatch, 0 retries, snapshot intact
    gb20 = int(20 * (1024**3))
    existed_during_dispatch: list[bool] = []

    def runner_fail_alert(cmd, **kwargs):
        if cmd == ["/fake-alert"]:
            alert_calls.append(cmd)
            existed_during_dispatch.append(alert_log.exists())
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="network unreachable")
        if "mos" in cmd:
            out = _sample_ssh_output(
                stats_json=json.dumps(
                    {"stat": [{"name": "user>>>bob>>>traffic>>>downlink", "value": str(gb20)}]}
                )
            )
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=_sample_ssh_output(), stderr="")

    code_fail, _ = run_watch(
        ["mos:bridge", "server-de:exit"],
        snapshot_path=snap,
        lock_path=lock,
        alert_log_path=alert_log,
        reset_stats=True,
        alert_cmd="/fake-alert",
        runner=runner_fail_alert,
    )
    err_out = capsys.readouterr().err
    assert code_fail == 1
    assert existed_during_dispatch == [True]
    assert len(alert_calls) == 1  # strictly 0 retries
    assert "without retry" in err_out
    assert snap.exists()
    assert stat.S_IMODE(alert_log.stat().st_mode) == 0o600
    entries = read_recent_incidents(alert_log)
    assert len(entries) == 1
    assert "bob" in entries[0]

    # 3. Alert command timeout also fails fast without retry
    timeout_calls: list[list[str]] = []

    def runner_timeout_alert(cmd, **kwargs):
        timeout_calls.append(cmd)
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=10)

    ok_dispatched = dispatch_alert_if_needed(
        [NodeAssessment(alias="mos", role="bridge", status="WARN")],
        "WARN 198.51.100.7 11111111-1111-4111-8111-111111111111",
        alert_cmd="/fake-alert",
        bridge_state_path=tmp_path / "missing.json",
        runner=runner_timeout_alert,
    )
    assert ok_dispatched is False
    assert len(timeout_calls) == 1
    assert "without retry" in capsys.readouterr().err

    # 4. Bounded 20-entry cap + IPv4/UUID redaction
    cap_log = tmp_path / "capped-alerts.log"
    for idx in range(1, 26):
        record_incident_atomic(
            cap_log,
            f"INCIDENT #{idx} host 203.0.113.{idx} uuid 11111111-1111-4111-8111-111111111111",
        )
    capped = read_recent_incidents(cap_log)
    assert len(capped) == 20
    assert "INCIDENT #6" in capped[0]
    assert "INCIDENT #25" in capped[-1]
    assert "203.0.113." not in cap_log.read_text(encoding="utf-8")
    assert "11111111-1111-4111-8111-111111111111" not in cap_log.read_text(encoding="utf-8")
    assert stat.S_IMODE(cap_log.stat().st_mode) == 0o600


def test_systemd_template_and_env_example_hygiene(capsys) -> None:
    import tools.cluster_watch as cluster_watch

    assert cluster_watch.main(["--print-systemd-example"]) == 0
    tpl = capsys.readouterr().out
    for required in (
        "--reset-stats",
        "Wants=network-online.target",
        "After=network-online.target",
        "SuccessExitStatus=0 1 2",
        "OnUnitActiveSec=3h30m",
        "RandomizedDelaySec=15m",
        "Persistent=true",
    ):
        assert required in tpl

    env_example = (Path(__file__).resolve().parents[1] / "tools" / ".env.example").read_text(
        encoding="utf-8"
    )
    for key in (
        "MARZNESHIN_USER_WARN_GB",
        "MARZNESHIN_ALERT_CMD",
        "MARZNESHIN_TG_BOT_TOKEN",
        "MARZNESHIN_TG_CHAT_ID",
        "MARZNESHIN_TG_PROXY",
    ):
        assert key in env_example


def test_role_aware_exit_thresholds_aborts_and_short_window_projection() -> None:
    from tools.cluster_watch import format_report

    th = WatchThresholds()
    base_ts = 1_800_000_000
    full_window = th.baseline_window_secs  # 3.5h = 12600s

    prev_snap = {
        "timestamp": base_ts,
        "syn_retrans": 1000,
        "tcp_timeouts": 2000,
        "embryonic_rsts": 500,
        "abort_on_timeout": 10,
        "xray_started_at": "2026-12-01T00:00:00Z",
    }

    # 1. Moderate daytime deltas (+130 SYN_RETR, +300 TIMEOUTS, +15 ABORTS) over 3.5h:
    #    OK on bridge (mos), WARN/CRIT on exit (server-de-fam1)
    m_bridge = NodeMetrics(
        alias="mos",
        role="bridge",
        timestamp=base_ts + full_window,
        syn_retrans=1130,
        tcp_timeouts=2300,
        embryonic_rsts=540,
        abort_on_timeout=25,
        xray_status="running",
        nginx_status="running",
        xray_started_at="2026-12-01T00:00:00Z",
        mem_total_mb=1961,
        mem_avail_mb=1400,
        tcpmss_rules=1,
    )
    a_bridge = assess_node(m_bridge, prev_snap, th)
    assert a_bridge.status == "OK"
    assert a_bridge.delta_abort == 15

    m_exit = NodeMetrics(
        alias="server-de-fam1",
        role="exit",
        timestamp=base_ts + full_window,
        syn_retrans=1130,
        tcp_timeouts=2300,
        embryonic_rsts=540,
        abort_on_timeout=25,
        xray_status="running",
        nginx_status="running",
        xray_started_at="2026-12-01T00:00:00Z",
        mem_total_mb=907,
        mem_avail_mb=430,
        tcpmss_rules=1,
    )
    a_exit = assess_node(m_exit, prev_snap, th)
    assert a_exit.status == "WARN"
    assert any("TCPSynRetrans +130" in r for r in a_exit.reasons)
    assert any("TCPTimeouts +300" in r for r in a_exit.reasons)
    assert any("TCPAbortOnTimeout +15" in r for r in a_exit.reasons)

    # 2. Report includes ABORTS column and delta
    report = format_report([a_bridge, a_exit], m_bridge, th)
    assert "ABORTS" in report
    assert "+15" in report

    # 3. Short-window (24m = 1440s) burst on exit is rate-projected to CRIT,
    #    while small background noise (+8 SYN, +10 TO, +1 ABORT) stays OK
    m_exit_burst = NodeMetrics(
        alias="server-de-fam1",
        role="exit",
        timestamp=base_ts + 1440,
        syn_retrans=1142,
        tcp_timeouts=2367,
        embryonic_rsts=505,
        abort_on_timeout=36,
        xray_status="running",
        nginx_status="running",
        xray_started_at="2026-12-01T00:00:00Z",
        mem_total_mb=907,
        mem_avail_mb=430,
        tcpmss_rules=1,
    )
    a_burst = assess_node(m_exit_burst, prev_snap, th)
    assert a_burst.status == "CRIT"
    assert any("/3.5h" in r for r in a_burst.reasons)

    m_exit_quiet = NodeMetrics(
        alias="oblako-fam1",
        role="exit",
        timestamp=base_ts + 1440,
        syn_retrans=1008,
        tcp_timeouts=2010,
        embryonic_rsts=505,
        abort_on_timeout=11,
        xray_status="running",
        nginx_status="running",
        xray_started_at="2026-12-01T00:00:00Z",
        mem_total_mb=961,
        mem_avail_mb=550,
        tcpmss_rules=1,
    )
    a_quiet = assess_node(m_exit_quiet, prev_snap, th)
    assert a_quiet.status == "OK"

