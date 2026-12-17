#!/usr/bin/env python3
"""Interactive pure-stdlib workstation admin console for marzneshin.

Unifies:
- Bridge user & device lifecycle over SSH (sudo ./script.sh ...)
- Centralized local bundle distribution (~/vpn-distrib/ by default, chmod 0700/0600)
- Upstream listing & bulk migration
- Passive cluster diagnostics via tools/cluster_watch.py

Zero third-party runtime dependencies. Zero-Emission on mos.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.alert_telegram import main as alert_telegram_main  # noqa: E402
from tools.cluster_watch import (  # noqa: E402
    DEFAULT_ALERT_LOG_PATH,
    DEFAULT_HOST_CMD_TIMEOUT,
    DEFAULT_SSH_CONNECT_TIMEOUT,
    DEFAULT_TOOLS_ENV_PATH,
    load_tools_env,
    main as cluster_watch_main,
    read_recent_incidents,
)

DEFAULT_EXPORT_DIR = Path.home() / "vpn-distrib"
DEFAULT_REMOTE_REPO_DIR = "/opt/marzneshin"
DEFAULT_SELF_TEST_TIMEOUT = 30
SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
USER_KINDS = ("person", "router", "device")

KNOWN_FILE_DESCRIPTIONS: dict[str, str] = {
    "android-singbox.json": "Android (`sing-box`) — полный туннель.",
    "android-singbox-selective.json": "Android (`sing-box`) — избирательный режим (AI + медиа).",
    "android-media-selective.json": "Android (`sing-box`) — медиа-избирательный режим.",
    "ios-singbox.json": "iOS (`sing-box MT`) — полный туннель.",
    "ios-singbox-selective.json": "iOS (`sing-box MT`) — избирательный режим.",
    "ios-media-selective.json": "iOS (`sing-box MT`) — медиа-избирательный режим.",
    "throne-windows11.json": "Windows 11 (`Throne`) — полный туннель.",
    "throne-windows11-selective.json": "Windows 11 (`Throne`) — избирательный режим.",
    "macos-singbox.json": "macOS (`sing-box`) — полный туннель.",
    "macos-singbox-selective.json": "macOS (`sing-box`) — избирательный режим.",
    "macos-ai-user.json": "macOS (`sing-box`) — избирательный AI/Dev режим (`ai-user`).",
    "linux-singbox.json": "Linux (`sing-box`) — полный туннель.",
    "linux-singbox-selective.json": "Linux (`sing-box`) — избирательный режим.",
    "linux-ai-user.json": "Linux (`sing-box`) — избирательный AI/Dev режим (`ai-user`).",
    "openwrt-outbound.json": "OpenWrt (`podkop`) — блок `outbound` для вставки в настройки `podkop`.",
    "openwrt-singbox.json": "OpenWrt (`sing-box` `tproxy`) — роутерный избирательный конфиг.",
    "xray-client.json": "Универсальный клиент Xray.",
    "links.txt": "Сырые `vless://` ссылки (только для админа/диагностики).",
    "bundle-manifest.json": "Служебный файл (версия профиля и контрольные суммы SHA-256).",
}


@dataclass
class AdminConfig:
    bridge_alias: str
    watch_nodes: list[tuple[str, str]]
    protected_users: set[str]
    export_dir: Path
    remote_repo_dir: str = DEFAULT_REMOTE_REPO_DIR
    dry_run: bool = False
    alert_log_path: Path = DEFAULT_ALERT_LOG_PATH


def _parse_watch_nodes(items: list[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for item in items:
        clean = item.strip()
        if not clean:
            continue
        if ":" in clean:
            alias, role = clean.split(":", 1)
            out.append((alias.strip(), role.strip()))
        else:
            out.append((clean, "exit"))
    return out


def _parse_protected_users(items: list[str] | None) -> set[str]:
    out = {"owner"}
    if items:
        for item in items:
            clean = item.strip()
            if clean:
                out.add(clean)
    return out


def resolve_admin_config(
    *,
    bridge: str | None = None,
    export_dir: Path | None = None,
    protect_users: list[str] | None = None,
    dry_run: bool = False,
    env_file: Path | None = DEFAULT_TOOLS_ENV_PATH,
    environ: Mapping[str, str] | None = None,
) -> AdminConfig:
    """Resolve config with precedence: CLI flags > process env > tools/.env > defaults."""
    env_map = os.environ if environ is None else environ
    file_env = load_tools_env(env_file)

    def _get(key: str, default: str = "") -> str:
        if env_map.get(key, "").strip():
            return env_map[key].strip()
        if file_env.get(key, "").strip():
            return file_env[key].strip()
        return default

    raw_nodes = _get("MARZNESHIN_WATCH_NODES", "mos:bridge server-de:exit")
    watch_nodes = _parse_watch_nodes(raw_nodes.replace(",", " ").split())

    bridge_alias = bridge.strip() if bridge and bridge.strip() else ""
    if not bridge_alias:
        bridge_alias = next(
            (alias for alias, role in watch_nodes if role == "bridge"),
            watch_nodes[0][0] if watch_nodes else "mos",
        )

    raw_export = (
        str(export_dir)
        if export_dir is not None
        else _get("MARZNESHIN_EXPORT_DIR", str(DEFAULT_EXPORT_DIR))
    )
    resolved_export = Path(raw_export).expanduser().resolve()

    if protect_users is not None:
        protected = _parse_protected_users(protect_users)
    else:
        raw_prot = _get("MARZNESHIN_PROTECT_USERS", "")
        protected = _parse_protected_users(
            raw_prot.replace(",", " ").split() if raw_prot else None
        )

    return AdminConfig(
        bridge_alias=bridge_alias,
        watch_nodes=watch_nodes,
        protected_users=protected,
        export_dir=resolved_export,
        dry_run=dry_run,
    )


def validate_safe_name(name: str, label: str = "name") -> str:
    clean = (name or "").strip()
    if not SAFE_NAME_RE.match(clean):
        raise ValueError(
            f"Invalid {label} '{name}': use 1-64 chars [a-zA-Z0-9._-], starting with alphanumeric"
        )
    return clean


def validate_relative_folder(folder: str) -> str:
    raw = (folder or "").strip()
    if not raw or any(ord(ch) < 32 for ch in raw):
        raise ValueError(f"Invalid export folder '{folder}'")
    if raw.startswith(("/", "\\", "~")) or "\\" in raw:
        raise ValueError(f"Export folder must be a relative '/' path (got '{folder}')")
    parts = [p for p in raw.split("/") if p]
    if not parts:
        raise ValueError("Export folder cannot be empty")
    for part in parts:
        if part in {".", ".."} or not SAFE_NAME_RE.match(part):
            raise ValueError(f"Unsafe export folder segment '{part}' in '{folder}'")
    return "/".join(parts)


def default_export_folder_for(profile: str, username: str) -> str:
    clean_user = validate_safe_name(username, "user")
    prof = (profile or "").strip().lower()
    if prof == "ai-owner":
        return "owner"
    if prof == "ai-user":
        return f"ai-users/{clean_user}"
    if prof == "media-router":
        return f"routers/{clean_user}"
    return f"fam/{clean_user}"


def allowed_profiles_for_role(role: str) -> list[str]:
    if role == "ai-isolated":
        return ["ai-owner", "ai-user"]
    return ["media-selective", "media-router"]


def _default_ssh_runner(
    alias: str,
    remote_cmd: str,
    *,
    timeout: int = DEFAULT_HOST_CMD_TIMEOUT,
) -> subprocess.CompletedProcess[bytes]:
    ssh_dir = Path.home() / ".ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    return subprocess.run(
        [
            "ssh",
            "-n",
            "-o",
            f"ConnectTimeout={DEFAULT_SSH_CONNECT_TIMEOUT}",
            "-o",
            "BatchMode=yes",
            "-o",
            "ControlMaster=auto",
            "-o",
            "ControlPersist=60s",
            "-o",
            f"ControlPath={ssh_dir}/cm-marzneshin-%C",
            alias,
            remote_cmd,
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
    )


class BridgeSSHClient:
    """Single-attempt SSH wrapper around remote ./script.sh and tar streaming."""

    def __init__(
        self,
        bridge_alias: str,
        *,
        remote_repo_dir: str = DEFAULT_REMOTE_REPO_DIR,
        dry_run: bool = False,
        runner: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    ) -> None:
        self.bridge_alias = bridge_alias
        self.remote_repo_dir = remote_repo_dir
        self.dry_run = dry_run
        self._runner = runner or _default_ssh_runner

    def _script_cmd(self, args: list[str]) -> str:
        quoted = " ".join(shlex.quote(a) for a in args)
        return f"cd {shlex.quote(self.remote_repo_dir)} && sudo ./script.sh {quoted}"

    def run_script(
        self,
        args: list[str],
        *,
        mutating: bool = False,
        alias: str | None = None,
        timeout: int = DEFAULT_HOST_CMD_TIMEOUT,
    ) -> str:
        target = alias or self.bridge_alias
        cmd = self._script_cmd(args)
        if mutating and self.dry_run:
            print(f"[DRY-RUN] ssh {target} {shlex.quote(cmd)}")
            return ""
        res = self._runner(target, cmd, timeout=timeout)
        stdout = res.stdout.decode("utf-8", errors="replace").strip()
        stderr = res.stderr.decode("utf-8", errors="replace").strip()
        if res.returncode != 0:
            detail = "\n".join(part for part in (stdout, stderr) if part)
            raise RuntimeError(detail or f"SSH command failed ({res.returncode})")
        return stdout

    def list_upstreams(self) -> dict[str, Any]:
        out = self.run_script(["upstream", "list", "--json"])
        return json.loads(out) if out else {}

    def list_users(self) -> dict[str, Any]:
        out = self.run_script(["user", "list", "--json"])
        return json.loads(out) if out else {}

    def show_user(self, name: str) -> dict[str, Any]:
        clean = validate_safe_name(name, "user")
        out = self.run_script(["user", "show", clean, "--json"])
        return json.loads(out) if out else {}

    def add_user(
        self,
        *,
        name: str,
        upstream: str,
        profile: str,
        kind: str,
        export_folder: str,
        note: str = "",
    ) -> str:
        args = [
            "user",
            "add",
            validate_safe_name(name, "user"),
            "--upstream",
            validate_safe_name(upstream, "upstream"),
            "--profile",
            profile,
            "--kind",
            kind,
            "--export-folder",
            validate_relative_folder(export_folder),
        ]
        if note.strip():
            args.extend(["--note", note.strip()])
        return self.run_script(args, mutating=True)

    def disable_user(self, name: str) -> str:
        return self.run_script(
            ["user", "disable", validate_safe_name(name, "user")], mutating=True
        )

    def enable_user(self, name: str) -> str:
        return self.run_script(
            ["user", "enable", validate_safe_name(name, "user")], mutating=True
        )

    def assign_user(self, name: str, upstream: str) -> str:
        return self.run_script(
            [
                "user",
                "assign",
                validate_safe_name(name, "user"),
                validate_safe_name(upstream, "upstream"),
            ],
            mutating=True,
        )

    def refresh_user(self, name: str) -> str:
        return self.run_script(
            ["user", "refresh", validate_safe_name(name, "user"), "--json"],
            mutating=True,
        )

    def rotate_user(self, name: str) -> str:
        return self.run_script(
            ["user", "rotate", validate_safe_name(name, "user"), "--json"],
            mutating=True,
        )

    def remove_user(self, name: str) -> str:
        return self.run_script(
            ["user", "remove", validate_safe_name(name, "user")], mutating=True
        )

    def migrate_upstream(self, source: str, target: str) -> str:
        return self.run_script(
            [
                "upstream",
                "migrate",
                validate_safe_name(source, "source upstream"),
                validate_safe_name(target, "target upstream"),
            ],
            mutating=True,
        )

    def self_test(self, alias: str) -> str:
        return self.run_script(
            ["self-test"],
            mutating=False,
            alias=alias,
            timeout=DEFAULT_SELF_TEST_TIMEOUT,
        )

    def stream_user_bundle(self, name: str) -> bytes:
        clean = validate_safe_name(name, "user")
        remote_dir = f"/root/vpn-credentials/users/{clean}"
        cmd = f"sudo tar -C {shlex.quote(remote_dir)} -cf - ."
        if self.dry_run:
            print(f"[DRY-RUN] ssh {self.bridge_alias} {shlex.quote(cmd)}")
            return b""
        res = self._runner(self.bridge_alias, cmd, timeout=DEFAULT_HOST_CMD_TIMEOUT)
        if res.returncode != 0:
            err = res.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(err or f"Failed to stream bundle for '{clean}'")
        return res.stdout


class BundleExporter:
    """Pluggable interface for exporting user credential bundles."""

    def export_bundle(
        self,
        *,
        username: str,
        profile: str,
        export_folder: str,
        tar_bytes: bytes,
    ) -> Path:
        raise NotImplementedError

    def remove_bundle(self, export_folder: str) -> bool:
        raise NotImplementedError


def render_folder_readme(
    *, username: str, profile: str, filenames: list[str]
) -> str:
    """Generate a secret-free README.md summarizing exported bundle files."""
    lines = [
        f"# Профиль `{username}` (`{profile}`)",
        "",
        "## Файлы",
        "",
        "| Файл | Назначение |",
        "| :--- | :--- |",
    ]
    for fname in sorted(filenames):
        if fname == "README.md":
            continue
        desc = KNOWN_FILE_DESCRIPTIONS.get(fname, "Файл конфигурации профиля.")
        lines.append(f"| `{fname}` | {desc} |")
    lines.append("")
    return "\n".join(lines)


class LocalExporter(BundleExporter):
    """Exports streamed tar bundles safely to a local directory outside the Git repo."""

    def __init__(
        self,
        export_root: Path,
        *,
        repo_root: Path = REPO_ROOT,
        dry_run: bool = False,
    ) -> None:
        self.export_root = Path(export_root).expanduser().resolve()
        self.repo_root = Path(repo_root).resolve()
        self.dry_run = dry_run
        self._ensure_outside_repo()

    def _ensure_outside_repo(self) -> None:
        try:
            self.export_root.relative_to(self.repo_root)
        except ValueError:
            return
        raise ValueError(
            f"Refusing to export into '{self.export_root}': target must stay outside Git repo '{self.repo_root}'"
        )

    def _target_dir(self, export_folder: str) -> Path:
        rel = validate_relative_folder(export_folder)
        target = (self.export_root / rel).resolve()
        target.relative_to(self.export_root)
        return target

    def export_bundle(
        self,
        *,
        username: str,
        profile: str,
        export_folder: str,
        tar_bytes: bytes,
    ) -> Path:
        self._ensure_outside_repo()
        target = self._target_dir(export_folder)
        if self.dry_run:
            print(f"[DRY-RUN] export '{username}' ({profile}) -> {target}")
            return target

        self.export_root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.export_root, 0o700)
        target.mkdir(parents=True, exist_ok=True)
        os.chmod(target, 0o700)

        extracted: list[str] = []
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                raw_name = (
                    member.name[2:]
                    if member.name.startswith("./")
                    else member.name
                )
                if not raw_name or member.isdir():
                    continue
                if not member.isreg():
                    raise ValueError(
                        f"Refusing non-regular tar entry '{member.name}'"
                    )
                if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                    raise ValueError(
                        f"Refusing unsafe tar path '{member.name}'"
                    )
                dest = (target / raw_name).resolve()
                dest.relative_to(target)
                dest.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(dest.parent, 0o700)
                src = tf.extractfile(member)
                if src is None:
                    continue
                data = src.read()
                dest.write_bytes(data)
                os.chmod(dest, 0o600)
                extracted.append(raw_name)

        readme = render_folder_readme(
            username=username, profile=profile, filenames=extracted
        )
        readme_path = target / "README.md"
        readme_path.write_text(readme, encoding="utf-8")
        os.chmod(readme_path, 0o600)
        return target

    def remove_bundle(self, export_folder: str) -> bool:
        self._ensure_outside_repo()
        target = self._target_dir(export_folder)
        if self.dry_run:
            print(f"[DRY-RUN] remove local folder {target}")
            return False
        if target.exists():
            shutil.rmtree(target)
            return True
        return False


class AdminConsole:
    """Interactive pure-stdlib console for managing bridge accounts and diagnostics."""

    def __init__(
        self,
        config: AdminConfig,
        ssh: BridgeSSHClient,
        exporter: BundleExporter,
        *,
        input_fn: Callable[[str], str] = input,
        print_fn: Callable[..., None] = print,
        watch_fn: Callable[[list[str]], int] | None = None,
        alert_test_fn: Callable[[], int] | None = None,
    ) -> None:
        self.config = config
        self.ssh = ssh
        self.exporter = exporter
        self._input = input_fn
        self._print = print_fn
        self._watch_fn = watch_fn or cluster_watch_main
        self._alert_test_fn = alert_test_fn or (lambda: alert_telegram_main(["--test"]))

    def _ask(self, prompt: str, default: str = "") -> str:
        suffix = f" [{default}]" if default else ""
        val = self._input(f"{prompt}{suffix}: ").strip()
        return val if val else default

    def _confirm_protected(self, name: str, action: str) -> bool:
        if name in self.config.protected_users:
            typed = self._ask(
                f"PROTECTED account '{name}'. Type '{name}' to confirm {action}"
            )
            return typed == name
        ans = self._ask(f"Confirm {action} '{name}'? [y/N]", "n")
        return ans.lower() in {"y", "yes"}

    def _export_user(self, name: str, uinfo: dict[str, Any]) -> None:
        folder = str(
            uinfo.get("export_folder")
            or default_export_folder_for(str(uinfo.get("profile", "")), name)
        )
        tar_bytes = self.ssh.stream_user_bundle(name)
        dest = self.exporter.export_bundle(
            username=name,
            profile=str(uinfo.get("profile", "media-selective")),
            export_folder=folder,
            tar_bytes=tar_bytes,
        )
        self._print(f"[OK] Exported '{name}' -> {dest}")

    def render_overview(self) -> tuple[dict[str, Any], dict[str, Any]]:
        upstreams = self.ssh.list_upstreams()
        users = self.ssh.list_users()
        self._print("\n" + "=" * 72)
        self._print(
            f"MARZNESHIN VPN ADMIN  (bridge: {self.config.bridge_alias} | export: {self.config.export_dir})"
        )
        self._print("=" * 72)
        self._print("UPSTREAMS:")
        if not upstreams:
            self._print("  (none)")
        for idx, (uname, ucfg) in enumerate(upstreams.items(), 1):
            bound = [u for u in users.values() if u.get("upstream") == uname]
            active = sum(1 for u in bound if not u.get("disabled"))
            disabled = sum(1 for u in bound if u.get("disabled"))
            self._print(
                f"  {idx}. {uname:<16} [{ucfg.get('role', '?')}]  {active} active / {disabled} disabled"
            )
        self._print("\nACCOUNTS:")
        if not users:
            self._print("  (none)")
        else:
            self._print(
                f"  {'NAME':<14} {'KIND':<8} {'PROFILE':<16} {'UPSTREAM':<14} {'STATUS':<9} {'FOLDER'}"
            )
            for uname, uinfo in users.items():
                status = "DISABLED" if uinfo.get("disabled") else "ACTIVE"
                kind = uinfo.get("kind", "person")
                prof = uinfo.get("profile", "?")
                up = uinfo.get("upstream", "?")
                folder = uinfo.get("export_folder") or default_export_folder_for(prof, uname)
                self._print(
                    f"  {uname:<14} {kind:<8} {prof:<16} {up:<14} {status:<9} {folder}"
                )
        return upstreams, users

    def wizard_add(self) -> None:
        upstreams = self.ssh.list_upstreams()
        if not upstreams:
            self._print("[ERR] No upstreams configured on bridge.")
            return
        kind = self._ask("Kind (person/router/device)", "person").lower()
        if kind not in USER_KINDS:
            self._print(f"[ERR] Invalid kind '{kind}'.")
            return
        name = validate_safe_name(self._ask("Account name"), "user")

        up_list = list(upstreams.items())
        for i, (uname, ucfg) in enumerate(up_list, 1):
            self._print(f"  {i}. {uname} [{ucfg.get('role')}]")
        up_idx = int(self._ask("Select upstream number", "1")) - 1
        up_name, up_cfg = up_list[up_idx]

        allowed = allowed_profiles_for_role(str(up_cfg.get("role", "media")))
        default_prof = (
            "media-router"
            if kind == "router" and "media-router" in allowed
            else allowed[0]
        )
        profile = self._ask(f"Profile ({'/'.join(allowed)})", default_prof)
        if profile not in allowed:
            self._print(f"[ERR] Profile '{profile}' is not allowed on role '{up_cfg.get('role')}'.")
            return

        note = self._ask("Note (optional)", "")
        default_folder = default_export_folder_for(profile, name)
        folder = validate_relative_folder(self._ask("Export folder", default_folder))

        if self._ask(
            f"Create '{name}' ({kind}, {profile}) on '{up_name}' -> '{folder}'? [y/N]",
            "n",
        ).lower() not in {"y", "yes"}:
            self._print("Cancelled.")
            return

        self.ssh.add_user(
            name=name,
            upstream=up_name,
            profile=profile,
            kind=kind,
            export_folder=folder,
            note=note,
        )
        self._export_user(
            name, {"profile": profile, "export_folder": folder}
        )

    def action_toggle(self, enable: bool) -> None:
        name = validate_safe_name(self._ask("Account name"), "user")
        if enable:
            self.ssh.enable_user(name)
            self._print(f"[OK] Enabled '{name}'.")
            return
        if not self._confirm_protected(name, "disable"):
            self._print("Cancelled.")
            return
        self.ssh.disable_user(name)
        self._print(f"[OK] Disabled '{name}'.")

    def action_assign(self) -> None:
        name = validate_safe_name(self._ask("Account name"), "user")
        upstream = validate_safe_name(self._ask("Target upstream"), "upstream")
        self.ssh.assign_user(name, upstream)
        self._print(f"[OK] Assigned '{name}' -> '{upstream}'.")

    def action_refresh_or_rotate(self, *, rotate: bool) -> None:
        name = validate_safe_name(self._ask("Account name"), "user")
        if rotate:
            if not self._confirm_protected(name, "UUID rotate"):
                self._print("Cancelled.")
                return
            self.ssh.rotate_user(name)
            self._print(f"[OK] Rotated UUID for '{name}'.")
        else:
            self.ssh.refresh_user(name)
            self._print(f"[OK] Refreshed bundle for '{name}'.")
        info = self.ssh.show_user(name)
        if info:
            self._export_user(name, info)

    def action_show(self) -> None:
        name = validate_safe_name(self._ask("Account name"), "user")
        info = self.ssh.show_user(name)
        self._print(json.dumps(info, indent=2, ensure_ascii=False))

    def action_remove(self) -> None:
        name = validate_safe_name(self._ask("Account name"), "user")
        if not self._confirm_protected(name, "remove"):
            self._print("Cancelled.")
            return
        info = self.ssh.show_user(name)
        folder = str(
            info.get("export_folder")
            or default_export_folder_for(str(info.get("profile", "")), name)
        )
        self.ssh.remove_user(name)
        self._print(f"[OK] Removed '{name}' from bridge.")
        if self._ask(f"Delete local export folder '{folder}'? [Y/n]", "y").lower() in {
            "y",
            "yes",
        }:
            self.exporter.remove_bundle(folder)

    def action_sync_all(self) -> None:
        users = self.ssh.list_users()
        for uname, uinfo in users.items():
            self._export_user(uname, uinfo)

    def action_upstreams(self) -> None:
        upstreams = self.ssh.list_upstreams()
        self._print(json.dumps(upstreams, indent=2, ensure_ascii=False))
        if self._ask("Migrate users between upstreams? [y/N]", "n").lower() in {"y", "yes"}:
            src = validate_safe_name(self._ask("Source upstream"), "source")
            dst = validate_safe_name(self._ask("Target upstream"), "target")
            self.ssh.migrate_upstream(src, dst)
            self._print(f"[OK] Migrated '{src}' -> '{dst}'.")

    def action_diagnostics(self) -> None:
        self._print("  1. Passive cluster watch (read-only, no reset)")
        self._print("  2. Passive cluster watch (--reset-stats)")
        self._print("  3. Remote passive self-test")
        self._print("  4. View recent alerts (alerts.log)")
        self._print("  5. Test Telegram alert hook (--test)")
        choice = self._ask("Select diagnostics action", "1")
        if choice in {"1", "2"}:
            argv = ["--nodes"] + [
                f"{alias}:{role}" for alias, role in self.config.watch_nodes
            ]
            if choice == "2":
                argv.append("--reset-stats")
            self._watch_fn(argv)
        elif choice == "3":
            known = ", ".join(a for a, _ in self.config.watch_nodes)
            if known:
                self._print(f"  Nodes: {known}")
            alias = self._ask("Node SSH alias", self.config.bridge_alias)
            out = self.ssh.self_test(alias)
            self._print(out or "[OK] self-test completed.")
        elif choice == "4":
            entries = read_recent_incidents(self.config.alert_log_path, limit=5)
            if not entries:
                self._print(
                    f"[INFO] No recorded alerts in {self.config.alert_log_path}."
                )
            else:
                self._print(
                    f"\n=== RECENT ALERTS ({len(entries)} shown from {self.config.alert_log_path}) ==="
                )
                for idx, entry in enumerate(entries, 1):
                    self._print(f"\n--- Alert #{idx} ---")
                    self._print(entry)
        elif choice == "5":
            if self.config.dry_run:
                self._print("[DRY-RUN] python3 tools/alert_telegram.py --test")
                return
            rc = self._alert_test_fn()
            if rc != 0:
                self._print(f"[ERR] Telegram alert test exited with code {rc}.")

    def run_once(self, choice: str) -> bool:
        """Execute a single menu choice; returns False on exit."""
        if choice == "0":
            return False
        if choice == "1":
            self.wizard_add()
        elif choice == "2":
            self.action_toggle(enable=False)
        elif choice == "3":
            self.action_toggle(enable=True)
        elif choice == "4":
            self.action_assign()
        elif choice == "5":
            self.action_refresh_or_rotate(rotate=False)
        elif choice == "6":
            self.action_remove()
        elif choice == "7":
            self.action_show()
        elif choice == "8":
            self.action_sync_all()
        elif choice == "9":
            self.action_refresh_or_rotate(rotate=True)
        elif choice == "10":
            self.action_upstreams()
        elif choice == "11":
            self.action_diagnostics()
        else:
            self._print(f"Unknown option '{choice}'.")
        return True

    def run(self) -> int:
        while True:
            try:
                self.render_overview()
            except Exception as exc:
                self._print(f"[WARN] Could not fetch bridge overview: {exc}")
            self._print(
                "\n  [1] Add user/device    [5] Refresh bundle     [9] Rotate UUID"
                "\n  [2] Disable            [6] Remove             [10] Upstreams / Migrate"
                "\n  [3] Enable             [7] Show details       [11] Diagnostics (watch/self-test)"
                "\n  [4] Assign upstream    [8] Sync all -> local  [0] Exit"
            )
            try:
                choice = self._ask("Select action", "0")
            except (EOFError, KeyboardInterrupt):
                self._print("")
                return 0
            try:
                if not self.run_once(choice):
                    return 0
            except (EOFError, KeyboardInterrupt):
                self._print("")
                return 0
            except Exception as exc:
                self._print(f"[ERR] {exc}")


def main(
    argv: list[str] | None = None,
    *,
    env_file: Path | None = DEFAULT_TOOLS_ENV_PATH,
    environ: Mapping[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Interactive pure-stdlib VPN admin console for marzneshin."
    )
    parser.add_argument(
        "--bridge",
        default=None,
        help="Bridge SSH alias (overrides MARZNESHIN_WATCH_NODES / tools/.env)",
    )
    parser.add_argument(
        "--export-dir",
        type=Path,
        default=None,
        help=f"Local export root outside Git repo (default: {DEFAULT_EXPORT_DIR})",
    )
    parser.add_argument(
        "--protect-user",
        action="append",
        default=None,
        help="Protected user alias requiring typed confirmation",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview SSH and local export actions without mutating state or files",
    )
    args = parser.parse_args(argv)

    cfg = resolve_admin_config(
        bridge=args.bridge,
        export_dir=args.export_dir,
        protect_users=args.protect_user,
        dry_run=args.dry_run,
        env_file=env_file,
        environ=environ,
    )
    ssh = BridgeSSHClient(cfg.bridge_alias, dry_run=cfg.dry_run)
    exporter = LocalExporter(cfg.export_dir, dry_run=cfg.dry_run)
    console = AdminConsole(cfg, ssh, exporter)
    return console.run()


if __name__ == "__main__":
    raise SystemExit(main())
