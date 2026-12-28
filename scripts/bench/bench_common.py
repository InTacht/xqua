#!/usr/bin/env python3
"""Shared pure-stdlib helpers for xqua cross-OS benchmark harnesses (Harness v2)."""

import os
import platform
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path

DEFAULT_TOOLCHAIN_VERSION = "1.97.1"
QUIET_IDLE_THRESHOLD = 85
QUIET_MAX_BO = 2000
VALID_PROFILES = ("promote", "cloud-diagnostic")
PROFILE_DEFAULTS = {
    "promote": {
        "runs": 10,
        "min_quiet": 8,
        "quiet_wait_s": 90,
    },
    "cloud-diagnostic": {
        "runs": 5,
        "min_quiet": 1,
        "quiet_wait_s": 15,
    },
}


class BenchCommonError(Exception):
    """Validation or guard error shared across benchmark harnesses."""


def resolve_default_toolchain(os_name=None, arch=None):
    """Return pinned 1.97.1-<host_triple> matching all xqua benchmark harnesses."""
    sys_os = os_name if os_name is not None else platform.system()
    m_low = (arch if arch is not None else platform.machine()).lower()
    if sys_os == "Darwin":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-apple-darwin"
    if sys_os == "Windows":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-pc-windows-msvc"
    if m_low in ("aarch64", "arm64"):
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-unknown-linux-gnu"
    return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-unknown-linux-gnu"


def _make_path_removable(path, is_dir=None):
    """Ensure a path is writable (and executable for Unix dirs) without following symlinks."""
    if os.path.islink(path):
        return
    if os.name == "nt":
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        return
    try:
        st = os.lstat(path)
    except OSError:
        return
    if is_dir is None:
        is_dir = stat.S_ISDIR(st.st_mode)
    try:
        if is_dir:
            os.chmod(path, (st.st_mode & 0o777) | 0o700)
        elif stat.S_ISREG(st.st_mode):
            os.chmod(path, (st.st_mode & 0o777) | 0o600)
    except OSError:
        pass


def _on_rm_error(func, path, _exc_info):
    try:
        parent = os.path.dirname(path)
        if parent:
            _make_path_removable(parent, is_dir=True)
        _make_path_removable(path)
        func(path)
    except OSError:
        pass


def rmtree_force(path):
    """Remove a directory tree including read-only 0555 dirs on Unix and ReadOnly attrs on Windows."""
    target = str(path)
    if not (os.path.exists(target) or os.path.islink(target)):
        return
    if os.path.islink(target) or os.path.isfile(target):
        _make_path_removable(target, is_dir=False)
        try:
            os.unlink(target)
        except OSError:
            pass
        return
    _make_path_removable(target, is_dir=True)
    for root, dirs, files in os.walk(target, topdown=True, followlinks=False):
        for d in dirs:
            _make_path_removable(os.path.join(root, d), is_dir=True)
        for f in files:
            _make_path_removable(os.path.join(root, f), is_dir=False)
    shutil.rmtree(target, onerror=_on_rm_error)


def _is_within(child_real, parent_real):
    try:
        return os.path.commonpath([parent_real, child_real]) == parent_real
    except ValueError:
        return False


def resolve_work_dir(xqua_home, explicit_work_dir=None, suite_sub="promote"):
    """Resolve benchmark workspace root strictly outside XQUA_HOME.

    xqua 0.11.0+ refuses workspace `target/` directories inside XQUA_HOME
    (`target_dir.unsafe_root`) unless they live under `<home>/sessions/`.
    """
    home_abs = os.path.abspath(str(xqua_home))
    home_real = os.path.realpath(home_abs)
    if explicit_work_dir:
        work_abs = os.path.abspath(str(explicit_work_dir))
    else:
        work_abs = f"{home_abs}-{suite_sub}-ws"
    work_real = os.path.realpath(work_abs)
    if _is_within(work_real, home_real):
        raise BenchCommonError(
            f"--work-dir ({work_real}) must be strictly outside XQUA_HOME ({home_real}) "
            "to avoid target_dir.unsafe_root"
        )
    return work_abs


def validate_archive_dir(raw_path, repo_root, xqua_home=None):
    """Ensure --archive-dir is outside both the git repository and XQUA_HOME."""
    if not raw_path or not str(raw_path).strip():
        raise BenchCommonError("--archive-dir must be a non-empty path")
    arch_abs = os.path.abspath(str(raw_path))
    arch_real = os.path.realpath(arch_abs)
    repo_real = os.path.realpath(os.path.abspath(str(repo_root)))
    if _is_within(arch_real, repo_real):
        raise BenchCommonError(
            f"--archive-dir ({arch_real}) must be outside the repository ({repo_real}) "
            "so the checkout stays clean (dirty == false)"
        )
    if xqua_home is not None:
        home_real = os.path.realpath(os.path.abspath(str(xqua_home)))
        if _is_within(arch_real, home_real):
            raise BenchCommonError(
                f"--archive-dir ({arch_real}) must be outside XQUA_HOME ({home_real}) "
                "so scratch home cleanup never deletes archived logs"
            )
    return arch_abs


def _default_cmd_runner(argv, timeout=10):
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def check_quiet_once(
    *,
    os_name=None,
    runner=None,
    loadavg_fn=None,
    idle_threshold=QUIET_IDLE_THRESHOLD,
    max_bo=QUIET_MAX_BO,
):
    """Sample OS quietness once with uniform idle >= 85 threshold across all OSes."""
    sys_os = os_name if os_name is not None else platform.system()
    run = runner if runner is not None else _default_cmd_runner
    la_fn = loadavg_fn if loadavg_fn is not None else getattr(os, "getloadavg", None)
    load_1m = None
    if la_fn is not None:
        try:
            load_1m = round(float(la_fn()[0]), 3)
        except OSError:
            load_1m = None

    if sys_os == "Linux":
        rc, out = run(["vmstat", "1", "2"])
        if rc == 0 and out.strip():
            lines = [ln.strip() for ln in out.strip().splitlines() if ln.strip()]
            parts = lines[-1].split() if lines else []
            if len(parts) >= 15:
                try:
                    idle = int(parts[14])
                    bo = int(parts[9])
                    return {
                        "quiet": idle >= idle_threshold and bo < max_bo,
                        "idle": idle,
                        "idle_pct": idle,
                        "bo": bo,
                        "load_1m": load_1m,
                        "quiet_source": "linux_vmstat",
                    }
                except ValueError:
                    pass

    elif sys_os == "Darwin":
        rc, out = run(["iostat", "-c", "2", "-w", "1"])
        if rc == 0 and out.strip():
            lines = [ln.strip() for ln in out.strip().splitlines() if ln.strip()]
            for line in reversed(lines):
                parts = line.split()
                if len(parts) >= 6:
                    try:
                        float(parts[0])
                        idle_raw = int(float(parts[5]))
                        if 0 <= idle_raw <= 100:
                            return {
                                "quiet": idle_raw >= idle_threshold,
                                "idle": idle_raw,
                                "idle_pct": idle_raw,
                                "bo": 0,
                                "load_1m": load_1m,
                                "quiet_source": "macos_iostat",
                            }
                    except ValueError:
                        continue
        if load_1m is not None:
            ncpu = max(os.cpu_count() or 1, 1)
            est_idle = max(0, min(100, int(round(100.0 * (1.0 - (load_1m / float(ncpu)))))))
            return {
                "quiet": est_idle >= idle_threshold,
                "idle": est_idle,
                "idle_pct": est_idle,
                "bo": 0,
                "load_1m": load_1m,
                "quiet_source": "posix_loadavg",
            }

    elif sys_os == "Windows":
        ps_bin = shutil.which("powershell") or shutil.which("pwsh")
        cmd_bins = [ps_bin] if ps_bin else ["powershell", "pwsh"]
        for bin_name in cmd_bins:
            rc, out = run(
                [
                    bin_name,
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\").PercentIdleTime",
                ]
            )
            if rc == 0 and out.strip():
                try:
                    idle = int(float(out.strip().splitlines()[-1].strip()))
                    return {
                        "quiet": idle >= idle_threshold,
                        "idle": idle,
                        "idle_pct": idle,
                        "bo": 0,
                        "load_1m": None,
                        "quiet_source": "windows_cim_processor",
                    }
                except ValueError:
                    continue

    return {
        "quiet": True,
        "idle": None,
        "idle_pct": None,
        "bo": 0,
        "load_1m": load_1m,
        "quiet_source": "unavailable",
    }


def wait_for_quiet_gate(
    *,
    os_name=None,
    max_attempts=90,
    sleep_secs=1.0,
    idle_threshold=QUIET_IDLE_THRESHOLD,
    runner=None,
    loadavg_fn=None,
    sleep_fn=None,
):
    """Poll the unified OS quiet gate until quiet or max_attempts exhausted."""
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    attempts_limit = max(1, int(max_attempts))
    last = {
        "quiet": False,
        "idle": None,
        "idle_pct": None,
        "bo": 0,
        "load_1m": None,
        "quiet_source": "unavailable",
        "attempts": 0,
    }
    for attempt in range(attempts_limit):
        sample = check_quiet_once(
            os_name=os_name,
            runner=runner,
            loadavg_fn=loadavg_fn,
            idle_threshold=idle_threshold,
        )
        sample["attempts"] = attempt + 1
        last = sample
        if sample["quiet"] or sample["quiet_source"] == "unavailable":
            return sample
        if attempt + 1 < attempts_limit and sleep_secs > 0:
            sleeper(sleep_secs)
    return last


def extract_failure_excerpt(combined_text, *, max_tail_chars=1600, max_diag_lines=30):
    """Preserve diagnostic lines (FAILED/panicked/error[/error:) before long passing tails."""
    text = (combined_text or "").strip()
    if not text:
        return ""
    diag_lines = [
        line
        for line in text.splitlines()
        if (
            "FAILED" in line
            or "panicked at" in line
            or "error[" in line
            or line.lstrip().startswith("error:")
        )
    ]
    tail = text[-max_tail_chars:]
    if not diag_lines:
        return tail
    selected = diag_lines[:max_diag_lines]
    diag_block = "\n".join(selected)
    if diag_block in tail:
        return tail
    return f"[diagnostic lines]\n{diag_block}\n[tail]\n{tail}"


def write_failure_log(log_dir, label, argv, returncode, stdout="", stderr=""):
    """Write a complete failure diagnostic log outside scratch dirs and return its path."""
    if log_dir is None:
        return None
    try:
        out_dir = Path(log_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(label)).strip("_") or "cmd"
        log_path = out_dir / f"fail-{safe_label}.log"
        # Ensure uniqueness without clobbering earlier failure logs.
        suffix = 1
        while log_path.exists():
            suffix += 1
            log_path = out_dir / f"fail-{safe_label}-{suffix}.log"
        cmd_line = " ".join(str(a) for a in (argv or []))
        content = (
            f"label: {label}\n"
            f"exit_code: {returncode}\n"
            f"command: {cmd_line}\n"
            f"--- stderr ---\n{stderr or ''}\n"
            f"--- stdout ---\n{stdout or ''}\n"
        )
        log_path.write_text(content, encoding="utf-8")
        return str(log_path)
    except OSError:
        return None


def configure_home_daemon(xqua_home, daemon_mode="off"):
    """Configure `[daemon] enabled = false|true` in `<xqua_home>/config.toml`.

    Using config.toml disables xquad only for the benchmark's own XQUA_HOME
    without leaking `XQUA_NO_DAEMON=1` into child integration tests (e.g. S6/S7).
    """
    enabled_val = "false" if daemon_mode == "off" else "true"
    home_path = Path(xqua_home)
    home_path.mkdir(parents=True, exist_ok=True)
    cfg_path = home_path / "config.toml"
    if not cfg_path.exists():
        cfg_path.write_text(f"[daemon]\nenabled = {enabled_val}\n", encoding="utf-8")
        return str(cfg_path)

    text = cfg_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    out = []
    in_daemon = False
    saw_daemon_section = False
    wrote_enabled = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if in_daemon and not wrote_enabled:
                out.append(f"enabled = {enabled_val}")
                wrote_enabled = True
            in_daemon = stripped == "[daemon]"
            if in_daemon:
                saw_daemon_section = True
            out.append(line)
            continue
        if in_daemon and re.match(r"^\s*enabled\s*=", line):
            out.append(f"enabled = {enabled_val}")
            wrote_enabled = True
            continue
        out.append(line)

    if in_daemon and not wrote_enabled:
        out.append(f"enabled = {enabled_val}")
    elif not saw_daemon_section:
        if out and out[-1].strip() != "":
            out.append("")
        out.append("[daemon]")
        out.append(f"enabled = {enabled_val}")

    cfg_path.write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
    return str(cfg_path)
