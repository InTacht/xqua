#!/usr/bin/env python3
"""Shared pure-stdlib helpers for xqua cross-OS benchmark harnesses (Harness v2.1)."""

from decimal import Decimal, ROUND_HALF_UP
import glob
import hashlib
import json
import ntpath
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import time

DEFAULT_TOOLCHAIN_VERSION = "1.97.1"
QUIET_IDLE_THRESHOLD = 85
QUIET_MAX_BO = 2000
VALID_PROFILES = ("promote", "cloud-diagnostic")
VALID_INCREMENTAL_MODES = ("off", "auto")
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
SANITIZE_ENV_VARS = (
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC",
    "RUSTDOC",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_JOBS",
    "RUSTFLAGS",
    "CARGO_HOME",
    "CI",
    "GITHUB_ACTIONS",
    "BUILDKITE",
    "GITLAB_CI",
    "CIRCLECI",
    "JENKINS_URL",
    "TF_BUILD",
)
TEST_HOOK_PREFIX = b"XQUA_TEST_"
Q_RATIO = Decimal("0.001")
DMI_SCAN_KEYS = ("sys_vendor", "product_name", "board_vendor", "bios_vendor")
_DMI_VIRT_ALL_RE = re.compile(
    r"QEMU|KVM|VMware|VirtualBox|Xen|Hyper-V|Amazon EC2|Google Compute Engine|Bochs",
    re.IGNORECASE,
)
_DMI_VIRT_NON_EC2_RE = re.compile(
    r"QEMU|KVM|VMware|VirtualBox|Xen|Hyper-V|Google Compute Engine|Bochs",
    re.IGNORECASE,
)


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


def has_test_hooks(bin_path):
    """Return True if binary at bin_path contains any XQUA_TEST_* hook byte string."""
    try:
        with open(bin_path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        raise BenchCommonError(f"cannot read binary {bin_path}: {exc}") from exc
    return TEST_HOOK_PREFIX in data


def med(values):
    """Return lower-median over non-None values, or None when empty."""
    vals = [v for v in (values or ()) if v is not None]
    if not vals:
        return None
    ordered = sorted(vals)
    return ordered[(len(ordered) + 1) // 2 - 1]


def p90(values):
    """Return nearest-rank p90 over non-None values, or None when empty."""
    vals = [v for v in (values or ()) if v is not None]
    if not vals:
        return None
    ordered = sorted(vals)
    idx = (90 * len(ordered) + 99) // 100 - 1
    return ordered[min(max(idx, 0), len(ordered) - 1)]


def iqr(values):
    """Return nearest-rank interquartile range (p75 - p25), or None when empty."""
    vals = [v for v in (values or ()) if v is not None]
    if not vals:
        return None
    ordered = sorted(vals)
    n = len(ordered)
    p25_idx = min(max((25 * n + 99) // 100 - 1, 0), n - 1)
    p75_idx = min(max((75 * n + 99) // 100 - 1, 0), n - 1)
    return ordered[p75_idx] - ordered[p25_idx]


def fmt_ratio(num, den):
    """Format Decimal ratio num/den rounded to 3 decimal places, or None if invalid."""
    if num is None or den is None or den <= 0:
        return None
    q = (Decimal(num) / Decimal(den)).quantize(Q_RATIO, rounding=ROUND_HALF_UP)
    return f"{q:.3f}"


def compute_sample_spread(values):
    """Summarize min/max/IQR and cold-cache first-sample skew in original sample order."""
    vals = [v for v in (values or ()) if v is not None]
    if not vals:
        return {
            "count": 0,
            "min_ms": None,
            "max_ms": None,
            "iqr_ms": None,
            "first_sample_ms": None,
            "first_over_median_ratio": None,
        }
    first_val = vals[0]
    median_val = med(vals)
    return {
        "count": len(vals),
        "min_ms": min(vals),
        "max_ms": max(vals),
        "iqr_ms": iqr(vals),
        "first_sample_ms": first_val,
        "first_over_median_ratio": fmt_ratio(first_val, median_val),
    }


def is_aws_bare_metal_product(product_name):
    """Return True when DMI product_name identifies an AWS Nitro .metal host."""
    if not isinstance(product_name, str):
        return False
    prod = product_name.strip().lower()
    return prod.endswith(".metal") or ".metal-" in prod


def classify_virt_kind(vm_detect_rc, vm_detect_out, dmi_texts, has_hypervisor_flag):
    """Classify Linux VM virtualization kind from systemd-detect-virt, DMI, and CPU flags."""
    vm_clean = (vm_detect_out or "").strip().lower()
    if vm_detect_rc == 0 and vm_clean not in ("", "none"):
        return vm_clean

    dmi = dmi_texts or {}
    product_name = (dmi.get("product_name") or "").strip()
    aws_metal = is_aws_bare_metal_product(product_name) and not bool(has_hypervisor_flag)
    pattern = _DMI_VIRT_NON_EC2_RE if aws_metal else _DMI_VIRT_ALL_RE

    for key in DMI_SCAN_KEYS:
        match = pattern.search(dmi.get(key) or "")
        if match:
            return match.group(0).lower().replace(" ", "_")

    if has_hypervisor_flag:
        return "hypervisor"
    return "none"


def git_repo_state(repo_root):
    """Return (commit_sha, dirty_bool, diff_sha256_or_none) for repo_root."""
    root_str = str(repo_root)

    def _git(args):
        try:
            proc = subprocess.run(
                ["git", "-C", root_str] + args,
                capture_output=True,
                check=False,
            )
            return proc.returncode, proc.stdout
        except OSError:
            return 127, b""

    rc, out = _git(["rev-parse", "HEAD"])
    commit = out.decode("utf-8", errors="replace").strip() if rc == 0 else "0" * 40
    rc_st, st_out = _git(["status", "--porcelain"])
    dirty = bool(st_out.strip()) if rc_st == 0 else True
    rc_df, diff_out = _git(["diff", "HEAD"])
    diff_sha = hashlib.sha256(diff_out).hexdigest() if rc_df == 0 else None
    return commit, dirty, diff_sha


def fsync_probe(probe_path, samples=50):
    """Run N samples of a 4 KiB write + os.fsync timed with time.monotonic_ns()."""
    target = str(probe_path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags, 0o644)
    buf = b"x" * 4096
    ns = []
    count = int(samples)
    try:
        for _ in range(count):
            os.write(fd, buf)
            t0 = time.monotonic_ns()
            os.fsync(fd)
            ns.append(time.monotonic_ns() - t0)
    finally:
        os.close(fd)
        try:
            os.unlink(target)
        except OSError:
            pass
    ns.sort()
    us_vals = [v // 1000 for v in ns]
    return {
        "n": count,
        "median_us": med(us_vals),
        "p90_us": p90(us_vals),
        "max_us": us_vals[-1] if us_vals else 0,
    }


def _default_file_reader(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read()
    except OSError:
        return ""


def _parse_macos_fs_type(mount_output, target_path):
    best_mp = ""
    best_fs = ""
    real_target = str(target_path or "/").rstrip("/") or "/"
    for line in (mount_output or "").splitlines():
        m = re.match(r"^.+?\s+on\s+(.+?)\s+\(([^,)]+)", line.strip())
        if not m:
            continue
        mp, fs = m.group(1).strip(), m.group(2).strip()
        mp_clean = mp.rstrip("/") or "/"
        if real_target == mp_clean or mp_clean == "/" or real_target.startswith(mp_clean + "/"):
            if len(mp_clean) >= len(best_mp):
                best_mp = mp_clean
                best_fs = fs
    return best_fs


def _probe_windows_defender(target_dir, run_cmd):
    ps_cmd = (
        "$p = Get-MpPreference -ErrorAction Stop; "
        "@{DisableRealtimeMonitoring=$p.DisableRealtimeMonitoring; "
        "ExclusionPath=$p.ExclusionPath} | ConvertTo-Json -Compress"
    )
    for shell_bin in ("powershell", "pwsh"):
        rc, out = run_cmd([shell_bin, "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if rc == 0 and out and out.strip():
            try:
                payload = json.loads(out.strip().splitlines()[-1].strip())
            except json.JSONDecodeError:
                continue
            disable_rt = payload.get("DisableRealtimeMonitoring")
            rt_enabled = (not bool(disable_rt)) if isinstance(disable_rt, bool) else None
            raw_excl = payload.get("ExclusionPath") or []
            if isinstance(raw_excl, str):
                raw_excl = [raw_excl]
            target_low = ntpath.normpath(str(target_dir)).lower()
            excluded = False
            for entry in raw_excl:
                if not entry:
                    continue
                e_low = ntpath.normpath(str(entry)).lower().rstrip("\\")
                if target_low == e_low or target_low.startswith(e_low + "\\"):
                    excluded = True
                    break
            return {
                "status": "probed",
                "realtime_protection_enabled": rt_enabled,
                "xqua_home_excluded": excluded,
                "note": (
                    "XQUA_HOME covered by Windows Defender exclusion"
                    if excluded
                    else "XQUA_HOME not in Windows Defender ExclusionPath"
                ),
            }
    return {
        "status": "unavailable",
        "realtime_protection_enabled": None,
        "xqua_home_excluded": None,
        "note": "Get-MpPreference unavailable or requires elevated privileges",
    }


def _probe_windows_atlmfc(*, env=None, path_exists_fn=None, glob_fn=None):
    environ = env if env is not None else os.environ
    exists = path_exists_fn if path_exists_fn is not None else os.path.exists
    globber = glob_fn if glob_fn is not None else glob.glob

    vc_tools = environ.get("VCToolsInstallDir")
    if vc_tools:
        candidate = ntpath.join(vc_tools, "atlmfc", "include", "atlbase.h")
        if exists(candidate):
            return {
                "present": True,
                "note": f"MSVC atlmfc headers detected via VCToolsInstallDir ({candidate})",
            }

    patterns = [
        r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\atlmfc\include\atlbase.h",
        r"C:\Program Files (x86)\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\atlmfc\include\atlbase.h",
    ]
    for pat in patterns:
        matches = sorted(globber(pat))
        if matches:
            return {
                "present": True,
                "note": f"MSVC atlmfc headers detected ({matches[-1]})",
            }
    return {
        "present": False,
        "note": "MSVC atlmfc headers not detected; crates requiring ATL/MFC will not compile",
    }


def collect_host_metadata(
    probe_dir=None,
    *,
    os_name=None,
    arch=None,
    nproc=None,
    runner=None,
    file_reader=None,
    path_exists_fn=None,
    glob_fn=None,
    env=None,
):
    """Build cross-OS host metadata dictionary shared across promote, portable, and OSS suites."""
    target_dir = str(probe_dir) if probe_dir is not None else os.getcwd()
    sys_os = os_name if os_name is not None else platform.system()
    machine = (arch if arch is not None else platform.machine()).strip()
    cpus = nproc if nproc is not None else (os.cpu_count() or 1)
    run_cmd = runner if runner is not None else _default_cmd_runner
    read_txt = file_reader if file_reader is not None else _default_file_reader
    exists = path_exists_fn if path_exists_fn is not None else os.path.exists
    environ = env if env is not None else os.environ

    def _run_stripped(argv):
        rc, out = run_cmd(argv)
        return rc, (out or "").strip()

    base_meta = {
        "release": platform.release(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
    }

    if sys_os == "Linux":
        _, uname = _run_stripped(["uname", "-a"])
        cpuinfo = read_txt("/proc/cpuinfo")
        cpu_model = ""
        has_hypervisor_flag = False
        for line in cpuinfo.splitlines():
            low = line.lower()
            if not cpu_model and (low.startswith("model name") or low.startswith("cpu model")):
                cpu_model = line.split(":", 1)[1].strip()
            if low.startswith("flags") or low.startswith("features"):
                flags = line.split(":", 1)[1].split()
                if "hypervisor" in flags:
                    has_hypervisor_flag = True
        if not cpu_model:
            _, lscpu_out = _run_stripped(["lscpu"])
            for line in lscpu_out.splitlines():
                if line.lower().startswith("model name:"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break

        mem_bytes = 0
        for line in read_txt("/proc/meminfo").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem_bytes = int(parts[1]) * 1024
                break

        probe_fs_target = target_dir
        while not exists(probe_fs_target):
            parent = os.path.dirname(probe_fs_target.rstrip("/")) or "/"
            if parent == probe_fs_target:
                break
            probe_fs_target = parent
        _, fs_type = _run_stripped(["stat", "-f", "-c", "%T", probe_fs_target])
        proc_ver = read_txt("/proc/version").lower()
        wsl = (
            "microsoft" in proc_ver
            or "wsl" in proc_ver
            or bool(environ.get("WSL_DISTRO_NAME"))
            or bool(environ.get("WSL_INTEROP"))
        )
        rc_ct, ct_out = _run_stripped(["systemd-detect-virt", "--container"])
        container = (
            exists("/.dockerenv")
            or exists("/run/.containerenv")
            or (rc_ct == 0 and ct_out not in ("", "none", "wsl"))
        )
        rc_vm, vm_out = _run_stripped(["systemd-detect-virt", "--vm"])
        dmi_texts = {
            "sys_vendor": read_txt("/sys/class/dmi/id/sys_vendor"),
            "product_name": read_txt("/sys/class/dmi/id/product_name"),
            "board_vendor": read_txt("/sys/class/dmi/id/board_vendor"),
            "bios_vendor": read_txt("/sys/class/dmi/id/bios_vendor"),
        }
        dmi_product_name = (dmi_texts["product_name"] or "").strip()
        virt_kind = classify_virt_kind(rc_vm, vm_out, dmi_texts, has_hypervisor_flag)
        bare_metal = (not wsl) and (not container) and (virt_kind == "none")
        out = dict(base_meta)
        out.update(
            {
                "os": "Linux",
                "arch": machine,
                "uname": uname or f"Linux {machine}",
                "cpu_model": cpu_model or "unknown",
                "nproc": cpus,
                "mem_bytes": mem_bytes,
                "fs_type": fs_type or "unknown",
                "wsl": wsl,
                "container": container,
                "virt_kind": virt_kind,
                "dmi_product_name": dmi_product_name,
                "bare_metal_linux": bare_metal,
                "sandbox_backend": "landlock",
                "quiet_source": "linux_vmstat",
            }
        )
        return out

    if sys_os == "Darwin":
        _, uname = _run_stripped(["uname", "-a"])
        _, cpu_model = _run_stripped(["sysctl", "-n", "machdep.cpu.brand_string"])
        if not cpu_model:
            _, cpu_model = _run_stripped(["sysctl", "-n", "hw.model"])
        _, mem_raw = _run_stripped(["sysctl", "-n", "hw.memsize"])
        mem_bytes = int(mem_raw) if mem_raw.isdigit() else 0
        _, mount_out = _run_stripped(["mount"])
        fs_type = _parse_macos_fs_type(mount_out, target_dir) or "unknown"
        _, hv_out = _run_stripped(["sysctl", "-n", "kern.hv_vmm_present"])
        virt_kind = "apple_hv" if hv_out.strip() == "1" else "none"
        out = dict(base_meta)
        out.update(
            {
                "os": "Darwin",
                "arch": machine,
                "uname": uname or f"Darwin {machine}",
                "cpu_model": cpu_model or "Apple Silicon",
                "nproc": cpus,
                "mem_bytes": mem_bytes,
                "fs_type": fs_type,
                "apfs": fs_type.lower() == "apfs",
                "wsl": False,
                "container": False,
                "virt_kind": virt_kind,
                "dmi_product_name": "",
                "bare_metal_linux": False,
                "sandbox_backend": "seatbelt",
                "quiet_source": "macos_iostat",
            }
        )
        return out

    if sys_os == "Windows":
        drive, _ = ntpath.splitdrive(target_dir)
        drive_letter = drive.rstrip(":") if drive else "C"
        ps_info = (
            "$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name; "
            "$cs = Get-CimInstance Win32_ComputerSystem; "
            f"$vol = Get-Volume -DriveLetter '{drive_letter}' -ErrorAction SilentlyContinue; "
            "@{cpu=$cpu; mem=$cs.TotalPhysicalMemory; model=$cs.Model; "
            "mfg=$cs.Manufacturer; hv=$cs.HypervisorPresent; "
            "fs=if($vol){$vol.FileSystemType}else{''}; "
            "ver=[System.Environment]::OSVersion.VersionString} | ConvertTo-Json -Compress"
        )
        cpu_model = environ.get("PROCESSOR_IDENTIFIER", "")
        mem_bytes = 0
        fs_type = "unknown"
        uname = f"Windows {machine}"
        virt_kind = "none"
        for shell_bin in ("powershell", "pwsh"):
            rc, out_raw = _run_stripped(
                [shell_bin, "-NoProfile", "-NonInteractive", "-Command", ps_info]
            )
            if rc == 0 and out_raw:
                try:
                    info = json.loads(out_raw.splitlines()[-1].strip())
                except json.JSONDecodeError:
                    continue
                cpu_model = (info.get("cpu") or cpu_model or "").strip()
                try:
                    mem_bytes = int(info.get("mem") or 0)
                except (TypeError, ValueError):
                    mem_bytes = 0
                fs_type = (info.get("fs") or "unknown").strip()
                uname = (info.get("ver") or uname).strip()
                combined = f"{info.get('mfg', '')} {info.get('model', '')}".lower()
                if "amazon ec2" in combined:
                    virt_kind = "amazon_ec2"
                elif "virtual" in combined or "hyper-v" in combined:
                    virt_kind = "hyper-v"
                elif "kvm" in combined or "qemu" in combined:
                    virt_kind = "kvm"
                elif "vmware" in combined:
                    virt_kind = "vmware"
                elif info.get("hv") is True:
                    virt_kind = "hypervisor"
                break

        defender = _probe_windows_defender(target_dir, _run_stripped)
        atlmfc = _probe_windows_atlmfc(
            env=environ, path_exists_fn=exists, glob_fn=glob_fn
        )
        out = dict(base_meta)
        out.update(
            {
                "os": "Windows",
                "arch": machine,
                "uname": uname,
                "cpu_model": cpu_model or "unknown",
                "nproc": cpus,
                "mem_bytes": mem_bytes,
                "fs_type": fs_type,
                "ntfs": fs_type.upper() == "NTFS",
                "wsl": False,
                "container": False,
                "virt_kind": virt_kind,
                "dmi_product_name": "",
                "bare_metal_linux": False,
                "sandbox_backend": "windows-restricted-v2",
                "quiet_source": "windows_cim_processor",
                "windows_defender": defender,
                "windows_atlmfc": atlmfc,
            }
        )
        return out

    raise BenchCommonError(f"unsupported OS for host metadata: {sys_os}")


def write_exclusive_text(path, content):
    """Write UTF-8 text with O_EXCL ('x') so benchmark artifacts are never overwritten."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out_path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise BenchCommonError(
            f"output file already exists (O_EXCL): {out_path}"
        ) from exc
    except OSError as exc:
        raise BenchCommonError(
            f"cannot write output file {out_path}: {exc}"
        ) from exc
    return str(out_path)


def write_exclusive_json(path, doc, *, indent=None, sort_keys=True):
    """Serialize JSON deterministically and write with O_EXCL ('x')."""
    if indent is None:
        payload = json.dumps(doc, sort_keys=sort_keys, separators=(",", ":")) + "\n"
    else:
        payload = json.dumps(doc, sort_keys=sort_keys, indent=indent) + "\n"
    return write_exclusive_text(path, payload)


def _opt_int(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _int_or_zero(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return 0


def extract_receipt_timings(envelope_or_data):
    """Extract v0.12.0 coordinator, crate-vendor, flush, and per-unit step timings."""
    if not isinstance(envelope_or_data, dict):
        envelope_or_data = {}

    if isinstance(envelope_or_data.get("data"), dict):
        data = envelope_or_data["data"]
    else:
        data = envelope_or_data

    if isinstance(data.get("receipt"), dict):
        receipt = data["receipt"]
    elif "coordinator_ms" in data or "vendor_verify_ms" in data:
        receipt = data
    else:
        receipt = {}

    io_obj = data.get("io") if isinstance(data.get("io"), dict) else {}
    r_io = receipt.get("io") if isinstance(receipt.get("io"), dict) else {}

    raw_r_units = receipt.get("units")
    raw_d_units = data.get("unit_reports")
    has_units = isinstance(raw_r_units, list) or isinstance(raw_d_units, list)
    if isinstance(raw_r_units, list):
        units_list = [u for u in raw_r_units if isinstance(u, dict)]
    elif isinstance(raw_d_units, list):
        units_list = [u for u in raw_d_units if isinstance(u, dict)]
    else:
        units_list = []

    if has_units:
        unit_setup_ms_sum = sum(_int_or_zero(u.get("setup_ms")) for u in units_list)
        unit_finish_ms_sum = sum(_int_or_zero(u.get("finish_ms")) for u in units_list)
        unit_publish_ms_sum = sum(_int_or_zero(u.get("publish_ms")) for u in units_list)
    else:
        unit_setup_ms_sum = None
        unit_finish_ms_sum = None
        unit_publish_ms_sum = None

    executed_units = [
        u
        for u in units_list
        if not u.get("fresh", False) or _int_or_zero(u.get("duration_ms")) > 0
    ]
    executed_units.sort(
        key=lambda u: (
            -_int_or_zero(u.get("duration_ms")),
            str(u.get("unit") or u.get("name") or ""),
        )
    )
    top_units = [
        {
            "unit": str(u.get("unit") or u.get("name") or ""),
            "kind": u.get("kind"),
            "duration_ms": _int_or_zero(u.get("duration_ms")),
            "setup_ms": _int_or_zero(u.get("setup_ms")),
            "finish_ms": _int_or_zero(u.get("finish_ms")),
            "publish_ms": _int_or_zero(u.get("publish_ms")),
        }
        for u in executed_units[:3]
    ]

    return {
        "noop_ms": _opt_int(receipt.get("noop_ms")),
        "coordinator_ms": _opt_int(receipt.get("coordinator_ms")),
        "crates_check_ms": _opt_int(receipt.get("crates_check_ms")),
        "crates_write_ms": _opt_int(receipt.get("crates_write_ms")),
        "crates_wait_ms": _opt_int(receipt.get("crates_wait_ms")),
        "vendor_verify_ms": _opt_int(receipt.get("vendor_verify_ms")),
        "io_fsyncs": _opt_int(
            io_obj.get("fsyncs") if io_obj.get("fsyncs") is not None else r_io.get("fsyncs")
        ),
        "io_flushes": _opt_int(
            io_obj.get("flushes") if io_obj.get("flushes") is not None else r_io.get("flushes")
        ),
        "io_flush_ms": _opt_int(
            io_obj.get("flush_ms") if io_obj.get("flush_ms") is not None else r_io.get("flush_ms")
        ),
        "io_dirs_read": _opt_int(
            io_obj.get("dirs_read")
            if io_obj.get("dirs_read") is not None
            else r_io.get("dirs_read")
        ),
        "receipt_io_fsyncs": _opt_int(r_io.get("fsyncs")),
        "unit_setup_ms_sum": unit_setup_ms_sum,
        "unit_finish_ms_sum": unit_finish_ms_sum,
        "unit_publish_ms_sum": unit_publish_ms_sum,
        "top_units": top_units,
    }
