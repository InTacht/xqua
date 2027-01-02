#!/usr/bin/env python3
"""Cross-platform benchmark runner for Ubuntu Linux, macOS arm64, and Windows x64 MSVC.

Supports both the promotion suite (`--suite promote`: S0..S5 plus optional v0.11.0
scenarios S6, S7, S9) and the micro/cold workload suite (`--suite bench`), paired
against stock Cargo over an identical offline vendor snapshot.

Pure Python 3 standard library. Writes result JSON artifacts with O_EXCL ("x").
"""

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP  # noqa: E402
import glob  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import ntpath  # noqa: E402
import os  # noqa: E402
import platform  # noqa: E402
import posixpath  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tarfile  # noqa: E402
import time  # noqa: E402

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import bench_common as bc  # noqa: E402
import promote_report as pr  # noqa: E402
import report as bench_report  # noqa: E402

DEFAULT_PROMOTE_SCENARIOS = "S0,S1,S2,S3,S4a,S4b,S5"
CORE_PROMOTE_SCENARIOS = ("S0", "S1", "S2", "S3", "S4a", "S4b", "S5")
EXTRA_PROMOTE_SCENARIOS = ("S6", "S7", "S9")
ALL_PROMOTE_SCENARIOS = CORE_PROMOTE_SCENARIOS + EXTRA_PROMOTE_SCENARIOS

DEFAULT_BENCH_WORKLOADS = (
    "noop-tiny,noop-tiny-check,noop-check,noop-build,"
    "copy2-check,copy2-build,cold-check,cold-check-emptycas"
)
VALID_BENCH_WORKLOADS = tuple(DEFAULT_BENCH_WORKLOADS.split(","))

S9_SANDBOX_MODES = ("off", "auto", "require")
S9_READ_PATCH_MODES = ("off", "auto")

DEFAULT_TOOLCHAIN_VERSION = "1.97.1"
DISK_GATE_US = 5000
MAX_CI_RATE = Decimal("10.0")
Q_RATIO = Decimal("0.001")

WIRE_REL = os.path.join("crates", "xqua-sim-packs", "src", "wire.rs")
BUILD_RS_REL = os.path.join("crates", "xqua-eco-rust", "build.rs")
SYNTHETIC_BUILD_RS = (
    "fn main() {\n"
    '    println!("cargo:rerun-if-changed=build.rs");\n'
    "}\n"
)

SANITIZE_ENV_VARS = bc.SANITIZE_ENV_VARS
NATIVE_INCREMENTAL_SUBCMDS = ("check", "build", "clippy", "test")
_TEST_HOOK_NAME_RE = re.compile(rb"XQUA_TEST_[A-Z0-9_]*")


class PortableBenchError(Exception):
    """Usage, platform, path-guard, or setup error (maps to exit code 2)."""


class ScenarioRunFailure(Exception):
    """Timed command or semantic failure during a scenario (maps to exit code 1)."""

    def __init__(
        self,
        message,
        *,
        actor="setup_failed",
        phase="unknown",
        command="",
        exit_code=None,
        excerpt="",
        log_file=None,
        xqua_observed=None,
    ):
        super().__init__(message)
        self.message = str(message)
        self.actor = actor
        self.phase = phase
        self.command = command
        self.exit_code = exit_code
        self.excerpt = excerpt
        self.log_file = log_file
        self.xqua_observed = xqua_observed

    def to_dict(self):
        data = {
            "actor": self.actor,
            "phase": self.phase,
            "command": self.command,
            "exit_code": self.exit_code,
            "message": self.message,
            "excerpt": self.excerpt,
            "log_file": self.log_file,
        }
        if self.xqua_observed is not None:
            data["xqua_observed"] = self.xqua_observed
        return data


def log(msg):
    print(f"bench_portable: {msg}", file=sys.stderr)


def utc_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def utc_stamp():
    ns = time.time_ns() % 1_000_000_000
    base = time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    return f"{base}{ns:09d}Z"


def med(values):
    return bc.med(values)


def p90(values):
    return bc.p90(values)


def fmt_ratio(num, den):
    return bc.fmt_ratio(num, den)


# --- Platform, path, and binary guards ---------------------------------------


def check_platform(os_name=None, arch=None):
    """Fail-closed host OS/architecture check."""
    sys_os = os_name if os_name is not None else platform.system()
    machine = (arch if arch is not None else platform.machine()).strip()
    m_low = machine.lower()

    if sys_os == "Darwin":
        if m_low in ("x86_64", "amd64", "i386", "i686"):
            raise PortableBenchError(
                "conformance.platform_unsupported: xqua supports macOS arm64 only"
            )
        if m_low not in ("arm64", "aarch64"):
            raise PortableBenchError(
                f"conformance.platform_unsupported: unsupported macOS architecture {machine}"
            )
        return sys_os, machine

    if sys_os == "Linux":
        if m_low not in ("x86_64", "amd64", "aarch64", "arm64"):
            raise PortableBenchError(
                f"conformance.platform_unsupported: unsupported Linux architecture {machine}"
            )
        return sys_os, machine

    if sys_os == "Windows":
        if m_low not in ("x86_64", "amd64"):
            raise PortableBenchError(
                f"conformance.platform_unsupported: unsupported Windows architecture {machine}"
            )
        return sys_os, machine

    raise PortableBenchError(
        f"conformance.platform_unsupported: unsupported OS {sys_os} ({machine})"
    )


def _split_clean_parts(path_str, pmod):
    norm = pmod.normpath(path_str)
    parts = []
    cur = norm
    while True:
        head, tail = pmod.split(cur)
        if tail:
            parts.append(tail)
            cur = head
        else:
            if head:
                parts.append(head)
            break
    parts.reverse()
    return norm, parts


def validate_xqua_home(raw_xqua_home, *, home_dir=None, os_name=None, env=None):
    """Validate XQUA_HOME under $HOME/.cache/xqua-* or $HOME/.xqua-e2e/*."""
    if not raw_xqua_home or not raw_xqua_home.strip():
        raise PortableBenchError("XQUA_HOME must be set")
    if ".." in raw_xqua_home:
        raise PortableBenchError(f"XQUA_HOME must not contain '..': {raw_xqua_home}")

    sys_os = os_name if os_name is not None else platform.system()
    environ = env if env is not None else os.environ
    is_win = sys_os == "Windows"
    pmod = ntpath if is_win else posixpath

    if home_dir is None:
        if is_win:
            home_dir = environ.get("USERPROFILE") or os.path.expanduser("~")
        else:
            home_dir = environ.get("HOME") or os.path.expanduser("~")
    if not home_dir:
        raise PortableBenchError("cannot resolve user home directory for XQUA_HOME check")

    if not pmod.isabs(raw_xqua_home):
        raise PortableBenchError(f"XQUA_HOME must be an absolute path: {raw_xqua_home}")

    norm_target, target_parts = _split_clean_parts(raw_xqua_home, pmod)
    norm_home, home_parts = _split_clean_parts(home_dir, pmod)

    cmp_fn = (lambda s: s.lower()) if is_win else (lambda s: s)
    t_cmp = cmp_fn(norm_target).replace("\\", "/")
    h_cmp = cmp_fn(norm_home).replace("\\", "/").rstrip("/")

    # Explicit temp-directory refusal across Unix and Windows.
    forbidden_prefixes = [
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "c:/temp",
        "c:/windows/temp",
    ]
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        val = environ.get(env_key)
        if val:
            n_val, _ = _split_clean_parts(val, pmod)
            pref_env = cmp_fn(n_val).replace("\\", "/").rstrip("/")
            if pref_env and not (h_cmp == pref_env or h_cmp.startswith(pref_env + "/")):
                forbidden_prefixes.append(pref_env)

    for pref in forbidden_prefixes:
        if not pref:
            continue
        if t_cmp == pref or t_cmp.startswith(pref + "/"):
            raise PortableBenchError(
                f"XQUA_HOME must not be under a temporary directory: {raw_xqua_home}"
            )
    if is_win and "/appdata/local/temp" in t_cmp:
        raise PortableBenchError(
            f"XQUA_HOME must not be under AppData\\Local\\Temp: {raw_xqua_home}"
        )

    t_parts_cmp = [cmp_fn(p) for p in target_parts]
    h_parts_cmp = [cmp_fn(p) for p in home_parts]

    if len(t_parts_cmp) <= len(h_parts_cmp) or t_parts_cmp[: len(h_parts_cmp)] != h_parts_cmp:
        raise PortableBenchError(
            f"XQUA_HOME must be under {norm_home}/.cache/xqua-* or {norm_home}/.xqua-e2e/*: "
            f"{raw_xqua_home}"
        )

    rel_parts = target_parts[len(h_parts_cmp) :]
    rel_cmp = [cmp_fn(p) for p in rel_parts]

    if rel_cmp[0] == ".xqua":
        raise PortableBenchError(
            f"XQUA_HOME must never target the default ~/.xqua home: {raw_xqua_home}"
        )

    if rel_cmp[0] == ".cache":
        if len(rel_cmp) >= 2 and rel_cmp[1].startswith("xqua-") and len(rel_cmp[1]) > len("xqua-"):
            return norm_target
        raise PortableBenchError(
            f"XQUA_HOME under .cache must match .cache/xqua-<name>: {raw_xqua_home}"
        )

    if rel_cmp[0] == ".xqua-e2e":
        if len(rel_cmp) >= 2 and rel_cmp[1]:
            return norm_target
        raise PortableBenchError(
            f"XQUA_HOME under .xqua-e2e must name a child directory: {raw_xqua_home}"
        )

    raise PortableBenchError(
        f"XQUA_HOME must be under {norm_home}/.cache/xqua-* or {norm_home}/.xqua-e2e/*: "
        f"{raw_xqua_home}"
    )


def has_test_hooks(bin_path):
    """Return True if bin_path contains any XQUA_TEST_* hook byte string."""
    try:
        return bc.has_test_hooks(bin_path)
    except bc.BenchCommonError as exc:
        raise PortableBenchError(f"cannot read XQUA_BIN {bin_path}: {exc}") from exc


def scan_binary_for_test_hooks(bin_path):
    """Return sorted list of forbidden XQUA_TEST_* hook names present in bin_path."""
    if not has_test_hooks(bin_path):
        return []
    try:
        with open(bin_path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        raise PortableBenchError(f"cannot read XQUA_BIN {bin_path}: {exc}") from exc
    names = sorted({m.decode("ascii", errors="replace") for m in _TEST_HOOK_NAME_RE.findall(data)})
    return names or ["XQUA_TEST_*"]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def validate_xqua_bin(raw_xqua_bin, *, os_name=None, check_exists=True):
    """Validate XQUA_BIN is a release xqua[.exe] binary with zero XQUA_TEST_* hooks."""
    if not raw_xqua_bin or not raw_xqua_bin.strip():
        raise PortableBenchError("XQUA_BIN must name a release xqua binary")

    sys_os = os_name if os_name is not None else platform.system()
    is_win = sys_os == "Windows"

    if check_exists:
        resolved = os.path.realpath(raw_xqua_bin)
        if not os.path.isfile(resolved):
            raise PortableBenchError(f"XQUA_BIN does not exist: {raw_xqua_bin}")
        if not is_win and not os.access(resolved, os.X_OK):
            raise PortableBenchError(f"XQUA_BIN is not executable: {raw_xqua_bin}")
    else:
        pmod = ntpath if is_win else posixpath
        resolved = pmod.normpath(raw_xqua_bin)

    slash_path = resolved.replace("\\", "/")
    parts = [p for p in slash_path.split("/") if p]
    if not parts:
        raise PortableBenchError(f"invalid XQUA_BIN path: {raw_xqua_bin}")

    base_low = parts[-1].lower()
    expected_names = ("xqua.exe", "xqua") if is_win else ("xqua",)
    if base_low not in expected_names:
        raise PortableBenchError(
            f"XQUA_BIN basename must be {'xqua.exe' if is_win else 'xqua'}: {raw_xqua_bin}"
        )

    parent_low = [p.lower() for p in parts[:-1]]
    if "release" not in parent_low:
        raise PortableBenchError(
            f"XQUA_BIN must be a release build (path through target/release): {raw_xqua_bin}"
        )

    found_hooks = []
    if check_exists:
        found_hooks = scan_binary_for_test_hooks(resolved)
        if found_hooks:
            raise PortableBenchError(
                f"XQUA_BIN contains forbidden test hooks ({','.join(found_hooks)}): {resolved}"
            )

    return resolved


# --- Cross-OS subprocess, probes, quiet gate, and host metadata --------------


def _default_runner(args, *, env=None, timeout=15):
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
            errors="replace",
        )
        return proc.returncode, proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def _default_file_reader(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return handle.read()
    except OSError:
        return ""


def fsync_probe(probe_path, samples=50):
    """Run N samples of a 4 KiB write + os.fsync timed with time.monotonic_ns()."""
    return bc.fsync_probe(probe_path, samples=samples)


def disk_probe(probe_path, samples=5):
    """Per-pair 5-sample 4 KiB write + os.fsync probe returning median microseconds."""
    res = fsync_probe(probe_path, samples=samples)
    return int(res["median_us"] or 0)


def parse_linux_vmstat_output(text):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None
    header_idx = None
    for idx, ln in enumerate(lines):
        toks = ln.split()
        if "id" in toks and "bo" in toks:
            header_idx = idx
    data_toks = lines[-1].split()
    if header_idx is not None:
        hdr = lines[header_idx].split()
        try:
            id_col = hdr.index("id")
            bo_col = hdr.index("bo")
            return int(data_toks[id_col]), int(data_toks[bo_col])
        except (ValueError, IndexError):
            pass
    if len(data_toks) >= 15:
        try:
            return int(data_toks[14]), int(data_toks[9])
        except ValueError:
            return None
    return None


def parse_macos_iostat_output(text):
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    id_col = None
    for ln in lines:
        toks = ln.split()
        if "us" in toks and "sy" in toks and "id" in toks:
            id_col = toks.index("id")
            break
    if id_col is None:
        return None
    data_toks = lines[-1].split()
    try:
        idle = int(round(float(data_toks[id_col])))
        return max(0, min(100, idle))
    except (ValueError, IndexError):
        return None


def check_quiet_once(*, os_name=None, runner=None, loadavg_fn=None, nproc=None):
    """Single quiet-gate sample across Linux, macOS, and Windows."""
    sys_os = os_name if os_name is not None else platform.system()
    run_cmd = runner if runner is not None else _default_runner
    cpus = nproc if nproc is not None else (os.cpu_count() or 1)
    get_load = loadavg_fn if loadavg_fn is not None else getattr(os, "getloadavg", None)

    if sys_os == "Linux":
        rc, out = run_cmd(["vmstat", "1", "2"])
        if rc == 0 and out:
            parsed = parse_linux_vmstat_output(out)
            if parsed is not None:
                idle, bo = parsed
                return {
                    "quiet": idle >= 85 and bo < 2000,
                    "idle": max(0, idle),
                    "bo": max(0, bo),
                    "quiet_source": "linux_vmstat",
                }
        if get_load is not None:
            try:
                load1 = get_load()[0]
                idle = max(0, min(100, int(round(100.0 * (1.0 - load1 / max(cpus, 1))))))
                return {
                    "quiet": idle >= 85,
                    "idle": idle,
                    "bo": 0,
                    "quiet_source": "posix_loadavg_fallback",
                }
            except OSError:
                pass

    elif sys_os == "Darwin":
        rc, out = run_cmd(["iostat", "-c", "2"])
        if rc == 0 and out:
            idle = parse_macos_iostat_output(out)
            if idle is not None:
                return {
                    "quiet": idle >= 85,
                    "idle": idle,
                    "bo": 0,
                    "quiet_source": "macos_iostat",
                }
        if get_load is not None:
            try:
                load1 = get_load()[0]
                idle = max(0, min(100, int(round(100.0 * (1.0 - load1 / max(cpus, 1))))))
                return {
                    "quiet": idle >= 85,
                    "idle": idle,
                    "bo": 0,
                    "quiet_source": "macos_loadavg",
                }
            except OSError:
                pass

    elif sys_os == "Windows":
        ps_query = (
            "(Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor "
            "-Filter \"Name='_Total'\").PercentIdleTime"
        )
        for shell_bin in ("powershell", "pwsh"):
            rc, out = run_cmd(
                [shell_bin, "-NoProfile", "-NonInteractive", "-Command", ps_query]
            )
            if rc == 0 and out:
                first_line = out.splitlines()[-1].strip()
                try:
                    idle = max(0, min(100, int(round(float(first_line)))))
                    return {
                        "quiet": idle >= 85,
                        "idle": idle,
                        "bo": 0,
                        "quiet_source": "windows_cim_processor",
                    }
                except ValueError:
                    continue

    return {
        "quiet": True,
        "idle": 0,
        "bo": 0,
        "quiet_source": "unavailable",
    }


def quiet_gate(*, os_name=None, max_attempts=90, runner=None, loadavg_fn=None):
    """Poll OS quiet gate until quiet or max_attempts exhausted."""
    last = {"quiet": False, "idle": 0, "bo": 0, "quiet_source": "unavailable"}
    for attempt in range(max_attempts):
        sample = check_quiet_once(
            os_name=os_name, runner=runner, loadavg_fn=loadavg_fn
        )
        last = sample
        if sample["quiet"] or sample["quiet_source"] == "unavailable":
            return sample
        if attempt + 1 < max_attempts:
            time.sleep(1.0)
    return last


def classify_linux_virt(
    *,
    systemd_vm_rc,
    systemd_vm_out,
    dmi_texts,
    has_hypervisor_flag,
    wsl,
    container,
):
    """Classify Linux virtualization, allowing real unvirtualized AWS Nitro .metal hosts."""
    vm_out = (systemd_vm_out or "").strip()
    if systemd_vm_rc == 0 and vm_out not in ("", "none"):
        virt_kind = vm_out.lower()
        return virt_kind, False

    product_name = (dmi_texts.get("product_name") or "").strip()
    p_low = product_name.lower()
    is_aws_metal = (
        (p_low.endswith(".metal") or ".metal-" in p_low)
        and not has_hypervisor_flag
        and not (systemd_vm_rc == 0 and vm_out not in ("", "none"))
    )

    dmi_re = re.compile(
        r"QEMU|KVM|VMware|VirtualBox|Xen|Hyper-V|Amazon EC2|Google Compute Engine|Bochs",
        re.IGNORECASE,
    )
    virt_kind = "none"
    for key in ("sys_vendor", "product_name", "board_vendor", "bios_vendor"):
        txt = dmi_texts.get(key) or ""
        for match in dmi_re.finditer(txt):
            found = match.group(0).lower().replace(" ", "_")
            if found == "amazon_ec2" and is_aws_metal:
                continue
            virt_kind = found
            break
        if virt_kind != "none":
            break

    if virt_kind == "none" and has_hypervisor_flag:
        virt_kind = "hypervisor"

    bare_metal = (not wsl) and (not container) and (virt_kind == "none")
    return virt_kind, bare_metal


def _parse_macos_fs_type(mount_output, target_path):
    best_mp = ""
    best_fs = ""
    real_target = target_path.rstrip("/") or "/"
    for line in mount_output.splitlines():
        # Format: /dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled)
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


def _probe_windows_defender(xqua_home, run_cmd):
    ps_cmd = (
        "$p = Get-MpPreference -ErrorAction Stop; "
        "@{DisableRealtimeMonitoring=$p.DisableRealtimeMonitoring; "
        "ExclusionPath=$p.ExclusionPath} | ConvertTo-Json -Compress"
    )
    for shell_bin in ("powershell", "pwsh"):
        rc, out = run_cmd([shell_bin, "-NoProfile", "-NonInteractive", "-Command", ps_cmd])
        if rc == 0 and out:
            try:
                payload = json.loads(out.splitlines()[-1].strip())
            except json.JSONDecodeError:
                continue
            disable_rt = payload.get("DisableRealtimeMonitoring")
            rt_enabled = (not bool(disable_rt)) if isinstance(disable_rt, bool) else None
            raw_excl = payload.get("ExclusionPath") or []
            if isinstance(raw_excl, str):
                raw_excl = [raw_excl]
            target_low = ntpath.normpath(xqua_home).lower()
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
    xqua_home,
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
    """Build cross-OS host metadata dictionary matching promote_report.py v2 schema."""
    try:
        return bc.collect_host_metadata(
            xqua_home,
            os_name=os_name,
            arch=arch,
            nproc=nproc,
            runner=runner,
            file_reader=file_reader,
            path_exists_fn=path_exists_fn,
            glob_fn=glob_fn,
            env=env,
        )
    except bc.BenchCommonError as exc:
        raise PortableBenchError(str(exc)) from exc


def resolve_toolchain(explicit_channel, *, os_name=None, arch=None, runner=None):
    """Resolve explicit --toolchain or auto-detect 1.97.1-<host_triple> via rustc -vV."""
    if explicit_channel and explicit_channel.strip():
        return explicit_channel.strip()

    run_cmd = runner if runner is not None else _default_runner
    clean_env = dict(os.environ)
    clean_env.pop("RUSTUP_TOOLCHAIN", None)
    rc, out = run_cmd(["rustc", "-vV"], env=clean_env)
    if rc == 0 and out:
        for line in out.splitlines():
            if line.startswith("host:"):
                triple = line.split(":", 1)[1].strip()
                if triple:
                    return f"{DEFAULT_TOOLCHAIN_VERSION}-{triple}"

    sys_os = os_name if os_name is not None else platform.system()
    m_low = (arch if arch is not None else platform.machine()).lower()
    if sys_os == "Darwin":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-apple-darwin"
    if sys_os == "Windows":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-pc-windows-msvc"
    if m_low in ("aarch64", "arm64"):
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-unknown-linux-gnu"
    return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-unknown-linux-gnu"


# --- Filesystem and git helpers ----------------------------------------------


def rmtree_force(path):
    bc.rmtree_force(path)


def resolve_work_dir(xqua_home, explicit_work_dir=None, suite_sub="promote"):
    try:
        return bc.resolve_work_dir(xqua_home, explicit_work_dir, suite_sub=suite_sub)
    except bc.BenchCommonError as exc:
        raise PortableBenchError(str(exc)) from exc


def dir_bytes(path):
    """Portable directory size accounting (deduplicating hardlinks per call)."""
    if not os.path.exists(path):
        return 0
    total = 0
    seen_inodes = set()
    for root, _dirs, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_ino and st.st_nlink > 1:
                key = (st.st_dev, st.st_ino)
                if key in seen_inodes:
                    continue
                seen_inodes.add(key)
            total += st.st_size
    return total


def write_pin_toolchain(ws_dir, channel):
    with open(os.path.join(ws_dir, "rust-toolchain.toml"), "w", encoding="utf-8") as handle:
        handle.write(f'[toolchain]\nchannel = "{channel}"\n')


def extract_git_tree(repo_root, commit, dest_dir, toolchain_channel):
    """Extract git archive of commit into dest_dir using Python tarfile (no external tar)."""
    rmtree_force(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)
    proc = subprocess.Popen(
        ["git", "-C", repo_root, "archive", "--format=tar", commit],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        with tarfile.open(mode="r|*", fileobj=proc.stdout) as tf:
            try:
                tf.extractall(path=dest_dir, filter="data")
            except TypeError:
                tf.extractall(path=dest_dir)
    finally:
        if proc.stdout:
            proc.stdout.close()
        stderr_bytes = proc.stderr.read() if proc.stderr else b""
        if proc.stderr:
            proc.stderr.close()
        rc = proc.wait()
    if rc != 0:
        err = stderr_bytes.decode("utf-8", errors="replace").strip()
        raise PortableBenchError(f"git archive {commit} failed: {err}")
    write_pin_toolchain(dest_dir, toolchain_channel)


def git_repo_state(repo_root):
    return bc.git_repo_state(repo_root)


def resolve_corpus_commit(repo_root, rev):
    proc = subprocess.run(
        ["git", "-C", repo_root, "rev-parse", f"{rev}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise PortableBenchError(f"bad --corpus-rev: {rev}")
    return proc.stdout.strip()


# --- Summarizers for extra v0.11.0 scenarios (S6, S7, S9) --------------------


def summarize_s6(pairs, min_quiet):
    """Summarize S6 (Hermetic test result replay)."""
    ps = [{k: v for k, v in p.items() if k != "scenario"} for p in pairs if p["scenario"] == "S6"]
    quiet = [p for p in ps if p["quiet"]]
    xm = med([p["xqua_ms"] for p in quiet])
    cm = med([p["cargo_ms"] for p in quiet])
    xp90 = p90([p["xqua_ms"] for p in quiet])
    cp90 = p90([p["cargo_ms"] for p in quiet])

    sem_passed = sum(1 for p in ps if p["semantic_ok"])
    sem_failed = len(ps) - sem_passed
    sem_failures = [
        {"pair_index": p["pair_index"], "detail": p["semantic_detail"]}
        for p in ps
        if not p["semantic_ok"]
    ]
    conclusive = len(quiet) >= min_quiet
    if sem_failed > 0:
        verdict = "FAIL"
    elif not conclusive:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "REPORTED"

    source_for_medians = quiet if quiet else ps
    replayed_vals = [
        int(p["semantic_detail"].get("replayed_suites", 0)) for p in source_for_medians
    ]
    verified_vals = [
        int(p["semantic_detail"].get("suites_replayed_verified", 0))
        for p in source_for_medians
    ]
    confined_vals = [
        int(p["semantic_detail"].get("suites_replayed_confined", 0))
        for p in source_for_medians
    ]
    executed_vals = [
        int(p["semantic_detail"].get("suites_executed", 0)) for p in source_for_medians
    ]
    fsync_vals = [
        int(p["semantic_detail"].get("io_fsyncs", 0)) for p in source_for_medians
    ]
    replay_supported = all(
        p["semantic_detail"].get("replay_supported", True) for p in source_for_medians
    ) if source_for_medians else True

    return {
        "kind": "measured",
        "description": "hermetic_test_result_replay",
        "judged_on": "quiet",
        "bar": "reported",
        "verdict": verdict,
        "conclusive": conclusive,
        "quiet_pairs": len(quiet),
        "total_pairs": len(ps),
        "xqua_median_ms": xm,
        "cargo_median_ms": cm,
        "xqua_p90_ms": xp90,
        "cargo_p90_ms": cp90,
        "ratio_xqua_over_cargo": fmt_ratio(xm, cm),
        "speedup_x": fmt_ratio(cm, xm),
        "spread": bc.compute_sample_spread([p["xqua_ms"] for p in quiet]),
        "cargo_spread": bc.compute_sample_spread([p["cargo_ms"] for p in quiet]),
        "replay_supported": replay_supported,
        "replayed_suites_median": med(replayed_vals),
        "verified_replayed_suites_median": med(verified_vals),
        "confined_replayed_suites_median": med(confined_vals),
        "executed_suites_median": med(executed_vals),
        "io_fsyncs_median": med(fsync_vals),
        "semantic_checks": {
            "passed": sem_passed,
            "failed": sem_failed,
            "failures": sem_failures,
        },
        "pairs": ps,
    }


def summarize_s7(pairs, min_quiet):
    """Summarize S7 (Like-for-like full workspace test run with --no-test-cache)."""
    ps = [{k: v for k, v in p.items() if k != "scenario"} for p in pairs if p["scenario"] == "S7"]
    quiet = [p for p in ps if p["quiet"]]
    xm = med([p["xqua_ms"] for p in quiet])
    cm = med([p["cargo_ms"] for p in quiet])
    xp90 = p90([p["xqua_ms"] for p in quiet])
    cp90 = p90([p["cargo_ms"] for p in quiet])

    sem_passed = sum(1 for p in ps if p["semantic_ok"])
    sem_failed = len(ps) - sem_passed
    sem_failures = [
        {"pair_index": p["pair_index"], "detail": p["semantic_detail"]}
        for p in ps
        if not p["semantic_ok"]
    ]
    conclusive = len(quiet) >= min_quiet
    if sem_failed > 0:
        verdict = "FAIL"
    elif not conclusive:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "REPORTED"

    source_for_medians = quiet if quiet else ps
    executed_vals = [
        int(p["semantic_detail"].get("suites_executed", 0)) for p in source_for_medians
    ]
    replayed_vals = [
        int(p["semantic_detail"].get("replayed_suites", 0)) for p in source_for_medians
    ]
    fsync_vals = [
        int(p["semantic_detail"].get("io_fsyncs", 0)) for p in source_for_medians
    ]

    return {
        "kind": "measured",
        "description": "full_workspace_test_no_cache",
        "judged_on": "quiet",
        "bar": "reported",
        "verdict": verdict,
        "conclusive": conclusive,
        "quiet_pairs": len(quiet),
        "total_pairs": len(ps),
        "xqua_median_ms": xm,
        "cargo_median_ms": cm,
        "xqua_p90_ms": xp90,
        "cargo_p90_ms": cp90,
        "ratio_xqua_over_cargo": fmt_ratio(xm, cm),
        "speedup_x": fmt_ratio(cm, xm),
        "spread": bc.compute_sample_spread([p["xqua_ms"] for p in quiet]),
        "cargo_spread": bc.compute_sample_spread([p["cargo_ms"] for p in quiet]),
        "executed_suites_median": med(executed_vals),
        "replayed_suites_median": med(replayed_vals),
        "io_fsyncs_median": med(fsync_vals),
        "semantic_checks": {
            "passed": sem_passed,
            "failed": sem_failed,
            "failures": sem_failures,
        },
        "pairs": ps,
    }


def s9_cell_key(sandbox_mode, read_patch_mode):
    return f"sandbox={sandbox_mode},read_patch={read_patch_mode}"


def summarize_s9(cell_records, min_quiet, *, os_name=None):
    """Summarize S9 (Cost of safety warm/cold check matrix)."""
    sys_os = os_name if os_name is not None else platform.system()
    cells = {}
    skipped_cells = {}
    sem_passed = 0
    sem_failed = 0
    sem_failures = []
    all_conclusive = True

    for sb in S9_SANDBOX_MODES:
        for rp in S9_READ_PATCH_MODES:
            ckey = s9_cell_key(sb, rp)
            if sys_os == "Windows" and sb == "require":
                skipped_cells[ckey] = {
                    "sandbox": sb,
                    "read_patch": rp,
                    "status": "skipped",
                    "reason": "sandbox.unsupported_on_windows",
                }
                continue

            rec = cell_records.get(ckey) or {"cold": [], "warm": []}
            cold_samples = rec.get("cold") or []
            warm_samples = rec.get("warm") or []

            cold_quiet = [s for s in cold_samples if s.get("quiet")]
            warm_quiet = [s for s in warm_samples if s.get("quiet")]

            for phase_name, samples in (("cold", cold_samples), ("warm", warm_samples)):
                for idx, s in enumerate(samples, start=1):
                    if s.get("semantic_ok"):
                        sem_passed += 1
                    else:
                        sem_failed += 1
                        sem_failures.append(
                            {
                                "cell": ckey,
                                "phase": phase_name,
                                "index": idx,
                                "detail": s.get("semantic_detail", {}),
                            }
                        )

            cell_conclusive = len(cold_quiet) >= min_quiet and len(warm_quiet) >= min_quiet
            if not cell_conclusive:
                all_conclusive = False

            cold_ms = [s["xqua_ms"] for s in cold_quiet]
            warm_ms = [s["xqua_ms"] for s in warm_quiet]
            warm_fsyncs = [
                int(s.get("io_fsyncs", 0))
                for s in (warm_quiet if warm_quiet else warm_samples)
                if s.get("io_fsyncs") is not None
            ]
            cold_fsyncs = [
                int(s.get("io_fsyncs", 0))
                for s in (cold_quiet if cold_quiet else cold_samples)
                if s.get("io_fsyncs") is not None
            ]
            backends = [
                s.get("read_patch_backend")
                for s in (cold_samples + warm_samples)
                if s.get("read_patch_backend")
            ]

            cold_timings = [
                s["receipt_timings"]
                for s in (cold_quiet if cold_quiet else cold_samples)
                if isinstance(s.get("receipt_timings"), dict)
            ]
            warm_timings = [
                s["receipt_timings"]
                for s in (warm_quiet if warm_quiet else warm_samples)
                if isinstance(s.get("receipt_timings"), dict)
            ]
            cell_entry = {
                "sandbox": sb,
                "read_patch": rp,
                "status": "measured",
                "conclusive": cell_conclusive,
                "read_patch_backend": backends[0] if backends else None,
                "cold_quiet_runs": len(cold_quiet),
                "cold_total_runs": len(cold_samples),
                "cold_median_ms": med(cold_ms),
                "cold_p90_ms": p90(cold_ms),
                "cold_io_fsyncs_median": med(cold_fsyncs),
                "cold_spread": bc.compute_sample_spread(cold_ms),
                "warm_quiet_runs": len(warm_quiet),
                "warm_total_runs": len(warm_samples),
                "warm_median_ms": med(warm_ms),
                "warm_p90_ms": p90(warm_ms),
                "warm_io_fsyncs_median": med(warm_fsyncs),
                "warm_spread": bc.compute_sample_spread(warm_ms),
            }
            if cold_timings:
                cell_entry["cold_receipt_timings"] = cold_timings[-1]
            if warm_timings:
                cell_entry["warm_receipt_timings"] = warm_timings[-1]
            cells[ckey] = cell_entry

    base = cells.get(s9_cell_key("off", "off")) or {}
    base_cold = base.get("cold_median_ms")
    base_warm = base.get("warm_median_ms")

    for cell in cells.values():
        cm = cell["cold_median_ms"]
        wm = cell["warm_median_ms"]
        cell["cold_ratio_over_off_off"] = fmt_ratio(cm, base_cold)
        cell["cold_delta_ms_over_off_off"] = (
            (cm - base_cold) if (cm is not None and base_cold is not None) else None
        )
        cell["warm_ratio_over_off_off"] = fmt_ratio(wm, base_warm)
        cell["warm_delta_ms_over_off_off"] = (
            (wm - base_warm) if (wm is not None and base_warm is not None) else None
        )

    if sem_failed > 0:
        verdict = "FAIL"
    elif not cells or not all_conclusive:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "REPORTED"

    default_cell = cells.get(s9_cell_key("auto", "auto")) or {}
    return {
        "kind": "safety_matrix",
        "description": "cost_of_safety_sandbox_and_read_patch_matrix",
        "judged_on": "quiet",
        "bar": "reported",
        "verdict": verdict,
        "conclusive": bool(cells) and all_conclusive,
        "baseline_cell": s9_cell_key("off", "off"),
        "default_cell": s9_cell_key("auto", "auto"),
        "baseline_off_off_cold_median_ms": base_cold,
        "baseline_off_off_warm_median_ms": base_warm,
        "default_auto_auto_cold_median_ms": default_cell.get("cold_median_ms"),
        "default_auto_auto_warm_median_ms": default_cell.get("warm_median_ms"),
        "default_cold_ratio_over_off_off": default_cell.get("cold_ratio_over_off_off"),
        "default_warm_ratio_over_off_off": default_cell.get("warm_ratio_over_off_off"),
        "spread": default_cell.get("cold_spread") or bc.compute_sample_spread([]),
        "warm_spread": default_cell.get("warm_spread") or bc.compute_sample_spread([]),
        "cells": cells,
        "skipped_cells": skipped_cells,
        "semantic_checks": {
            "passed": sem_passed,
            "failed": sem_failed,
            "failures": sem_failures,
        },
    }


# --- Publishability / measurement_valid / targets_met enrichment -------------


def enrich_validity_fields(doc):
    """Ensure measurement_valid, measurement_invalid_reasons, and targets_met exist."""
    scenarios = doc.get("scenarios") or {}
    extra = doc.get("extra_scenarios") or {}

    reasons = list(doc.get("publishable_reasons") or [])
    if doc.get("dry_run") is True and "dry_run" not in reasons:
        reasons.append("dry_run")

    for sid, esc in extra.items():
        if esc.get("verdict") == "FAIL":
            reasons.append(f"extra_scenario_failed:{sid}")
            if (esc.get("semantic_checks") or {}).get("failed", 0) > 0:
                reasons.append(f"semantic_check_failed:{sid}")
        elif esc.get("conclusive") is not True or esc.get("verdict") == "INCONCLUSIVE":
            reasons.append(f"extra_scenario_inconclusive:{sid}")

    reasons = sorted(set(reasons))
    doc["publishable_reasons"] = reasons
    doc["publishable"] = len(reasons) == 0

    s0 = scenarios.get("S0")
    s0_sem_failed = (
        (s0.get("semantic_checks") or {}).get("failed", 0)
        if isinstance(s0, dict)
        else 0
    )
    pure_s0_loss_codes = {"s0_failed", "scenario_failed:S0"} if s0_sem_failed == 0 else set()
    invalid_reasons = sorted(r for r in reasons if r not in pure_s0_loss_codes)

    doc["measurement_invalid_reasons"] = invalid_reasons
    doc["measurement_valid"] = len(invalid_reasons) == 0

    any_fail = any(
        sc.get("verdict") == "FAIL"
        for sc in list(scenarios.values()) + list(extra.values())
        if isinstance(sc, dict)
    )
    s0_pass = isinstance(s0, dict) and s0.get("verdict") == "PASS"
    doc["targets_met"] = bool(s0_pass and not any_fail)
    return doc


def compute_promote_exit_code(doc, *, require_publishable=False, allow_target_loss=False):
    """Determine CLI exit code (0, 1, 3, or 4) respecting --allow-target-loss."""
    scenarios = doc.get("scenarios") or {}
    extra = doc.get("extra_scenarios") or {}
    all_entries = list(scenarios.items()) + list(extra.items())

    hard_fail = False
    inconclusive = False

    for sid, sc in all_entries:
        verdict = sc.get("verdict")
        sem_failed = (sc.get("semantic_checks") or {}).get("failed", 0)
        if verdict == "FAIL":
            if sid == "S0" and allow_target_loss and sem_failed == 0:
                continue
            hard_fail = True
        elif verdict in ("INCONCLUSIVE", "PARTIAL"):
            inconclusive = True

    if hard_fail:
        return 1
    if inconclusive:
        return 3
    if require_publishable:
        gate_ok = doc["measurement_valid"] if allow_target_loss else doc["publishable"]
        if not gate_ok:
            return 4
    return 0


def write_json_exclusive(out_path, doc):
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    try:
        with open(out_path, "x", encoding="utf-8") as handle:
            handle.write(json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n")
    except FileExistsError as exc:
        raise PortableBenchError(f"output file already exists: {out_path}") from exc
    except OSError as exc:
        raise PortableBenchError(f"cannot write output file {out_path}: {exc}") from exc


# --- CLI argument parsing ----------------------------------------------------


def parse_csv_choices(raw, valid_choices, flag_name):
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if not items:
        raise PortableBenchError(f"{flag_name} must name at least one entry")
    seen = set()
    ordered = []
    for item in items:
        if item not in valid_choices:
            raise PortableBenchError(f"unknown {flag_name} entry: {item}")
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def parse_ci_rate(raw):
    try:
        rate = Decimal(str(raw))
    except InvalidOperation as exc:
        raise PortableBenchError(f"invalid --ci-rate-usd-per-min: {raw}") from exc
    if not rate.is_finite() or rate <= Decimal(0) or rate > MAX_CI_RATE:
        raise PortableBenchError(
            f"--ci-rate-usd-per-min must be finite, > 0, and <= {MAX_CI_RATE}: {raw}"
        )
    return rate


def build_arg_parser():
    default_jobs = min(os.cpu_count() or 1, 4)
    parser = argparse.ArgumentParser(
        description=(
            "Cross-platform benchmark runner for Ubuntu Linux, macOS arm64, "
            "and Windows x64 MSVC."
        )
    )
    parser.add_argument(
        "--suite",
        choices=("promote", "bench"),
        default="promote",
        help="Benchmark suite to run (default: promote)",
    )
    parser.add_argument(
        "--scenarios",
        default=DEFAULT_PROMOTE_SCENARIOS,
        help=(
            f"Comma-separated promote scenarios (default: {DEFAULT_PROMOTE_SCENARIOS}; "
            "also supports S6, S7, S9)"
        ),
    )
    parser.add_argument(
        "--workloads",
        default=DEFAULT_BENCH_WORKLOADS,
        help=f"Comma-separated bench workloads (default: {DEFAULT_BENCH_WORKLOADS})",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=None,
        help="Timed pairs per scenario/workload (default: 10, or 2 with --smoke)",
    )
    parser.add_argument(
        "--min-quiet",
        type=int,
        default=None,
        help="Minimum quiet pairs for conclusive verdict (default: 8, or 1 with --smoke)",
    )
    parser.add_argument(
        "--worktrees",
        type=int,
        default=None,
        help="Worktree count W in 2..=8 for S1/S5 (default: 3, or 2 with --smoke)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=default_jobs,
        help=f"Parallel build jobs -j (default: {default_jobs})",
    )
    parser.add_argument(
        "--corpus-rev",
        default="HEAD",
        help="Git revision for benchmark corpus (default: HEAD)",
    )
    parser.add_argument(
        "--toolchain",
        default=None,
        help="Rustup toolchain channel (auto-resolves 1.97.1-<host_triple> when omitted)",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help=(
            "Sibling directory outside XQUA_HOME for extracted benchmark workspaces "
            "(default: <XQUA_HOME>-<suite>-ws)"
        ),
    )
    parser.add_argument(
        "--daemon",
        choices=("off", "auto"),
        default="off",
        help="Daemon policy: off sets [daemon] enabled=false in XQUA_HOME/config.toml; auto enables & stops on exit (default: off)",
    )
    parser.add_argument(
        "--incremental",
        choices=bc.VALID_INCREMENTAL_MODES,
        default="off",
        help="Native engine incremental mode: off or auto (default: off)",
    )
    parser.add_argument(
        "--archive-dir",
        default=None,
        help="External directory (outside repo and XQUA_HOME) for results, checkpoints, and logs",
    )
    parser.add_argument(
        "--profile",
        choices=bc.VALID_PROFILES,
        default="promote",
        help="Evaluation profile: promote (strict bare-metal defaults) or cloud-diagnostic (shorter quiet wait, non-publishable)",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Abort immediately on first scenario failure instead of isolating and continuing",
    )
    parser.add_argument(
        "--ci-rate-usd-per-min",
        default="0.008",
        help="Reference CI rate in USD/minute for S5 derived proxy (default: 0.008)",
    )
    parser.add_argument(
        "--setup-only",
        action="store_true",
        help="Prepare corpus, vendor snapshot, and warm fixtures without timed runs",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Fast smoke configuration (runs=2, min_quiet=1, worktrees=2, non-publishable)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate flags, guards, and preview output schema without executing builds",
    )
    parser.add_argument(
        "--require-publishable",
        action="store_true",
        help="Exit 4 if run is not publishable (or not measurement_valid with --allow-target-loss)",
    )
    parser.add_argument(
        "--allow-target-loss",
        action="store_true",
        help="Exit 0 on a pure S0 target-bar miss when measurement_valid is true",
    )
    return parser


def resolve_and_validate_options(args, *, nproc=None):
    cpus = nproc if nproc is not None else (os.cpu_count() or 1)
    profile = getattr(args, "profile", "promote") or "promote"
    p_def = bc.PROFILE_DEFAULTS[profile]
    if args.smoke:
        runs = args.runs if args.runs is not None else 2
        min_quiet = args.min_quiet if args.min_quiet is not None else 1
        worktrees = args.worktrees if args.worktrees is not None else 2
        min_runs_floor = 1
        min_quiet_floor = 1
    elif profile == "cloud-diagnostic":
        runs = args.runs if args.runs is not None else p_def["runs"]
        min_quiet = args.min_quiet if args.min_quiet is not None else p_def["min_quiet"]
        worktrees = args.worktrees if args.worktrees is not None else 3
        min_runs_floor = 1
        min_quiet_floor = 1
    else:
        runs = args.runs if args.runs is not None else p_def["runs"]
        min_quiet = args.min_quiet if args.min_quiet is not None else p_def["min_quiet"]
        worktrees = args.worktrees if args.worktrees is not None else 3
        min_runs_floor = 8 if args.suite == "promote" else 10
        min_quiet_floor = 8

    if args.dry_run and args.runs is not None and args.runs >= 1:
        min_runs_floor = 1
        min_quiet_floor = 1
        if args.min_quiet is None:
            min_quiet = min(min_quiet, runs)

    if runs < min_runs_floor:
        raise PortableBenchError(f"--runs must be at least {min_runs_floor} (got {runs})")
    if min_quiet < min_quiet_floor:
        raise PortableBenchError(
            f"--min-quiet must be at least {min_quiet_floor} (got {min_quiet})"
        )
    if min_quiet > runs:
        raise PortableBenchError(
            f"--min-quiet ({min_quiet}) must be <= --runs ({runs})"
        )
    if not (2 <= worktrees <= 8):
        raise PortableBenchError(f"--worktrees must be in 2..=8 (got {worktrees})")
    if not (1 <= args.jobs <= max(cpus, 1)):
        raise PortableBenchError(f"--jobs must be in 1..={max(cpus, 1)} (got {args.jobs})")

    ci_rate = parse_ci_rate(args.ci_rate_usd_per_min)
    scenarios = parse_csv_choices(args.scenarios, ALL_PROMOTE_SCENARIOS, "--scenarios")
    workloads = parse_csv_choices(args.workloads, VALID_BENCH_WORKLOADS, "--workloads")

    return {
        "suite": args.suite,
        "scenarios": scenarios,
        "workloads": workloads,
        "runs": runs,
        "min_quiet": min_quiet,
        "worktrees": worktrees,
        "jobs": args.jobs,
        "corpus_rev": args.corpus_rev,
        "toolchain": args.toolchain,
        "work_dir": args.work_dir,
        "archive_dir": getattr(args, "archive_dir", None),
        "profile": profile,
        "quiet_wait_s": p_def["quiet_wait_s"],
        "fail_fast": bool(getattr(args, "fail_fast", False)),
        "daemon": args.daemon,
        "incremental": getattr(args, "incremental", "off") or "off",
        "ci_rate": ci_rate,
        "setup_only": bool(args.setup_only),
        "smoke": bool(args.smoke),
        "dry_run": bool(args.dry_run),
        "require_publishable": bool(args.require_publishable),
        "allow_target_loss": bool(args.allow_target_loss),
    }


# --- Dry-run planner & schema preview ----------------------------------------


def run_dry_run(opts, *, os_name=None, arch=None, env=None):
    sys_os, machine = check_platform(os_name=os_name, arch=arch)
    environ = env if env is not None else os.environ

    raw_home = environ.get("XQUA_HOME")
    xqua_home = None
    if raw_home:
        xqua_home = validate_xqua_home(raw_home, os_name=sys_os, env=environ)

    raw_bin = environ.get("XQUA_BIN")
    if raw_bin:
        exists_flag = os.path.exists(raw_bin)
        xqua_bin = validate_xqua_bin(raw_bin, os_name=sys_os, check_exists=exists_flag)
        bin_sha = sha256_file(xqua_bin) if exists_flag else "0" * 64
        bin_has_hooks = has_test_hooks(xqua_bin) if exists_flag else False
        is_rel = True
    else:
        xqua_bin = "<unset:dry-run>"
        bin_sha = "0" * 64
        bin_has_hooks = False
        is_rel = False

    incr_mode = opts.get("incremental", "off")
    toolchain_channel = resolve_toolchain(opts["toolchain"], os_name=sys_os, arch=machine)
    commit, dirty, diff_sha = git_repo_state(REPO_ROOT)
    try:
        corpus_commit = resolve_corpus_commit(REPO_ROOT, opts["corpus_rev"])
    except PortableBenchError:
        corpus_commit = commit

    host = collect_host_metadata(
        xqua_home or REPO_ROOT, os_name=sys_os, arch=machine, env=environ
    )
    started = utc_iso()
    stamp = utc_stamp()
    zero_probe = {"n": 0, "median_us": 0, "p90_us": 0, "max_us": 0}

    if opts["suite"] == "bench":
        workloads_preview = {
            w: bench_report.summarize([], w) for w in opts["workloads"]
        }
        doc = {
            "v": 1,
            "suite": "bench",
            "dry_run": True,
            "daemon_mode": opts["daemon"],
            "incremental_mode": incr_mode,
            "commit": commit,
            "dirty": dirty,
            "diff_sha256": diff_sha,
            "corpus_commit": corpus_commit,
            "runs": opts["runs"],
            "jobs": opts["jobs"],
            "host": host,
            "toolchain": {
                "channel": toolchain_channel,
                "rustc_vv": "dry-run",
                "cargo_v": "dry-run",
            },
            "xqua": {
                "bin": xqua_bin,
                "version": "dry-run",
                "sha256": bin_sha,
                "is_release_path": is_rel,
                "has_test_hooks": bin_has_hooks,
            },
            "started_at": started,
            "ended_at": started,
            "disk_gate_us": DISK_GATE_US,
            "fsync_probe": {"before": zero_probe, "after": zero_probe},
            "workloads": workloads_preview,
            "store_bytes": 0,
            "pack_bytes": 0,
            "raw_dir": os.path.join(xqua_home, "bench", "runs", stamp) if xqua_home else "",
        }
        if xqua_home:
            out_path = os.path.join(xqua_home, "results", f"bench-dryrun-{stamp}.json")
            write_json_exclusive(out_path, doc)
            print(f"bench_portable: dry-run results {out_path}")
        else:
            print(json.dumps(doc, sort_keys=True))
        return 4 if opts["require_publishable"] else 0

    meta = {
        "commit": commit,
        "dirty": dirty,
        "diff_sha256": diff_sha,
        "corpus_commit": corpus_commit,
        "runs": opts["runs"],
        "worktrees": opts["worktrees"],
        "jobs": opts["jobs"],
        "smoke": opts["smoke"],
        "profile": opts.get("profile", "promote"),
        "daemon_mode": opts["daemon"],
        "incremental_mode": incr_mode,
        "scenario_failures": {},
        "started_at": started,
        "ended_at": started,
        "host": host,
        "toolchain": {
            "channel": toolchain_channel,
            "rustc_vv": "dry-run",
            "cargo_v": "dry-run",
            "clippy_driver_v": "dry-run",
        },
        "xqua": {
            "bin": xqua_bin,
            "version": "dry-run",
            "sha256": bin_sha,
            "is_release_path": is_rel,
            "has_test_hooks": bin_has_hooks,
        },
        "disk_gate_us": DISK_GATE_US,
        "fsync_probe": {"before": zero_probe, "after": zero_probe},
        "s1_disk_bytes": {"xqua_total": 0, "cargo_total": 0},
        "store_bytes": 0,
        "pack_bytes": 0,
        "raw_dir": os.path.join(xqua_home, "promote", "runs", stamp) if xqua_home else "",
    }
    core_sids = [s for s in opts["scenarios"] if s in CORE_PROMOTE_SCENARIOS]
    extra_sids = [s for s in opts["scenarios"] if s in EXTRA_PROMOTE_SCENARIOS]
    doc = pr.build_report([], meta, core_sids, opts["min_quiet"], opts["ci_rate"])
    doc["dry_run"] = True
    doc["daemon_mode"] = opts["daemon"]
    doc["incremental_mode"] = incr_mode

    if extra_sids:
        extra = {}
        if "S6" in extra_sids:
            extra["S6"] = summarize_s6([], opts["min_quiet"])
        if "S7" in extra_sids:
            extra["S7"] = summarize_s7([], opts["min_quiet"])
        if "S9" in extra_sids:
            extra["S9"] = summarize_s9({}, opts["min_quiet"], os_name=sys_os)
        doc["extra_scenarios"] = extra

    enrich_validity_fields(doc)
    if xqua_home:
        out_path = os.path.join(xqua_home, "results", f"promote-dryrun-{stamp}.json")
        write_json_exclusive(out_path, doc)
        print(f"bench_portable: dry-run results {out_path}")
    else:
        print(json.dumps(doc, sort_keys=True))

    if opts["require_publishable"]:
        return 4
    return 0


# --- Live runner implementation ----------------------------------------------


class PortableRunner:
    def __init__(self, opts, sys_os, machine, xqua_home, xqua_bin, toolchain_channel):
        self.opts = opts
        self.sys_os = sys_os
        self.machine = machine
        self.xqua_home = xqua_home
        self.xqua_bin = xqua_bin
        self.toolchain_channel = toolchain_channel
        self.stamp = utc_stamp()
        self.started_at = utc_iso()

        suite_sub = "promote" if opts["suite"] == "promote" else "bench"
        self.base_dir = resolve_work_dir(xqua_home, opts.get("work_dir"), suite_sub=suite_sub)
        self.archive_dir = None
        raw_archive = opts.get("archive_dir")
        if raw_archive:
            try:
                self.archive_dir = bc.validate_archive_dir(raw_archive, REPO_ROOT, xqua_home=xqua_home)
            except bc.BenchCommonError as exc:
                raise PortableBenchError(str(exc)) from exc
            self.results_dir = self.archive_dir
            self.run_dir = os.path.join(self.archive_dir, f"run-{self.stamp}")
            self.logs_dir = os.path.join(self.archive_dir, "logs")
            self.checkpoints_dir = os.path.join(self.archive_dir, "checkpoints")
        else:
            self.results_dir = os.path.join(xqua_home, "results")
            self.run_dir = os.path.join(xqua_home, suite_sub, "runs", self.stamp)
            self.logs_dir = os.path.join(self.results_dir, f"logs-{self.stamp}")
            self.checkpoints_dir = os.path.join(self.run_dir, "checkpoints")
        self.cargo_home_plain = os.path.join(self.base_dir, "cargo-home")
        self.vendor_dir_file = os.path.join(self.base_dir, "vendor-dir")
        self.originals_dir = os.path.join(self.base_dir, "originals")
        self.engine_log = os.path.join(self.logs_dir, "engine.log")
        self.cargo_log = os.path.join(self.logs_dir, "cargo.log")
        self.last_xqua_failure = None
        self.last_cargo_failure = None
        os.makedirs(self.base_dir, exist_ok=True)
        os.makedirs(self.run_dir, exist_ok=True)
        os.makedirs(self.results_dir, exist_ok=True)
        os.makedirs(self.logs_dir, exist_ok=True)
        os.makedirs(self.checkpoints_dir, exist_ok=True)
        os.makedirs(self.cargo_home_plain, exist_ok=True)
        # Disable xquad only in this benchmark home's config.toml so child
        # integration tests in S6/S7 never inherit XQUA_NO_DAEMON=1.
        bc.configure_home_daemon(self.xqua_home, self.opts["daemon"])

    def xqua_env(self):
        env = dict(os.environ)
        for k in SANITIZE_ENV_VARS:
            env.pop(k, None)
        env["XQUA_HOME"] = self.xqua_home
        env["RUSTUP_TOOLCHAIN"] = self.toolchain_channel
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.pop("XQUA_NO_DAEMON", None)
        return env

    def cargo_env(self):
        env = dict(os.environ)
        for k in SANITIZE_ENV_VARS:
            env.pop(k, None)
        env.pop("XQUA_HOME", None)
        env.pop("XQUA_NO_DAEMON", None)
        env["CARGO_HOME"] = self.cargo_home_plain
        env["RUSTUP_TOOLCHAIN"] = self.toolchain_channel
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def stop_daemon_if_auto(self):
        if self.opts["daemon"] == "auto":
            try:
                subprocess.run(
                    [self.xqua_bin, "daemon", "stop"],
                    env=self.xqua_env(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                pass

    def verify_host_tools(self):
        env = self.xqua_env()
        for tool in ("rustc", "cargo", "clippy-driver"):
            flag = "-vV" if tool == "rustc" else "-V"
            rc, _ = _default_runner([tool, flag], env=env)
            if rc != 0:
                raise PortableBenchError(
                    f"missing {tool} for toolchain {self.toolchain_channel}"
                )

    def _build_xqua_argv(self, subcmd, extra_args=()):
        extra_strs = [str(a) for a in extra_args]
        argv = [self.xqua_bin, subcmd, "--json"]
        if (
            self.opts.get("incremental") == "auto"
            and subcmd in NATIVE_INCREMENTAL_SUBCMDS
            and "--via" not in extra_strs
            and not any(a.startswith("--via=") for a in extra_strs)
            and "--incremental" not in extra_strs
            and not any(a.startswith("--incremental=") for a in extra_strs)
        ):
            argv.extend(["--incremental", "auto"])
        argv.extend(extra_strs)
        return argv

    def run_xqua(self, cwd, out_json_path, subcmd, extra_args=()):
        argv = self._build_xqua_argv(subcmd, extra_args)
        t0 = time.monotonic_ns()
        proc = subprocess.run(
            argv, cwd=cwd, env=self.xqua_env(), capture_output=True, text=True
        )
        elapsed_ms = (time.monotonic_ns() - t0) // 1_000_000
        with open(out_json_path, "w", encoding="utf-8") as out_f:
            out_f.write(proc.stdout or "")
        if proc.stderr:
            with open(self.engine_log, "a", encoding="utf-8") as err_f:
                err_f.write(proc.stderr)
        if proc.returncode != 0:
            label = os.path.splitext(os.path.basename(out_json_path))[0]
            log_path = bc.write_failure_log(
                self.logs_dir,
                f"xqua-{label}",
                argv,
                proc.returncode,
                proc.stdout,
                proc.stderr,
            )
            self.last_xqua_failure = {
                "command": " ".join(argv),
                "exit_code": proc.returncode,
                "excerpt": bc.extract_failure_excerpt(
                    (proc.stderr or "") + "\n" + (proc.stdout or "")
                ),
                "log_file": log_path,
            }
        else:
            self.last_xqua_failure = None
        return proc.returncode, int(elapsed_ms)

    def vendor_dir(self):
        with open(self.vendor_dir_file, "r", encoding="utf-8") as handle:
            return handle.read().strip()

    def run_plain_cargo(self, cwd, target_dir, subcmd, extra_args=(), stdout_path=None):
        vdir_toml = json.dumps(self.vendor_dir().replace("\\", "/"))
        argv = [
            "cargo",
            subcmd,
            "--locked",
            "--offline",
            "--config",
            'source.crates-io.replace-with="xqua-vendor"',
            "--config",
            f"source.xqua-vendor.directory={vdir_toml}",
            "--target-dir",
            target_dir,
        ] + [str(a) for a in extra_args]
        t0 = time.monotonic_ns()
        proc = subprocess.run(
            argv, cwd=cwd, env=self.cargo_env(), capture_output=True, text=True
        )
        elapsed_ms = (time.monotonic_ns() - t0) // 1_000_000
        if stdout_path is not None:
            with open(stdout_path, "w", encoding="utf-8") as out_f:
                out_f.write(proc.stdout or "")
            with open(self.cargo_log, "a", encoding="utf-8") as log_f:
                log_f.write(proc.stderr or "")
        else:
            with open(self.cargo_log, "a", encoding="utf-8") as log_f:
                log_f.write((proc.stdout or "") + (proc.stderr or ""))
        if proc.returncode != 0:
            label = f"cargo-{subcmd}-{os.path.basename(str(cwd))}"
            log_path = bc.write_failure_log(
                self.logs_dir,
                label,
                argv,
                proc.returncode,
                proc.stdout,
                proc.stderr,
            )
            self.last_cargo_failure = {
                "command": " ".join(argv),
                "exit_code": proc.returncode,
                "excerpt": bc.extract_failure_excerpt(
                    (proc.stderr or "") + "\n" + (proc.stdout or "")
                ),
                "log_file": log_path,
            }
        else:
            self.last_cargo_failure = None
        return proc.returncode, int(elapsed_ms)

    def _raise_scenario_failure(
        self, message, *, actor, phase, info=None, xqua_observed=None
    ):
        meta = info or {}
        raise ScenarioRunFailure(
            message,
            actor=actor,
            phase=phase,
            command=meta.get("command", ""),
            exit_code=meta.get("exit_code"),
            excerpt=meta.get("excerpt", ""),
            log_file=meta.get("log_file"),
            xqua_observed=xqua_observed,
        )

    def _checkpoint_scenario(self, sid, pairs, scenario_failures, extra_results):
        pairs_path = os.path.join(self.run_dir, "pairs.ndjson")
        with open(pairs_path, "w", encoding="utf-8") as pf:
            for item in pairs:
                pf.write(json.dumps(item, sort_keys=True) + "\n")
        sc_pairs = [p for p in pairs if p.get("scenario") == sid]
        ckpt = {
            "scenario": sid,
            "completed_at": utc_iso(),
            "status": "failed" if sid in scenario_failures else "completed",
            "pair_count": len(sc_pairs),
        }
        if sid in scenario_failures:
            ckpt["failure"] = scenario_failures[sid]
        if sid in extra_results:
            ckpt["extra_result"] = extra_results[sid]
        ckpt_path = os.path.join(self.checkpoints_dir, f"scenario-{sid}.json")
        with open(ckpt_path, "w", encoding="utf-8") as cf:
            json.dump(ckpt, cf, sort_keys=True)

    def _quiet_sample(self):
        return quiet_gate(
            os_name=self.sys_os,
            max_attempts=int(self.opts.get("quiet_wait_s", 90)),
        )

    def reset_engine_cold(self, target_dir=None):
        paths = [
            os.path.join(self.xqua_home, "build", "engine", "dirs"),
            os.path.join(self.xqua_home, "build", "shared", "u"),
            os.path.join(self.xqua_home, "build", "shared", "r"),
            os.path.join(self.xqua_home, "build", "shared", "trash"),
            os.path.join(self.xqua_home, "build", "shared", "tmp"),
            os.path.join(self.xqua_home, "state", "trash"),
        ]
        if target_dir:
            paths.insert(0, target_dir)
        for p in paths:
            rmtree_force(p)
        owners_dir = os.path.join(self.xqua_home, "build", "engine", "owners")
        if os.path.isdir(owners_dir):
            for fn in os.listdir(owners_dir):
                if fn.endswith(".json"):
                    try:
                        os.unlink(os.path.join(owners_dir, fn))
                    except OSError:
                        pass
        for fn in ("ledger", "gc.pending", "gc.last_full"):
            fp = os.path.join(self.xqua_home, "build", "shared", fn)
            try:
                os.unlink(fp)
            except OSError:
                pass
        for sub in ("u", "r", "trash", "tmp"):
            os.makedirs(os.path.join(self.xqua_home, "build", "shared", sub), exist_ok=True)

    def clean_owner_for_worktree(self, wt_dir):
        rmtree_force(os.path.join(wt_dir, "target"))
        owners_dir = os.path.join(self.xqua_home, "build", "engine", "owners")
        if not os.path.isdir(owners_dir):
            return
        real_wt = os.path.realpath(wt_dir)
        for fn in os.listdir(owners_dir):
            if not fn.endswith(".json"):
                continue
            op = os.path.join(owners_dir, fn)
            try:
                with open(op, "r", encoding="utf-8") as handle:
                    root = json.load(handle).get("root", "")
            except (OSError, json.JSONDecodeError):
                continue
            if root and os.path.realpath(root) == real_wt:
                ek = fn[:-5]
                rmtree_force(os.path.join(self.xqua_home, "build", "engine", "dirs", ek))
                try:
                    os.unlink(op)
                except OSError:
                    pass

    def cleanup_scenario_dir(self, scenario_root, xqua_worktrees=()):
        """Reclaim disk immediately after a scenario finishes (macOS 30 GiB VM guard)."""
        for wt in xqua_worktrees:
            self.clean_owner_for_worktree(wt)
        rmtree_force(scenario_root)

    # --- Promote suite setup & scenarios -------------------------------------

    def setup_promote_base(self):
        commit = resolve_corpus_commit(REPO_ROOT, self.opts["corpus_rev"])
        commit_file = os.path.join(self.base_dir, "corpus-commit")
        if os.path.isfile(commit_file):
            existing = _default_file_reader(commit_file).strip()
            if existing != commit:
                raise PortableBenchError(
                    f"home was set up for corpus {existing}, not {commit}"
                )
        else:
            os.makedirs(self.originals_dir, exist_ok=True)
            seed_dir = os.path.join(self.base_dir, "seed")
            extract_git_tree(REPO_ROOT, commit, seed_dir, self.toolchain_channel)
            shutil.copy2(os.path.join(seed_dir, WIRE_REL), os.path.join(self.originals_dir, "wire.rs"))
            seed_build_rs = os.path.join(seed_dir, BUILD_RS_REL)
            orig_build_rs = os.path.join(self.originals_dir, "build.rs")
            if os.path.isfile(seed_build_rs):
                shutil.copy2(seed_build_rs, orig_build_rs)
            else:
                with open(orig_build_rs, "w", encoding="utf-8") as bf:
                    bf.write(SYNTHETIC_BUILD_RS)
            fetched_marker = os.path.join(self.base_dir, "fetched")
            if not os.path.exists(fetched_marker):
                log("fetching corpus lock (sole network step)")
                fetch_log = os.path.join(self.run_dir, "fetch.log")
                with open(fetch_log, "w", encoding="utf-8") as log_f:
                    proc = subprocess.run(
                        [
                            self.xqua_bin,
                            "fetch",
                            "--manifest-path",
                            os.path.join(seed_dir, "Cargo.toml"),
                        ],
                        env=self.xqua_env(),
                        stdout=log_f,
                        stderr=log_f,
                    )
                if proc.returncode != 0:
                    raise PortableBenchError(f"xqua fetch failed (see {fetch_log})")
                with open(fetched_marker, "w", encoding="utf-8") as handle:
                    handle.write(commit + "\n")

            if not os.path.isfile(self.vendor_dir_file):
                log("resolving vendor directory")
                setup_json = os.path.join(self.run_dir, "setup-seed.json")
                rc, _ = self.run_xqua(seed_dir, setup_json, "check", ["-j", self.opts["jobs"]])
                if rc != 0:
                    raise PortableBenchError("setup seed xqua check failed")
                rc_c, _ = self.run_xqua(
                    seed_dir, os.path.join(self.run_dir, "setup-via-cargo.json"), "check", ["--via", "cargo"]
                )
                if rc_c != 0:
                    raise PortableBenchError("setup --via cargo directory source failed")
                with open(setup_json, "r", encoding="utf-8") as handle:
                    vid = json.load(handle)["data"]["receipt"]["vendor_id"]
                vdir = os.path.join(self.xqua_home, "build", "vendor", "dirs", vid)
                with open(self.vendor_dir_file, "w", encoding="utf-8") as handle:
                    handle.write(vdir + "\n")

            self.cleanup_scenario_dir(seed_dir, [seed_dir])
            with open(commit_file, "w", encoding="utf-8") as handle:
                handle.write(commit + "\n")
        return commit

    def _load_data(self, json_path):
        with open(json_path, "r", encoding="utf-8") as handle:
            return json.load(handle)["data"]

    def _make_pair_record(
        self,
        sid,
        idx,
        x_ms,
        c_ms,
        first,
        q_sample,
        sem_ok,
        sem_detail,
        disk_probes=None,
        receipt_timings=None,
    ):
        detail = dict(sem_detail) if isinstance(sem_detail, dict) else sem_detail
        if receipt_timings is not None and isinstance(detail, dict) and "receipt_timings" not in detail:
            detail["receipt_timings"] = receipt_timings
        rec = {
            "scenario": sid,
            "pair_index": idx,
            "xqua_ms": x_ms,
            "cargo_ms": c_ms,
            "first": first,
            "quiet": bool(q_sample["quiet"]),
            "idle": int(q_sample["idle"] or 0),
            "bo": int(q_sample["bo"] or 0),
            "semantic_ok": bool(sem_ok),
            "semantic_detail": detail,
        }
        if receipt_timings is not None:
            rec["receipt_timings"] = receipt_timings
        if disk_probes is not None:
            before_us, after_us = disk_probes
            rec.update(
                {
                    "fsync_before_us": before_us,
                    "fsync_after_us": after_us,
                    "disk_ok": before_us < DISK_GATE_US,
                    "disk_after_ok": after_us < DISK_GATE_US,
                }
            )
        return rec

    def run_s0(self, commit, pairs_out):
        s0_root = os.path.join(self.base_dir, "s0")
        s0_xqua = os.path.join(s0_root, "xqua")
        s0_cargo = os.path.join(s0_root, "cargo")
        cargo_tgt = os.path.join(s0_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s0_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s0_cargo, self.toolchain_channel)
        runs = self.opts["runs"]
        jobs = self.opts["jobs"]
        probe_file = os.path.join(self.base_dir, "fsync-pair.bin")
        try:
            gated = 0
            log(f"S0: cold single-checkout anchor (target {runs} quiet disk-gated pairs)")
            for i in range(1, 2 * runs + 1):
                if gated >= runs:
                    break
                self.reset_engine_cold(os.path.join(s0_xqua, "target"))
                rmtree_force(cargo_tgt)
                q_sample = self._quiet_sample()
                before_us = disk_probe(probe_file)
                out_json = os.path.join(self.run_dir, f"s0-pair-{i}.json")
                if i % 2 == 1:
                    first = "xqua"
                    rc_x, x_ms = self.run_xqua(s0_xqua, out_json, "check", ["-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S0 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    rc_c, c_ms = self.run_plain_cargo(s0_cargo, cargo_tgt, "check", ["-j", jobs])
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S0 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                else:
                    first = "cargo"
                    rc_c, c_ms = self.run_plain_cargo(s0_cargo, cargo_tgt, "check", ["-j", jobs])
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S0 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    rc_x, x_ms = self.run_xqua(s0_xqua, out_json, "check", ["-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S0 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                after_us = disk_probe(probe_file)
                d = self._load_data(out_json)
                executed = int(d.get("executed") or 0)
                pairs_out.append(
                    self._make_pair_record(
                        "S0",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        executed > 0,
                        {"executed": executed, "units": d.get("units")},
                        (before_us, after_us),
                        receipt_timings=bc.extract_receipt_timings(d),
                    )
                )
                if q_sample["quiet"] and before_us < DISK_GATE_US:
                    gated += 1
        finally:
            self.cleanup_scenario_dir(s0_root, [s0_xqua])

    def run_s1(self, commit, pairs_out):
        s1_root = os.path.join(self.base_dir, "s1")
        w_count = self.opts["worktrees"]
        runs = self.opts["runs"]
        jobs = self.opts["jobs"]
        x_wts = {}
        c_wts = {}
        ek_by_wt = {}
        for k in range(1, w_count + 1):
            x_wts[k] = os.path.join(s1_root, "xqua", f"wt{k}")
            c_wts[k] = os.path.join(s1_root, "cargo", f"wt{k}")
            extract_git_tree(REPO_ROOT, commit, x_wts[k], self.toolchain_channel)
            extract_git_tree(REPO_ROOT, commit, c_wts[k], self.toolchain_channel)
        probe_file = os.path.join(self.base_dir, "fsync-pair.bin")
        try:
            log("S1: warming wt1")
            wt1_json = os.path.join(self.run_dir, "s1-warm-wt1.json")
            rc_x, _ = self.run_xqua(x_wts[1], wt1_json, "check", ["-j", jobs])
            if rc_x != 0:
                self._raise_scenario_failure(
                    "S1 wt1 xqua warmup failed",
                    actor="xqua_failed",
                    phase="warmup",
                    info=self.last_xqua_failure,
                )
            ek_by_wt[1] = self._load_data(wt1_json).get("enginekey", "")
            rc_c, _ = self.run_plain_cargo(
                c_wts[1], os.path.join(s1_root, "cargo-target-1"), "check", ["-j", jobs]
            )
            if rc_c != 0:
                self._raise_scenario_failure(
                    "S1 wt1 cargo warmup failed",
                    actor="baseline_failed",
                    phase="warmup",
                    info=self.last_cargo_failure,
                )

            gated = 0
            for i in range(1, 2 * runs + 1):
                if gated >= runs:
                    break
                for k in range(2, w_count + 1):
                    self.clean_owner_for_worktree(x_wts[k])
                    ek = ek_by_wt.pop(k, "")
                    if ek:
                        rmtree_force(os.path.join(self.xqua_home, "build", "engine", "dirs", ek))
                    rmtree_force(os.path.join(s1_root, f"cargo-target-{k}"))

                q_sample = self._quiet_sample()
                before_us = disk_probe(probe_file)
                x_outs = []

                def _run_xqua_wts(pair_num):
                    t0 = time.monotonic_ns()
                    for k in range(2, w_count + 1):
                        out_p = os.path.join(self.run_dir, f"s1-pair-{pair_num}-wt{k}.json")
                        rc, _ = self.run_xqua(x_wts[k], out_p, "check", ["-j", jobs])
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S1 xqua wt{k} nonzero on pair {pair_num}",
                                actor="xqua_failed",
                                phase="timed_pair",
                                info=self.last_xqua_failure,
                            )
                        ek_by_wt[k] = self._load_data(out_p).get("enginekey", "")
                        x_outs.append(out_p)
                    return int((time.monotonic_ns() - t0) // 1_000_000)

                def _run_cargo_wts(pair_num):
                    t0 = time.monotonic_ns()
                    for k in range(2, w_count + 1):
                        rc, _ = self.run_plain_cargo(
                            c_wts[k],
                            os.path.join(s1_root, f"cargo-target-{k}"),
                            "check",
                            ["-j", jobs],
                        )
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S1 cargo wt{k} nonzero on pair {pair_num}",
                                actor="baseline_failed",
                                phase="timed_pair",
                                info=self.last_cargo_failure,
                            )
                    return int((time.monotonic_ns() - t0) // 1_000_000)

                if i % 2 == 1:
                    first = "xqua"
                    x_ms = _run_xqua_wts(i)
                    c_ms = _run_cargo_wts(i)
                else:
                    first = "cargo"
                    c_ms = _run_cargo_wts(i)
                    x_ms = _run_xqua_wts(i)

                after_us = disk_probe(probe_file)
                per_wt = []
                sem_ok = True
                tot_sh = 0
                tot_ep = 0
                tot_ex = 0
                last_timings = None
                for op in x_outs:
                    d = self._load_data(op)
                    sh_hits = int(d.get("shared_hits") or 0)
                    ep = int(d.get("executed_portable") or 0)
                    ex = int(d.get("executed") or 0)
                    rt = bc.extract_receipt_timings(d)
                    last_timings = rt
                    tot_sh += sh_hits
                    tot_ep += ep
                    tot_ex += ex
                    if sh_hits <= 0 or ep != 0:
                        sem_ok = False
                    per_wt.append(
                        {
                            "shared_hits": sh_hits,
                            "executed_portable": ep,
                            "executed": ex,
                            "receipt_timings": rt,
                        }
                    )

                pairs_out.append(
                    self._make_pair_record(
                        "S1",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        sem_ok,
                        {
                            "shared_hits": tot_sh,
                            "executed_portable": tot_ep,
                            "executed": tot_ex,
                            "per_worktree": per_wt,
                        },
                        (before_us, after_us),
                        receipt_timings=last_timings,
                    )
                )
                if q_sample["quiet"] and before_us < DISK_GATE_US:
                    gated += 1

            x_disk = dir_bytes(os.path.join(self.xqua_home, "build", "shared"))
            c_disk = 0
            for k in range(1, w_count + 1):
                x_disk += dir_bytes(os.path.join(x_wts[k], "target"))
                ek = ek_by_wt.get(k, "")
                if ek:
                    x_disk += dir_bytes(os.path.join(self.xqua_home, "build", "engine", "dirs", ek))
                c_disk += dir_bytes(os.path.join(s1_root, f"cargo-target-{k}"))
            return {"xqua_total": x_disk, "cargo_total": c_disk}
        finally:
            self.cleanup_scenario_dir(s1_root, list(x_wts.values()))

    def run_s2(self, commit, pairs_out):
        s2_root = os.path.join(self.base_dir, "s2")
        s2_xqua = os.path.join(s2_root, "xqua")
        s2_cargo = os.path.join(s2_root, "cargo")
        cargo_tgt = os.path.join(s2_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s2_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s2_cargo, self.toolchain_channel)
        for d in (s2_xqua, s2_cargo):
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            subprocess.run(["git", "-C", d, "add", "-A"], check=True)
            subprocess.run(
                [
                    "git",
                    "-C",
                    d,
                    "-c",
                    "user.name=promote",
                    "-c",
                    "user.email=promote@localhost",
                    "commit",
                    "-q",
                    "-m",
                    "corpus-base",
                ],
                check=True,
            )
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        orig_wire = os.path.join(self.originals_dir, "wire.rs")
        try:
            log("S2: warming intel index and test builds")
            idx_json = os.path.join(self.run_dir, "s2-intel-index.json")
            imp_json = os.path.join(self.run_dir, "s2-intel-impact.json")
            with open(idx_json, "w", encoding="utf-8") as f_idx, open(
                self.engine_log, "a", encoding="utf-8"
            ) as err_f:
                rc = subprocess.run(
                    [self.xqua_bin, "intel", "index", "--json"],
                    cwd=s2_xqua,
                    env=self.xqua_env(),
                    stdout=f_idx,
                    stderr=err_f,
                ).returncode
            if rc != 0:
                raise PortableBenchError("S2 xqua intel index failed")
            with open(imp_json, "w", encoding="utf-8") as f_imp, open(
                self.engine_log, "a", encoding="utf-8"
            ) as err_f:
                rc = subprocess.run(
                    [self.xqua_bin, "intel", "impact", "--files", "Cargo.toml", "--json"],
                    cwd=s2_xqua,
                    env=self.xqua_env(),
                    stdout=f_imp,
                    stderr=err_f,
                ).returncode
            if rc != 0:
                raise PortableBenchError("S2 xqua intel impact failed")
            total_targets = len(self._load_data(imp_json).get("affected_targets") or [])

            for args in (["--no-run", "-j", jobs], ["-p", "xqua-sim-packs", "--no-run", "-j", jobs]):
                rc, _ = self.run_xqua(
                    s2_xqua, os.path.join(self.run_dir, "s2-warm.json"), "test", args
                )
                if rc != 0:
                    self._raise_scenario_failure(
                        "S2 xqua warmup failed",
                        actor="xqua_failed",
                        phase="warmup",
                        info=self.last_xqua_failure,
                    )
            rc_c, _ = self.run_plain_cargo(
                s2_cargo, cargo_tgt, "test", ["--workspace", "--no-run", "-j", jobs]
            )
            if rc_c != 0:
                self._raise_scenario_failure(
                    "S2 cargo warmup failed",
                    actor="baseline_failed",
                    phase="warmup",
                    info=self.last_cargo_failure,
                )
            time.sleep(1.2)

            for i in range(1, runs + 1):
                for d in (s2_xqua, s2_cargo):
                    dst = os.path.join(d, WIRE_REL)
                    shutil.copy2(orig_wire, dst)
                    with open(dst, "a", encoding="utf-8") as wf:
                        wf.write(f"\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S2: u64 = {i};\n")
                time.sleep(1.2)
                q_sample = self._quiet_sample()
                out_json = os.path.join(self.run_dir, f"s2-pair-{i}.json")
                xqua_obs = None
                if i % 2 == 1:
                    first = "xqua"
                    rc_x, x_ms = self.run_xqua(s2_xqua, out_json, "test", ["--affected", "-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S2 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    d_x = self._load_data(out_json)
                    xqua_obs = {
                        "xqua_ms": x_ms,
                        "tests_passed": int((d_x.get("tests") or {}).get("passed") or 0),
                        "tests_failed": int((d_x.get("tests") or {}).get("failed") or 0),
                        "selected_targets": len((d_x.get("affected") or {}).get("selected_targets") or []),
                    }
                    rc_c, c_ms = self.run_plain_cargo(
                        s2_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
                    )
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S2 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                            xqua_observed=xqua_obs,
                        )
                else:
                    first = "cargo"
                    rc_c, c_ms = self.run_plain_cargo(
                        s2_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
                    )
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S2 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    rc_x, x_ms = self.run_xqua(s2_xqua, out_json, "test", ["--affected", "-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S2 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )

                d = self._load_data(out_json)
                aff = d.get("affected") or {}
                tests = d.get("tests") or {}
                widened = aff.get("widened")
                skipped_all = aff.get("skipped_all")
                selected = aff.get("selected_targets") or []
                passed = int(tests.get("passed") or 0)
                failed = int(tests.get("failed") or 0)
                sem_ok = (
                    widened == "none"
                    and skipped_all is False
                    and 0 < len(selected) < total_targets
                    and passed > 0
                    and failed == 0
                )
                pairs_out.append(
                    self._make_pair_record(
                        "S2",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        sem_ok,
                        {
                            "widened": widened,
                            "skipped_all": skipped_all,
                            "selected_targets": len(selected),
                            "total_workspace_targets": total_targets,
                            "tests_passed": passed,
                            "tests_failed": failed,
                            "executed": d.get("executed"),
                        },
                        receipt_timings=bc.extract_receipt_timings(d),
                    )
                )
        finally:
            self.cleanup_scenario_dir(s2_root, [s2_xqua])

    def run_s3(self, commit, pairs_out):
        s3_root = os.path.join(self.base_dir, "s3")
        s3_xqua = os.path.join(s3_root, "xqua")
        s3_cargo = os.path.join(s3_root, "cargo")
        cargo_tgt = os.path.join(s3_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s3_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s3_cargo, self.toolchain_channel)
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        clippy_args = ["--workspace", "--all-targets", "-j", jobs, "--", "-D", "warnings"]
        try:
            log("S3: warming check -> build -> clippy")
            for phase in ("warm", "settle"):
                for sub, args in (("check", ["-j", jobs]), ("build", ["-j", jobs]), ("clippy", clippy_args)):
                    rc, _ = self.run_xqua(
                        s3_xqua, os.path.join(self.run_dir, f"s3-{phase}-{sub}.json"), sub, args
                    )
                    if rc != 0:
                        self._raise_scenario_failure(
                            f"S3 xqua {phase} {sub} failed",
                            actor="xqua_failed",
                            phase="warmup",
                            info=self.last_xqua_failure,
                        )
                if phase == "warm":
                    for sub, args in (("check", ["-j", jobs]), ("build", ["-j", jobs]), ("clippy", clippy_args)):
                        rc, _ = self.run_plain_cargo(s3_cargo, cargo_tgt, sub, args)
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S3 cargo warm {sub} failed",
                                actor="baseline_failed",
                                phase="warmup",
                                info=self.last_cargo_failure,
                            )
                time.sleep(1.2)

            for i in range(1, runs + 1):
                q_sample = self._quiet_sample()
                out_c = os.path.join(self.run_dir, f"s3-pair-{i}-check.json")
                out_b = os.path.join(self.run_dir, f"s3-pair-{i}-build.json")
                out_l = os.path.join(self.run_dir, f"s3-pair-{i}-clippy.json")

                def _xqua_cycle(pnum):
                    t0 = time.monotonic_ns()
                    for sub, outp, args in (
                        ("check", out_c, ["-j", jobs]),
                        ("build", out_b, ["-j", jobs]),
                        ("clippy", out_l, clippy_args),
                    ):
                        rc, _ = self.run_xqua(s3_xqua, outp, sub, args)
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S3 xqua {sub} nonzero on pair {pnum}",
                                actor="xqua_failed",
                                phase="timed_pair",
                                info=self.last_xqua_failure,
                            )
                    return int((time.monotonic_ns() - t0) // 1_000_000)

                def _cargo_cycle(pnum):
                    t0 = time.monotonic_ns()
                    for sub, args in (
                        ("check", ["-j", jobs]),
                        ("build", ["-j", jobs]),
                        ("clippy", clippy_args),
                    ):
                        rc, _ = self.run_plain_cargo(s3_cargo, cargo_tgt, sub, args)
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S3 cargo {sub} nonzero on pair {pnum}",
                                actor="baseline_failed",
                                phase="timed_pair",
                                info=self.last_cargo_failure,
                            )
                    return int((time.monotonic_ns() - t0) // 1_000_000)

                if i % 2 == 1:
                    first = "xqua"
                    x_ms = _xqua_cycle(i)
                    c_ms = _cargo_cycle(i)
                else:
                    first = "cargo"
                    c_ms = _cargo_cycle(i)
                    x_ms = _xqua_cycle(i)

                dc = self._load_data(out_c)
                db = self._load_data(out_b)
                dl = self._load_data(out_l)

                def _g(d):
                    io = d.get("io") or {}
                    return (
                        int(d.get("executed") or 0),
                        int(d.get("shared_hits") or 0),
                        int(io.get("fsyncs") or 0),
                    )

                ce, cs, cf = _g(dc)
                be, bs, bf = _g(db)
                le, ls, lf = _g(dl)
                rt_c = bc.extract_receipt_timings(dc)
                rt_b = bc.extract_receipt_timings(db)
                rt_l = bc.extract_receipt_timings(dl)
                sem_ok = (
                    ce == 0
                    and cs == 0
                    and cf <= 2
                    and be == 0
                    and bs == 0
                    and bf <= 2
                    and le == 0
                    and lf <= 2
                )
                pairs_out.append(
                    self._make_pair_record(
                        "S3",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        sem_ok,
                        {
                            "executed": ce + be + le,
                            "shared_hits": cs + bs + ls,
                            "io_fsyncs": max(cf, bf, lf),
                            "check": {"executed": ce, "shared_hits": cs, "fsyncs": cf, "receipt_timings": rt_c},
                            "build": {"executed": be, "shared_hits": bs, "fsyncs": bf, "receipt_timings": rt_b},
                            "clippy": {"executed": le, "shared_hits": ls, "fsyncs": lf, "receipt_timings": rt_l},
                        },
                        receipt_timings=rt_l,
                    )
                )
        finally:
            self.cleanup_scenario_dir(s3_root, [s3_xqua])

    def run_s4a(self, commit, pairs_out):
        s4a_root = os.path.join(self.base_dir, "s4a")
        s4a_xqua = os.path.join(s4a_root, "xqua")
        s4a_cargo = os.path.join(s4a_root, "cargo")
        cargo_tgt = os.path.join(s4a_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s4a_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s4a_cargo, self.toolchain_channel)
        orig_wire = os.path.join(self.originals_dir, "wire.rs")
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        try:
            for d in (s4a_xqua, s4a_cargo):
                shutil.copy2(orig_wire, os.path.join(d, WIRE_REL))
            time.sleep(1.2)
            rc_x, _ = self.run_xqua(
                s4a_xqua, os.path.join(self.run_dir, "s4a-warm.json"), "check", ["-j", jobs]
            )
            if rc_x != 0:
                self._raise_scenario_failure(
                    "S4a xqua warmup failed",
                    actor="xqua_failed",
                    phase="warmup",
                    info=self.last_xqua_failure,
                )
            rc_c, _ = self.run_plain_cargo(s4a_cargo, cargo_tgt, "check", ["-j", jobs])
            if rc_c != 0:
                self._raise_scenario_failure(
                    "S4a cargo warmup failed",
                    actor="baseline_failed",
                    phase="warmup",
                    info=self.last_cargo_failure,
                )
            time.sleep(1.2)

            if self.opts.get("incremental") == "auto":
                log("S4a: running untimed warm seed edit for --incremental auto")
                for d in (s4a_xqua, s4a_cargo):
                    dst = os.path.join(d, WIRE_REL)
                    shutil.copy2(orig_wire, dst)
                    with open(dst, "a", encoding="utf-8") as wf:
                        wf.write("\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S4A_SEED: u64 = 0;\n")
                time.sleep(1.2)
                rc_xs, _ = self.run_xqua(
                    s4a_xqua, os.path.join(self.run_dir, "s4a-warm-seed.json"), "check", ["-j", jobs]
                )
                if rc_xs != 0:
                    self._raise_scenario_failure(
                        "S4a xqua incremental seed warmup failed",
                        actor="xqua_failed",
                        phase="warmup",
                        info=self.last_xqua_failure,
                    )
                rc_cs, _ = self.run_plain_cargo(s4a_cargo, cargo_tgt, "check", ["-j", jobs])
                if rc_cs != 0:
                    self._raise_scenario_failure(
                        "S4a cargo incremental seed warmup failed",
                        actor="baseline_failed",
                        phase="warmup",
                        info=self.last_cargo_failure,
                    )
                time.sleep(1.2)

            log(f"S4a: incremental leaf edit ({runs} pairs)")
            for i in range(1, runs + 1):
                for d in (s4a_xqua, s4a_cargo):
                    dst = os.path.join(d, WIRE_REL)
                    shutil.copy2(orig_wire, dst)
                    with open(dst, "a", encoding="utf-8") as wf:
                        wf.write(f"\n#[allow(dead_code)]\nconst PROMOTE_NONCE_S4A: u64 = {i};\n")
                time.sleep(1.2)
                q_sample = self._quiet_sample()
                out_json = os.path.join(self.run_dir, f"s4a-pair-{i}.json")
                if i % 2 == 1:
                    first = "xqua"
                    rc_x, x_ms = self.run_xqua(s4a_xqua, out_json, "check", ["-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S4a xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    rc_c, c_ms = self.run_plain_cargo(s4a_cargo, cargo_tgt, "check", ["-j", jobs])
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S4a cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                else:
                    first = "cargo"
                    rc_c, c_ms = self.run_plain_cargo(s4a_cargo, cargo_tgt, "check", ["-j", jobs])
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S4a cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    rc_x, x_ms = self.run_xqua(s4a_xqua, out_json, "check", ["-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S4a xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                d = self._load_data(out_json)
                ex = int(d.get("executed") or 0)
                pairs_out.append(
                    self._make_pair_record(
                        "S4a",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        1 <= ex <= 2,
                        {"executed": ex, "units": d.get("units")},
                        receipt_timings=bc.extract_receipt_timings(d),
                    )
                )
        finally:
            self.cleanup_scenario_dir(s4a_root, [s4a_xqua])

    def run_s4b(self, commit, pairs_out):
        s4b_root = os.path.join(self.base_dir, "s4b")
        s4b_xqua = os.path.join(s4b_root, "xqua")
        s4b_cargo = os.path.join(s4b_root, "cargo")
        cargo_tgt = os.path.join(s4b_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s4b_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s4b_cargo, self.toolchain_channel)
        orig_build = os.path.join(self.originals_dir, "build.rs")
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        try:
            for d in (s4b_xqua, s4b_cargo):
                dst_build = os.path.join(d, BUILD_RS_REL)
                os.makedirs(os.path.dirname(dst_build), exist_ok=True)
                shutil.copy2(orig_build, dst_build)
            time.sleep(1.2)
            rc_x, _ = self.run_xqua(
                s4b_xqua, os.path.join(self.run_dir, "s4b-warm.json"), "check", ["-j", jobs]
            )
            if rc_x != 0:
                self._raise_scenario_failure(
                    "S4b xqua warmup failed",
                    actor="xqua_failed",
                    phase="warmup",
                    info=self.last_xqua_failure,
                )
            rc_c, _ = self.run_plain_cargo(s4b_cargo, cargo_tgt, "check", ["-j", jobs])
            if rc_c != 0:
                self._raise_scenario_failure(
                    "S4b cargo warmup failed",
                    actor="baseline_failed",
                    phase="warmup",
                    info=self.last_cargo_failure,
                )
            time.sleep(1.2)

            log(f"S4b: build-script output cutoff ({runs} pairs)")
            last_x_exec = 0
            for i in range(1, runs + 1):
                for d in (s4b_xqua, s4b_cargo):
                    dst = os.path.join(d, BUILD_RS_REL)
                    shutil.copy2(orig_build, dst)
                    with open(dst, "a", encoding="utf-8") as bf:
                        bf.write(f"\n// promote-nonce-{i}\n")
                time.sleep(1.2)
                q_sample = self._quiet_sample()
                out_json = os.path.join(self.run_dir, f"s4b-pair-{i}.json")
                if i % 2 == 1:
                    first = "xqua"
                    rc_x, x_ms = self.run_xqua(s4b_xqua, out_json, "check", ["-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S4b xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    rc_c, c_ms = self.run_plain_cargo(s4b_cargo, cargo_tgt, "check", ["-j", jobs])
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S4b cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                else:
                    first = "cargo"
                    rc_c, c_ms = self.run_plain_cargo(s4b_cargo, cargo_tgt, "check", ["-j", jobs])
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S4b cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    rc_x, x_ms = self.run_xqua(s4b_xqua, out_json, "check", ["-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S4b xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                d = self._load_data(out_json)
                ex = int(d.get("executed") or 0)
                last_x_exec = ex
                pairs_out.append(
                    self._make_pair_record(
                        "S4b",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        2 <= ex <= 3,
                        {"executed": ex, "units": d.get("units")},
                        receipt_timings=bc.extract_receipt_timings(d),
                    )
                )

            dst_c = os.path.join(s4b_cargo, BUILD_RS_REL)
            shutil.copy2(orig_build, dst_c)
            with open(dst_c, "a", encoding="utf-8") as bf:
                bf.write(f"\n// promote-nonce-audit-{self.stamp}\n")
            time.sleep(1.2)
            audit_ndjson = os.path.join(self.run_dir, "s4b-cargo-audit.ndjson")
            rc_aud, _ = self.run_plain_cargo(
                s4b_cargo,
                cargo_tgt,
                "check",
                ["-j", jobs, "--message-format=json"],
                stdout_path=audit_ndjson,
            )
            cargo_exec = None
            if rc_aud == 0 and os.path.isfile(audit_ndjson):
                non_fresh = 0
                with open(audit_ndjson, "r", encoding="utf-8") as af:
                    for raw_ln in af:
                        ln = raw_ln.strip()
                        if not ln:
                            continue
                        try:
                            msg = json.loads(ln)
                        except json.JSONDecodeError:
                            continue
                        if msg.get("reason") == "compiler-artifact" and msg.get("fresh") is False:
                            non_fresh += 1
                cargo_exec = non_fresh
            return {"xqua_executed": last_x_exec, "cargo_executed": cargo_exec}
        finally:
            self.cleanup_scenario_dir(s4b_root, [s4b_xqua])

    def run_s4(self, commit, run_a, run_b, pairs_out):
        audit_units = None
        if run_a:
            self.run_s4a(commit, pairs_out)
        if run_b:
            audit_units = self.run_s4b(commit, pairs_out)
        return audit_units

    def run_s6(self, commit):
        s6_root = os.path.join(self.base_dir, "s6")
        s6_xqua = os.path.join(s6_root, "xqua")
        s6_cargo = os.path.join(s6_root, "cargo")
        cargo_tgt = os.path.join(s6_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s6_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s6_cargo, self.toolchain_channel)
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        pairs = []
        try:
            log("S6: warming workspace tests for hermetic replay")
            rc_x, _ = self.run_xqua(
                s6_xqua, os.path.join(self.run_dir, "s6-warm.json"), "test", ["--workspace", "-j", jobs]
            )
            if rc_x != 0:
                self._raise_scenario_failure(
                    "S6 xqua test warmup failed",
                    actor="xqua_failed",
                    phase="warmup",
                    info=self.last_xqua_failure,
                )
            rc_c, _ = self.run_plain_cargo(
                s6_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
            )
            if rc_c != 0:
                self._raise_scenario_failure(
                    "S6 cargo test warmup failed",
                    actor="baseline_failed",
                    phase="warmup",
                    info=self.last_cargo_failure,
                )
            time.sleep(1.2)
            rc_s, _ = self.run_xqua(
                s6_xqua, os.path.join(self.run_dir, "s6-settle.json"), "test", ["--workspace", "-j", jobs]
            )
            if rc_s != 0:
                self._raise_scenario_failure(
                    "S6 xqua settle run failed",
                    actor="xqua_failed",
                    phase="warmup",
                    info=self.last_xqua_failure,
                )

            for i in range(1, runs + 1):
                q_sample = self._quiet_sample()
                out_json = os.path.join(self.run_dir, f"s6-pair-{i}.json")
                if i % 2 == 1:
                    first = "xqua"
                    rc_x, x_ms = self.run_xqua(s6_xqua, out_json, "test", ["--workspace", "-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S6 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    rc_c, c_ms = self.run_plain_cargo(
                        s6_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
                    )
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S6 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                else:
                    first = "cargo"
                    rc_c, c_ms = self.run_plain_cargo(
                        s6_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
                    )
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S6 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    rc_x, x_ms = self.run_xqua(s6_xqua, out_json, "test", ["--workspace", "-j", jobs])
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S6 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )

                d = self._load_data(out_json)
                tests = d.get("tests") or {}
                io = d.get("io") or {}
                suites = int(tests.get("suites") or 0)
                failed = int(tests.get("failed") or 0)
                rep_v = int(tests.get("suites_replayed") or 0)
                rep_c = int(tests.get("suites_replayed_confined") or 0)
                rep_tot = rep_v + rep_c
                exec_suites = int(tests.get("suites_executed") or 0)
                rp_backend = d.get("read_patch_backend") or ""
                replay_supported = rp_backend != "unsupported" and self.sys_os != "Windows"
                sem_ok = suites > 0 and failed == 0 and (rep_tot > 0 if replay_supported else True)
                pairs.append(
                    self._make_pair_record(
                        "S6",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        sem_ok,
                        {
                            "suites": suites,
                            "suites_executed": exec_suites,
                            "suites_replayed_verified": rep_v,
                            "suites_replayed_confined": rep_c,
                            "replayed_suites": rep_tot,
                            "replay_supported": replay_supported,
                            "read_patch_backend": rp_backend,
                            "io_fsyncs": int(io.get("fsyncs") or 0),
                        },
                        receipt_timings=bc.extract_receipt_timings(d),
                    )
                )
            return summarize_s6(pairs, self.opts["min_quiet"])
        finally:
            self.cleanup_scenario_dir(s6_root, [s6_xqua])

    def run_s7(self, commit):
        s7_root = os.path.join(self.base_dir, "s7")
        s7_xqua = os.path.join(s7_root, "xqua")
        s7_cargo = os.path.join(s7_root, "cargo")
        cargo_tgt = os.path.join(s7_root, "cargo-target")
        extract_git_tree(REPO_ROOT, commit, s7_xqua, self.toolchain_channel)
        extract_git_tree(REPO_ROOT, commit, s7_cargo, self.toolchain_channel)
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        pairs = []
        try:
            log("S7: warming test binaries for like-for-like --no-test-cache comparison")
            rc_x, _ = self.run_xqua(
                s7_xqua,
                os.path.join(self.run_dir, "s7-warm.json"),
                "test",
                ["--workspace", "--no-test-cache", "-j", jobs],
            )
            if rc_x != 0:
                self._raise_scenario_failure(
                    "S7 xqua warmup failed",
                    actor="xqua_failed",
                    phase="warmup",
                    info=self.last_xqua_failure,
                )
            rc_c, _ = self.run_plain_cargo(
                s7_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
            )
            if rc_c != 0:
                self._raise_scenario_failure(
                    "S7 cargo warmup failed",
                    actor="baseline_failed",
                    phase="warmup",
                    info=self.last_cargo_failure,
                )
            time.sleep(1.2)

            for i in range(1, runs + 1):
                q_sample = self._quiet_sample()
                out_json = os.path.join(self.run_dir, f"s7-pair-{i}.json")
                if i % 2 == 1:
                    first = "xqua"
                    rc_x, x_ms = self.run_xqua(
                        s7_xqua, out_json, "test", ["--workspace", "--no-test-cache", "-j", jobs]
                    )
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S7 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    rc_c, c_ms = self.run_plain_cargo(
                        s7_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
                    )
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S7 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                else:
                    first = "cargo"
                    rc_c, c_ms = self.run_plain_cargo(
                        s7_cargo, cargo_tgt, "test", ["--workspace", "-j", jobs]
                    )
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"S7 cargo nonzero on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    rc_x, x_ms = self.run_xqua(
                        s7_xqua, out_json, "test", ["--workspace", "--no-test-cache", "-j", jobs]
                    )
                    if rc_x != 0:
                        self._raise_scenario_failure(
                            f"S7 xqua nonzero on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )

                d = self._load_data(out_json)
                tests = d.get("tests") or {}
                io = d.get("io") or {}
                suites = int(tests.get("suites") or 0)
                failed = int(tests.get("failed") or 0)
                rep_tot = int(tests.get("suites_replayed") or 0) + int(
                    tests.get("suites_replayed_confined") or 0
                )
                exec_suites = int(tests.get("suites_executed") or 0)
                sem_ok = suites > 0 and failed == 0 and rep_tot == 0 and exec_suites > 0
                pairs.append(
                    self._make_pair_record(
                        "S7",
                        i,
                        x_ms,
                        c_ms,
                        first,
                        q_sample,
                        sem_ok,
                        {
                            "suites": suites,
                            "suites_executed": exec_suites,
                            "replayed_suites": rep_tot,
                            "io_fsyncs": int(io.get("fsyncs") or 0),
                        },
                        receipt_timings=bc.extract_receipt_timings(d),
                    )
                )
            return summarize_s7(pairs, self.opts["min_quiet"])
        finally:
            self.cleanup_scenario_dir(s7_root, [s7_xqua])

    def run_s9(self, commit):
        s9_root = os.path.join(self.base_dir, "s9")
        s9_xqua = os.path.join(s9_root, "xqua")
        extract_git_tree(REPO_ROOT, commit, s9_xqua, self.toolchain_channel)
        jobs = self.opts["jobs"]
        runs = self.opts["runs"]
        records = {}
        try:
            log("S9: cost-of-safety check matrix (--sandbox x --read-patch)")
            for sb in S9_SANDBOX_MODES:
                if self.sys_os == "Windows" and sb == "require":
                    continue
                for rp in S9_READ_PATCH_MODES:
                    ckey = s9_cell_key(sb, rp)
                    flags = ["-j", jobs, "--sandbox", sb, "--read-patch", rp]
                    cold_list = []
                    warm_list = []
                    for i in range(1, runs + 1):
                        self.reset_engine_cold(os.path.join(s9_xqua, "target"))
                        q_sample = self._quiet_sample()
                        out_json = os.path.join(self.run_dir, f"s9-cold-{sb}-{rp}-{i}.json")
                        rc, ms = self.run_xqua(s9_xqua, out_json, "check", flags)
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S9 cold ({ckey}) nonzero on run {i}",
                                actor="xqua_failed",
                                phase="timed_pair",
                                info=self.last_xqua_failure,
                            )
                        d = self._load_data(out_json)
                        ex = int(d.get("executed") or 0)
                        cold_list.append(
                            {
                                "xqua_ms": ms,
                                "quiet": bool(q_sample["quiet"]),
                                "io_fsyncs": int((d.get("io") or {}).get("fsyncs") or 0),
                                "read_patch_backend": d.get("read_patch_backend"),
                                "receipt_timings": bc.extract_receipt_timings(d),
                                "semantic_ok": ex > 0,
                                "semantic_detail": {"executed": ex},
                            }
                        )

                    time.sleep(1.2)
                    rc_s, _ = self.run_xqua(
                        s9_xqua,
                        os.path.join(self.run_dir, f"s9-settle-{sb}-{rp}.json"),
                        "check",
                        flags,
                    )
                    if rc_s != 0:
                        self._raise_scenario_failure(
                            f"S9 settle ({ckey}) nonzero",
                            actor="xqua_failed",
                            phase="warmup",
                            info=self.last_xqua_failure,
                        )
                    for i in range(1, runs + 1):
                        q_sample = self._quiet_sample()
                        out_json = os.path.join(self.run_dir, f"s9-warm-{sb}-{rp}-{i}.json")
                        rc, ms = self.run_xqua(s9_xqua, out_json, "check", flags)
                        if rc != 0:
                            self._raise_scenario_failure(
                                f"S9 warm ({ckey}) nonzero on run {i}",
                                actor="xqua_failed",
                                phase="timed_pair",
                                info=self.last_xqua_failure,
                            )
                        d = self._load_data(out_json)
                        ex = int(d.get("executed") or 0)
                        warm_list.append(
                            {
                                "xqua_ms": ms,
                                "quiet": bool(q_sample["quiet"]),
                                "io_fsyncs": int((d.get("io") or {}).get("fsyncs") or 0),
                                "read_patch_backend": d.get("read_patch_backend"),
                                "receipt_timings": bc.extract_receipt_timings(d),
                                "semantic_ok": ex == 0,
                                "semantic_detail": {"executed": ex},
                            }
                        )
                    records[ckey] = {"cold": cold_list, "warm": warm_list}
            return summarize_s9(records, self.opts["min_quiet"], os_name=self.sys_os)
        finally:
            self.cleanup_scenario_dir(s9_root, [s9_xqua])

    def _run_scenario_isolated(self, sid, fn, pairs, scenario_failures, extra_results, *, is_extra=False):
        try:
            result = fn()
            if is_extra and result is not None:
                extra_results[sid] = result
            return result
        except ScenarioRunFailure as exc:
            fdict = exc.to_dict()
            scenario_failures[sid] = fdict
            if is_extra:
                extra_results[sid] = {
                    "kind": "failed",
                    "verdict": "FAIL",
                    "conclusive": False,
                    "failure_actor": fdict["actor"],
                    "phase": fdict["phase"],
                    "command": fdict["command"],
                    "exit_code": fdict["exit_code"],
                    "message": fdict["message"],
                    "excerpt": fdict["excerpt"],
                    "log_file": fdict["log_file"],
                }
            log(f"FAIL {sid} [{fdict['actor']}/{fdict['phase']}]: {fdict['message']}")
            if self.opts.get("fail_fast"):
                raise
            return None
        finally:
            self._checkpoint_scenario(sid, pairs, scenario_failures, extra_results)

    def execute_promote(self):
        self.verify_host_tools()
        corpus_commit = self.setup_promote_base()
        if self.opts["setup_only"]:
            log(f"setup done in {self.base_dir}")
            return 0

        probe_path = os.path.join(self.base_dir, "fsync-probe.bin")
        fsync_before = fsync_probe(probe_path, samples=50)

        pairs = []
        s1_disk = {"xqua_total": 0, "cargo_total": 0}
        s4b_audit = None
        scenario_failures = {}
        extra_results = {}
        requested = self.opts["scenarios"]

        if "S0" in requested:
            self._run_scenario_isolated(
                "S0", lambda: self.run_s0(corpus_commit, pairs), pairs, scenario_failures, extra_results
            )
        if "S1" in requested:
            res_s1 = self._run_scenario_isolated(
                "S1", lambda: self.run_s1(corpus_commit, pairs), pairs, scenario_failures, extra_results
            )
            if isinstance(res_s1, dict):
                s1_disk = res_s1
        if "S2" in requested:
            self._run_scenario_isolated(
                "S2", lambda: self.run_s2(corpus_commit, pairs), pairs, scenario_failures, extra_results
            )
        if "S3" in requested:
            self._run_scenario_isolated(
                "S3", lambda: self.run_s3(corpus_commit, pairs), pairs, scenario_failures, extra_results
            )
        if "S4a" in requested:
            self._run_scenario_isolated(
                "S4a",
                lambda: self.run_s4a(corpus_commit, pairs),
                pairs,
                scenario_failures,
                extra_results,
            )
        if "S4b" in requested:
            res_s4b = self._run_scenario_isolated(
                "S4b",
                lambda: self.run_s4b(corpus_commit, pairs),
                pairs,
                scenario_failures,
                extra_results,
            )
            if res_s4b is not None:
                s4b_audit = res_s4b
        if "S6" in requested:
            self._run_scenario_isolated(
                "S6", lambda: self.run_s6(corpus_commit), pairs, scenario_failures, extra_results, is_extra=True
            )
        if "S7" in requested:
            self._run_scenario_isolated(
                "S7", lambda: self.run_s7(corpus_commit), pairs, scenario_failures, extra_results, is_extra=True
            )
        if "S9" in requested:
            self._run_scenario_isolated(
                "S9", lambda: self.run_s9(corpus_commit), pairs, scenario_failures, extra_results, is_extra=True
            )

        fsync_after = fsync_probe(probe_path, samples=50)
        ended_at = utc_iso()

        pairs_path = os.path.join(self.run_dir, "pairs.ndjson")
        with open(pairs_path, "w", encoding="utf-8") as pf:
            for item in pairs:
                pf.write(json.dumps(item, sort_keys=True) + "\n")

        commit, dirty, diff_sha = git_repo_state(REPO_ROOT)
        env = self.xqua_env()
        _, rustc_vv = _default_runner(["rustc", "-vV"], env=env)
        _, cargo_v = _default_runner(["cargo", "-V"], env=env)
        _, clippy_v = _default_runner(["clippy-driver", "-V"], env=env)
        _, xqua_ver = _default_runner([self.xqua_bin, "version"], env=env)

        incr_mode = self.opts.get("incremental", "off")
        bin_has_hooks = has_test_hooks(self.xqua_bin)
        meta = {
            "commit": commit,
            "dirty": dirty,
            "diff_sha256": diff_sha,
            "corpus_commit": corpus_commit,
            "runs": self.opts["runs"],
            "worktrees": self.opts["worktrees"],
            "jobs": self.opts["jobs"],
            "smoke": self.opts["smoke"],
            "profile": self.opts.get("profile", "promote"),
            "daemon_mode": self.opts["daemon"],
            "incremental_mode": incr_mode,
            "scenario_failures": scenario_failures,
            "started_at": self.started_at,
            "ended_at": ended_at,
            "host": collect_host_metadata(
                self.xqua_home, os_name=self.sys_os, arch=self.machine
            ),
            "toolchain": {
                "channel": self.toolchain_channel,
                "rustc_vv": rustc_vv,
                "cargo_v": cargo_v,
                "clippy_driver_v": clippy_v,
            },
            "xqua": {
                "bin": self.xqua_bin,
                "version": xqua_ver,
                "sha256": sha256_file(self.xqua_bin),
                "is_release_path": True,
                "has_test_hooks": bin_has_hooks,
            },
            "disk_gate_us": DISK_GATE_US,
            "fsync_probe": {"before": fsync_before, "after": fsync_after},
            "s1_disk_bytes": s1_disk,
            "store_bytes": dir_bytes(os.path.join(self.xqua_home, "build", "shared")),
            "pack_bytes": dir_bytes(os.path.join(self.xqua_home, "cas", "packs")),
            "raw_dir": self.run_dir,
            "logs_dir": self.logs_dir,
        }
        if s4b_audit is not None:
            meta["s4b_audit_units"] = s4b_audit

        meta_path = os.path.join(self.run_dir, "meta.json")
        with open(meta_path, "w", encoding="utf-8") as mf:
            json.dump(meta, mf, sort_keys=True)

        core_sids = [s for s in requested if s in CORE_PROMOTE_SCENARIOS]
        doc = pr.build_report(
            pairs, meta, core_sids, self.opts["min_quiet"], self.opts["ci_rate"]
        )
        doc["daemon_mode"] = self.opts["daemon"]
        doc["incremental_mode"] = incr_mode
        if extra_results:
            doc["extra_scenarios"] = extra_results
        enrich_validity_fields(doc)

        out_path = os.path.join(self.results_dir, f"promote-{self.stamp}.json")
        write_json_exclusive(out_path, doc)
        print(
            f"bench_portable: publishable={'true' if doc['publishable'] else 'false'} "
            f"measurement_valid={'true' if doc['measurement_valid'] else 'false'} "
            f"targets_met={'true' if doc['targets_met'] else 'false'}"
        )
        print(f"bench_portable: results {out_path}")
        return compute_promote_exit_code(
            doc,
            require_publishable=self.opts["require_publishable"],
            allow_target_loss=self.opts["allow_target_loss"],
        )

    # --- Bench suite (--suite bench) -----------------------------------------

    def execute_bench(self):
        self.verify_host_tools()
        commit = resolve_corpus_commit(REPO_ROOT, self.opts["corpus_rev"])
        corpus = os.path.join(self.base_dir, "corpus", "ws")
        copy2 = os.path.join(self.base_dir, "corpus", "copy2")
        plain = os.path.join(self.base_dir, "plain", "ws")
        tiny = os.path.join(self.base_dir, "tiny", "ws")
        tiny_plain = os.path.join(self.base_dir, "tiny", "plain")
        commit_file = os.path.join(self.base_dir, "corpus-commit")

        if os.path.isfile(commit_file):
            existing = _default_file_reader(commit_file).strip()
            if existing != commit:
                raise PortableBenchError(
                    f"home was set up for corpus {existing}, not {commit}"
                )
        else:
            for d in (corpus, copy2, plain):
                extract_git_tree(REPO_ROOT, commit, d, self.toolchain_channel)
            rmtree_force(os.path.join(self.base_dir, "tiny"))
            os.makedirs(os.path.join(tiny, "a", "src"), exist_ok=True)
            os.makedirs(os.path.join(tiny, "b", "src"), exist_ok=True)
            with open(os.path.join(tiny, "Cargo.toml"), "w", encoding="utf-8") as f:
                f.write('[workspace]\nmembers = ["a", "b"]\nresolver = "2"\n')
            with open(os.path.join(tiny, "a", "Cargo.toml"), "w", encoding="utf-8") as f:
                f.write(
                    '[package]\nname = "a"\nversion = "0.1.0"\nedition = "2021"\n'
                    '[dependencies]\nb = { path = "../b" }\n'
                )
            with open(os.path.join(tiny, "b", "Cargo.toml"), "w", encoding="utf-8") as f:
                f.write('[package]\nname = "b"\nversion = "0.1.0"\nedition = "2021"\n')
            with open(os.path.join(tiny, "a", "src", "main.rs"), "w", encoding="utf-8") as f:
                f.write('fn main() { println!("{}", b::b()); }\n')
            with open(os.path.join(tiny, "b", "src", "lib.rs"), "w", encoding="utf-8") as f:
                f.write("pub fn b() -> u32 { 7 }\n")
            write_pin_toolchain(tiny, self.toolchain_channel)
            with open(self.cargo_log, "a", encoding="utf-8") as lf:
                rc = subprocess.run(
                    ["cargo", "generate-lockfile", "--offline"],
                    cwd=tiny,
                    env=self.cargo_env(),
                    stdout=lf,
                    stderr=lf,
                ).returncode
            if rc != 0:
                raise PortableBenchError("tiny cargo generate-lockfile failed")
            shutil.copytree(tiny, tiny_plain)
            with open(commit_file, "w", encoding="utf-8") as f:
                f.write(commit + "\n")

        fetched_marker = os.path.join(self.base_dir, "fetched")
        snap_dir = os.path.join(self.base_dir, "cas-snapshot")
        if not os.path.exists(fetched_marker):
            fetch_log = os.path.join(self.run_dir, "fetch.log")
            with open(fetch_log, "w", encoding="utf-8") as lf:
                rc = subprocess.run(
                    [self.xqua_bin, "fetch", "--manifest-path", os.path.join(corpus, "Cargo.toml")],
                    env=self.xqua_env(),
                    stdout=lf,
                    stderr=lf,
                ).returncode
            if rc != 0:
                raise PortableBenchError(f"xqua fetch failed (see {fetch_log})")
            rmtree_force(snap_dir)
            os.makedirs(snap_dir, exist_ok=True)
            snap_files = []
            for sub in ("blobs", "trees"):
                base_sub = os.path.join(self.xqua_home, "cas", sub)
                if os.path.isdir(base_sub):
                    for root, _dirs, files in os.walk(base_sub):
                        for fn in files:
                            snap_files.append(
                                os.path.relpath(os.path.join(root, fn), self.xqua_home)
                            )
            snap_files.sort()
            with open(os.path.join(snap_dir, "files"), "w", encoding="utf-8") as f:
                f.write("\n".join(snap_files) + ("\n" if snap_files else ""))
            packs_src = os.path.join(self.xqua_home, "cas", "packs")
            if os.path.isdir(packs_src):
                shutil.copytree(packs_src, os.path.join(snap_dir, "packs"))
            with open(fetched_marker, "w", encoding="utf-8") as f:
                f.write(commit + "\n")

        setup_json = os.path.join(self.run_dir, "setup.json")
        if self.run_xqua(corpus, setup_json, "check")[0] != 0:
            raise PortableBenchError("engine corpus check warmup failed")
        if (
            self.run_xqua(
                corpus, os.path.join(self.run_dir, "setup-cargo.json"), "check", ["--via", "cargo"]
            )[0]
            != 0
        ):
            raise PortableBenchError("engine --via cargo directory source failed")
        vid = self._load_data(setup_json)["receipt"]["vendor_id"]
        with open(self.vendor_dir_file, "w", encoding="utf-8") as f:
            f.write(os.path.join(self.xqua_home, "build", "vendor", "dirs", vid) + "\n")

        for d, sub in (
            (corpus, "build"),
            (copy2, "check"),
            (copy2, "build"),
            (tiny, "build"),
            (tiny, "check"),
        ):
            if self.run_xqua(d, setup_json, sub)[0] != 0:
                raise PortableBenchError(f"engine warmup failed for {sub}")
        plain_tgt = os.path.join(self.base_dir, "plain", "target")
        for sub in ("check", "build"):
            if self.run_plain_cargo(plain, plain_tgt, sub)[0] != 0:
                raise PortableBenchError(f"cargo corpus {sub} warmup failed")
        tiny_tgt = os.path.join(self.base_dir, "tiny", "target")
        for sub in ("build", "check"):
            with open(self.cargo_log, "a", encoding="utf-8") as lf:
                rc = subprocess.run(
                    ["cargo", sub, "--locked", "--offline", "--target-dir", tiny_tgt],
                    cwd=tiny_plain,
                    env=self.cargo_env(),
                    stdout=lf,
                    stderr=lf,
                ).returncode
            if rc != 0:
                raise PortableBenchError(f"cargo tiny {sub} warmup failed")

        if self.opts["setup_only"]:
            log(f"setup done in {self.base_dir}")
            return 0

        probe_path = os.path.join(self.base_dir, "fsync-probe.bin")
        pair_probe_path = os.path.join(self.base_dir, "fsync-pair.bin")
        fsync_before = fsync_probe(probe_path, samples=50)
        pairs = []
        runs = self.opts["runs"]
        jobs = self.opts["jobs"]

        def _tiny_cargo(subcmd):
            t0 = time.monotonic_ns()
            with open(self.cargo_log, "a", encoding="utf-8") as lf:
                rc = subprocess.run(
                    ["cargo", subcmd, "--locked", "--offline", "--target-dir", tiny_tgt],
                    cwd=tiny_plain,
                    env=self.cargo_env(),
                    stdout=lf,
                    stderr=lf,
                ).returncode
            return rc, int((time.monotonic_ns() - t0) // 1_000_000)

        def _reset_cas():
            keep_set = set(
                _default_file_reader(os.path.join(snap_dir, "files")).splitlines()
            )
            for sub in ("blobs", "trees"):
                base_sub = os.path.join(self.xqua_home, "cas", sub)
                if not os.path.isdir(base_sub):
                    continue
                for root, _dirs, files in os.walk(base_sub):
                    for fn in files:
                        full = os.path.join(root, fn)
                        rel = os.path.relpath(full, self.xqua_home)
                        if rel not in keep_set:
                            try:
                                os.chmod(full, stat.S_IWRITE | stat.S_IREAD)
                                os.unlink(full)
                            except OSError:
                                pass
            packs_dst = os.path.join(self.xqua_home, "cas", "packs")
            rmtree_force(packs_dst)
            packs_snap = os.path.join(snap_dir, "packs")
            if os.path.isdir(packs_snap):
                shutil.copytree(packs_snap, packs_dst)
            else:
                os.makedirs(packs_dst, exist_ok=True)

        for w in self.opts["workloads"]:
            out_json = os.path.join(self.run_dir, f"{w}.json")
            if w in ("cold-check", "cold-check-emptycas"):
                gated = 0
                cold_tgt = os.path.join(self.base_dir, "plain", "cold-target")
                for i in range(1, 2 * runs + 1):
                    if gated >= runs:
                        break
                    self.reset_engine_cold(os.path.join(corpus, "target"))
                    if w == "cold-check-emptycas":
                        _reset_cas()
                    rmtree_force(cold_tgt)
                    q_sample = self._quiet_sample()
                    b_us = disk_probe(pair_probe_path)
                    if i % 2 == 1:
                        first = "engine"
                        rc_e, e_ms = self.run_xqua(corpus, out_json, "check", ["-j", jobs])
                        if rc_e != 0:
                            self._raise_scenario_failure(
                                f"{w} xqua nonzero exit on pair {i}",
                                actor="xqua_failed",
                                phase="timed_pair",
                                info=self.last_xqua_failure,
                            )
                        rc_c, c_ms = self.run_plain_cargo(plain, cold_tgt, "check", ["-j", jobs])
                        if rc_c != 0:
                            self._raise_scenario_failure(
                                f"{w} cargo nonzero exit on pair {i}",
                                actor="baseline_failed",
                                phase="timed_pair",
                                info=self.last_cargo_failure,
                            )
                    else:
                        first = "cargo"
                        rc_c, c_ms = self.run_plain_cargo(plain, cold_tgt, "check", ["-j", jobs])
                        if rc_c != 0:
                            self._raise_scenario_failure(
                                f"{w} cargo nonzero exit on pair {i}",
                                actor="baseline_failed",
                                phase="timed_pair",
                                info=self.last_cargo_failure,
                            )
                        rc_e, e_ms = self.run_xqua(corpus, out_json, "check", ["-j", jobs])
                        if rc_e != 0:
                            self._raise_scenario_failure(
                                f"{w} xqua nonzero exit on pair {i}",
                                actor="xqua_failed",
                                phase="timed_pair",
                                info=self.last_xqua_failure,
                            )
                    a_us = disk_probe(pair_probe_path)
                    d = self._load_data(out_json)
                    r = d.get("receipt") or {}
                    io = d.get("io") or {}
                    rio = r.get("io") or {}
                    pairs.append(
                        {
                            "workload": w,
                            "engine_ms": e_ms,
                            "cargo_ms": c_ms,
                            "first": first,
                            "quiet": bool(q_sample["quiet"]),
                            "idle": int(q_sample["idle"] or 0),
                            "bo": int(q_sample["bo"] or 0),
                            "receipt_noop_ms": r.get("noop_ms"),
                            "io_fsyncs": io.get("fsyncs"),
                            "io_dirs_read": io.get("dirs_read"),
                            "receipt_io_fsyncs": rio.get("fsyncs"),
                            "receipt_timings": bc.extract_receipt_timings(d),
                            "executed": d.get("executed"),
                            "fsync_before_us": b_us,
                            "fsync_after_us": a_us,
                            "disk_ok": b_us < DISK_GATE_US,
                            "disk_after_ok": a_us < DISK_GATE_US,
                        }
                    )
                    if q_sample["quiet"] and b_us < DISK_GATE_US:
                        gated += 1
            else:
                ws_map = {
                    "noop-check": (corpus, "check", False),
                    "noop-build": (corpus, "build", False),
                    "copy2-check": (copy2, "check", False),
                    "copy2-build": (copy2, "build", False),
                    "noop-tiny": (tiny, "build", True),
                    "noop-tiny-check": (tiny, "check", True),
                }
                ws_dir, sub, is_tiny = ws_map[w]
                self.run_xqua(ws_dir, out_json, sub)
                if is_tiny:
                    _tiny_cargo(sub)
                else:
                    self.run_plain_cargo(plain, plain_tgt, sub)
                time.sleep(1.2)
                self.run_xqua(ws_dir, out_json, sub)
                for i in range(1, runs + 1):
                    q_sample = self._quiet_sample()
                    rc_e, e_ms = self.run_xqua(ws_dir, out_json, sub)
                    if rc_e != 0:
                        self._raise_scenario_failure(
                            f"{w} xqua nonzero exit on pair {i}",
                            actor="xqua_failed",
                            phase="timed_pair",
                            info=self.last_xqua_failure,
                        )
                    if is_tiny:
                        rc_c, c_ms = _tiny_cargo(sub)
                    else:
                        rc_c, c_ms = self.run_plain_cargo(plain, plain_tgt, sub)
                    if rc_c != 0:
                        self._raise_scenario_failure(
                            f"{w} cargo nonzero exit on pair {i}",
                            actor="baseline_failed",
                            phase="timed_pair",
                            info=self.last_cargo_failure,
                        )
                    d = self._load_data(out_json)
                    if int(d.get("executed") or 0) != 0:
                        self._raise_scenario_failure(
                            f"{w} pair {i}: warm no-op executed units",
                            actor="xqua_failed",
                            phase="semantic_check",
                            info=self.last_xqua_failure,
                        )
                    r = d.get("receipt") or {}
                    io = d.get("io") or {}
                    rio = r.get("io") or {}
                    pairs.append(
                        {
                            "workload": w,
                            "engine_ms": e_ms,
                            "cargo_ms": c_ms,
                            "first": "engine",
                            "quiet": bool(q_sample["quiet"]),
                            "idle": int(q_sample["idle"] or 0),
                            "bo": int(q_sample["bo"] or 0),
                            "receipt_noop_ms": r.get("noop_ms"),
                            "io_fsyncs": io.get("fsyncs"),
                            "io_dirs_read": io.get("dirs_read"),
                            "receipt_io_fsyncs": rio.get("fsyncs"),
                            "receipt_timings": bc.extract_receipt_timings(d),
                            "executed": d.get("executed"),
                        }
                    )

        fsync_after = fsync_probe(probe_path, samples=50)
        ended_at = utc_iso()
        workloads_doc = {
            w: bench_report.summarize(pairs, w) for w in self.opts["workloads"]
        }
        head_commit, dirty, diff_sha = git_repo_state(REPO_ROOT)
        env = self.xqua_env()
        _, rustc_vv = _default_runner(["rustc", "-vV"], env=env)
        _, cargo_v = _default_runner(["cargo", "-V"], env=env)
        _, xqua_ver = _default_runner([self.xqua_bin, "version"], env=env)

        doc = {
            "v": 1,
            "daemon_mode": self.opts["daemon"],
            "incremental_mode": self.opts.get("incremental", "off"),
            "commit": head_commit,
            "dirty": dirty,
            "diff_sha256": diff_sha,
            "corpus_commit": commit,
            "runs": runs,
            "jobs": self.opts["jobs"],
            "host": collect_host_metadata(
                self.xqua_home, os_name=self.sys_os, arch=self.machine
            ),
            "toolchain": {
                "channel": self.toolchain_channel,
                "rustc_vv": rustc_vv,
                "cargo_v": cargo_v,
            },
            "xqua": {
                "bin": self.xqua_bin,
                "version": xqua_ver,
                "sha256": sha256_file(self.xqua_bin),
                "has_test_hooks": has_test_hooks(self.xqua_bin),
            },
            "started_at": self.started_at,
            "ended_at": ended_at,
            "disk_gate_us": DISK_GATE_US,
            "fsync_probe": {"before": fsync_before, "after": fsync_after},
            "workloads": workloads_doc,
            "store_bytes": dir_bytes(os.path.join(self.xqua_home, "build", "shared")),
            "pack_bytes": dir_bytes(os.path.join(self.xqua_home, "cas", "packs")),
            "raw_dir": self.run_dir,
        }
        out_path = os.path.join(self.results_dir, f"bench-{self.stamp}.json")
        write_json_exclusive(out_path, doc)
        code = 0
        for r in workloads_doc.values():
            if r["verdict"] == "FAIL":
                code = 1
            elif r["verdict"] == "INCONCLUSIVE" and code == 0:
                code = 3
        print(f"bench_portable: results {out_path}")
        return code


def main(argv=None):
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv if argv is not None else sys.argv[1:])
        opts = resolve_and_validate_options(args)
        if opts["dry_run"]:
            return run_dry_run(opts)

        sys_os, machine = check_platform()
        xqua_home = validate_xqua_home(os.environ.get("XQUA_HOME", ""), os_name=sys_os)
        xqua_bin = validate_xqua_bin(
            os.environ.get("XQUA_BIN", ""), os_name=sys_os, check_exists=True
        )
        toolchain_channel = resolve_toolchain(
            opts["toolchain"], os_name=sys_os, arch=machine
        )
        runner = PortableRunner(
            opts, sys_os, machine, xqua_home, xqua_bin, toolchain_channel
        )
        try:
            if opts["suite"] == "promote":
                return runner.execute_promote()
            return runner.execute_bench()
        finally:
            runner.stop_daemon_if_auto()
    except SystemExit as exc:
        if isinstance(exc.code, int) and exc.code != 0:
            return 2
        return 0
    except ScenarioRunFailure as exc:
        print(f"bench_portable: FAIL {exc}", file=sys.stderr)
        return 1
    except (PortableBenchError, pr.ReportError) as exc:
        print(f"bench_portable: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
