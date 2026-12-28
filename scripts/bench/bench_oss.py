#!/usr/bin/env python3
"""Cross-OS external OSS Rust benchmark runner (xqua vs cargo vs cargo + sccache).

Benchmarks external Rust repositories across Ubuntu Linux, macOS Apple Silicon
(arm64), and Windows x64 MSVC with matched parallelism (-j J), offline vendor
parity, virgin vs warm-vendor cold-build split, fair disk accounting, untimed
causal telemetry (--json --why-rerun), and immediate worktree cleanup for
disk-constrained Cloud VMs.

Pure Python 3 standard library only. Zero em dashes anywhere.
"""

import argparse
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import bench_common as bc  # noqa: E402

SUITE_VERSION = 1
PRESET_PROJECTS = {
    "hexyl": {
        "name": "hexyl",
        "url": "https://github.com/sharkdp/hexyl.git",
        "rev": "v0.17.0",
        "default_min_free_gb": 15.0,
    },
    "ripgrep": {
        "name": "ripgrep",
        "url": "https://github.com/BurntSushi/ripgrep.git",
        "rev": "14.1.1",
        "default_min_free_gb": 15.0,
    },
    "mdbook": {
        "name": "mdbook",
        "url": "https://github.com/rust-lang/mdBook.git",
        "rev": "v0.5.4",
        "default_min_free_gb": 15.0,
    },
    "flow": {
        "name": "flow",
        "url": "https://github.com/InTacht/flow.git",
        "rev": "HEAD",
        "default_min_free_gb": 60.0,
    },
}
FLOW_MIN_FREE_GB = 60.0
DEFAULT_PROJECTS_CSV = "hexyl,ripgrep,mdbook"
DEFAULT_TOOLS_CSV = "cargo,sccache,xqua"
VALID_TOOLS = ("cargo", "sccache", "xqua", "xqua-plain")
VALID_DAEMON_MODES = ("off", "auto")
SCCACHE_DEFAULT_CACHE_SIZE = "20G"

BUILD_CASES = (
    "cold_virgin",
    "cold_warm_vendor",
    "noop",
    "edit_top",
    "edit_top_immediate",
    "edit_top_settled",
    "edit_base",
    "undo_edit",
    "second_checkout",
)
TEST_CASES = (
    "test_cold",
    "test_replay",
)

TEST_HOOK_MARKERS = (
    b"XQUA_TEST_HOOKS",
    b"XQUA_TEST_RESULT_WINDOW_MS",
    b"XQUA_TEST_ATTACH_NOTIFY_DIR",
    b"XQUA_TEST_DAEMON_RESULT_WINDOW_MS",
    b"XQUA_TEST_WORKER_PANIC",
    b"XQUA_TEST_WAL_FAIL",
    b"XQUA_TEST_DEV_KILL_AFTER",
)

Q_RATIO = Decimal("0.001")
Q_GB = Decimal("0.01")
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
REPO_ROOT = Path(__file__).resolve().parents[2]


class BenchOssError(Exception):
    """Usage, safety, or execution error mapped to exit code 2."""


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_stamp():
    now = datetime.now(timezone.utc)
    return f"{now.strftime('%Y%m%dT%H%M%S')}{now.microsecond:06d}Z-{os.getpid()}"


def med(values):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[(len(ordered) + 1) // 2 - 1]


def p90(values):
    if not values:
        return None
    ordered = sorted(values)
    idx = (90 * len(ordered) + 99) // 100 - 1
    return ordered[min(max(idx, 0), len(ordered) - 1)]


def fmt_ratio(num, den):
    if num is None or den is None or den <= 0:
        return None
    val = (Decimal(num) / Decimal(den)).quantize(Q_RATIO, rounding=ROUND_HALF_UP)
    return f"{val:.3f}"


def check_supported_platform(os_name=None, arch=None):
    sys_name = os_name if os_name is not None else platform.system()
    machine = (arch if arch is not None else platform.machine()).lower()
    if sys_name == "Darwin" and machine in ("x86_64", "amd64", "i386", "x86"):
        raise BenchOssError(
            "conformance.platform_unsupported: xqua supports macOS arm64 only"
        )


def parse_csv_items(raw, flag_name):
    items = [part.strip() for part in str(raw).split(",") if part.strip()]
    if not items:
        raise BenchOssError(f"{flag_name} must name at least one item")
    deduped = []
    seen = set()
    for item in items:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped


def parse_tools(raw):
    tools = parse_csv_items(raw, "--tools")
    for tool in tools:
        if tool not in VALID_TOOLS:
            raise BenchOssError(
                f"unknown tool in --tools: {tool} (expected {', '.join(VALID_TOOLS)})"
            )
    return tools


def resolve_project_specs(
    projects_csv,
    *,
    projects_explicit=False,
    flow_rev="HEAD",
    local_dir=None,
    local_name=None,
    min_free_gb=15.0,
):
    if (local_dir is None) != (local_name is None):
        raise BenchOssError("--local-dir and --name must be provided together")

    specs = []
    custom_spec = None
    if local_dir is not None:
        if not SAFE_NAME_RE.match(local_name):
            raise BenchOssError(
                f"invalid --name '{local_name}': use only ASCII letters, digits, '.', '_', '-'"
            )
        local_path = Path(local_dir).resolve()
        if not local_path.is_dir():
            raise BenchOssError(f"--local-dir does not exist or is not a directory: {local_dir}")
        if not (local_path / "Cargo.toml").is_file():
            raise BenchOssError(f"--local-dir has no Cargo.toml: {local_path}")
        custom_spec = {
            "name": local_name,
            "kind": "local",
            "url": None,
            "rev": "WORKTREE",
            "local_dir": str(local_path),
            "required_free_gb": effective_min_free_gb(local_name, min_free_gb),
        }

    if custom_spec is not None and not projects_explicit:
        return [custom_spec]

    names = parse_csv_items(projects_csv, "--projects")
    included_custom = False
    for name in names:
        if custom_spec is not None and name == custom_spec["name"]:
            specs.append(custom_spec)
            included_custom = True
            continue
        if name not in PRESET_PROJECTS:
            valid = ", ".join(PRESET_PROJECTS.keys())
            raise BenchOssError(f"unknown project preset '{name}' (valid presets: {valid})")
        preset = PRESET_PROJECTS[name]
        rev = flow_rev if name == "flow" else preset["rev"]
        specs.append(
            {
                "name": name,
                "kind": "git",
                "url": preset["url"],
                "rev": rev,
                "local_dir": None,
                "required_free_gb": effective_min_free_gb(name, min_free_gb),
            }
        )

    if custom_spec is not None and not included_custom:
        specs.append(custom_spec)
    return specs


def effective_min_free_gb(project_name, requested_min_free_gb):
    base = float(requested_min_free_gb)
    if base < 0:
        raise BenchOssError(f"--min-free-gb must be non-negative: {requested_min_free_gb}")
    if project_name == "flow":
        return max(base, FLOW_MIN_FREE_GB)
    return base


def evaluate_free_disk_gate(project_name, min_free_gb, available_free_gb):
    required = effective_min_free_gb(project_name, min_free_gb)
    avail = float(available_free_gb)
    if avail < required:
        return {
            "allowed": False,
            "skipped": True,
            "skipped_reason": "insufficient_free_disk",
            "required_free_gb": round(required, 2),
            "available_free_gb": round(avail, 2),
        }
    return {
        "allowed": True,
        "skipped": False,
        "skipped_reason": None,
        "required_free_gb": round(required, 2),
        "available_free_gb": round(avail, 2),
    }


def query_free_disk_gb(target_path):
    probe = Path(target_path)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    usage = shutil.disk_usage(str(probe))
    return usage.free / float(1024 ** 3)


def validate_scratch_root(raw_path, home_dir=None):
    raw_str = str(raw_path)
    normalized_parts = re.split(r"[\\/]+", raw_str)
    if ".." in normalized_parts:
        raise BenchOssError(f"scratch root must not contain '..': {raw_str}")

    home = Path(home_dir).resolve() if home_dir is not None else Path.home().resolve()
    candidate = Path(raw_str).resolve()
    default_xqua = (home / ".xqua").resolve()
    if candidate == default_xqua or default_xqua in candidate.parents:
        raise BenchOssError(f"scratch root must never touch {default_xqua}: {candidate}")

    tmp_candidates = [Path("/tmp").resolve()]
    env_tmp = os.environ.get("TEMP") or os.environ.get("TMP")
    if env_tmp:
        tmp_candidates.append(Path(env_tmp).resolve())
    for tmp_root in tmp_candidates:
        if candidate == tmp_root or (
            tmp_root in candidate.parents and home not in candidate.parents
        ):
            raise BenchOssError(f"scratch root must not be under temporary directory {tmp_root}")

    if candidate == REPO_ROOT or REPO_ROOT in candidate.parents:
        raise BenchOssError(f"scratch root must stay outside repository {REPO_ROOT}: {candidate}")

    cache_root = (home / ".cache").resolve()
    e2e_root = (home / ".xqua-e2e").resolve()
    under_cache = cache_root in candidate.parents and candidate.name.startswith("xqua-")
    under_cache_parent = any(
        p.parent == cache_root and p.name.startswith("xqua-") for p in candidate.parents
    )
    under_e2e = e2e_root in candidate.parents
    if not (under_cache or under_cache_parent or under_e2e):
        raise BenchOssError(
            f"scratch root must be under {cache_root}/xqua-* or {e2e_root}/*: {candidate}"
        )
    return candidate


def _force_writable(func, path, _exc_info):
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    except OSError:
        pass
    try:
        func(path)
    except OSError:
        pass


def remove_tree_force(path):
    target = Path(path)
    if not target.exists():
        return
    for root, dirs, files in os.walk(str(target)):
        for d_name in dirs:
            p = os.path.join(root, d_name)
            try:
                os.chmod(p, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            except OSError:
                pass
        for f_name in files:
            p = os.path.join(root, f_name)
            try:
                os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
    shutil.rmtree(str(target), onerror=_force_writable)


def write_exclusive_text(path, content):
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out_path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise BenchOssError(f"refusing to overwrite existing artifact (O_EXCL): {out_path}") from exc
    except OSError as exc:
        raise BenchOssError(f"cannot write output file {out_path}: {exc}") from exc


def write_exclusive_json(path, doc):
    payload = json.dumps(doc, sort_keys=True, indent=2) + "\n"
    write_exclusive_text(path, payload)


DEFAULT_TOOLCHAIN_VERSION = "1.97.1"


def resolve_default_toolchain(os_name=None, arch=None):
    """Return pinned 1.97.1-<host_triple> matching bench_portable.py."""
    sys_os = os_name if os_name is not None else platform.system()
    m_low = (arch if arch is not None else platform.machine()).lower()
    if sys_os == "Darwin":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-apple-darwin"
    if sys_os == "Windows":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-pc-windows-msvc"
    if m_low in ("aarch64", "arm64"):
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-unknown-linux-gnu"
    return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-unknown-linux-gnu"


def ensure_toolchain_pin(ws_dir, channel):
    """Write rust-toolchain.toml only when the workspace lacks a toolchain pin."""
    ws = Path(ws_dir)
    if (ws / "rust-toolchain.toml").is_file() or (ws / "rust-toolchain").is_file():
        return False
    (ws / "rust-toolchain.toml").write_text(
        f'[toolchain]\nchannel = "{channel}"\n',
        encoding="utf-8",
    )
    return True


def _normalize_color_env(env):
    """Strip host NO_COLOR/FORCE_COLOR overrides that break color-asserting tests (e.g. hexyl)."""
    env.pop("NO_COLOR", None)
    env.pop("FORCE_COLOR", None)
    if os.name != "nt":
        term = env.get("TERM", "")
        if not term or term.lower() == "dumb":
            env["TERM"] = "xterm-256color"


def build_cargo_env(base_env, cargo_home, *, toolchain_channel=None):
    env = dict(base_env)
    for forbidden in (
        "XQUA_HOME",
        "XQUA_NO_DAEMON",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC",
        "RUSTDOC",
        "SCCACHE_DIR",
        "SCCACHE_CACHE_SIZE",
        "CARGO_INCREMENTAL",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_JOBS",
    ):
        env.pop(forbidden, None)
    _normalize_color_env(env)
    if toolchain_channel:
        env["RUSTUP_TOOLCHAIN"] = str(toolchain_channel)
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TERM_COLOR"] = "never"
    return env


def build_sccache_env(
    base_env,
    cargo_home,
    sccache_dir,
    *,
    sccache_bin="sccache",
    cache_size=SCCACHE_DEFAULT_CACHE_SIZE,
    toolchain_channel=None,
):
    env = build_cargo_env(base_env, cargo_home, toolchain_channel=toolchain_channel)
    env["RUSTC_WRAPPER"] = str(sccache_bin)
    env["CARGO_INCREMENTAL"] = "0"
    env["SCCACHE_DIR"] = str(sccache_dir)
    env["SCCACHE_CACHE_SIZE"] = str(cache_size)
    return env


def build_xqua_env(base_env, xqua_home, *, daemon_mode="off", toolchain_channel=None):
    if daemon_mode not in VALID_DAEMON_MODES:
        raise BenchOssError(f"invalid daemon_mode: {daemon_mode}")
    env = dict(base_env)
    for forbidden in (
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC",
        "RUSTDOC",
        "SCCACHE_DIR",
        "SCCACHE_CACHE_SIZE",
        "CARGO_INCREMENTAL",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_JOBS",
        "CARGO_HOME",
    ):
        env.pop(forbidden, None)
    _normalize_color_env(env)
    if toolchain_channel:
        env["RUSTUP_TOOLCHAIN"] = str(toolchain_channel)
    env["XQUA_HOME"] = str(xqua_home)
    env.pop("XQUA_NO_DAEMON", None)
    return env


def _walk_directory_bytes(root_path, seen_inodes):
    logical = 0
    unique = 0
    root = Path(root_path)
    if not root.exists():
        return 0, 0
    for dirpath, _dirnames, filenames in os.walk(str(root)):
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            try:
                st = os.lstat(fpath)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            size = int(st.st_size)
            logical += size
            ino_key = (int(st.st_dev), int(st.st_ino))
            if st.st_ino != 0:
                if ino_key in seen_inodes:
                    continue
                seen_inodes.add(ino_key)
            unique += size
    return unique, logical


def compute_fair_disk_bytes(tool, target_dirs, *, xqua_home=None, sccache_dir=None):
    """Fair rival disk accounting across built checkouts.

    - cargo: sum of target/ dirs
    - sccache: SCCACHE_DIR + target/ dirs
    - xqua / xqua-plain: XQUA_HOME/build + target/ dirs (inode-deduped so hardlinks
      between build/shared and target/ are counted once on disk)
    """
    if tool not in VALID_TOOLS:
        raise BenchOssError(f"unknown tool for disk accounting: {tool}")

    seen_inodes = set()
    target_unique = 0
    target_logical = 0
    for tdir in target_dirs:
        u_bytes, l_bytes = _walk_directory_bytes(tdir, seen_inodes)
        target_unique += u_bytes
        target_logical += l_bytes

    cache_unique = 0
    cache_logical = 0
    xqua_shared_bytes = 0
    xqua_vendor_bytes = 0
    sccache_bytes = 0

    if tool == "cargo":
        scope = "target_dirs"
    elif tool == "sccache":
        if sccache_dir is None:
            raise BenchOssError("sccache disk accounting requires sccache_dir")
        scope = "sccache_dir_plus_target_dirs"
        u_bytes, l_bytes = _walk_directory_bytes(sccache_dir, seen_inodes)
        cache_unique += u_bytes
        cache_logical += l_bytes
        sccache_bytes = l_bytes
    else:
        if xqua_home is None:
            raise BenchOssError(f"{tool} disk accounting requires xqua_home")
        scope = "xqua_home_build_plus_target_dirs"
        x_build = Path(xqua_home) / "build"
        u_bytes, l_bytes = _walk_directory_bytes(x_build, seen_inodes)
        cache_unique += u_bytes
        cache_logical += l_bytes
        _, xqua_shared_bytes = _walk_directory_bytes(x_build / "shared", set())
        _, xqua_vendor_bytes = _walk_directory_bytes(x_build / "vendor", set())

    return {
        "tool": tool,
        "scope": scope,
        "total_bytes": target_unique + cache_unique,
        "logical_bytes": target_logical + cache_logical,
        "target_dirs_bytes": target_logical,
        "cache_or_build_bytes": cache_logical,
        "sccache_dir_bytes": sccache_bytes,
        "xqua_shared_bytes": xqua_shared_bytes,
        "xqua_vendor_bytes": xqua_vendor_bytes,
    }


def prepare_cold_virgin_xqua_home(xqua_home, fetch_snapshot_dir):
    """Reset XQUA_HOME to post-fetch virgin state (no build/vendor, shared, or engine)."""
    remove_tree_force(xqua_home)
    if Path(fetch_snapshot_dir).exists():
        shutil.copytree(str(fetch_snapshot_dir), str(xqua_home))
    else:
        Path(xqua_home).mkdir(parents=True, exist_ok=True)
    remove_tree_force(Path(xqua_home) / "build")
    remove_tree_force(Path(xqua_home) / "state" / "trash")


def prepare_cold_warm_vendor_xqua_home(xqua_home):
    """Wipe target/engine/shared outputs while keeping post-fetch build/vendor crates intact."""
    h = Path(xqua_home)
    for rel in (
        ("build", "engine", "dirs"),
        ("build", "shared", "u"),
        ("build", "shared", "r"),
        ("build", "shared", "trash"),
        ("build", "shared", "tmp"),
        ("state", "trash"),
    ):
        remove_tree_force(h.joinpath(*rel))
    owners_dir = h / "build" / "engine" / "owners"
    if owners_dir.is_dir():
        for entry in owners_dir.glob("*.json"):
            try:
                entry.unlink()
            except OSError:
                pass
    for marker in ("ledger", "gc.pending", "gc.last_full"):
        p = h / "build" / "shared" / marker
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    for sub in ("u", "r", "trash", "tmp"):
        (h / "build" / "shared" / sub).mkdir(parents=True, exist_ok=True)


def prepare_cold_virgin_cargo_home(cargo_home, fetch_snapshot_dir):
    """Reset CARGO_HOME to downloaded .crate cache without extracted registry/src."""
    remove_tree_force(cargo_home)
    if Path(fetch_snapshot_dir).exists():
        shutil.copytree(str(fetch_snapshot_dir), str(cargo_home))
    else:
        Path(cargo_home).mkdir(parents=True, exist_ok=True)
    remove_tree_force(Path(cargo_home) / "registry" / "src")


def discover_edit_targets(ws_dir):
    """Deterministically locate top-crate and base-crate .rs files in an OSS workspace."""
    ws_root = Path(ws_dir).resolve()
    skip_dirs = {".git", "target", "vendor", "node_modules", ".xqua"}
    packages = []

    for dirpath, dirnames, filenames in os.walk(str(ws_root)):
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not d.startswith(".")
        )
        rel_dir = Path(dirpath).resolve().relative_to(ws_root)
        if any(part in ("tests", "benches", "examples", "fuzz", "fixtures", "testdata") for part in rel_dir.parts):
            continue
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        try:
            text = manifest_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "[package]" not in text:
            continue

        name_match = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', text)
        pkg_name = name_match.group(1) if name_match else manifest_path.parent.name
        path_deps = re.findall(r'path\s*=\s*"([^"]+)"', text)
        dep_dirs = set()
        for raw_dep in path_deps:
            dep_abs = (manifest_path.parent / raw_dep).resolve()
            if dep_abs == ws_root or ws_root in dep_abs.parents:
                dep_dirs.add(dep_abs)

        bin_Candidates = []
        lib_candidates = []

        # Inspect explicit [[bin]] or [lib] custom paths (such as ripgrep crates/core/main.rs).
        for section_match in re.finditer(r"(?ms)^\s*\[\[bin\]\](.*?)(?=^\s*\[|\Z)", text):
            block = section_match.group(1)
            p_match = re.search(r'(?m)^\s*path\s*=\s*"([^"]+)"', block)
            if p_match:
                cand = (manifest_path.parent / p_match.group(1)).resolve()
                if cand.is_file():
                    bin_Candidates.append(cand)
        lib_section = re.search(r"(?ms)^\s*\[lib\](.*?)(?=^\s*\[|\Z)", text)
        if lib_section:
            p_match = re.search(r'(?m)^\s*path\s*=\s*"([^"]+)"', lib_section.group(1))
            if p_match:
                cand = (manifest_path.parent / p_match.group(1)).resolve()
                if cand.is_file():
                    lib_candidates.append(cand)

        std_main = (manifest_path.parent / "src" / "main.rs").resolve()
        if std_main.is_file() and std_main not in bin_Candidates:
            bin_Candidates.append(std_main)
        std_lib = (manifest_path.parent / "src" / "lib.rs").resolve()
        if std_lib.is_file() and std_lib not in lib_candidates:
            lib_candidates.append(std_lib)

        if not bin_Candidates and not lib_candidates:
            src_dir = manifest_path.parent / "src"
            if src_dir.is_dir():
                rs_files = sorted(src_dir.rglob("*.rs"))
                if rs_files:
                    lib_candidates.append(rs_files[0].resolve())

        packages.append(
            {
                "name": pkg_name,
                "dir": manifest_path.parent.resolve(),
                "is_root": manifest_path.parent.resolve() == ws_root,
                "dep_dirs": dep_dirs,
                "bins": bin_Candidates,
                "libs": lib_candidates,
            }
        )

    if not packages:
        all_rs = sorted(
            p.resolve()
            for p in ws_root.rglob("*.rs")
            if "target" not in p.parts and ".git" not in p.parts
        )
        if not all_rs:
            raise BenchOssError(f"no Rust .rs source files discovered in {ws_root}")
        rel = all_rs[0].relative_to(ws_root).as_posix()
        return {"top_file": rel, "base_file": all_rs[-1].relative_to(ws_root).as_posix()}

    inbound = {pkg["dir"]: 0 for pkg in packages}
    for pkg in packages:
        for dep_dir in pkg["dep_dirs"]:
            if dep_dir in inbound:
                inbound[dep_dir] += 1

    # Pick top_file: prefer root binary, then zero-inbound binary, then zero-inbound lib.
    top_path = None
    root_pkgs = [p for p in packages if p["is_root"]]
    if root_pkgs and root_pkgs[0]["bins"]:
        top_path = root_pkgs[0]["bins"][0]
    if top_path is None:
        zero_in_bins = sorted(
            [p for p in packages if inbound[p["dir"]] == 0 and p["bins"]],
            key=lambda p: (0 if p["is_root"] else 1, p["dir"].relative_to(ws_root).as_posix()),
        )
        if zero_in_bins:
            top_path = zero_in_bins[0]["bins"][0]
    if top_path is None:
        zero_in_libs = sorted(
            [p for p in packages if inbound[p["dir"]] == 0 and p["libs"]],
            key=lambda p: (0 if p["is_root"] else 1, p["dir"].relative_to(ws_root).as_posix()),
        )
        if zero_in_libs:
            top_path = zero_in_libs[0]["libs"][0]
    if top_path is None:
        for pkg in packages:
            if pkg["bins"]:
                top_path = pkg["bins"][0]
                break
            if pkg["libs"]:
                top_path = pkg["libs"][0]
                break

    # Pick base_file: library crate with maximum inbound workspace edges.
    lib_pkgs = [p for p in packages if p["libs"]]
    base_path = None
    if lib_pkgs:
        ranked_libs = sorted(
            lib_pkgs,
            key=lambda p: (
                -inbound[p["dir"]],
                len(p["dep_dirs"]),
                p["dir"].relative_to(ws_root).as_posix(),
            ),
        )
        for cand_pkg in ranked_libs:
            if cand_pkg["libs"][0] != top_path or len(lib_pkgs) == 1:
                base_path = cand_pkg["libs"][0]
                break

    if base_path is None or base_path == top_path:
        # Look for another .rs module inside the workspace so edit_base is distinct when possible.
        other_rs = sorted(
            p.resolve()
            for p in ws_root.rglob("*.rs")
            if p.resolve() != top_path
            and "src" in p.parts
            and "target" not in p.parts
            and ".git" not in p.parts
        )
        base_path = other_rs[0] if other_rs else top_path

    return {
        "top_file": top_path.relative_to(ws_root).as_posix(),
        "base_file": base_path.relative_to(ws_root).as_posix(),
    }


def sample_host_load():
    """Cross-OS quiet gate and load logger (Linux vmstat, macOS iostat/loadavg, Windows CIM)."""
    sys_name = platform.system()
    ncpu = max(os.cpu_count() or 1, 1)
    load_1m = None
    if hasattr(os, "getloadavg"):
        try:
            load_1m = round(os.getloadavg()[0], 3)
        except OSError:
            load_1m = None

    if sys_name == "Linux" and shutil.which("vmstat"):
        try:
            proc = subprocess.run(
                ["vmstat", "1", "2"],
                capture_output=True,
                text=True,
                timeout=6,
            )
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if proc.returncode == 0 and lines:
                cols = lines[-1].split()
                if len(cols) >= 15:
                    bo = int(cols[9])
                    idle = int(cols[14])
                    return {
                        "quiet": idle >= 85 and bo < 2000,
                        "idle_pct": idle,
                        "bo": bo,
                        "load_1m": load_1m,
                        "source": "linux_vmstat",
                    }
        except (OSError, ValueError, subprocess.SubprocessError):
            pass

    if sys_name == "Darwin":
        if shutil.which("iostat"):
            try:
                proc = subprocess.run(
                    ["iostat", "-c", "2", "-w", "1"],
                    capture_output=True,
                    text=True,
                    timeout=6,
                )
                lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                if proc.returncode == 0 and len(lines) >= 3:
                    cols = lines[-1].split()
                    # macOS iostat tail ends with: us sy id 1m 5m 15m
                    if len(cols) >= 6:
                        idle = int(float(cols[-4]))
                        return {
                            "quiet": idle >= 75,
                            "idle_pct": idle,
                            "bo": 0,
                            "load_1m": load_1m,
                            "source": "macos_iostat",
                        }
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        if load_1m is not None:
            est_idle = max(0, min(100, int(round(100.0 * (1.0 - (load_1m / float(ncpu)))))))
            return {
                "quiet": est_idle >= 70,
                "idle_pct": est_idle,
                "bo": 0,
                "load_1m": load_1m,
                "source": "posix_loadavg",
            }

    if sys_name == "Windows":
        ps_bin = shutil.which("powershell") or shutil.which("pwsh")
        if ps_bin:
            try:
                proc = subprocess.run(
                    [
                        ps_bin,
                        "-NoProfile",
                        "-Command",
                        "(Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter \"Name='_Total'\").PercentIdleTime",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                val = proc.stdout.strip()
                if proc.returncode == 0 and val:
                    idle = int(float(val))
                    return {
                        "quiet": idle >= 80,
                        "idle_pct": idle,
                        "bo": 0,
                        "load_1m": None,
                        "source": "windows_cim_processor",
                    }
            except (OSError, ValueError, subprocess.SubprocessError):
                pass

    return {
        "quiet": True,
        "idle_pct": None,
        "bo": 0,
        "load_1m": load_1m,
        "source": "fallback_unprobed",
    }


def wait_for_quiet_gate(max_attempts=None, *, sleep_secs=1.0, os_name=None):
    attempts = int(max_attempts) if max_attempts is not None else bc.PROFILE_DEFAULTS["promote"]["quiet_wait_s"]
    return bc.wait_for_quiet_gate(
        os_name=os_name,
        max_attempts=attempts,
        sleep_secs=sleep_secs,
        idle_threshold=bc.QUIET_IDLE_THRESHOLD,
    )


def collect_host_metadata():
    return {
        "os": platform.system(),
        "arch": platform.machine(),
        "release": platform.release(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "nproc": os.cpu_count() or 1,
    }


def resolve_xqua_binary(require_exists=True):
    raw = os.environ.get("XQUA_BIN")
    exe_name = "xqua.exe" if platform.system() == "Windows" else "xqua"
    candidates = []
    if raw:
        candidates.append(Path(raw))
    candidates.append(REPO_ROOT / "target" / "release" / exe_name)
    which_hit = shutil.which("xqua")
    if which_hit:
        candidates.append(Path(which_hit))

    for cand in candidates:
        if cand.is_file() and os.access(str(cand), os.X_OK):
            resolved = cand.resolve()
            data = resolved.read_bytes()
            has_hooks = any(marker in data for marker in TEST_HOOK_MARKERS)
            if has_hooks and require_exists:
                raise BenchOssError(
                    f"refusing benchmark binary containing XQUA_TEST_* hooks: {resolved}"
                )
            parts_lower = [p.lower() for p in resolved.parts]
            is_release = "release" in parts_lower
            sha256 = hashlib.sha256(data).hexdigest()
            ver_proc = subprocess.run(
                [str(resolved), "--version"],
                capture_output=True,
                text=True,
            )
            ver = (ver_proc.stdout or ver_proc.stderr).strip() or "unknown"
            return {
                "bin": str(resolved),
                "version": ver,
                "sha256": sha256,
                "is_release_path": is_release,
                "has_test_hooks": has_hooks,
            }

    if require_exists:
        raise BenchOssError(
            "xqua binary not found; set XQUA_BIN=/path/to/target/release/xqua or pass --dry-run"
        )
    return {
        "bin": raw or str(REPO_ROOT / "target" / "release" / exe_name),
        "version": "dry-run-unavailable",
        "sha256": None,
        "is_release_path": True,
        "has_test_hooks": False,
    }


def extract_causal_telemetry(tool, case_name, raw_json_text):
    """Extract causal --json --why-rerun telemetry from an untimed xqua post-pass."""
    try:
        envelope = json.loads(raw_json_text)
    except json.JSONDecodeError as exc:
        return {
            "tool": tool,
            "case": case_name,
            "parse_ok": False,
            "error": str(exc),
        }
    data = envelope.get("data") or {}
    receipt = data.get("receipt") or {}
    io_obj = data.get("io") or {}
    receipt_io = receipt.get("io") or {}
    why_rerun = data.get("why_rerun")
    return {
        "tool": tool,
        "case": case_name,
        "parse_ok": True,
        "ok": bool(envelope.get("ok", False)),
        "vendor_verify_ms": receipt.get("vendor_verify_ms"),
        "io_fsyncs": io_obj.get("fsyncs"),
        "io": {
            "fsyncs": io_obj.get("fsyncs"),
            "dirs_read": io_obj.get("dirs_read"),
        },
        "receipt_io_fsyncs": receipt_io.get("fsyncs"),
        "executed": data.get("executed"),
        "fresh": data.get("fresh"),
        "racy": data.get("racy"),
        "shared_hits": data.get("shared_hits"),
        "executed_portable": data.get("executed_portable"),
        "read_patch_mode": data.get("read_patch_mode"),
        "read_patch_backend": data.get("read_patch_backend"),
        "why_rerun": why_rerun if isinstance(why_rerun, list) else [],
    }


def extract_failure_excerpt(combined_text, *, max_tail_chars=1600, max_diag_lines=25):
    """Preserve diagnostic lines (FAILED/panicked/error[) even when followed by long passing tails."""
    text = (combined_text or "").strip()
    if not text:
        return ""
    diag_lines = [
        line
        for line in text.splitlines()
        if ("FAILED" in line or "panicked at" in line or "error[" in line)
    ]
    tail = text[-max_tail_chars:]
    if not diag_lines:
        return tail
    selected = diag_lines[:max_diag_lines]
    diag_block = "\n".join(selected)
    if diag_block in tail:
        return tail
    return f"[diagnostic lines]\n{diag_block}\n[tail]\n{tail}"


def run_cmd_checked(argv, *, cwd, env, label, fail_log_dir=None):
    t0 = time.monotonic_ns()
    proc = subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed_ms = (time.monotonic_ns() - t0) // 1_000_000
    if proc.returncode != 0:
        combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
        log_note = ""
        if fail_log_dir is not None:
            try:
                log_dir = Path(fail_log_dir)
                log_dir.mkdir(parents=True, exist_ok=True)
                safe_label = re.sub(r"[^A-Za-z0-9_.-]+", "_", label).strip("_") or "cmd"
                log_path = log_dir / f"fail-{safe_label}.log"
                log_path.write_text(combined, encoding="utf-8")
                log_note = f" (full log: {log_path})"
            except OSError:
                pass
        excerpt = extract_failure_excerpt(combined)
        raise BenchOssError(
            f"{label} failed with exit {proc.returncode}: {' '.join(argv)}{log_note}\n{excerpt}"
        )
    return int(elapsed_ms), proc


def stop_sccache_server(sccache_bin, env):
    try:
        subprocess.run(
            [sccache_bin, "--stop-server"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def reset_and_warm_sccache(sccache_bin, sccache_dir, env):
    stop_sccache_server(sccache_bin, env)
    remove_tree_force(sccache_dir)
    Path(sccache_dir).mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sccache_bin, "--start-server"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        # sccache returns non-zero if a server is already running; verify --show-stats works.
        stats = subprocess.run(
            [sccache_bin, "--show-stats"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if stats.returncode != 0:
            raise BenchOssError(f"failed to start warm sccache server: {proc.stderr.strip()}")


def stop_xqua_daemon(xqua_bin, env):
    try:
        subprocess.run(
            [xqua_bin, "daemon", "stop"],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def clone_or_copy_project(spec, dest_src):
    dest = Path(dest_src)
    remove_tree_force(dest)
    if spec["kind"] == "local":
        shutil.copytree(
            spec["local_dir"],
            str(dest),
            ignore=shutil.ignore_patterns("target", ".xqua", "__pycache__"),
        )
    else:
        url = spec["url"]
        rev = spec["rev"]
        if rev and rev != "HEAD":
            clone = subprocess.run(
                ["git", "clone", "--depth", "1", "--branch", rev, url, str(dest)],
                capture_output=True,
                text=True,
            )
            if clone.returncode != 0:
                # Fallback for commit SHAs not addressable via --branch.
                run_cmd_checked(
                    ["git", "clone", url, str(dest)],
                    cwd=dest.parent,
                    env=os.environ,
                    label=f"git clone {spec['name']}",
                )
                run_cmd_checked(
                    ["git", "checkout", "-q", rev],
                    cwd=dest,
                    env=os.environ,
                    label=f"git checkout {rev}",
                )
        else:
            run_cmd_checked(
                ["git", "clone", "--depth", "1", url, str(dest)],
                cwd=dest.parent,
                env=os.environ,
                label=f"git clone {spec['name']}",
            )

    head_sha = "local"
    rev_proc = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if rev_proc.returncode == 0 and rev_proc.stdout.strip():
        head_sha = rev_proc.stdout.strip()
    return head_sha


def copy_clean_checkout(template_src, checkout_dir):
    remove_tree_force(checkout_dir)
    shutil.copytree(
        str(template_src),
        str(checkout_dir),
        ignore=shutil.ignore_patterns("target"),
    )


def summarize_tool_samples(samples_ms, cargo_median_ms=None):
    median_ms = med(samples_ms)
    p90_ms = p90(samples_ms)
    return {
        "reps": len(samples_ms),
        "samples_ms": list(samples_ms),
        "median_ms": median_ms,
        "p90_ms": p90_ms,
        "min_ms": min(samples_ms) if samples_ms else None,
        "max_ms": max(samples_ms) if samples_ms else None,
        "ratio_over_cargo": fmt_ratio(median_ms, cargo_median_ms),
        "speedup_vs_cargo_x": fmt_ratio(cargo_median_ms, median_ms),
    }


def tool_command_for_case(tool, case_name, jobs, xqua_bin, *, causal_json=False):
    is_test = case_name in TEST_CASES
    sub = "test" if is_test else "build"
    if tool in ("cargo", "sccache"):
        argv = ["cargo", sub, "--locked", "--offline", "-j", str(jobs)]
        if is_test:
            argv.append("--no-fail-fast")
        return argv

    argv = [xqua_bin, sub]
    if causal_json:
        argv.extend(["--json", "--why-rerun"])
    if tool == "xqua-plain":
        argv.extend(["--read-patch", "off"])
    argv.extend(["-j", str(jobs)])
    if is_test:
        argv.append("--no-fail-fast")
    return argv


def execute_project_live(
    spec,
    *,
    tools,
    cases,
    reps,
    jobs,
    daemon_mode,
    work_root,
    xqua_info,
    toolchain_channel=None,
    fail_log_dir=None,
    quiet_wait_s=90,
    fail_fast=False,
):
    proj_name = spec["name"]
    proj_work = Path(work_root) / proj_name
    proj_work.mkdir(parents=True, exist_ok=True)
    xqua_bin = xqua_info["bin"]
    sccache_bin = shutil.which("sccache") or "sccache"
    effective_toolchain = toolchain_channel or resolve_default_toolchain()

    if ("cargo" in tools or "sccache" in tools) and not shutil.which("cargo"):
        raise BenchOssError("cargo binary not found on PATH")
    if "sccache" in tools and not shutil.which("sccache"):
        raise BenchOssError("sccache binary not found on PATH")

    template_src = proj_work / "template_src"
    resolved_commit = clone_or_copy_project(spec, template_src)
    toolchain_pinned_by_harness = ensure_toolchain_pin(template_src, effective_toolchain)

    # Ensure Cargo.lock exists once before creating offline fetch snapshots.
    cargo_boot_home = proj_work / "cargo_boot_home"
    cargo_boot_home.mkdir(parents=True, exist_ok=True)
    if not (template_src / "Cargo.lock").is_file():
        run_cmd_checked(
            ["cargo", "generate-lockfile"],
            cwd=template_src,
            env=build_cargo_env(
                os.environ, cargo_boot_home, toolchain_channel=effective_toolchain
            ),
            label=f"{proj_name} cargo generate-lockfile",
            fail_log_dir=fail_log_dir,
        )

    edit_targets = discover_edit_targets(template_src)
    orig_top = (template_src / edit_targets["top_file"]).read_text(encoding="utf-8")
    orig_base = (template_src / edit_targets["base_file"]).read_text(encoding="utf-8")

    cargo_fetch_snap = proj_work / "cargo_fetch_snapshot"
    if "cargo" in tools or "sccache" in tools:
        cargo_fetch_snap.mkdir(parents=True, exist_ok=True)
        run_cmd_checked(
            ["cargo", "fetch", "--locked"],
            cwd=template_src,
            env=build_cargo_env(
                os.environ, cargo_fetch_snap, toolchain_channel=effective_toolchain
            ),
            label=f"{proj_name} cargo fetch",
            fail_log_dir=fail_log_dir,
        )
        remove_tree_force(cargo_fetch_snap / "registry" / "src")

    xqua_fetch_snap = proj_work / "xqua_fetch_snapshot"
    if "xqua" in tools or "xqua-plain" in tools:
        xqua_fetch_snap.mkdir(parents=True, exist_ok=True)
        fetch_env = build_xqua_env(
            os.environ,
            xqua_fetch_snap,
            daemon_mode="off",
            toolchain_channel=effective_toolchain,
        )
        run_cmd_checked(
            [xqua_bin, "fetch", "--manifest-path", str(template_src / "Cargo.toml")],
            cwd=template_src,
            env=fetch_env,
            label=f"{proj_name} xqua fetch",
            fail_log_dir=fail_log_dir,
        )
        remove_tree_force(xqua_fetch_snap / "build")

    remove_tree_force(cargo_boot_home)

    # Set up per-tool isolated workspaces and homes.
    contexts = {}
    for tool in tools:
        t_root = proj_work / "tools" / tool
        ws1 = t_root / "ws1"
        ws2 = t_root / "ws2"
        copy_clean_checkout(template_src, ws1)
        copy_clean_checkout(template_src, ws2)
        ctx = {
            "tool": tool,
            "root": t_root,
            "ws1": ws1,
            "ws2": ws2,
            "cargo_home": None,
            "sccache_dir": None,
            "xqua_home": None,
        }
        if tool == "cargo":
            ctx["cargo_home"] = t_root / "cargo_home"
            ctx["env"] = build_cargo_env(
                os.environ, ctx["cargo_home"], toolchain_channel=effective_toolchain
            )
        elif tool == "sccache":
            ctx["cargo_home"] = t_root / "cargo_home"
            ctx["sccache_dir"] = t_root / "sccache_dir"
            ctx["env"] = build_sccache_env(
                os.environ,
                ctx["cargo_home"],
                ctx["sccache_dir"],
                sccache_bin=sccache_bin,
                toolchain_channel=effective_toolchain,
            )
        else:
            ctx["xqua_home"] = t_root / "xqua_home"
            bc.configure_home_daemon(ctx["xqua_home"], daemon_mode)
            ctx["env"] = build_xqua_env(
                os.environ,
                ctx["xqua_home"],
                daemon_mode=daemon_mode,
                toolchain_channel=effective_toolchain,
            )
        contexts[tool] = ctx

    def restore_ws1_sources(ctx):
        (ctx["ws1"] / edit_targets["top_file"]).write_text(orig_top, encoding="utf-8")
        (ctx["ws1"] / edit_targets["base_file"]).write_text(orig_base, encoding="utf-8")

    def prepare_case_state(ctx, case_name, rep_idx):
        tool = ctx["tool"]
        ws1 = ctx["ws1"]
        ws2 = ctx["ws2"]

        if case_name == "cold_virgin":
            restore_ws1_sources(ctx)
            remove_tree_force(ws1 / "target")
            if tool in ("xqua", "xqua-plain"):
                if daemon_mode == "auto":
                    stop_xqua_daemon(xqua_bin, ctx["env"])
                prepare_cold_virgin_xqua_home(ctx["xqua_home"], xqua_fetch_snap)
            elif tool == "cargo":
                prepare_cold_virgin_cargo_home(ctx["cargo_home"], cargo_fetch_snap)
            else:
                prepare_cold_virgin_cargo_home(ctx["cargo_home"], cargo_fetch_snap)
                reset_and_warm_sccache(sccache_bin, ctx["sccache_dir"], ctx["env"])
            return ws1

        if case_name in ("cold_warm_vendor", "test_cold"):
            restore_ws1_sources(ctx)
            remove_tree_force(ws1 / "target")
            if tool in ("xqua", "xqua-plain"):
                if not (ctx["xqua_home"] / "build" / "vendor").exists():
                    prepare_cold_virgin_xqua_home(ctx["xqua_home"], xqua_fetch_snap)
                    run_cmd_checked(
                        tool_command_for_case(tool, "noop", jobs, xqua_bin),
                        cwd=ws1,
                        env=ctx["env"],
                        label=f"{proj_name} {tool} warm vendor seed",
                    )
                prepare_cold_warm_vendor_xqua_home(ctx["xqua_home"])
            elif tool == "cargo":
                if not (ctx["cargo_home"] / "registry" / "src").exists():
                    prepare_cold_virgin_cargo_home(ctx["cargo_home"], cargo_fetch_snap)
                    run_cmd_checked(
                        ["cargo", "check", "--locked", "--offline", "-j", str(jobs)],
                        cwd=ws1,
                        env=ctx["env"],
                        label=f"{proj_name} cargo warm vendor seed",
                    )
                    remove_tree_force(ws1 / "target")
            else:
                if not (ctx["cargo_home"] / "registry" / "src").exists():
                    prepare_cold_virgin_cargo_home(ctx["cargo_home"], cargo_fetch_snap)
                    reset_and_warm_sccache(sccache_bin, ctx["sccache_dir"], ctx["env"])
                    run_cmd_checked(
                        ["cargo", "check", "--locked", "--offline", "-j", str(jobs)],
                        cwd=ws1,
                        env=ctx["env"],
                        label=f"{proj_name} sccache warm vendor seed",
                    )
                    remove_tree_force(ws1 / "target")
                reset_and_warm_sccache(sccache_bin, ctx["sccache_dir"], ctx["env"])
            return ws1

        if case_name == "noop":
            if rep_idx == 1:
                restore_ws1_sources(ctx)
                run_cmd_checked(
                    tool_command_for_case(tool, "noop", jobs, xqua_bin),
                    cwd=ws1,
                    env=ctx["env"],
                    label=f"{proj_name} {tool} noop warmup",
                )
                time.sleep(1.2)
                run_cmd_checked(
                    tool_command_for_case(tool, "noop", jobs, xqua_bin),
                    cwd=ws1,
                    env=ctx["env"],
                    label=f"{proj_name} {tool} noop settle",
                )
            return ws1

        if case_name == "edit_top":
            restore_ws1_sources(ctx)
            (ws1 / edit_targets["top_file"]).write_text(
                f"{orig_top}\n/// bench edit\n#[allow(dead_code, missing_docs)]\nconst XQUA_OSS_TOP_EDIT: u64 = {rep_idx};\n",
                encoding="utf-8",
            )
            return ws1

        if case_name == "edit_top_immediate":
            # Build clean baseline right before mutating with zero sleep so mtime is racy.
            restore_ws1_sources(ctx)
            run_cmd_checked(
                tool_command_for_case(tool, "noop", jobs, xqua_bin),
                cwd=ws1,
                env=ctx["env"],
                label=f"{proj_name} {tool} immediate pre-build",
                fail_log_dir=fail_log_dir,
            )
            (ws1 / edit_targets["top_file"]).write_text(
                f"{orig_top}\n/// bench edit\n#[allow(dead_code, missing_docs)]\nconst XQUA_OSS_IMMEDIATE: u64 = {1000 + rep_idx};\n",
                encoding="utf-8",
            )
            return ws1

        if case_name == "edit_top_settled":
            restore_ws1_sources(ctx)
            run_cmd_checked(
                tool_command_for_case(tool, "noop", jobs, xqua_bin),
                cwd=ws1,
                env=ctx["env"],
                label=f"{proj_name} {tool} settled pre-build",
                fail_log_dir=fail_log_dir,
            )
            time.sleep(1.2)
            (ws1 / edit_targets["top_file"]).write_text(
                f"{orig_top}\n/// bench edit\n#[allow(dead_code, missing_docs)]\nconst XQUA_OSS_SETTLED: u64 = {2000 + rep_idx};\n",
                encoding="utf-8",
            )
            time.sleep(1.2)
            return ws1

        if case_name == "edit_base":
            restore_ws1_sources(ctx)
            time.sleep(1.2)
            (ws1 / edit_targets["base_file"]).write_text(
                f"{orig_base}\n/// bench edit\n#[allow(dead_code, missing_docs)]\npub const XQUA_OSS_BASE_EDIT: u64 = {3000 + rep_idx};\n",
                encoding="utf-8",
            )
            time.sleep(1.2)
            return ws1

        if case_name == "undo_edit":
            # Ensure clean state A was built, mutate to B and build, then restore A.
            restore_ws1_sources(ctx)
            run_cmd_checked(
                tool_command_for_case(tool, "noop", jobs, xqua_bin),
                cwd=ws1,
                env=ctx["env"],
                label=f"{proj_name} {tool} undo state-A warm",
                fail_log_dir=fail_log_dir,
            )
            time.sleep(1.2)
            (ws1 / edit_targets["top_file"]).write_text(
                f"{orig_top}\n/// bench edit\n#[allow(dead_code, missing_docs)]\nconst XQUA_OSS_UNDO_MUT: u64 = {4000 + rep_idx};\n",
                encoding="utf-8",
            )
            time.sleep(1.2)
            run_cmd_checked(
                tool_command_for_case(tool, "noop", jobs, xqua_bin),
                cwd=ws1,
                env=ctx["env"],
                label=f"{proj_name} {tool} undo state-B build",
            )
            time.sleep(1.2)
            restore_ws1_sources(ctx)
            time.sleep(1.2)
            return ws1

        if case_name == "second_checkout":
            restore_ws1_sources(ctx)
            run_cmd_checked(
                tool_command_for_case(tool, "noop", jobs, xqua_bin),
                cwd=ws1,
                env=ctx["env"],
                label=f"{proj_name} {tool} checkout1 warm",
            )
            copy_clean_checkout(template_src, ws2)
            if tool in ("xqua", "xqua-plain"):
                owners_dir = ctx["xqua_home"] / "build" / "engine" / "owners"
                if owners_dir.is_dir():
                    ws2_real = os.path.realpath(str(ws2))
                    for owner_file in owners_dir.glob("*.json"):
                        try:
                            root_val = json.loads(owner_file.read_text(encoding="utf-8")).get("root", "")
                        except (OSError, json.JSONDecodeError):
                            continue
                        if root_val and os.path.realpath(root_val) == ws2_real:
                            ek = owner_file.stem
                            remove_tree_force(ctx["xqua_home"] / "build" / "engine" / "dirs" / ek)
                            try:
                                owner_file.unlink()
                            except OSError:
                                pass
            return ws2

        if case_name == "test_replay":
            if rep_idx == 1:
                restore_ws1_sources(ctx)
                run_cmd_checked(
                    tool_command_for_case(tool, "test_replay", jobs, xqua_bin),
                    cwd=ws1,
                    env=ctx["env"],
                    label=f"{proj_name} {tool} test_replay warmup",
                )
                time.sleep(1.2)
            return ws1

        raise BenchOssError(f"unhandled benchmark case: {case_name}")

    case_results = {}
    causal_telemetry = {}
    disk_footprint = {}
    load_samples = []
    project_failures = []
    failed_tools_by_case = {}
    all_cases_conclusive = True

    try:
        for case_name in cases:
            per_tool_samples = {t: [] for t in tools}
            per_tool_quiet = {t: 0 for t in tools}
            per_tool_errors = {}
            per_tool_skipped = {}
            failed_tools_by_case[case_name] = set()

            for tool in tools:
                if case_name == "test_replay" and tool in failed_tools_by_case.get("test_cold", set()):
                    per_tool_skipped[tool] = "depends_on_failed:test_cold"

            for rep in range(1, reps + 1):
                # Rotate tool order each rep to cancel thermal/cache drift.
                shift = (rep - 1) % len(tools)
                ordered_tools = tools[shift:] + tools[:shift]
                for tool in ordered_tools:
                    if tool in per_tool_errors or tool in per_tool_skipped:
                        continue
                    ctx = contexts[tool]
                    if ctx.get("xqua_home") is not None:
                        bc.configure_home_daemon(ctx["xqua_home"], daemon_mode)
                    try:
                        if case_name == "edit_top_immediate":
                            gate_sample = wait_for_quiet_gate(max_attempts=quiet_wait_s)
                            load_samples.append({"case": case_name, "rep": rep, "tool": tool, **gate_sample})
                            run_cwd = prepare_case_state(ctx, case_name, rep)
                        else:
                            run_cwd = prepare_case_state(ctx, case_name, rep)
                            gate_sample = wait_for_quiet_gate(max_attempts=quiet_wait_s)
                            load_samples.append({"case": case_name, "rep": rep, "tool": tool, **gate_sample})
                        argv = tool_command_for_case(tool, case_name, jobs, xqua_bin)
                        elapsed_ms, _ = run_cmd_checked(
                            argv,
                            cwd=run_cwd,
                            env=ctx["env"],
                            label=f"{proj_name} {case_name} {tool} rep {rep}",
                            fail_log_dir=fail_log_dir,
                        )
                        per_tool_samples[tool].append(elapsed_ms)
                        if gate_sample.get("quiet") is True:
                            per_tool_quiet[tool] += 1
                    except BenchOssError as exc:
                        err_msg = str(exc)
                        per_tool_errors[tool] = err_msg
                        failed_tools_by_case[case_name].add(tool)
                        project_failures.append(
                            {
                                "project": proj_name,
                                "case": case_name,
                                "tool": tool,
                                "rep": rep,
                                "error": err_msg,
                            }
                        )
                        if fail_fast:
                            raise

            if case_name == "second_checkout":
                for tool in tools:
                    if tool in per_tool_errors or tool in per_tool_skipped:
                        continue
                    ctx = contexts[tool]
                    disk_footprint[tool] = compute_fair_disk_bytes(
                        tool,
                        [ctx["ws1"] / "target", ctx["ws2"] / "target"],
                        xqua_home=ctx["xqua_home"],
                        sccache_dir=ctx["sccache_dir"],
                    )

            cargo_med = (
                med(per_tool_samples["cargo"])
                if "cargo" in per_tool_samples and per_tool_samples["cargo"]
                else None
            )
            summarized = {}
            for tool in tools:
                if tool in per_tool_skipped:
                    all_cases_conclusive = False
                    summarized[tool] = {
                        "status": "skipped",
                        "reason": per_tool_skipped[tool],
                        "reps": reps,
                        "samples_ms": [],
                        "median_ms": None,
                        "p90_ms": None,
                        "quiet_reps": 0,
                        "total_reps": 0,
                        "conclusive": False,
                        "ratio_over_cargo": None,
                        "speedup_vs_cargo_x": None,
                    }
                    continue
                if tool in per_tool_errors:
                    all_cases_conclusive = False
                    summarized[tool] = {
                        "status": "failed",
                        "error": per_tool_errors[tool],
                        "reps": reps,
                        "samples_ms": per_tool_samples[tool],
                        "median_ms": med(per_tool_samples[tool]) if per_tool_samples[tool] else None,
                        "p90_ms": p90(per_tool_samples[tool]) if per_tool_samples[tool] else None,
                        "quiet_reps": per_tool_quiet[tool],
                        "total_reps": len(per_tool_samples[tool]),
                        "conclusive": False,
                        "ratio_over_cargo": None,
                        "speedup_vs_cargo_x": None,
                    }
                    continue
                samples = per_tool_samples[tool]
                entry = summarize_tool_samples(samples, cargo_med)
                is_conc = len(samples) >= reps and per_tool_quiet[tool] == len(samples)
                if not is_conc:
                    all_cases_conclusive = False
                entry["status"] = "ok"
                entry["quiet_reps"] = per_tool_quiet[tool]
                entry["total_reps"] = len(samples)
                entry["conclusive"] = is_conc
                if case_name == "second_checkout" and tool in disk_footprint:
                    entry["disk_bytes"] = disk_footprint[tool]
                summarized[tool] = entry
            case_results[case_name] = summarized

            # Untimed causal post-pass (--json --why-rerun) for every healthy xqua* variant.
            for tool in tools:
                if tool not in ("xqua", "xqua-plain"):
                    continue
                if tool in per_tool_errors or tool in per_tool_skipped:
                    continue
                ctx = contexts[tool]
                try:
                    run_cwd = prepare_case_state(ctx, case_name, reps + 1)
                    causal_argv = tool_command_for_case(
                        tool, case_name, jobs, xqua_bin, causal_json=True
                    )
                    _, proc = run_cmd_checked(
                        causal_argv,
                        cwd=run_cwd,
                        env=ctx["env"],
                        label=f"{proj_name} {case_name} {tool} causal post-pass",
                        fail_log_dir=fail_log_dir,
                    )
                    causal_telemetry.setdefault(tool, {})[case_name] = extract_causal_telemetry(
                        tool, case_name, proc.stdout
                    )
                except BenchOssError as exc:
                    project_failures.append(
                        {
                            "project": proj_name,
                            "case": case_name,
                            "tool": tool,
                            "rep": "causal",
                            "error": str(exc),
                        }
                    )
    finally:
        for tool, ctx in contexts.items():
            if tool == "sccache":
                stop_sccache_server(sccache_bin, ctx["env"])
            elif tool in ("xqua", "xqua-plain") and daemon_mode == "auto":
                stop_xqua_daemon(xqua_bin, ctx["env"])

    return {
        "name": proj_name,
        "kind": spec["kind"],
        "url": spec["url"],
        "requested_rev": spec["rev"],
        "resolved_commit": resolved_commit,
        "toolchain_channel": effective_toolchain,
        "toolchain_pinned_by_harness": toolchain_pinned_by_harness,
        "skipped": False,
        "skipped_reason": None,
        "status": "failed" if project_failures else "ok",
        "all_cases_conclusive": all_cases_conclusive,
        "failures": project_failures,
        "edit_targets": edit_targets,
        "cases": case_results,
        "second_checkout_disk": disk_footprint,
        "causal_telemetry": causal_telemetry,
        "load_samples": load_samples,
    }


def build_dry_run_project_entry(spec, *, tools, cases, reps, jobs, daemon_mode, disk_gate):
    if not disk_gate["allowed"]:
        return {
            "name": spec["name"],
            "kind": spec["kind"],
            "url": spec["url"],
            "requested_rev": spec["rev"],
            "resolved_commit": None,
            "skipped": True,
            "skipped_reason": disk_gate["skipped_reason"],
            "required_free_gb": disk_gate["required_free_gb"],
            "available_free_gb": disk_gate["available_free_gb"],
            "cases": {},
            "second_checkout_disk": {},
            "causal_telemetry": {},
        }

    planned_cases = {}
    for case_name in cases:
        planned_cases[case_name] = {
            tool: {
                "reps": reps,
                "samples_ms": [],
                "median_ms": None,
                "p90_ms": None,
                "ratio_over_cargo": None,
                "speedup_vs_cargo_x": None,
                "planned_command": " ".join(
                    tool_command_for_case(tool, case_name, jobs, "xqua")
                ),
            }
            for tool in tools
        }

    planned_causal = {}
    for tool in tools:
        if tool in ("xqua", "xqua-plain"):
            planned_causal[tool] = {
                case_name: {
                    "tool": tool,
                    "case": case_name,
                    "planned_command": " ".join(
                        tool_command_for_case(
                            tool, case_name, jobs, "xqua", causal_json=True
                        )
                    ),
                    "fields": [
                        "vendor_verify_ms",
                        "io.fsyncs",
                        "executed",
                        "racy",
                        "shared_hits",
                        "why_rerun",
                    ],
                }
                for case_name in cases
            }

    return {
        "name": spec["name"],
        "kind": spec["kind"],
        "url": spec["url"],
        "requested_rev": spec["rev"],
        "resolved_commit": "DRY_RUN",
        "skipped": False,
        "skipped_reason": None,
        "required_free_gb": disk_gate["required_free_gb"],
        "available_free_gb": disk_gate["available_free_gb"],
        "cold_split": {
            "cold_virgin": "fresh XQUA_HOME including build/vendor crate directory materialization vs fresh CARGO_HOME without registry/src",
            "cold_warm_vendor": "wipes target/ and build/shared/ while keeping post-fetch vendor crates intact, matching cargo pre-populated CARGO_HOME",
        },
        "sccache_fairness": {
            "RUSTC_WRAPPER": "sccache",
            "CARGO_INCREMENTAL": "0",
            "SCCACHE_CACHE_SIZE": SCCACHE_DEFAULT_CACHE_SIZE,
            "isolated_sccache_dir": True,
            "warm_server_start": True,
            "disk_scope": "SCCACHE_DIR + target/",
        }
        if "sccache" in tools
        else None,
        "daemon_mode": daemon_mode,
        "cases": planned_cases,
        "second_checkout_disk": {
            tool: {
                "scope": (
                    "target_dirs"
                    if tool == "cargo"
                    else (
                        "sccache_dir_plus_target_dirs"
                        if tool == "sccache"
                        else "xqua_home_build_plus_target_dirs"
                    )
                ),
                "total_bytes": None,
            }
            for tool in tools
        },
        "causal_telemetry": planned_causal,
    }


def render_markdown_report(doc):
    lines = [
        "# External OSS Rust Benchmark Report",
        "",
        f"- Mode: `{'dry-run' if doc['dry_run'] else ('smoke' if doc['smoke'] else 'measured')}`",
        f"- Host: `{doc['host']['os']} {doc['host']['arch']}` (`nproc={doc['host']['nproc']}`)",
        f"- Parallelism: `-j {doc['jobs']}`, repetitions: `{doc['reps']}`, daemon: `{doc['daemon_mode']}`",
        f"- Tools: `{', '.join(doc['tools'])}`",
        f"- Cases: `{', '.join(doc['cases'])}`",
        f"- Started UTC: `{doc['started_at']}`, ended UTC: `{doc['ended_at']}`",
        "",
        "## Fairness Controls",
        "",
        "- Cold-build split separates `cold_virgin` (fresh `$XQUA_HOME` including crate directory materialization) from `cold_warm_vendor` (wipes `target/` and `build/shared/` while keeping post-fetch vendor crates intact, matching `cargo` with pre-populated `CARGO_HOME`).",
        "- Matched `-j` job count across every tool; `sccache` runs with `RUSTC_WRAPPER=sccache`, `CARGO_INCREMENTAL=0`, isolated `SCCACHE_DIR`, `SCCACHE_CACHE_SIZE=20G`, and warm server start.",
        "- Second-checkout disk accounting compares `SCCACHE_DIR + target/` against `XQUA_HOME/build + target/` and `cargo` `target/` directories.",
        "",
    ]

    for proj in doc["projects"]:
        lines.append(f"## Project: `{proj['name']}`")
        lines.append("")
        if proj.get("skipped"):
            lines.append(
                f"- Skipped: `{proj['skipped_reason']}` "
                f"(available `{proj.get('available_free_gb')} GiB` < required `{proj.get('required_free_gb')} GiB`)."
            )
            lines.append("")
            continue

        lines.append(
            f"- Source: `{proj.get('url') or proj.get('kind')}` @ `{proj.get('requested_rev')}` "
            f"(resolved: `{proj.get('resolved_commit')}`)"
        )
        lines.append("")
        header = ["Case"] + [f"{t} median (ms)" for t in doc["tools"]] + [
            f"{t}/cargo" for t in doc["tools"] if t != "cargo"
        ]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("| " + " | ".join(["---"] * len(header)) + " |")
        for case_name in doc["cases"]:
            c_map = proj.get("cases", {}).get(case_name, {})
            row = [f"`{case_name}`"]
            for tool in doc["tools"]:
                t_info = c_map.get(tool) or {}
                st = t_info.get("status")
                if st == "failed":
                    row.append("FAIL")
                elif st == "skipped":
                    row.append("SKIP")
                else:
                    val = t_info.get("median_ms")
                    if val is None:
                        row.append("n/a")
                    elif t_info.get("conclusive") is False and not doc["dry_run"]:
                        row.append(
                            f"{val} (noisy: {t_info.get('quiet_reps', 0)}/{t_info.get('total_reps', 0)})"
                        )
                    else:
                        row.append(str(val))
            for tool in doc["tools"]:
                if tool == "cargo":
                    continue
                ratio = (c_map.get(tool) or {}).get("ratio_over_cargo")
                row.append("n/a" if ratio is None else ratio)
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")

        disk_map = proj.get("second_checkout_disk") or {}
        if disk_map and not doc["dry_run"]:
            lines.append("### Second Checkout Fair Disk Footprint")
            lines.append("")
            lines.append("| Tool | Scope | Total Bytes | Target Dirs Bytes | Cache or Build Bytes |")
            lines.append("| --- | --- | --- | --- | --- |")
            for tool in doc["tools"]:
                d_info = disk_map.get(tool)
                if not d_info:
                    continue
                lines.append(
                    f"| `{tool}` | `{d_info.get('scope')}` | {d_info.get('total_bytes')} | "
                    f"{d_info.get('target_dirs_bytes')} | {d_info.get('cache_or_build_bytes')} |"
                )
            lines.append("")

        causal_map = proj.get("causal_telemetry") or {}
        if causal_map and not doc["dry_run"]:
            lines.append("### Untimed Causal Telemetry (`--json --why-rerun`)")
            lines.append("")
            lines.append("| Tool | Case | vendor_verify_ms | io.fsyncs | executed | racy | shared_hits |")
            lines.append("| --- | --- | --- | --- | --- | --- | --- |")
            for tool, by_case in causal_map.items():
                for case_name in doc["cases"]:
                    tel = by_case.get(case_name)
                    if not tel:
                        continue
                    lines.append(
                        f"| `{tool}` | `{case_name}` | {tel.get('vendor_verify_ms')} | "
                        f"{tel.get('io_fsyncs')} | {tel.get('executed')} | "
                        f"{tel.get('racy')} | {tel.get('shared_hits')} |"
                    )
            lines.append("")

    rendered = "\n".join(lines).rstrip() + "\n"
    if chr(0x2014) in rendered:
        raise BenchOssError("invariant violation: generated Markdown contains an em dash")
    return rendered


def build_arg_parser():
    default_jobs = min(os.cpu_count() or 1, 4)
    parser = argparse.ArgumentParser(
        description="Cross-OS external OSS Rust benchmark harness (cargo, sccache, xqua)."
    )
    parser.add_argument(
        "--projects",
        default=None,
        help=f"Comma-separated project presets (default: {DEFAULT_PROJECTS_CSV}; supports hexyl,ripgrep,mdbook,flow)",
    )
    parser.add_argument(
        "--flow-rev",
        default="HEAD",
        help="Git tag, branch, or commit for the 'flow' preset (default: HEAD)",
    )
    parser.add_argument(
        "--local-dir",
        default=None,
        help="Benchmark a local Rust workspace directory (requires --name)",
    )
    parser.add_argument(
        "--name",
        default=None,
        help="Project identifier when benchmarking --local-dir",
    )
    parser.add_argument(
        "--tools",
        default=DEFAULT_TOOLS_CSV,
        help=f"Comma-separated tools (default: {DEFAULT_TOOLS_CSV}; optional xqua-plain for --read-patch off)",
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=None,
        help="Measured repetitions per case (default: 5, or 1 in --smoke)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=default_jobs,
        help=f"Matched -j parallelism across all tools (default: {default_jobs})",
    )
    parser.add_argument(
        "--min-free-gb",
        type=float,
        default=15.0,
        help="Minimum free disk in GiB before running a project (default: 15; 60 enforced for flow)",
    )
    parser.add_argument(
        "--daemon",
        choices=VALID_DAEMON_MODES,
        default="off",
        help="xquad daemon mode: off (default, sets XQUA_NO_DAEMON=1) or auto",
    )
    parser.add_argument(
        "--toolchain",
        default=None,
        help="Rustup toolchain channel pinned into cloned repos lacking one (default: 1.97.1-<host_triple>)",
    )
    parser.add_argument(
        "--profile",
        choices=bc.VALID_PROFILES,
        default="promote",
        help="Evaluation profile: promote (90s quiet wait) or cloud-diagnostic (15s quiet wait, non-publishable)",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Abort immediately on first project/case/tool failure instead of recording partial JSON and continuing",
    )
    parser.add_argument(
        "--no-tests",
        action="store_true",
        help="Skip test_cold and test_replay cases",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for O_EXCL JSON and Markdown artifacts (required unless --dry-run)",
    )
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="Fast smoke verification mode (defaults --reps to 1)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate arguments, disk gates, fairness config, and report schema without running builds",
    )
    return parser


def run_bench_oss(argv=None, *, free_disk_gb_override=None, emit_stdout=True):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.dry_run and not args.out_dir:
        raise BenchOssError("--out-dir is required unless --dry-run is set")

    reps = args.reps if args.reps is not None else (1 if args.smoke else 5)
    if reps < 1:
        raise BenchOssError(f"--reps must be >= 1: {reps}")
    if args.jobs < 1:
        raise BenchOssError(f"--jobs must be >= 1: {args.jobs}")
    if args.min_free_gb < 0:
        raise BenchOssError(f"--min-free-gb must be >= 0: {args.min_free_gb}")

    check_supported_platform()

    projects_explicit = args.projects is not None
    projects_csv = args.projects if args.projects is not None else DEFAULT_PROJECTS_CSV
    project_specs = resolve_project_specs(
        projects_csv,
        projects_explicit=projects_explicit,
        flow_rev=args.flow_rev,
        local_dir=args.local_dir,
        local_name=args.name,
        min_free_gb=args.min_free_gb,
    )
    tools = parse_tools(args.tools)
    cases = list(BUILD_CASES) if args.no_tests else list(BUILD_CASES + TEST_CASES)

    needs_xqua = any(t in ("xqua", "xqua-plain") for t in tools)
    xqua_info = resolve_xqua_binary(require_exists=(needs_xqua and not args.dry_run))

    stamp = utc_stamp()
    started_at = utc_now_iso()

    env_home = os.environ.get("XQUA_HOME")
    if env_home:
        scratch_base = validate_scratch_root(env_home)
        work_root = scratch_base / f"oss-work-{stamp}"
        cleanup_scratch_base = False
    else:
        default_cache = Path.home().resolve() / ".cache" / f"xqua-oss-{stamp}"
        scratch_base = validate_scratch_root(default_cache)
        work_root = scratch_base / "work"
        cleanup_scratch_base = True

    disk_probe_target = Path(args.out_dir).resolve() if args.out_dir else scratch_base
    project_reports = []

    try:
        for spec in project_specs:
            avail_gb = (
                float(free_disk_gb_override)
                if free_disk_gb_override is not None
                else query_free_disk_gb(work_root if not args.dry_run else disk_probe_target)
            )
            disk_gate = evaluate_free_disk_gate(
                spec["name"], args.min_free_gb, avail_gb
            )

            if args.dry_run:
                project_reports.append(
                    build_dry_run_project_entry(
                        spec,
                        tools=tools,
                        cases=cases,
                        reps=reps,
                        jobs=args.jobs,
                        daemon_mode=args.daemon,
                        disk_gate=disk_gate,
                    )
                )
                continue

            if not disk_gate["allowed"]:
                project_reports.append(
                    {
                        "name": spec["name"],
                        "kind": spec["kind"],
                        "url": spec["url"],
                        "requested_rev": spec["rev"],
                        "resolved_commit": None,
                        "skipped": True,
                        "skipped_reason": disk_gate["skipped_reason"],
                        "required_free_gb": disk_gate["required_free_gb"],
                        "available_free_gb": disk_gate["available_free_gb"],
                        "cases": {},
                        "second_checkout_disk": {},
                        "causal_telemetry": {},
                    }
                )
                continue

            proj_work_dir = work_root / spec["name"]
            quiet_wait_s = bc.PROFILE_DEFAULTS[args.profile]["quiet_wait_s"]
            try:
                report_item = execute_project_live(
                    spec,
                    tools=tools,
                    cases=cases,
                    reps=reps,
                    jobs=args.jobs,
                    daemon_mode=args.daemon,
                    work_root=work_root,
                    xqua_info=xqua_info,
                    toolchain_channel=args.toolchain,
                    fail_log_dir=args.out_dir,
                    quiet_wait_s=quiet_wait_s,
                    fail_fast=args.fail_fast,
                )
                report_item["required_free_gb"] = disk_gate["required_free_gb"]
                report_item["available_free_gb"] = disk_gate["available_free_gb"]
                if args.out_dir:
                    per_proj_json = (
                        Path(args.out_dir) / f"oss-project-{spec['name']}-{stamp}.json"
                    )
                    write_exclusive_json(per_proj_json, report_item)
                project_reports.append(report_item)
            except BenchOssError as exc:
                failed_item = {
                    "name": spec["name"],
                    "kind": spec["kind"],
                    "url": spec["url"],
                    "requested_rev": spec["rev"],
                    "resolved_commit": None,
                    "skipped": False,
                    "skipped_reason": None,
                    "status": "failed",
                    "all_cases_conclusive": False,
                    "failures": [{"project": spec["name"], "case": "setup", "tool": "all", "error": str(exc)}],
                    "required_free_gb": disk_gate["required_free_gb"],
                    "available_free_gb": disk_gate["available_free_gb"],
                    "cases": {},
                    "second_checkout_disk": {},
                    "causal_telemetry": {},
                }
                if args.out_dir:
                    per_proj_json = (
                        Path(args.out_dir) / f"oss-project-{spec['name']}-{stamp}.json"
                    )
                    write_exclusive_json(per_proj_json, failed_item)
                project_reports.append(failed_item)
                if args.fail_fast:
                    raise
            finally:
                # Cloud-VM hygiene: delete work/<project> immediately after each project.
                remove_tree_force(proj_work_dir)
    finally:
        remove_tree_force(work_root)
        if cleanup_scratch_base:
            remove_tree_force(scratch_base)

    ended_at = utc_now_iso()
    has_failures = any(p.get("status") == "failed" or bool(p.get("failures")) for p in project_reports)
    doc = {
        "v": SUITE_VERSION,
        "suite": "oss-bench",
        "profile": args.profile,
        "dry_run": bool(args.dry_run),
        "smoke": bool(args.smoke),
        "has_failures": has_failures,
        "reps": reps,
        "jobs": args.jobs,
        "min_free_gb": float(args.min_free_gb),
        "flow_min_free_gb": FLOW_MIN_FREE_GB,
        "daemon_mode": args.daemon,
        "no_tests": bool(args.no_tests),
        "tools": tools,
        "cases": cases,
        "started_at": started_at,
        "ended_at": ended_at,
        "host": collect_host_metadata(),
        "xqua": xqua_info,
        "projects": project_reports,
    }
    md_text = render_markdown_report(doc)

    json_path = None
    md_path = None
    if args.out_dir:
        out_root = Path(args.out_dir)
        json_path = out_root / f"oss-bench-{stamp}.json"
        md_path = out_root / f"oss-bench-{stamp}.md"
        write_exclusive_json(json_path, doc)
        write_exclusive_text(md_path, md_text)
        if emit_stdout:
            print(f"bench_oss: results_json {json_path}")
            print(f"bench_oss: results_md {md_path}")
    elif emit_stdout:
        print(json.dumps(doc, sort_keys=True, indent=2))

    return doc, json_path, md_path


def main(argv=None):
    try:
        doc, _, _ = run_bench_oss(argv if argv is not None else sys.argv[1:])
        return 1 if doc.get("has_failures") else 0
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return 0 if exc.code == 0 else 2
        return 2
    except BenchOssError as exc:
        print(f"bench_oss: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
