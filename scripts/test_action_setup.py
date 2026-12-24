#!/usr/bin/env python3
"""Offline integration tests for .github/actions/setup/{setup.sh,setup.ps1}.

Exercises these test groups against an ephemeral 127.0.0.1 HTTP
fixture server:
  1. latest resolution with Authorization: Bearer sent to API and absent on
     asset download requests (and stripped across redirects).
  2. Pinned vX.Y.Z, X.Y.Z, and X.Y.Z-rc.1 versions.
  3. Invalid versions, invalid cache, invalid tokens, userinfo-spoofed URLs,
     disallowed origins, and unsupported platforms fail with exit 1.
  4. SHA-256 mismatch, missing sum entry, duplicate conflicting sum entry,
     symlink-in-tar, and 0-byte binary fail with exit 1 leaving INSTALL_DIR
     untouched.
  5. Valid download installs binary, populates GITHUB_OUTPUT + GITHUB_PATH,
     and emits cache-hit=false.
  6. Subsequent run with populated INSTALL_DIR sets local-hit=true and
     cache-hit=true with zero HTTP requests.
  7. CACHE_HIT=true with missing, 0-byte, or symlinked binary falls back to
     verified download and sets cache-hit=false.
  8-12. PATH gets one directory that is the same for every version. Its binary
     is a fresh copy on every call, and a failed install leaves it untouched.

Runs against setup.sh on Unix, and also against setup.ps1 whenever `pwsh` is
installed on PATH.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
SETUP_SH = ROOT / ".github" / "actions" / "setup" / "setup.sh"
SETUP_PS1 = ROOT / ".github" / "actions" / "setup" / "setup.ps1"


def make_tar_gz(entries: List[Tuple[str, Optional[bytes], Optional[str]]]) -> bytes:
    """Build a .tar.gz archive in memory.

    Each entry is (name, content_bytes, symlink_target).
    If symlink_target is not None, creates a symlink tar entry.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, linkname in entries:
            info = tarfile.TarInfo(name=name)
            if linkname is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                tf.addfile(info)
            else:
                assert data is not None
                info.type = tarfile.REGTYPE
                info.size = len(data)
                info.mode = 0o755
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class FixtureServer:
    """Thread-safe local 127.0.0.1 HTTP server recording every request."""

    def __init__(self) -> None:
        self.routes: Dict[str, Tuple[int, bytes, Dict[str, str]]] = {}
        self.requests: List[Tuple[str, Dict[str, str]]] = []
        self._lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                headers = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append((self.path, headers))
                    route = parent.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "9")
                    self.end_headers()
                    self.wfile.write(b"not found")
                    return
                status, body, extra_headers = route
                self.send_response(status)
                for k, v in extra_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def clear(self) -> None:
        with self._lock:
            self.routes.clear()
            self.requests.clear()

    def clear_requests(self) -> None:
        with self._lock:
            self.requests.clear()

    def set_route(
        self,
        path: str,
        body: bytes,
        status: int = 200,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        with self._lock:
            self.routes[path] = (status, body, headers or {})

    def register_release(
        self,
        version: str,
        triple: str,
        archive_bytes: bytes,
        sums_bytes: Optional[bytes] = None,
    ) -> None:
        archive_name = f"xqua-{triple}.tar.gz"
        if sums_bytes is None:
            sums_bytes = f"{sha256_hex(archive_bytes)}  {archive_name}\n".encode("utf-8")
        self.set_route(f"/releases/download/v{version}/SHA256SUMS", sums_bytes)
        self.set_route(f"/releases/download/v{version}/{archive_name}", archive_bytes)

    def register_latest(self, tag_name: str, status: int = 200) -> None:
        body = json.dumps({"tag_name": tag_name}).encode("utf-8")
        self.set_route(
            "/api/repos/InTacht/xqua/releases/latest",
            body,
            status=status,
            headers={"Content-Type": "application/json"},
        )

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def parse_kv_file(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        key, _, value = line.partition("=")
        out[key] = value
    return out


class SetupTestMixin:
    """Shared test cases executed for a concrete script runner backend."""

    server: FixtureServer
    runner_os: str
    runner_arch: str
    triple: str
    bin_name: str

    def run_phase(
        self, phase: str, env_overrides: Dict[str, str], workdir: Path
    ) -> Tuple[subprocess.CompletedProcess[str], Dict[str, str], List[str]]:
        raise NotImplementedError

    def make_env(self, workdir: Path, **extra: str) -> Dict[str, str]:
        tool_cache = workdir / "toolcache"
        temp_dir = workdir / "tmp"
        tool_cache.mkdir(parents=True, exist_ok=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        env = {
            "RUNNER_OS": self.runner_os,
            "RUNNER_ARCH": self.runner_arch,
            "RUNNER_TOOL_CACHE": str(tool_cache),
            "RUNNER_TEMP": str(temp_dir),
            "XQUA_API_URL": f"{self.server.base_url}/api",
            "XQUA_RELEASES_URL": f"{self.server.base_url}/releases",
            "XQUA_TEST_NO_RETRY": "1",
            "INPUT_VERSION": "latest",
            "INPUT_CACHE": "true",
            "INPUT_TOKEN": "",
        }
        env.update(extra)
        return env

    def sample_payload(self, version: str) -> bytes:
        return f"#!/bin/sh\necho xqua {version}\n".encode("utf-8")

    def test_1_latest_resolution_and_token_scoping(self) -> None:
        self.server.clear()
        version = "0.1.4"
        payload = self.sample_payload(version)
        archive = make_tar_gz([(self.bin_name, payload, None)])
        self.server.register_latest(f"v{version}")
        self.server.register_release(version, self.triple, archive)

        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            env = self.make_env(wd, INPUT_VERSION="latest", INPUT_TOKEN="ghs_test_secret_123")
            res, out, _ = self.run_phase("resolve", env, wd)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(out["version"], version)
            self.assertEqual(out["triple"], self.triple)
            self.assertEqual(out["bin-name"], self.bin_name)
            self.assertEqual(out["local-hit"], "false")

            install_env = dict(env)
            install_env.update(
                {
                    "RESOLVED_VERSION": out["version"],
                    "TARGET_TRIPLE": out["triple"],
                    "BIN_NAME": out["bin-name"],
                    "INSTALL_DIR": out["install-dir"],
                    "BIN_PATH": out["bin-path"],
                    "LOCAL_HIT": out["local-hit"],
                    "CACHE_HIT": "false",
                }
            )
            res2, out2, paths = self.run_phase("install", install_env, wd)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(out2["cache-hit"], "false")
            self.assertEqual(paths, [self.path_dir(wd)])

        api_reqs = [h for p, h in self.server.requests if p.startswith("/api/")]
        dl_reqs = [h for p, h in self.server.requests if p.startswith("/releases/")]
        self.assertEqual(len(api_reqs), 1)
        self.assertEqual(api_reqs[0].get("authorization"), "Bearer ghs_test_secret_123")
        self.assertEqual(len(dl_reqs), 2)
        for hdrs in dl_reqs:
            self.assertNotIn("authorization", hdrs)

    def test_1b_api_cross_origin_redirect_strips_authorization(self) -> None:
        self.server.clear()
        other = FixtureServer()
        try:
            self.server.set_route(
                "/api/repos/InTacht/xqua/releases/latest",
                b"",
                status=302,
                headers={"Location": f"{other.base_url}/redirected-latest"},
            )
            other.set_route(
                "/redirected-latest",
                json.dumps({"tag_name": "v0.1.4"}).encode("utf-8"),
                status=200,
                headers={"Content-Type": "application/json"},
            )
            with tempfile.TemporaryDirectory() as td:
                wd = Path(td).resolve()
                env = self.make_env(wd, INPUT_VERSION="latest", INPUT_TOKEN="ghs_redirect_secret")
                res, out, _ = self.run_phase("resolve", env, wd)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(out["version"], "0.1.4")

            first = [h for p, h in self.server.requests if p == "/api/repos/InTacht/xqua/releases/latest"]
            second = [h for p, h in other.requests if p == "/redirected-latest"]
            self.assertEqual(len(first), 1)
            self.assertEqual(first[0].get("authorization"), "Bearer ghs_redirect_secret")
            self.assertEqual(len(second), 1)
            self.assertNotIn("authorization", second[0])
        finally:
            other.close()

    def test_1c_api_rate_limit_hint(self) -> None:
        self.server.clear()
        self.server.register_latest("v0.1.4", status=403)
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            env = self.make_env(wd, INPUT_VERSION="latest")
            res, _, _ = self.run_phase("resolve", env, wd)
            self.assertEqual(res.returncode, 1)
            self.assertIn("403", res.stderr)
            self.assertIn("token", res.stderr.lower())

    def test_2_pinned_versions(self) -> None:
        for raw, expected in [
            ("v0.1.4", "0.1.4"),
            ("0.1.4", "0.1.4"),
            ("0.2.0-rc.1", "0.2.0-rc.1"),
            ("v0.2.0-rc.1", "0.2.0-rc.1"),
        ]:
            with self.subTest(raw=raw):
                self.server.clear()
                with tempfile.TemporaryDirectory() as td:
                    wd = Path(td).resolve()
                    env = self.make_env(wd, INPUT_VERSION=raw)
                    res, out, _ = self.run_phase("resolve", env, wd)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertEqual(out["version"], expected)
                    self.assertEqual(len(self.server.requests), 0)

    def test_3_invalid_inputs_rejected(self) -> None:
        bad_cases = [
            ("bad_ver_traversal", {"INPUT_VERSION": "../v0.1.3"}),
            ("bad_ver_build_meta", {"INPUT_VERSION": "0.1.3+meta"}),
            ("bad_ver_leading_zero", {"INPUT_VERSION": "v01.0.0"}),
            ("bad_ver_shell_meta", {"INPUT_VERSION": ";id"}),
            ("bad_ver_double_v", {"INPUT_VERSION": "vv0.1.4"}),
            ("bad_ver_empty", {"INPUT_VERSION": ""}),
            ("bad_cache_yes", {"INPUT_CACHE": "yes"}),
            ("bad_cache_empty", {"INPUT_CACHE": ""}),
            ("bad_token_newline", {"INPUT_TOKEN": "abc\ndef"}),
            ("bad_token_cr", {"INPUT_TOKEN": "abc\rdef"}),
            ("bad_token_quote", {"INPUT_TOKEN": 'abc"def'}),
            ("bad_token_backslash", {"INPUT_TOKEN": r"abc\def"}),
            ("bad_token_space", {"INPUT_TOKEN": "abc def"}),
            ("spoofed_api_userinfo", {"XQUA_API_URL": "http://127.0.0.1:80@evil.com"}),
            ("spoofed_rel_userinfo", {"XQUA_RELEASES_URL": "http://127.0.0.1:80@evil.com"}),
            ("disallowed_api_origin", {"XQUA_API_URL": "https://evil.example.com"}),
            ("disallowed_rel_query", {"XQUA_RELEASES_URL": f"{self.server.base_url}/releases?x=1"}),
            ("unsupported_platform", {"RUNNER_OS": "FreeBSD", "RUNNER_ARCH": "X64"}),
            ("unsupported_macos_x64", {"RUNNER_OS": "macOS", "RUNNER_ARCH": "X64"}),
        ]
        for label, overrides in bad_cases:
            with self.subTest(case=label):
                self.server.clear()
                with tempfile.TemporaryDirectory() as td:
                    wd = Path(td).resolve()
                    env = self.make_env(wd, **overrides)
                    res, _, _ = self.run_phase("resolve", env, wd)
                    self.assertEqual(res.returncode, 1, f"{label} unexpectedly exited {res.returncode}")
                    self.assertEqual(len(self.server.requests), 0, f"{label} made unexpected HTTP requests")

    def test_4_archive_and_checksum_failures_leave_install_dir_untouched(self) -> None:
        version = "0.1.4"
        archive_name = f"xqua-{self.triple}.tar.gz"
        good_archive = make_tar_gz([(self.bin_name, self.sample_payload(version), None)])
        good_hash = sha256_hex(good_archive)
        wrong_hash = "0" * 64
        symlink_archive = make_tar_gz([(self.bin_name, None, "/etc/passwd")])
        empty_archive = make_tar_gz([(self.bin_name, b"", None)])

        cases = [
            ("sha_mismatch", good_archive, f"{wrong_hash}  {archive_name}\n".encode("utf-8")),
            ("missing_sum_entry", good_archive, f"{good_hash}  xqua-other-target.tar.gz\n".encode("utf-8")),
            (
                "duplicate_conflicting_sum",
                good_archive,
                f"{good_hash}  {archive_name}\n{wrong_hash}  {archive_name}\n".encode("utf-8"),
            ),
            ("invalid_non_hex_sum", good_archive, f"{'z' * 64}  {archive_name}\n".encode("utf-8")),
            ("symlink_in_tar", symlink_archive, None),
            ("zero_byte_binary", empty_archive, None),
        ]

        for label, archive_bytes, sums_bytes in cases:
            with self.subTest(case=label):
                self.server.clear()
                self.server.register_release(version, self.triple, archive_bytes, sums_bytes)
                with tempfile.TemporaryDirectory() as td:
                    wd = Path(td).resolve()
                    env = self.make_env(wd, INPUT_VERSION=version)
                    res, out, _ = self.run_phase("resolve", env, wd)
                    self.assertEqual(res.returncode, 0, res.stderr)

                    install_dir = Path(out["install-dir"])
                    self.assertFalse(install_dir.exists())

                    install_env = dict(env)
                    install_env.update(
                        {
                            "RESOLVED_VERSION": out["version"],
                            "TARGET_TRIPLE": out["triple"],
                            "BIN_NAME": out["bin-name"],
                            "INSTALL_DIR": out["install-dir"],
                            "BIN_PATH": out["bin-path"],
                            "LOCAL_HIT": "false",
                            "CACHE_HIT": "false",
                        }
                    )
                    res2, _, _ = self.run_phase("install", install_env, wd)
                    self.assertEqual(res2.returncode, 1, f"{label} unexpectedly passed: {res2.stderr}")
                    self.assertFalse(
                        install_dir.exists(),
                        f"{label} should have left INSTALL_DIR untouched",
                    )

    def test_4b_symlinked_install_dir_rejected(self) -> None:
        version = "0.1.4"
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            env = self.make_env(wd, INPUT_VERSION=version)
            real_target = wd / "elsewhere"
            real_target.mkdir()
            parent = wd / "toolcache" / "xqua" / version / self.runner_arch
            parent.mkdir(parents=True)
            link_dir = parent / "bin"
            try:
                os.symlink(real_target, link_dir)
            except OSError as exc:
                self.skipTest(f"cannot create symlink in this environment: {exc}")

            res, _, _ = self.run_phase("resolve", env, wd)
            self.assertEqual(res.returncode, 1)

            install_env = dict(env)
            install_env.update(
                {
                    "RESOLVED_VERSION": version,
                    "TARGET_TRIPLE": self.triple,
                    "BIN_NAME": self.bin_name,
                    "INSTALL_DIR": str(link_dir),
                    "BIN_PATH": str(link_dir / self.bin_name),
                    "LOCAL_HIT": "false",
                    "CACHE_HIT": "false",
                }
            )
            res2, _, _ = self.run_phase("install", install_env, wd)
            self.assertEqual(res2.returncode, 1)

    def test_5_and_6_valid_download_then_local_hit_zero_http(self) -> None:
        self.server.clear()
        version = "0.1.4"
        payload = self.sample_payload(version)
        archive = make_tar_gz([(self.bin_name, payload, None)])
        self.server.register_release(version, self.triple, archive)

        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            env = self.make_env(wd, INPUT_VERSION=f"v{version}")

            # Run 1: cold download
            res1, out1, _ = self.run_phase("resolve", env, wd)
            self.assertEqual(res1.returncode, 0, res1.stderr)
            self.assertEqual(out1["local-hit"], "false")

            install_env1 = dict(env)
            install_env1.update(
                {
                    "RESOLVED_VERSION": out1["version"],
                    "TARGET_TRIPLE": out1["triple"],
                    "BIN_NAME": out1["bin-name"],
                    "INSTALL_DIR": out1["install-dir"],
                    "BIN_PATH": out1["bin-path"],
                    "LOCAL_HIT": out1["local-hit"],
                    "CACHE_HIT": "false",
                }
            )
            res2, out2, paths1 = self.run_phase("install", install_env1, wd)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(out2["cache-hit"], "false")
            self.assertEqual(paths1, [self.path_dir(wd)])
            installed = Path(out1["bin-path"])
            self.assertTrue(installed.is_file())
            self.assertFalse(installed.is_symlink())
            self.assertEqual(installed.read_bytes(), payload)
            if self.runner_os != "Windows":
                self.assertTrue(bool(installed.stat().st_mode & stat.S_IXUSR))

            # Run 2: warm local-hit with zero HTTP requests
            self.server.clear_requests()
            res3, out3, _ = self.run_phase("resolve", env, wd)
            self.assertEqual(res3.returncode, 0, res3.stderr)
            self.assertEqual(out3["local-hit"], "true")

            install_env2 = dict(env)
            install_env2.update(
                {
                    "RESOLVED_VERSION": out3["version"],
                    "TARGET_TRIPLE": out3["triple"],
                    "BIN_NAME": out3["bin-name"],
                    "INSTALL_DIR": out3["install-dir"],
                    "BIN_PATH": out3["bin-path"],
                    "LOCAL_HIT": out3["local-hit"],
                    "CACHE_HIT": "",
                }
            )
            res4, out4, paths2 = self.run_phase("install", install_env2, wd)
            self.assertEqual(res4.returncode, 0, res4.stderr)
            self.assertEqual(out4["cache-hit"], "true")
            self.assertEqual(paths2, [self.path_dir(wd)])
            self.assertEqual(len(self.server.requests), 0)

    def test_7_cache_hit_corrupt_or_missing_falls_back_to_verified_download(self) -> None:
        version = "0.1.4"
        payload = self.sample_payload(version)
        archive = make_tar_gz([(self.bin_name, payload, None)])

        for mode in ("missing", "zero_byte", "symlink"):
            with self.subTest(mode=mode):
                self.server.clear()
                self.server.register_release(version, self.triple, archive)
                with tempfile.TemporaryDirectory() as td:
                    wd = Path(td).resolve()
                    env = self.make_env(wd, INPUT_VERSION=version)
                    res, out, _ = self.run_phase("resolve", env, wd)
                    self.assertEqual(res.returncode, 0, res.stderr)

                    install_dir = Path(out["install-dir"])
                    bin_path = Path(out["bin-path"])
                    if mode == "zero_byte":
                        install_dir.mkdir(parents=True, exist_ok=True)
                        bin_path.write_bytes(b"")
                    elif mode == "symlink":
                        install_dir.mkdir(parents=True, exist_ok=True)
                        decoy = wd / "decoy"
                        decoy.write_bytes(b"decoy")
                        try:
                            os.symlink(decoy, bin_path)
                        except OSError as exc:
                            self.skipTest(f"cannot create symlink in this environment: {exc}")

                    install_env = dict(env)
                    install_env.update(
                        {
                            "RESOLVED_VERSION": out["version"],
                            "TARGET_TRIPLE": out["triple"],
                            "BIN_NAME": out["bin-name"],
                            "INSTALL_DIR": out["install-dir"],
                            "BIN_PATH": out["bin-path"],
                            "LOCAL_HIT": "false",
                            "CACHE_HIT": "true",
                        }
                    )
                    res2, out2, paths = self.run_phase("install", install_env, wd)
                    self.assertEqual(res2.returncode, 0, res2.stderr)
                    self.assertEqual(out2["cache-hit"], "false")
                    self.assertEqual(paths, [self.path_dir(wd)])
                    self.assertFalse(bin_path.is_symlink())
                    self.assertEqual(bin_path.read_bytes(), payload)
                    if mode == "symlink":
                        self.assertEqual((wd / "decoy").read_bytes(), b"decoy")
                    self.assertEqual(len(self.server.requests), 2)

    def path_dir(self, workdir: Path) -> str:
        """The one PATH entry, the same for every version."""
        return str(workdir / "tmp" / "xqua-bin")

    def setup(self, workdir: Path, version: str) -> Tuple[subprocess.CompletedProcess[str], Dict[str, str], List[str]]:
        """Both phases for `version`, like one use of the action."""
        env = self.make_env(workdir, INPUT_VERSION=version)
        res, out, _ = self.run_phase("resolve", env, workdir)
        self.assertEqual(res.returncode, 0, res.stderr)
        env.update(
            {
                "RESOLVED_VERSION": out["version"],
                "TARGET_TRIPLE": out["triple"],
                "BIN_NAME": out["bin-name"],
                "INSTALL_DIR": out["install-dir"],
                "BIN_PATH": out["bin-path"],
                "LOCAL_HIT": out["local-hit"],
                "CACHE_HIT": "",
            }
        )
        res, _, paths = self.run_phase("install", env, workdir)
        return res, out, paths

    def register(self, version: str, payload: Optional[bytes] = None) -> bytes:
        payload = self.sample_payload(version) if payload is None else payload
        self.server.register_release(version, self.triple, make_tar_gz([(self.bin_name, payload, None)]))
        return payload

    def test_8_versions_share_one_path_entry_and_the_last_setup_wins(self) -> None:
        self.server.clear()
        payloads = {v: self.register(v) for v in ("0.1.4", "0.2.0")}
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            on_path = Path(self.path_dir(wd)) / self.bin_name
            # The third call finds its version in the tool cache and another
            # version on PATH.
            for version in ("0.1.4", "0.2.0", "0.1.4"):
                res, out, paths = self.setup(wd, version)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(paths, [self.path_dir(wd)])
                self.assertEqual(out["version"], version)
                self.assertEqual(on_path.read_bytes(), payloads[version])
                self.assertEqual(os.listdir(on_path.parent), [self.bin_name])
                if self.runner_os != "Windows":
                    self.assertTrue(os.access(on_path, os.X_OK))
                self.assertIn(version, Path(out["bin-path"]).parts)
                self.assertEqual(Path(out["bin-path"]).read_bytes(), payloads[version])
            # The bin-path of the other version is still valid.
            other = Path(out["bin-path"].replace("0.1.4", "0.2.0"))
            self.assertEqual(other.read_bytes(), payloads["0.2.0"])

    def test_9_corrupt_or_symlinked_path_copy_is_replaced(self) -> None:
        self.server.clear()
        payload = self.register("0.1.4")
        for mode in ("zero_byte", "garbage", "symlink", "dangling_symlink"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                wd = Path(td).resolve()
                on_path = Path(self.path_dir(wd)) / self.bin_name
                on_path.parent.mkdir(parents=True)
                decoy = wd / "decoy"
                if mode == "zero_byte":
                    on_path.write_bytes(b"")
                elif mode == "garbage":
                    on_path.write_bytes(b"garbage")
                else:
                    if mode == "symlink":
                        decoy.write_bytes(b"decoy")
                    try:
                        os.symlink(decoy, on_path)
                    except OSError as exc:
                        self.skipTest(f"cannot create symlink in this environment: {exc}")
                res, _, paths = self.setup(wd, "0.1.4")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(paths, [self.path_dir(wd)])
                self.assertFalse(on_path.is_symlink())
                self.assertEqual(on_path.read_bytes(), payload)
                if mode == "symlink":
                    self.assertEqual(decoy.read_bytes(), b"decoy")
                else:
                    self.assertFalse(decoy.exists())

    def test_10_path_copy_is_a_rename(self) -> None:
        """A file opened before the second setup keeps its whole content."""
        if platform.system() == "Windows":
            self.skipTest("test_12 covers a file in use on Windows")
        self.server.clear()
        old = self.register("0.1.4")
        new = self.register("0.2.0")
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            on_path = Path(self.path_dir(wd)) / self.bin_name
            self.assertEqual(self.setup(wd, "0.1.4")[0].returncode, 0)
            with on_path.open("rb") as held:
                self.assertEqual(self.setup(wd, "0.2.0")[0].returncode, 0)
                self.assertEqual(held.read(), old)
            self.assertEqual(on_path.read_bytes(), new)

    def test_11_failed_setup_leaves_path_dir_untouched(self) -> None:
        self.server.clear()
        old = self.register("0.1.4")
        archive = make_tar_gz([(self.bin_name, self.sample_payload("0.2.0"), None)])
        sums = f"{'0' * 64}  xqua-{self.triple}.tar.gz\n".encode("utf-8")
        self.server.register_release("0.2.0", self.triple, archive, sums)
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            on_path = Path(self.path_dir(wd)) / self.bin_name
            self.assertEqual(self.setup(wd, "0.1.4")[0].returncode, 0)
            before = on_path.stat()
            res, _, paths = self.setup(wd, "0.2.0")
            self.assertEqual(res.returncode, 1)
            self.assertIn("checksum mismatch", res.stderr)
            self.assertEqual(paths, [])
            self.assertEqual(on_path.read_bytes(), old)
            after = on_path.stat()
            self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))
            self.assertEqual(os.listdir(on_path.parent), [self.bin_name])

    def test_11b_unusable_path_dir_fails_without_a_path_entry(self) -> None:
        self.server.clear()
        self.register("0.1.4")
        for mode in ("binary_is_directory", "symlinked_dir"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                wd = Path(td).resolve()
                path_dir = Path(self.path_dir(wd))
                elsewhere = wd / "elsewhere"
                elsewhere.mkdir()
                if mode == "binary_is_directory":
                    (path_dir / self.bin_name).mkdir(parents=True)
                else:
                    path_dir.parent.mkdir()
                    try:
                        os.symlink(elsewhere, path_dir, target_is_directory=True)
                    except OSError as exc:
                        self.skipTest(f"cannot create symlink in this environment: {exc}")
                res, _, paths = self.setup(wd, "0.1.4")
                self.assertEqual(res.returncode, 1)
                self.assertIn("directory", res.stderr)
                self.assertEqual(paths, [])
                self.assertEqual(os.listdir(elsewhere), [])


class TestSetupUnix(SetupTestMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if platform.system() == "Windows":
            raise unittest.SkipTest("setup.sh tests run on Unix")
        cls.server = FixtureServer()
        if platform.system() == "Darwin":
            cls.runner_os = "macOS"
            if platform.machine() in ("arm64", "aarch64"):
                cls.runner_arch = "ARM64"
                cls.triple = "aarch64-apple-darwin"
            else:
                raise unittest.SkipTest(
                    "macOS x86_64 (Intel) is not supported; Apple Silicon (arm64) is required"
                )
        else:
            cls.runner_os = "Linux"
            if platform.machine() in ("arm64", "aarch64"):
                cls.runner_arch = "ARM64"
                cls.triple = "aarch64-unknown-linux-gnu"
            else:
                cls.runner_arch = "X64"
                cls.triple = "x86_64-unknown-linux-gnu"
        cls.bin_name = "xqua"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.close()

    def run_phase(
        self, phase: str, env_overrides: Dict[str, str], workdir: Path
    ) -> Tuple[subprocess.CompletedProcess[str], Dict[str, str], List[str]]:
        out_file = workdir / f"github_output_{phase}_{id(env_overrides)}"
        path_file = workdir / f"github_path_{phase}_{id(env_overrides)}"
        out_file.write_text("", encoding="utf-8")
        path_file.write_text("", encoding="utf-8")
        env = dict(os.environ)
        env.update(env_overrides)
        env["GITHUB_OUTPUT"] = str(out_file)
        env["GITHUB_PATH"] = str(path_file)
        proc = subprocess.run(
            ["bash", str(SETUP_SH), phase],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        outputs = parse_kv_file(out_file)
        paths = [p for p in path_file.read_text(encoding="utf-8").splitlines() if p]
        return proc, outputs, paths

    def test_3b_intel_macos_rejected_with_clear_message(self) -> None:
        self.server.clear()
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            env = self.make_env(wd, RUNNER_OS="macOS", RUNNER_ARCH="X64")
            res, _, _ = self.run_phase("resolve", env, wd)
            self.assertEqual(res.returncode, 1)
            self.assertIn(
                "macOS x86_64 (Intel) is not supported; Apple Silicon (arm64) is required",
                res.stderr,
            )
            self.assertEqual(len(self.server.requests), 0)

            install_dir = wd / "toolcache" / "xqua" / "0.2.0" / "X64" / "bin"
            install_env = dict(env)
            install_env.update(
                {
                    "RESOLVED_VERSION": "0.2.0",
                    "TARGET_TRIPLE": "x86_64-apple-darwin",
                    "BIN_NAME": "xqua",
                    "INSTALL_DIR": str(install_dir),
                    "BIN_PATH": str(install_dir / "xqua"),
                    "LOCAL_HIT": "false",
                    "CACHE_HIT": "false",
                }
            )
            res2, _, _ = self.run_phase("install", install_env, wd)
            self.assertEqual(res2.returncode, 1)
            self.assertIn("unsupported TARGET_TRIPLE", res2.stderr)
            self.assertEqual(len(self.server.requests), 0)


PWSH_BIN = shutil.which("pwsh")


@unittest.skipUnless(PWSH_BIN is not None, "pwsh is not installed")
class TestSetupPowerShell(SetupTestMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = FixtureServer()
        cls.runner_os = "Windows"
        cls.runner_arch = "X64"
        cls.triple = "x86_64-pc-windows-msvc"
        cls.bin_name = "xqua.exe"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.close()

    def run_phase(
        self, phase: str, env_overrides: Dict[str, str], workdir: Path
    ) -> Tuple[subprocess.CompletedProcess[str], Dict[str, str], List[str]]:
        assert PWSH_BIN is not None
        out_file = workdir / f"github_output_ps_{phase}_{id(env_overrides)}"
        path_file = workdir / f"github_path_ps_{phase}_{id(env_overrides)}"
        out_file.write_text("", encoding="utf-8")
        path_file.write_text("", encoding="utf-8")
        env = dict(os.environ)
        env.update(env_overrides)
        env["GITHUB_OUTPUT"] = str(out_file)
        env["GITHUB_PATH"] = str(path_file)
        proc = subprocess.run(
            [PWSH_BIN, "-NoLogo", "-NoProfile", "-File", str(SETUP_PS1), "-Phase", phase],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        outputs = parse_kv_file(out_file)
        paths = [p for p in path_file.read_text(encoding="utf-8").splitlines() if p]
        return proc, outputs, paths

    @unittest.skipUnless(platform.system() == "Windows", "needs a running Windows executable")
    def test_12_windows_replaces_a_running_binary(self) -> None:
        self.server.clear()
        # `curl --config -` runs until its stdin closes.
        curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
        self.register("0.1.4", curl.read_bytes())
        new = self.register("0.2.0")
        with tempfile.TemporaryDirectory() as td:
            wd = Path(td).resolve()
            on_path = Path(self.path_dir(wd)) / self.bin_name
            res, _, _ = self.setup(wd, "0.1.4")
            self.assertEqual(res.returncode, 0, res.stderr)
            running = subprocess.Popen([str(on_path), "--config", "-"], stdin=subprocess.PIPE)
            try:
                res, _, paths = self.setup(wd, "0.2.0")
                self.assertIsNone(running.poll(), "the old binary must still run")
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(paths, [self.path_dir(wd)])
                self.assertEqual(on_path.read_bytes(), new)
            finally:
                running.kill()
                running.communicate()


if __name__ == "__main__":
    unittest.main(verbosity=2)
