#!/usr/bin/env python3
"""Deterministic unit tests for scripts/notices.py."""

import hashlib
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import notices


def write_text(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)


def put_blob(xqua_home, raw_bytes):
    digest = hashlib.sha256(raw_bytes).hexdigest()
    path = os.path.join(xqua_home, "cas", "blobs", digest[:2], digest[2:4], digest)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(raw_bytes)
    return digest


def put_tree(xqua_home, entries):
    payload = json.dumps({"entries": entries}, sort_keys=True).encode("utf-8")
    tree_hash = hashlib.sha256(payload).hexdigest()
    path = os.path.join(xqua_home, "cas", "trees", tree_hash[:2], tree_hash[2:4], tree_hash)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(payload)
    return tree_hash


def put_pkg_record(xqua_home, name, version, checksum, tree_hash):
    rec = {
        "name": name,
        "version": version,
        "checksum_sha256": checksum,
        "tree": tree_hash,
    }
    key = hashlib.sha256(f"{name}-{version}-{checksum}".encode("utf-8")).hexdigest()
    path = os.path.join(xqua_home, "pkgs", key[:2], key)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(rec, handle, sort_keys=True)


def add_fetched_crate(xqua_home, name, version, checksum, files):
    entries = []
    for rel_path, content in sorted(files.items()):
        raw = content if isinstance(content, bytes) else content.encode("utf-8")
        blob = put_blob(xqua_home, raw)
        entries.append({"path": rel_path, "blob": blob, "kind": "file", "size": len(raw)})
    tree_hash = put_tree(xqua_home, entries)
    put_pkg_record(xqua_home, name, version, checksum, tree_hash)


def build_fixture(root, home):
    write_text(
        os.path.join(root, "Cargo.toml"),
        '[workspace]\nmembers = ["crates/alpha", "crates/beta"]\n\n'
        '[workspace.package]\nversion = "0.3.1"\n',
    )
    write_text(
        os.path.join(root, "crates", "alpha", "Cargo.toml"),
        '[package]\nname = "alpha"\nversion.workspace = true\n',
    )
    write_text(
        os.path.join(root, "crates", "beta", "Cargo.toml"),
        '[package]\nname = "beta"\nversion = "0.2.0"\n',
    )
    write_text(
        os.path.join(root, "Cargo.lock"),
        'version = 4\n\n'
        '[[package]]\nname = "alpha"\nversion = "0.3.1"\n\n'
        '[[package]]\nname = "beta"\nversion = "0.2.0"\n\n'
        '[[package]]\nname = "dep-a"\nversion = "1.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "aaaa"\n\n'
        '[[package]]\nname = "dep-b"\nversion = "2.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "bbbb"\n',
    )
    add_fetched_crate(
        home,
        "dep-a",
        "1.0.0",
        "aaaa",
        {
            "Cargo.toml": '[package]\nname = "dep-a"\nversion = "1.0.0"\nlicense = "MIT"\n',
            "LICENSE-MIT": "MIT License\r\nLine \u2014 trailing   \r\n\n",
        },
    )
    add_fetched_crate(
        home,
        "dep-b",
        "2.0.0",
        "bbbb",
        {
            "Cargo.toml": (
                '[package]\nname = "dep-b"\nversion = "2.0.0"\n'
                'license-file = "./docs/CUSTOM_LICENSE"\n'
            ),
            "docs/CUSTOM_LICENSE": "Custom License Text\n",
        },
    )


class NoticesTest(unittest.TestCase):
    def test_render_from_cas_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "ws")
            home = os.path.join(tmp, "home")
            build_fixture(root, home)

            # Add a third external crate sharing dep-a's exact normalized license text.
            with open(os.path.join(root, "Cargo.lock"), "a", encoding="utf-8") as handle:
                handle.write(
                    '\n[[package]]\nname = "dep-c"\nversion = "3.0.0"\n'
                    'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                    'checksum = "cccc"\n'
                )
            add_fetched_crate(
                home,
                "dep-c",
                "3.0.0",
                "cccc",
                {
                    "Cargo.toml": '[package]\nname = "dep-c"\nversion = "3.0.0"\nlicense = "MIT"\n',
                    "LICENSE": "MIT License\nLine -- trailing\n",
                },
            )

            rendered = notices.render(root=root, xqua_home=home)
            self.assertNotIn("\u2014", rendered)
            self.assertIn("The 2 crates under `crates/`", rendered)
            self.assertIn("## External Packages (3)", rendered)
            self.assertIn("| `dep-a` | `1.0.0` | MIT | `LICENSE-MIT` |", rendered)
            self.assertIn("| `dep-b` | `2.0.0` | see license file | `docs/CUSTOM_LICENSE` |", rendered)
            self.assertIn("## License Texts (2 distinct)", rendered)
            self.assertIn("`dep-a 1.0.0` (`LICENSE-MIT`), `dep-c 3.0.0` (`LICENSE`)", rendered)

    def test_missing_fetched_package_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "ws")
            home = os.path.join(tmp, "home")
            build_fixture(root, home)
            with open(os.path.join(root, "Cargo.lock"), encoding="utf-8") as handle:
                lock_text = handle.read()
            write_text(
                os.path.join(root, "Cargo.lock"),
                lock_text
                + '\n[[package]]\nname = "missing"\nversion = "0.1.0"\n'
                + 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                + 'checksum = "deadbeef"\n',
            )
            with self.assertRaises(SystemExit) as ctx:
                notices.render(root=root, xqua_home=home)
            self.assertIn("missing fetched package missing 0.1.0", str(ctx.exception))

    def test_workspace_version_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "ws")
            home = os.path.join(tmp, "home")
            build_fixture(root, home)
            write_text(
                os.path.join(root, "crates", "beta", "Cargo.toml"),
                '[package]\nname = "beta"\nversion = "9.9.9"\n',
            )
            with self.assertRaises(SystemExit) as ctx:
                notices.render(root=root, xqua_home=home)
            self.assertIn("do not match Cargo.toml members", str(ctx.exception))

    def test_license_file_traversal_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "ws")
            home = os.path.join(tmp, "home")
            build_fixture(root, home)
            add_fetched_crate(
                home,
                "dep-b",
                "2.0.0",
                "bbbb",
                {
                    "Cargo.toml": (
                        '[package]\nname = "dep-b"\nversion = "2.0.0"\n'
                        'license-file = "../secret"\n'
                    ),
                },
            )
            with self.assertRaises(SystemExit) as ctx:
                notices.render(root=root, xqua_home=home)
            self.assertIn("unsafe license-file path", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
