#!/usr/bin/env python3
"""Generate THIRD_PARTY_NOTICES.md from Cargo.lock and xqua CAS.

    python3 scripts/notices.py            # rewrite THIRD_PARTY_NOTICES.md
    python3 scripts/notices.py --check    # exit 1 when the file is stale

Every external package in Cargo.lock is listed with its version and license
expression, and every license file those packages publish is reproduced once
per distinct text. Package trees and file blobs are read from XQUA_HOME (or
--xqua-home, defaulting to ~/.xqua), so run `xqua fetch` first.
"""

import argparse
import hashlib
import json
import os
import posixpath
import re
import sys

try:
    import tomllib
except ModuleNotFoundError:
    sys.exit("notices: Python 3.11+ stdlib `tomllib` is required")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "THIRD_PARTY_NOTICES.md")
LICENSE_FILE = re.compile(r"^(LICEN[SC]E|COPYING|UNLICENSE|NOTICE|COPYRIGHT)", re.I)


def resolve_xqua_home(cli_home):
    if cli_home:
        return cli_home
    env_home = os.environ.get("XQUA_HOME")
    if env_home:
        return env_home
    return os.path.join(os.path.expanduser("~"), ".xqua")


def load_toml(path):
    with open(path, "rb") as handle:
        return tomllib.load(handle)


def workspace_members(root):
    root_toml = load_toml(os.path.join(root, "Cargo.toml"))
    workspace = root_toml.get("workspace")
    if not isinstance(workspace, dict) or not isinstance(workspace.get("members"), list):
        sys.exit(f"notices: {os.path.join(root, 'Cargo.toml')} is missing [workspace].members")
    ws_version = (workspace.get("package") or {}).get("version")
    expected = {}
    for rel in workspace["members"]:
        member_path = os.path.join(root, rel, "Cargo.toml")
        if not os.path.isfile(member_path):
            sys.exit(f"notices: missing workspace member manifest {member_path}")
        pkg = load_toml(member_path).get("package") or {}
        name = pkg.get("name")
        raw_ver = pkg.get("version")
        if isinstance(raw_ver, dict) and raw_ver.get("workspace") is True:
            version = ws_version
        else:
            version = raw_ver
        if not isinstance(name, str) or not isinstance(version, str):
            sys.exit(f"notices: invalid package name/version in {member_path}")
        expected[name] = version
    return expected


def index_fetched_pkgs(xqua_home):
    pkgs_root = os.path.join(xqua_home, "pkgs")
    if not os.path.isdir(pkgs_root):
        sys.exit(
            f"notices: missing fetched packages directory {pkgs_root}; "
            "run `xqua fetch` with XQUA_HOME set"
        )
    pkg_trees = {}
    for sub in sorted(os.listdir(pkgs_root)):
        sub_path = os.path.join(pkgs_root, sub)
        if not os.path.isdir(sub_path):
            continue
        for fn in sorted(os.listdir(sub_path)):
            rec_path = os.path.join(sub_path, fn)
            if not os.path.isfile(rec_path):
                continue
            with open(rec_path, "r", encoding="utf-8") as handle:
                rec = json.load(handle)
            key = (rec["name"], rec["version"], rec["checksum_sha256"])
            pkg_trees[key] = rec["tree"]
    return pkg_trees


def cas_tree_entries(xqua_home, tree_hash):
    tree_path = os.path.join(xqua_home, "cas", "trees", tree_hash[:2], tree_hash[2:4], tree_hash)
    if not os.path.isfile(tree_path):
        sys.exit(f"notices: missing CAS tree {tree_hash} at {tree_path}; run `xqua fetch`")
    with open(tree_path, "r", encoding="utf-8") as handle:
        doc = json.load(handle)
    return {e["path"]: e["blob"] for e in doc["entries"] if e["kind"] == "file"}


def cas_blob_bytes(xqua_home, blob_hash):
    blob_path = os.path.join(xqua_home, "cas", "blobs", blob_hash[:2], blob_hash[2:4], blob_hash)
    if not os.path.isfile(blob_path):
        sys.exit(f"notices: missing CAS blob {blob_hash} at {blob_path}; run `xqua fetch`")
    with open(blob_path, "rb") as handle:
        return handle.read()


def normalize_license_relpath(raw_path):
    if not isinstance(raw_path, str):
        sys.exit(f"notices: invalid license-file value: {raw_path!r}")
    stripped = raw_path.strip()
    if not stripped or stripped.startswith("/") or "\\" in stripped:
        sys.exit(f"notices: unsafe license-file path: {raw_path!r}")
    norm = posixpath.normpath(stripped)
    if norm in ("", ".") or norm == ".." or norm.startswith("../") or norm.startswith("/"):
        sys.exit(f"notices: unsafe license-file path: {raw_path!r}")
    return norm


def normalize_license_text(raw_bytes):
    text = raw_bytes.decode("utf-8", "replace")
    # Normalize line endings and trailing space. This repository carries
    # no em dash, so the one some texts use as a separator line is
    # written as two hyphens; no wording changes.
    text = text.replace("\r\n", "\n").replace("\u2014", "--")
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def package_license_info(xqua_home, pkg, pkg_trees):
    name = pkg["name"]
    version = pkg["version"]
    checksum = pkg.get("checksum")
    if not checksum:
        sys.exit(f"notices: external package {name} {version} in Cargo.lock has no checksum")
    tree_hash = pkg_trees.get((name, version, checksum))
    if tree_hash is None:
        sys.exit(
            f"notices: missing fetched package {name} {version} in {xqua_home}; "
            "run `xqua fetch` with XQUA_HOME set"
        )
    entries = cas_tree_entries(xqua_home, tree_hash)
    manifest_blob = entries.get("Cargo.toml")
    if manifest_blob is None:
        sys.exit(f"notices: {name} {version} tree {tree_hash} is missing Cargo.toml")
    manifest = tomllib.loads(cas_blob_bytes(xqua_home, manifest_blob).decode("utf-8"))
    pkg_tbl = manifest.get("package") or {}
    lic_expr = pkg_tbl.get("license")
    lic_file = pkg_tbl.get("license-file")

    names = {path for path in entries if "/" not in path and LICENSE_FILE.match(path)}
    if lic_file:
        rel = normalize_license_relpath(lic_file)
        if rel not in entries:
            sys.exit(
                f"notices: {name} {version} declares license-file {lic_file!r}, "
                f"missing from CAS tree {tree_hash}"
            )
        names.add(rel)

    files = []
    for file_name in sorted(names):
        text = normalize_license_text(cas_blob_bytes(xqua_home, entries[file_name]))
        files.append((file_name, text))
    return lic_expr, files


def fence(text):
    longest = max((len(run) for run in re.findall(r"~+", text)), default=0)
    return "~" * max(4, longest + 1)


def render(root=ROOT, xqua_home=None):
    resolved_home = resolve_xqua_home(xqua_home)
    expected_ws = workspace_members(root)
    lock = load_toml(os.path.join(root, "Cargo.lock"))
    packages = lock.get("package") or []

    local_pkgs = {p["name"]: p["version"] for p in packages if "source" not in p}
    if local_pkgs != expected_ws:
        sys.exit(
            "notices: Cargo.lock workspace packages do not match Cargo.toml members: "
            f"lock={sorted(local_pkgs.items())} manifest={sorted(expected_ws.items())}"
        )

    ours = sorted(local_pkgs.keys())
    external = sorted(
        (p for p in packages if "source" in p),
        key=lambda p: (p["name"], p["version"]),
    )
    pkg_trees = index_fetched_pkgs(resolved_home)

    texts = {}  # digest -> (text, [(package, version, file name)])
    rows = []
    missing = []
    for package in external:
        lic_expr, files = package_license_info(resolved_home, package, pkg_trees)
        if not files:
            missing.append(f"{package['name']} {package['version']}")
        for file_name, text in files:
            digest = hashlib.sha256(text.encode()).hexdigest()
            texts.setdefault(digest, (text, []))[1].append(
                (package["name"], package["version"], file_name)
            )
        rows.append(
            "| `{}` | `{}` | {} | {} |".format(
                package["name"],
                package["version"],
                lic_expr or "see license file",
                ", ".join(f"`{file_name}`" for file_name, _ in files),
            )
        )
    if missing:
        sys.exit("notices: no license file found for: " + ", ".join(missing))

    lines = [
        "# Third-Party Notices",
        "",
        "Generated by `scripts/notices.py` from `Cargo.lock` and `xqua` CAS. Do not edit by hand; run `xqua fetch && python3 scripts/notices.py` after any change to `Cargo.lock`.",
        "",
        "`xqua` depends on packages from crates.io. Each keeps its own license. This repository vendors no third-party source; release archives carry this file and [LICENSE](LICENSE) beside the binary.",
        "",
        "The list covers every external package in `Cargo.lock`, including packages used only for tests or only on some platforms. License texts are reproduced from the published packages with line endings normalized, trailing whitespace removed, and an em dash used as a separator line written as two hyphens.",
        "",
        "## Original Workspace Crates",
        "",
        f"The {len(ours)} crates under `crates/` are original `xqua` code licensed under [Apache-2.0](LICENSE): "
        + ", ".join(f"`{name}`" for name in ours)
        + ".",
        "",
        f"## External Packages ({len(external)})",
        "",
        "| Package | Version | License | License files |",
        "| --- | --- | --- | --- |",
        *rows,
        "",
        f"## License Texts ({len(texts)} distinct)",
        "",
    ]
    ordered = sorted(texts.values(), key=lambda item: (item[1][0], item[0]))
    for index, (text, users) in enumerate(ordered, 1):
        mark = fence(text)
        lines += [
            f"### Text {index}",
            "",
            "Published by: "
            + ", ".join(f"`{name} {version}` (`{file}`)" for name, version, file in users),
            "",
            mark,
            text,
            mark,
            "",
        ]
    return "\n".join(lines)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Generate THIRD_PARTY_NOTICES.md from Cargo.lock and xqua CAS."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 when THIRD_PARTY_NOTICES.md is stale.",
    )
    parser.add_argument(
        "--xqua-home",
        default=None,
        help="Override XQUA_HOME when reading CAS and fetched package records.",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    rendered = render(root=ROOT, xqua_home=args.xqua_home)
    if args.check:
        with open(OUT, encoding="utf-8") as handle:
            if handle.read() != rendered:
                sys.exit(
                    "THIRD_PARTY_NOTICES.md is stale: run xqua fetch && python3 scripts/notices.py"
                )
        return
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(rendered)


if __name__ == "__main__":
    main()
