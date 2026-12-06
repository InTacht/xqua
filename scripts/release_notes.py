#!/usr/bin/env python3
"""Print the Markdown release notes for one version.

    release_notes.py <version>

The notes are the body of the `## [<version>] - YYYY-MM-DD` section of
CHANGELOG.md, exactly as written, followed by install, upgrade and verify
instructions and a compare link from the previous tag. The release workflow
publishes them with `gh release create --notes-file`. A version with no
dated CHANGELOG section, or an empty one, exits 1: no release ships without
notes.
"""
import re
import subprocess
import sys
from pathlib import Path

REPO = "InTacht/xqua"
RELEASES = f"https://github.com/{REPO}/releases"
ROOT = Path(__file__).resolve().parent.parent

NUM = r"(0|[1-9]\d*)"
IDENT = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER = re.compile(rf"{NUM}\.{NUM}\.{NUM}(?:-({IDENT}(?:\.{IDENT})*))?")


def parse(version):
    match = SEMVER.fullmatch(version)
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    return int(major), int(minor), int(patch), pre


def precedence(parsed):
    """A sort key with SemVer 2.0.0 precedence: a prerelease sorts before its
    version, numeric identifiers compare as numbers and sort before text."""
    major, minor, patch, pre = parsed
    if pre is None:
        return (major, minor, patch, 1, ())
    ids = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre.split("."))
    return (major, minor, patch, 0, ids)


def changelog_body(version):
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.search(rf"(?m)^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}[ \t]*$", text)
    if not heading:
        raise SystemExit(
            f"error: CHANGELOG.md has no dated section `## [{version}] - YYYY-MM-DD`. "
            "Write the entries under ## [Unreleased] and date them with `make bump` before releasing."
        )
    rest = text[heading.end() :]
    following = re.search(r"(?m)^## ", rest)
    body = (rest[: following.start()] if following else rest).strip("\n")
    if not body.strip():
        raise SystemExit(f"error: the CHANGELOG.md section for {version} is empty. Add its entries before releasing.")
    return body


def previous_tag(parsed):
    """The highest tag below this version. A production release compares
    against the previous production release, skipping previews."""
    out = subprocess.run(
        ["git", "-C", str(ROOT), "tag", "--list", "v*"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    own = precedence(parsed)
    older = []
    for tag in out.split():
        other = parse(tag[1:])
        if other is None or precedence(other) >= own:
            continue
        if parsed[3] is None and other[3] is not None:
            continue
        older.append((precedence(other), tag))
    return max(older)[1] if older else None


def upgrade_line(version, parsed):
    major, minor, _, pre = parsed
    if pre is not None:
        return "`xqua upgrade` never installs a preview. Install this one by pinning it as above."
    if major > 0:
        line = f"{major}.x"
    elif minor > 0:
        line = f"0.{minor}.x"
    else:
        return (
            f"Run `xqua upgrade --major` to move to {version}. Under the Cargo caret rule a 0.0.z "
            "release is never an automatic upgrade, so plain `xqua upgrade` leaves it alone."
        )
    return (
        f"Run `xqua upgrade`. Under the Cargo caret rule it brings any {line} install to {version}; "
        f"an install on an older line reaches it only with `xqua upgrade --major`."
    )


def notes(version):
    parsed = parse(version)
    if parsed is None:
        raise SystemExit(f"error: {version} is not SemVer MAJOR.MINOR.PATCH[-PRERELEASE] without a leading v")
    body = changelog_body(version)
    tag = f"v{version}"
    pinned_sh = (
        f"curl -fsSL {RELEASES}/download/{tag}/install.sh -o install.sh && XQUA_VERSION={version} sh install.sh"
    )
    pinned_ps = f'$env:XQUA_VERSION = "{version}"; irm {RELEASES}/download/{tag}/install.ps1 | iex'
    out = []
    if parsed[3] is not None:
        out += [
            f"> This is a preview release. `xqua upgrade` and the installers skip it unless "
            f"`XQUA_VERSION={version}` pins it.",
            "",
        ]
    out += [body, "", "### Install", ""]
    if parsed[3] is None:
        out += [
            "macOS and Linux:",
            "",
            "```sh",
            f"curl -fsSL {RELEASES}/latest/download/install.sh -o install.sh && sh install.sh",
            "```",
            "",
            "Windows (PowerShell):",
            "",
            "```powershell",
            f"irm {RELEASES}/latest/download/install.ps1 | iex",
            "```",
            "",
            f"These install the latest release. To install exactly {version}, pin it with `XQUA_VERSION={version}`:",
            "",
        ]
    else:
        out += [f"Pin `XQUA_VERSION={version}` to install this preview.", ""]
    out += ["```sh", pinned_sh, "```", "", "```powershell", pinned_ps, "```", ""]
    out += ["### Upgrade", "", upgrade_line(version, parsed), ""]
    out += [
        "### Verify",
        "",
        "The installers check each archive against this release's `SHA256SUMS` before installing. "
        "Every archive also carries a build provenance attestation:",
        "",
        "```sh",
        f"gh attestation verify xqua-<target>.tar.gz --repo {REPO}",
        "```",
    ]
    prev = previous_tag(parsed)
    if prev:
        out += ["", f"**Full changelog**: https://github.com/{REPO}/compare/{prev}...{tag}"]
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: release_notes.py <version>   (for example 0.1.1 or 0.2.0-rc.1)")
    sys.stdout.write(notes(sys.argv[1]))


if __name__ == "__main__":
    main()
