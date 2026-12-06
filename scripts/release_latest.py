#!/usr/bin/env python3
"""Print `true` when a production tag should be marked the latest release.

    release_latest.py <tag> < published-tags

stdin lists the tags of the published non-prerelease releases, one per
line. The tag is latest when its version is greater than or equal to every
one of them under SemVer, so a backport (0.1.4 after 0.2.0) never takes
`releases/latest` from a newer line. With nothing published, it is latest.
"""
import re
import sys

PRODUCTION = re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")


def core(tag):
    match = PRODUCTION.fullmatch(tag.strip())
    return tuple(int(part) for part in match.groups()) if match else None


def main():
    if len(sys.argv) != 2 or core(sys.argv[1]) is None:
        raise SystemExit("usage: release_latest.py vX.Y.Z < published-tags")
    tag = core(sys.argv[1])
    # Prerelease and non-SemVer tags never compete for latest.
    published = [v for v in map(core, sys.stdin) if v is not None]
    print("true" if all(tag >= v for v in published) else "false")


if __name__ == "__main__":
    main()
