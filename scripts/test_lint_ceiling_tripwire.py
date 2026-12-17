"""C2 tripwire (LA-1). Fails if clippy cargo-group lints are enabled."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
QUALIFIED = re.compile(
    r"clippy::cargo(?![A-Za-z0-9_])|clippy::multiple_crate_versions(?![A-Za-z0-9_])"
)
BARE_KEY = re.compile(r"^\s*(?:cargo|multiple_crate_versions)\s*=")
DOT_KEY = re.compile(
    r"(?:^|\s)clippy\.(?:cargo|multiple_crate_versions)\s*=",
)
CLIPPY_CMD = re.compile(r"\b(?:xqua|cargo)\s+clippy\b|clippy-driver")
CLIPPY_ARG = re.compile(
    r"(?:-D|-W|-A|-F|--deny|--warn|--allow)\s+(?:cargo|multiple_crate_versions)\b"
)
HEADER = re.compile(r"^\[([^\]]+)\]\s*(?:#.*)?$")


def lint_table_hits(text):
    hits = []
    in_lints = False
    in_clippy = False
    for number, line in enumerate(text.splitlines(), 1):
        header = HEADER.match(line.strip())
        if header:
            name = header.group(1).strip()
            in_lints = name == "lints" or name.startswith("lints.") or (
                name == "workspace.lints" or name.startswith("workspace.lints.")
            )
            in_clippy = name in {"lints.clippy", "workspace.lints.clippy"} or (
                name.startswith("lints.clippy.")
                or name.startswith("workspace.lints.clippy.")
            )
            continue
        if not in_lints:
            continue
        if QUALIFIED.search(line) or DOT_KEY.search(line) or (
            in_clippy and BARE_KEY.search(line)
        ):
            hits.append((number, line.strip()))
    return hits


def rust_hits(text):
    return [
        (number, line.strip())
        for number, line in enumerate(text.splitlines(), 1)
        if QUALIFIED.search(line)
    ]


def workflow_hits(text):
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        if not CLIPPY_CMD.search(line):
            continue
        if QUALIFIED.search(line) or CLIPPY_ARG.search(line):
            hits.append((number, line.strip()))
    return hits


def scan_repo():
    found = []
    for path in [ROOT / "Cargo.toml", *sorted((ROOT / "crates").rglob("Cargo.toml"))]:
        if not path.is_file() or "target" in path.parts:
            continue
        for number, line in lint_table_hits(path.read_text(encoding="utf-8")):
            found.append(f"{path.relative_to(ROOT)}:{number}: {line}")
    for path in sorted((ROOT / "crates").rglob("*.rs")):
        if "target" in path.parts:
            continue
        for number, line in rust_hits(path.read_text(encoding="utf-8")):
            found.append(f"{path.relative_to(ROOT)}:{number}: {line}")
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        for number, line in workflow_hits(path.read_text(encoding="utf-8")):
            found.append(f"{path.relative_to(ROOT)}:{number}: {line}")
    return found


class LintCeilingTripwireTests(unittest.TestCase):
    def test_repo_does_not_enable_cargo_group_lints(self):
        found = scan_repo()
        self.assertEqual(found, [], "\n".join(found))

    def test_fixture_toml_and_attribute_and_workflow(self):
        toml = "[workspace.lints.clippy]\ncargo = \"warn\"\n"
        self.assertTrue(lint_table_hits(toml))
        self.assertTrue(rust_hits("#![warn(clippy::multiple_crate_versions)]\n"))
        workflow = "run: xqua clippy --workspace -- -D clippy::cargo\n"
        self.assertTrue(workflow_hits(workflow))
        self.assertEqual(workflow_hits("run: xqua clippy -- -D warnings\n"), [])
        self.assertEqual(
            lint_table_hits("[workspace.lints.rust]\nunsafe_code = \"forbid\"\n"),
            [],
        )


if __name__ == "__main__":
    unittest.main()
