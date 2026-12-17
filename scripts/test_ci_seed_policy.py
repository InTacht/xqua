"""CI seed-step policy (LA-8). Stdlib text parse, no YAML dependency."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SEED_NAME = "Seed remote CAS (main only)"
PRUNE_NAME = "Prune transient CI state before cache save"
TOKEN = "XQUA_SEED_WRITE_TOKEN"
RUN_FORBIDDEN = (
    "XQUA_REMOTE_ALLOW_INSECURE_HTTP",
    "XQUA_SEED_WRITE_TOKEN",
    "XQUA_REMOTE_TOKEN",
    "secrets.",
)


def workflow_texts():
    paths = sorted(WORKFLOWS.glob("*.yml"))
    if not paths:
        raise AssertionError(f"no workflows under {WORKFLOWS}")
    return [(path, path.read_text(encoding="utf-8")) for path in paths]


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def following_block(lines, start):
    """Lines strictly more indented than lines[start], joined."""
    base = indent_of(lines[start])
    chunk = []
    for line in lines[start + 1 :]:
        if line.strip() == "":
            chunk.append(line)
            continue
        if indent_of(line) <= base:
            break
        chunk.append(line)
    return "\n".join(chunk)


def run_blocks(text):
    """Step `run:` bodies. `defaults.run` (indent < 6) is not a step run."""
    lines = text.splitlines()
    blocks = []
    for index, line in enumerate(lines):
        match = re.match(r"^(\s+)run:\s*(.*)$", line)
        if not match or len(match.group(1)) < 6:
            continue
        inline = match.group(2).strip()
        if inline in {"", "|", "|-", "|+", ">", ">-", ">+"}:
            blocks.append(following_block(lines, index))
        else:
            blocks.append(inline)
    return blocks


def top_level_and_job_env(text):
    """Env mappings that are not inside a step."""
    lines = text.splitlines()
    blocks = []
    in_jobs = False
    in_steps = False
    for index, line in enumerate(lines):
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            in_steps = False
            continue
        if in_jobs and re.match(r"^  [A-Za-z0-9_-]+:\s*(?:#.*)?$", line):
            in_steps = False
            continue
        if in_jobs and re.match(r"^    steps:\s*$", line):
            in_steps = True
            continue
        if re.match(r"^env:\s*$", line):
            blocks.append(following_block(lines, index))
            continue
        if in_jobs and not in_steps and re.match(r"^    env:\s*$", line):
            blocks.append(following_block(lines, index))
    return blocks


def seed_step(text):
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if SEED_NAME not in line or not line.strip().startswith("- name:"):
            continue
        base = indent_of(line)
        chunk = [line]
        for later in lines[index + 1 :]:
            if later.strip() == "":
                chunk.append(later)
                continue
            if indent_of(later) <= base:
                break
            chunk.append(later)
        return "\n".join(chunk)
    return None


def has_pull_request_target(text):
    return re.search(r"(?m)^[ \t]*pull_request_target\s*:", text) is not None


class CiSeedPolicyTests(unittest.TestCase):
    def test_real_workflows(self):
        texts = workflow_texts()
        joined = "\n".join(text for _, text in texts)
        self.assertEqual(joined.count(TOKEN), 1, TOKEN)
        self.assertFalse(any(has_pull_request_target(text) for _, text in texts))

        seed_owner = None
        seed_body = None
        for path, text in texts:
            for block in top_level_and_job_env(text):
                self.assertNotIn(TOKEN, block, path.name)
            for block in run_blocks(text):
                for forbidden in RUN_FORBIDDEN:
                    self.assertNotIn(
                        forbidden,
                        block,
                        f"{path.name} run block contains {forbidden}",
                    )
            body = seed_step(text)
            if body is not None:
                self.assertIsNone(seed_owner, "seed step appears twice")
                seed_owner = path
                seed_body = body

        self.assertIsNotNone(seed_body, "seed step missing")
        self.assertEqual(seed_owner.name, "ci.yml")
        self.assertIn(TOKEN, seed_body)
        self.assertIn("github.event_name == 'push'", seed_body)
        self.assertIn("refs/heads/main", seed_body)
        self.assertNotIn("continue-on-error", seed_body)
        self.assertIn("timeout-minutes: 15", seed_body)
        self.assertIn("xqua remote test --json", seed_body)
        self.assertIn("xqua remote push --all --json", seed_body)
        ci = seed_owner.read_text(encoding="utf-8")
        self.assertLess(ci.index(SEED_NAME), ci.index(PRUNE_NAME))

    def test_fixture_rejects_token_in_run_and_pull_request_target(self):
        bad = """
on:
  pull_request_target:
jobs:
  linux:
    steps:
      - name: Seed remote CAS (main only)
        if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        run: |
          echo ${{ secrets.XQUA_SEED_WRITE_TOKEN }}
"""
        self.assertTrue(has_pull_request_target(bad))
        self.assertIn("secrets.", run_blocks(bad)[0])
        self.assertIn(TOKEN, run_blocks(bad)[0])


if __name__ == "__main__":
    unittest.main()
