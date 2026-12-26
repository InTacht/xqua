"""Tests for scripts/runner/job_started.sh, the job check on our own Mac."""

import copy
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HOOK = Path(__file__).resolve().parent / "runner" / "job_started.sh"
REPO = "InTacht/xqua"
PULL = {
    "repository": {"full_name": REPO},
    "pull_request": {
        "head": {"repo": {"full_name": REPO}},
        "user": {"login": "someone", "type": "User"},
    },
}


@unittest.skipIf(os.name == "nt", "the hook runs on macOS")
class JobStarted(unittest.TestCase):
    def run_hook(self, name, event, **env):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "event.json"
            path.write_text(event if isinstance(event, str) else json.dumps(event), encoding="utf-8")
            full = {
                "PATH": "/usr/bin:/bin",
                "GITHUB_REPOSITORY": REPO,
                "GITHUB_WORKFLOW_REF": f"{REPO}/.github/workflows/ci.yml@refs/pull/1/merge",
                "GITHUB_EVENT_NAME": name,
                "GITHUB_EVENT_PATH": str(path),
            }
            full.update(env)
            full = {k: v for k, v in full.items() if v is not None}
            done = subprocess.run([str(HOOK)], env=full, capture_output=True, text=True, timeout=30)
        return done.returncode, done.stdout

    def accepted(self, *args, **env):
        code, out = self.run_hook(*args, **env)
        self.assertEqual(code, 0, out)

    def refused(self, why, *args, **env):
        code, out = self.run_hook(*args, **env)
        self.assertEqual(code, 1, out)
        self.assertIn(why, out)

    def test_own_code_is_accepted(self):
        self.accepted("pull_request", PULL)
        self.accepted("push", {"repository": {"full_name": REPO}, "ref": "refs/heads/main"})
        self.accepted("workflow_dispatch", {"repository": {"full_name": REPO}})

    def test_flow_is_accepted(self):
        flow = "InTacht/flow"
        event = {"repository": {"full_name": flow}, "ref": "refs/heads/main"}
        ref = f"{flow}/.github/workflows/ci.yml@refs/heads/main"
        self.accepted("push", event, GITHUB_REPOSITORY=flow, GITHUB_WORKFLOW_REF=ref)

    def test_fork_is_refused(self):
        event = copy.deepcopy(PULL)
        event["pull_request"]["head"]["repo"]["full_name"] = "someone/xqua"
        self.refused("fork", "pull_request", event)
        event["pull_request"]["head"]["repo"] = None
        self.refused("fork", "pull_request", event)

    def test_bot_is_refused(self):
        event = copy.deepcopy(PULL)
        event["pull_request"]["user"] = {"login": "dependabot[bot]", "type": "Bot"}
        self.refused("bot", "pull_request", event)

    def test_other_events_and_branches_are_refused(self):
        self.refused("event", "pull_request_target", PULL)
        self.refused("event", "schedule", PULL)
        self.refused("main", "push", {"repository": {"full_name": REPO}, "ref": "refs/heads/x"})

    def test_other_repository_or_workflow_is_refused(self):
        self.refused("not on the list", "pull_request", PULL, GITHUB_REPOSITORY="InTacht/other")
        self.refused("another repository", "pull_request", {**PULL, "repository": {"full_name": "a/b"}})
        release = f"{REPO}/.github/workflows/release.yml@refs/heads/main"
        self.refused("only .github", "pull_request", PULL, GITHUB_WORKFLOW_REF=release)

    def test_missing_data_is_refused(self):
        self.refused("could not be read", "pull_request", "not json")
        self.refused("could not be read", "pull_request", {})
        self.refused("could not be read", "pull_request", PULL, GITHUB_EVENT_PATH=None)
        self.refused("not on the list", "pull_request", PULL, GITHUB_REPOSITORY=None)
        self.refused("only .github", "pull_request", PULL, GITHUB_WORKFLOW_REF=None)


if __name__ == "__main__":
    unittest.main()
