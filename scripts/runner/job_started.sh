#!/bin/bash
# Runs on our own Mac before every job, as ACTIONS_RUNNER_HOOK_JOB_STARTED.
# A result other than 0 makes the runner refuse the job.
#
# The file is installed on the Mac, owned by root, so a pull request that
# changes a workflow cannot change this check. It accepts only the CI workflow
# of the listed repositories, and only for code from the repository itself.
# Everything else, also missing or unreadable data, is refused.
set -euo pipefail

exec /usr/bin/python3 -I - <<'PY'
import json
import os
import sys

REPOSITORIES = {"InTacht/xqua", "InTacht/flow"}
WORKFLOW = ".github/workflows/ci.yml"


def refusal(env):
    repo = env.get("GITHUB_REPOSITORY", "")
    if repo not in REPOSITORIES:
        return f"repository {repo!r} is not on the list"
    if not env.get("GITHUB_WORKFLOW_REF", "").startswith(f"{repo}/{WORKFLOW}@"):
        return f"only {WORKFLOW} may run here"
    with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    if event["repository"]["full_name"] != repo:
        return "the event belongs to another repository"
    name = env.get("GITHUB_EVENT_NAME", "")
    if name == "push":
        if event["ref"] != "refs/heads/main":
            return "only pushes to main may run here"
        return None
    if name == "workflow_dispatch":
        return None
    if name == "pull_request":
        pull = event["pull_request"]
        if (pull["head"]["repo"] or {}).get("full_name") != repo:
            return "the pull request comes from a fork"
        if pull["user"]["type"] != "User":
            return "the pull request was opened by a bot"
        return None
    return f"event {name!r} may not run here"


try:
    reason = refusal(os.environ)
except Exception as error:
    reason = f"the job data could not be read ({type(error).__name__})"
if reason:
    print(f"This Mac refuses the job: {reason}.")
    sys.exit(1)
print("This Mac accepts the job.")
PY
