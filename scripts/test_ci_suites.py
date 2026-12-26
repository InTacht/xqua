"""CI suite lists and the required check. Stdlib text parse, no YAML dependency.

Runs the shell of two `ci.yml` steps with a stub `xqua`, so the rules cover the
commands that CI executes, not only the lists.
"""

import re
import subprocess
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"
TESTS = ROOT / "crates" / "xqua-cli" / "tests"

# The required checks of ruleset 28877774.
REQUIRED = {
    "ubuntu-24.04 (full gate)",
    "ubuntu-24.04-arm (portable)",
    "macos-26 (portable)",
    "windows-2022 (portable)",
    "ubuntu-24.04 (cli integration)",
}
CHECK_JOB = "linux-cli"
PART_JOB = "linux-cli-part"
HOOK = 'feature = "test-hooks"'
CLI = "test -p xqua-cli --no-fail-fast"
# Command without its `--test` arguments, by matrix key.
COMMANDS = {
    "default": CLI,
    "untraced": f"{CLI} --read-patch off",
    "hooks": f"{CLI} --features test-hooks --read-patch off",
}
DAEMON = "test -p xqua-daemon --no-fail-fast --features test-hooks"


def block(lines, start):
    """Lines after lines[start] that are more indented than it."""
    base = len(lines[start]) - len(lines[start].lstrip())
    out = []
    for line in lines[start + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= base:
            break
        out.append(line)
    return out


def jobs(text):
    lines = text.splitlines()
    first = lines.index("jobs:")
    return {
        match.group(1): block(lines, index)
        for index, line in enumerate(lines)
        if index > first and (match := re.match(r"^  ([\w-]+):\s*$", line))
    }


def field(lines, key):
    """Value of the first `key:` in lines; a block scalar is joined by newlines."""
    for index, line in enumerate(lines):
        match = re.match(rf"^\s*(?:- )?{re.escape(key)}:\s*(.*)$", line)
        if match and match.group(1) in {"|", ">-"}:
            return "\n".join(part.strip() for part in block(lines, index))
        if match:
            return match.group(1).strip('"')
    return None


def step_env(lines):
    index = next(i for i, line in enumerate(lines) if re.match(r"^        env:\s*$", line))
    return dict(line.strip().split(": ", 1) for line in block(lines, index))


def names(job):
    name = field(job, "name")
    matrix = re.search(r"^        os: \[(.*)\]$", "\n".join(job), re.M)
    if matrix:
        return {name.replace("${{ matrix.os }}", os) for os in matrix.group(1).split(", ")}
    return {name}


def parts(job):
    """Matrix entries of the part job, with each list on one line."""
    lines = block(job, job.index("        include:"))
    starts = [i for i, line in enumerate(lines) if line.lstrip().startswith("- part:")]
    for index, end in zip(starts, starts[1:] + [len(lines)]):
        entry = lines[index:end]
        keys = re.findall(r"^ {10}(?:- |  )([\w-]+):", "\n".join(entry), re.M)
        yield {key: " ".join((field(entry, key) or "").split()) for key in keys}


def source(path):
    """Text of a test file and of the modules it includes."""
    text = path.read_text(encoding="utf-8")
    pattern = r'^\s*(?:#\[path = "([^"]+)"\]\s*)?(?:pub(?:\([^)]*\))? )?mod (\w+);'
    for given, name in re.findall(pattern, text, re.M):
        options = [given] if given else [f"{name}.rs", f"{name}/mod.rs"]
        module = next((path.parent / o for o in options if (path.parent / o).is_file()), None)
        if module is None:
            raise AssertionError(f"cannot find module `{name}` of {path}")
        text += source(module)
    return text


def suites_in(tests):
    """Cargo finds `tests/<name>.rs` and `tests/<name>/main.rs`."""
    found = {path.stem: source(path) for path in tests.glob("*.rs")}
    return found | {path.parent.name: source(path) for path in tests.glob("*/main.rs")}


def bash(script, env):
    # The runner starts a step without `shell:` with `bash -e`.
    return subprocess.run(
        ["bash", "-e", "-c", script],
        env={"PATH": "/usr/bin:/bin", **env},
        capture_output=True,
        text=True,
    ).returncode


def run_part(step, part, failing=0):
    """Exit code and `xqua` commands of the part step; command `failing` fails."""
    env = {
        key: re.sub(r"\$\{\{ matrix\.(\w+) \}\}", lambda m: part.get(m.group(1), ""), value)
        for key, value in step_env(step).items()
    }
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "log"
        log.touch()
        stub = (
            'xqua() { echo "$*" >> "$STUB_LOG"; '
            '[ "$(wc -l < "$STUB_LOG")" -ne "$STUB_FAIL" ]; }\n'
        )
        env |= {"STUB_LOG": str(log), "STUB_FAIL": str(failing)}
        code = bash(stub + field(step, "run"), env)
        return code, log.read_text(encoding="utf-8").splitlines()


def suite_problems(job, files):
    found = []
    ran = {key: Counter() for key in COMMANDS}
    daemon = 0
    start = next(i for i, line in enumerate(job) if "- name: Test xqua-cli" in line)
    step = [job[start], *block(job, start)]
    for line in block(job, job.index("      matrix:")):
        if (key := re.match(r"^ {8}([\w-]+):", line)) and key.group(1) != "include":
            found.append(f"the matrix has a key besides include: {key.group(1)}")
    for part in parts(job):
        for key in sorted(part.keys() - {"part", *COMMANDS}):
            found.append(f"no command uses matrix.{key}")
        code, commands = run_part(step, part)
        if code != 0:
            found.append(f"part {part['part']}: the step fails although every command passed")
        for index in range(1, len(commands) + 1):
            code, again = run_part(step, part, failing=index)
            if again != commands:
                found.append(f"part {part['part']}: failed command {index} stops the next one")
            if code == 0:
                found.append(f"part {part['part']}: failed command {index} is ignored")
        for command in commands:
            prefix = re.sub(r" --test \S+", "", command).strip()
            suites = re.findall(r"--test (\S+)", command)
            if prefix == DAEMON:
                daemon += 1
            elif prefix in COMMANDS.values() and suites:
                key = next(k for k, v in COMMANDS.items() if v == prefix)
                ran[key].update(suites)
            else:
                found.append(f"unexpected command: xqua {command}")
        for key in COMMANDS:
            for suite in part.get(key, "").split():
                if suite not in ran[key]:
                    found.append(f"matrix.{key} is not used: {suite}")

    once = ran["default"] + ran["untraced"]
    for suite in sorted(files):
        if once[suite] == 0:
            found.append(f"in no part: {suite}")
        if once[suite] > 1:
            found.append(f"in two parts: {suite}")
        if HOOK in files[suite] and ran["hooks"][suite] != 1:
            found.append(f"not once in hooks: {suite}")
    for suite in sorted((once + ran["hooks"]).keys() - files.keys()):
        found.append(f"no such file: {suite}")
    if daemon != 1:
        found.append(f"xqua-daemon hook command runs {daemon} times")
    return found


def check_problems(all_jobs):
    found = []
    seen = Counter(name for job in all_jobs.values() for name in names(job))
    for name in sorted(REQUIRED):
        if seen[name] != 1:
            found.append(f"required check exists {seen[name]} times: {name}")
    job = all_jobs[CHECK_JOB]
    if not any(re.match(r"^    if: always\(\)$", line) for line in job):
        found.append("the check job lacks `if: always()`")
    needs = set(field(job, "needs").strip("[]").split(", "))
    for name in sorted(j for j in all_jobs if not names(all_jobs[j]) <= REQUIRED):
        if name not in needs:
            found.append(f"the check job does not need: {name}")

    def passes(rust="true", **results):
        def value(match):
            need, what = match.groups()
            return rust if what == "outputs.rust" else results.get(need, "success")

        pattern = r"\$\{\{ needs\.([\w-]+)\.(result|outputs\.rust) \}\}"
        env = {key: re.sub(pattern, value, text) for key, text in step_env(job).items()}
        return bash(field(job, "run"), env) == 0

    if not passes():
        found.append("the check fails although every job passed")
    if not passes("false", **{PART_JOB: "skipped"}):
        found.append("the check fails for documentation-only changes")
    if passes(""):
        found.append("the check passes without a path classification")
    for need in sorted(needs):
        for result in ("failure", "cancelled", "skipped"):
            if passes(**{need: result}):
                found.append(f"the check passes with {need}={result}")
            if (need, result) == (PART_JOB, "skipped"):
                continue  # The documentation-only case above.
            if passes("false", **{PART_JOB: "skipped", need: result}):
                found.append(f"the check passes for documentation with {need}={result}")
    return found


def problems(text, files):
    all_jobs = jobs(text)
    found = suite_problems(all_jobs[PART_JOB], files) + check_problems(all_jobs)
    for name in (PART_JOB, CHECK_JOB):
        if any(re.match(r"^ {6,8}(?:- )?if:", line) for line in all_jobs[name]):
            found.append(f"a step of {name} has an if")
    if "continue-on-error" in text:
        found.append("continue-on-error hides a failure from the check job")
    return found


class CiSuitesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = CI.read_text(encoding="utf-8")
        cls.files = suites_in(TESTS)
        cls.entries = list(parts(jobs(cls.text)[PART_JOB]))
        # Any suites will do; the fixtures must not depend on the current split.
        cls.suite = next(
            suite
            for suite in cls.entries[0]["default"].split()
            if HOOK not in cls.files.get(suite, "")
        )
        cls.untraced = cls.entries[0]["untraced"].split()[0]
        cls.hook = " ".join(entry["hooks"] for entry in cls.entries).split()[0]

    def with_lists(self, change):
        """The workflow after `change` edited the matrix entries."""
        entries = [dict(entry) for entry in self.entries]
        change(entries)
        lines = self.text.splitlines()
        start = lines.index("        include:", lines.index(f"  {PART_JOB}:")) + 1
        lines[start : start + len(block(lines, start - 1))] = [
            f'          {"- " if key == "part" else "  "}{key}: "{value}"'
            for entry in entries
            for key, value in entry.items()
        ]
        return "\n".join(lines) + "\n"

    def test_real_workflow(self):
        self.assertGreater(len(self.files), 0)
        self.assertEqual(problems(self.text, self.files), [])

    def test_fixture_files(self):
        plain = "#[test]\nfn t() {}\n"
        without = {name: text for name, text in self.files.items() if name != self.suite}
        for expected, files in (
            ("in no part: brand_new", {**self.files, "brand_new": plain}),
            (f"not once in hooks: {self.suite}", {**self.files, self.suite: f"#[cfg({HOOK})]\n{plain}"}),
            (f"no such file: {self.suite}", without),
        ):
            with self.subTest(expected):
                self.assertEqual(problems(self.text, files), [expected])

    def test_fixture_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            tests = Path(tmp)
            (tests / "native").mkdir()
            (tests / "native" / "a.rs").write_text(f"#[cfg({HOOK})]\n", encoding="utf-8")
            (tests / "a.rs").write_text('#[path = "native/a.rs"]\nmod native;\n', encoding="utf-8")
            self.assertIn(HOOK, suites_in(tests)["a"])
            (tests / "a.rs").write_text("mod gone;\n", encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, "cannot find module `gone`"):
                suites_in(tests)

    def test_fixture_lists(self):
        def drop(key, suite):
            def change(entries):
                for entry in entries:
                    entry[key] = " ".join(s for s in entry[key].split() if s != suite)

            return change

        def add(key, suite):
            return lambda entries: entries[-1].update({key: f"{entries[-1].get(key, '')} {suite}"})

        self.assertEqual(problems(self.with_lists(lambda entries: None), self.files), [])
        for expected, change in (
            (f"in no part: {self.suite}", drop("default", self.suite)),
            (f"in two parts: {self.suite}", add("untraced", self.suite)),
            ("no such file: gone", add("untraced", "gone")),
            (f"not once in hooks: {self.hook}", drop("hooks", self.hook)),
            ("no command uses matrix.extra", add("extra", self.suite)),
        ):
            with self.subTest(expected):
                self.assertEqual(problems(self.with_lists(change), self.files), [expected])

    def test_fixture_workflows(self):
        needs = "needs: [changes, linux-cli-part, scripts]"
        part_step = "      - name: Test xqua-cli integration suites\n"
        check_step = "      - name: Check the needed jobs\n"
        new_job = "  extra:\n    name: extra\n    runs-on: ubuntu-24.04\n\n  portable:\n"
        for expected, old, new in (
            (f"matrix.default is not used: {self.suite}", "' $DEFAULT)", "' gone)"),
            (f"matrix.untraced is not used: {self.untraced}", "${{ matrix.untraced }}", "gone"),
            (f"matrix.hooks is not used: {self.hook}", "HOOKS: ${{ matrix.hooks }}", 'HOOKS: ""'),
            ("unexpected command", "--read-patch off $(printf -- '--test %s ' $UNTRACED", "--read-patch auto $(printf -- '--test %s ' $UNTRACED"),
            ("xqua-daemon hook command runs 0 times", f"xqua {DAEMON} || failed=1", "true"),
            ("failed command 1 stops the next one", "$DEFAULT) || failed=1", "$DEFAULT) || exit 1"),
            ("failed command 2 is ignored", "$UNTRACED) || failed=1", "$UNTRACED) || true"),
            ("the check job lacks `if: always()`", "    if: always()\n", ""),
            ("the check job does not need: scripts", needs, "needs: [changes, linux-cli-part]"),
            ("the check job does not need: extra", "  portable:\n", new_job),
            ("required check exists 0 times: macos-26 (portable)", "macos-26, windows", "macos-27, windows"),
            ("the check passes with scripts=failure", '[ "$SCRIPTS" = success ]', "true"),
            ("the check passes for documentation with changes=cancelled", '[ "$CHANGES" = success ]\n', '[ "$CHANGES" = success ] && true\n'),
            ("the check passes with linux-cli-part=skipped", "true:success |", "true:success | true:skipped |"),
            ("the check fails for documentation-only changes", " | false:skipped)", ")"),
            ("besides include: exclude", "        include:\n", "        exclude:\n          - part: 1\n        include:\n"),
            ("a step of linux-cli-part has an if", part_step, part_step + "        if: false\n"),
            ("a step of linux-cli has an if", check_step, check_step + "        if: false\n"),
            ("continue-on-error", "    name: script tests\n", "    name: script tests\n    continue-on-error: true\n"),
        ):
            with self.subTest(expected):
                self.assertEqual(self.text.count(old), 1, old)
                found = problems(self.text.replace(old, new), self.files)
                self.assertTrue(any(expected in problem for problem in found), found)


if __name__ == "__main__":
    unittest.main()
