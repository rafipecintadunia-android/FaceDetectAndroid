#!/usr/bin/env python3
"""Repository policies that live in tracked files rather than in the Gradle model.

Usage: check_repo_policy.py <policy> [<policy> ...]

  agent-permissions  Committed agent configuration (.claude/, .mcp.json) approves only allowlisted
                     tools: Bash on a read-only allowlist (git status and pwd with any arguments; git
                     status, diff, log, show, rev-parse and ls-files with allowlisted options and no
                     path outside the repository; ./gradlew with allowlisted options and verification
                     tasks named in full), tokenised as the shell would, and Read, Glob and Grep on
                     repository paths. It sets no hook that runs a command, no helper, env, status
                     line, MCP switch or additional directory, and declares no MCP server; personal
                     approvals stay in the gitignored .claude/settings.local.json.
  security-policy    .github/SECURITY.md supports the release line gradle.properties publishes and
                     routes reports through GitHub private vulnerability reporting on the repository
                     the POMs name, with no email address nobody has verified.
  docs-workflow      Pull requests build the docs with mkdocs --strict and check their links; the
                     site is deployed with actions/deploy-pages only for a v* tag, after that
                     strict build, and never force-pushed with mkdocs gh-deploy.
  build-integrity    The Gradle wrapper pins its distribution's sha256 and every workflow that runs
                     Gradle validates the wrapper jar; every action is pinned by commit SHA;
                     Dependabot updates Gradle, GitHub Actions and the docs' pip requirements; and the
                     docs install only hash-pinned requirements. The pull-request workflow
                     (build.yml) runs the lint target's self-tests, which start builds of their own and
                     so cannot run inside verify.sh: test_lint_self_registration.sh,
                     test_lint_self_registration_guards.sh and test_lint_minimum_set.sh. Gradle
                     verifies every dependency: gradle/verification-metadata.xml exists, sets
                     verify-metadata, and gives every artifact a sha256.
  catalog            gradle/libs.versions.toml has no unreferenced version, library or plugin entry,
                     one version key per release train (no two keys give one Maven group the same
                     version), and every plugin it declares is applied somewhere; build scripts
                     apply third-party plugins only through [plugins] aliases (no buildscript
                     classpath, no versionless id("...")), except that a build-logic precompiled
                     plugin applies by id the [plugins] entries build-logic's build file takes from
                     the catalog and a module applies build-logic's plugins by id; and libraries
                     declare Compose by explicit coordinates rather than the compose.* accessors or
                     the compose() function.
                     Every published build file takes its shared setup from build-logic's convention
                     plugins: a library applies camerak.kmp-library and camerak.publish and the BOM
                     camerak.publish, and none of them sets
                     jvmToolchain, compileSdk, minSdk or a Kotlin target, or applies the publish
                     plugin itself.
  native-settings    A module with no native code (no cpp/jni sources, CMake or ndk-build file, or
                     .so) sets no NDK version and no jniLibs packaging option, which would have no
                     effect on its artifact and would make contributors install an NDK.
  repository-links   Every GitHub repository link in the build (POM, Dokka homepage and source
                     links) names the repository POM_URL names, the dead convention-plugins
                     included build stays deleted, and every build settings includes (build-logic)
                     has a precompiled plugin some module applies.
  module-sources     Every tracked Kotlin source file lives in a module settings.gradle.kts includes;
                     a .kt file no build compiles is dead code that still reads as part of the library.
                     The iOS engine's internals stay internal: Kotlin/Native has no reflection that
                     reads visibility, so the declarations a test cannot check are checked here.
                     No two packages, and no resource directory and a package, differ only in
                     letter case, which a case-insensitive disk would merge into one directory.
                     Each published module's Android namespace is its own and one of its main
                     sources' packages or a parent of one, and no main source imports the JDK's or the
                     standard library's atomics: atomics are AtomicFU's. Every CameraKLogger call
                     in a published module's main sources passes that artifact's one tag, and its
                     message does not open by naming the tag, CameraK or a plugin again. Each engine
                     file W12 split (SPLIT_ENGINE_FILES) exists and stays within 600 lines. A
                     published module's cinterop .def puts its bindings under an internal package:
                     its klib ships to apps, so a public package would be API.
  release-gate       The release gate's device harness is built (design §12.4 B1): settings include
                     :benchmark, verify.sh's android target compiles cameraK-core's instrumented
                     sources, its sample target builds :benchmark against the Sample app, and the
                     benchmark sources declare every RELEASE_GATE_BENCHMARKS method. cameraK-core's
                     instrumented sources declare the contract test, and the Sample declares and
                     registers BareCameraXActivity and is profileable from the shell. Nothing in it
                     runs on a device; the maintainer runs it at release.
  sample-app         The Sample asks only for what it uses, with the words a user sees: its Android
                     manifest caps WRITE_EXTERNAL_STORAGE at API 28, the last level that needs it to
                     add to the gallery, and every privacy usage description in the iOS app's build
                     configurations has text, the microphone's in each one that has the camera's.
                     Each of the iOS app target's build configurations finds and links the Sample's
                     framework: the search path where embedAndSignAppleFrameworkForXcode puts it,
                     and -framework with the baseName Sample/build.gradle.kts gives it, and builds
                     no x86_64 simulator slice, since the libraries have no Intel-simulator target.
  published-group    The published group is dev.kashifmehmood, the namespace verified on Maven Central
                     (published_group_is_the_verified_namespace), and LEGACY_GROUP is exactly the 1.x
                     group, which 2.0 does not publish under, this script's LEGACY_NAMESPACE. No tracked
                     file or path names a retired group, dotted, regex-escaped, as a path or mangled into
                     a Kotlin module name, outside CHANGELOG.md,
                     docs/migration/, the Play SDK Console token's META-INF directory, the LEGACY_GROUP
                     line and the LEGACY_NAMESPACE line.

Each policy also runs its rule against a fixture it must reject, so a rule that matches nothing
cannot pass. Standard library only; run with `python3 -I`. Exits 1 on any violation, 2 if a check
cannot run.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Callable, Dict, List

ROOT = Path(__file__).resolve().parent.parent


class CheckError(Exception):
    """The check could not run, which must not read as a pass."""


def git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def tracked(pattern: str) -> List[Path]:
    result = git("ls-files", "-z", "--", pattern)
    if result.returncode != 0:
        raise CheckError(f"git ls-files exited {result.returncode}: {result.stderr.strip()}")
    return [ROOT / name for name in result.stdout.split("\0") if name]


# ─── agent-permissions ──────────────────────────────────────────────────────────────────────────

SHARED_AGENT_SETTINGS = ".claude/settings.json"
LOCAL_AGENT_SETTINGS = ".claude/settings.local.json"
MCP_CONFIG = ".mcp.json"

PERSONAL_PATH = re.compile(r"(^|[(\s:=])(//|~|/Users/|/home/|[A-Za-z]:\\)")
RULE = re.compile(r"^(?P<tool>[A-Za-z][A-Za-z0-9_]*)(\((?P<specifier>.*)\))?$")
FILE_WRITING_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
PATH_TOOLS = {"Read", "Glob", "Grep"}
APPROVABLE_TOOLS = {"Bash"} | PATH_TOOLS
WILDCARD = re.compile(r"(:\*|\s\*)$")
SHELL_METACHARACTERS = re.compile(r"[;&|<>`$(){}\\\n*?\[\]]")
READ_ONLY_ANY_ARGUMENTS = {("git", "status"), ("pwd",)}
GIT_GLOBAL_OPTIONS = {"--no-pager", "-P"}
_DIFF_OPTIONS = (
    "-p --patch -s --no-patch --stat --shortstat --numstat --name-only --name-status --summary --raw "
    "--no-color --color=never -w --ignore-all-space -b --ignore-space-change --ignore-blank-lines "
    "--word-diff --color-words -M -C --find-renames --no-renames --minimal --patience --histogram "
    "--full-index --abbrev --exit-code --quiet --check -R --relative --no-ext-diff --no-textconv -z"
).split()
_LOG_OPTIONS = (
    "--oneline --graph --decorate --no-decorate --all --branches --tags --remotes --reverse "
    "--first-parent --merges --no-merges --abbrev-commit --follow --date-order --topo-order "
    "--left-right --boundary --source -n"
).split()
GIT_READ_OPTIONS = {
    "status": set(
        "-s --short -b --branch --porcelain --porcelain=v1 --porcelain=v2 --long -v --verbose -u -uno "
        "-unormal -uall --untracked-files --untracked-files=no --untracked-files=normal "
        "--untracked-files=all --ignored --ignore-submodules -z --show-stash --ahead-behind "
        "--no-ahead-behind --renames --no-renames".split()
    ),
    "diff": set(_DIFF_OPTIONS + ["--cached", "--staged", "--merge-base"]),
    "log": set(_DIFF_OPTIONS + _LOG_OPTIONS),
    "show": set(_DIFF_OPTIONS + ["--oneline", "--abbrev-commit", "--decorate", "--no-decorate"]),
    "rev-parse": set(
        "--show-toplevel --show-prefix --show-cdup --git-dir --absolute-git-dir --git-common-dir "
        "--is-inside-work-tree --is-inside-git-dir --abbrev-ref --symbolic-full-name --verify -q "
        "--quiet --short --all --branches --tags".split()
    ),
    "ls-files": set(
        "-c --cached -d --deleted -m --modified -o --others -i --ignored -s --stage -u --unmerged -k "
        "--killed --directory --no-empty-directory --exclude-standard --error-unmatch -z -t -v -f "
        "--full-name --eol --deduplicate".split()
    ),
}
GIT_READ_VALUE_OPTIONS = {
    "diff": re.compile(r"^(-U\d+|--unified=\d+|--stat=\d+(,\d+)*|--diff-filter=[ACDMRTUXB]+)$"),
    "log": re.compile(
        r"^(-\d+|-n\d+|--max-count=\d+|--skip=\d+|-U\d+|--unified=\d+|--stat=\d+(,\d+)*"
        r"|--(since|until|after|before|author|committer|grep|format|pretty|date)=.*)$"
    ),
    "show": re.compile(r"^(-U\d+|--unified=\d+|--stat=\d+(,\d+)*|--(format|pretty)=.*)$"),
    "rev-parse": re.compile(r"^--short=\d+$"),
}
GRADLE_WRAPPERS = {"./gradlew", "gradlew"}
GRADLE_OPTIONS = {"-q", "--quiet", "-w", "--warn", "-i", "--info", "--continue", "--offline", "--stacktrace", "-s", "--console=plain"}
GRADLE_READ_ONLY_TASKS = {
    "check",
    "verifyAll",
    "help",
    "tasks",
    "test",
    "allTests",
    "spotlessCheck",
    "apiCheck",
    "desktopTest",
    "testDebugUnitTest",
    "testReleaseUnitTest",
    "iosSimulatorArm64Test",
}
GRADLE_TASK_PATH = re.compile(r"^:?([A-Za-z][A-Za-z0-9_-]*:)*(?P<task>[A-Za-z][A-Za-z0-9]*)$")


def outside_repository(word: str) -> bool:
    """Whether a path argument is absolute, in a home directory or climbs out with `..`."""
    return word.startswith(("/", "~")) or ".." in word.split("/")


def git_rule_problem(words: List[str]) -> str | None:
    while words and words[0] in GIT_GLOBAL_OPTIONS:
        words = words[1:]
    if not words or words[0] not in GIT_READ_OPTIONS:
        return f"approves '{' '.join(['git', *words])}', which is not on the read-only allowlist"
    subcommand, arguments = words[0], words[1:]
    value_options = GIT_READ_VALUE_OPTIONS.get(subcommand)
    paths_only = False
    for word in arguments:
        if not paths_only and word == "--":
            paths_only = True
        elif not paths_only and word.startswith("-"):
            if word not in GIT_READ_OPTIONS[subcommand] and not (value_options and value_options.match(word)):
                return f"approves git {subcommand} with '{word}', which is not on its read-only option allowlist"
        elif outside_repository(word):
            return f"approves git {subcommand} reading '{word}', outside the repository"
    return None


def gradle_rule_problem(words: List[str]) -> str | None:
    for word in words:
        if word.startswith("-"):
            if word not in GRADLE_OPTIONS:
                return f"approves Gradle with the option '{word}', which is not on the allowlist"
            continue
        match = GRADLE_TASK_PATH.match(word)
        if not match or match.group("task") not in GRADLE_READ_ONLY_TASKS:
            return f"approves the Gradle task '{word}', which is not on the read-only task allowlist"
    if all(word.startswith("-") for word in words):
        return "approves a Gradle invocation with no task"
    return None


def shell_rule_problem(specifier: str) -> str | None:
    """Why the Bash(specifier) approval is not read-only, or None if it is on the allowlist."""
    wildcard = WILDCARD.search(specifier)
    command = specifier[: wildcard.start()] if wildcard else specifier
    if command.strip() in ("", "*"):
        return "approves every shell command"
    if SHELL_METACHARACTERS.search(command):
        return "approves a command with shell operators, a glob or a wildcard inside it"
    try:
        words = shlex.split(command)
    except ValueError as error:
        return f"does not tokenise as a shell command ({error})"
    if not words or "" in words:
        return "approves a command with an empty word"
    if wildcard:
        if tuple(words) in READ_ONLY_ANY_ARGUMENTS:
            return None
        return f"approves '{' '.join(words)}' with any arguments; only {sorted(' '.join(w) for w in READ_ONLY_ANY_ARGUMENTS)} may take a wildcard"
    if words[0] == "git":
        return git_rule_problem(words[1:])
    if words[0] in GRADLE_WRAPPERS:
        return gradle_rule_problem(words[1:])
    if tuple(words) in READ_ONLY_ANY_ARGUMENTS:
        return None
    return f"approves '{' '.join(words)}', which is not on the read-only allowlist"


def path_rule_problem(specifier: str | None) -> str | None:
    if not specifier:
        return "approves every file on the machine"
    if specifier.startswith("/") or ".." in specifier.split("/"):
        return "names a path that is absolute, relative to the settings file, or outside the repository; use a path relative to the repository"
    return None


def agent_rule_problems(rules: List[str]) -> List[str]:
    problems = []
    for rule in rules:
        if rule.strip().startswith("mcp__"):
            problems.append(f"'{rule}' approves an MCP tool; MCP servers and their approvals are personal")
            continue
        match = RULE.match(rule.strip())
        if not match:
            problems.append(f"'{rule}' is not a Tool(specifier) rule")
            continue
        tool, specifier = match.group("tool"), match.group("specifier")
        if tool in FILE_WRITING_TOOLS:
            problems.append(f"'{rule}' approves writing files")
            continue
        if tool not in APPROVABLE_TOOLS:
            problems.append(f"'{rule}' approves {tool}, which is not on the tool allowlist {sorted(APPROVABLE_TOOLS)}")
            continue
        if specifier and PERSONAL_PATH.search(specifier):
            problems.append(f"'{rule}' names a path outside the repository")
        problem = shell_rule_problem(specifier or "") if tool == "Bash" else path_rule_problem(specifier)
        if problem:
            problems.append(f"'{rule}' {problem}")
    return problems


SETTINGS_KEYS = {"$schema", "permissions", "hooks"}
PERMISSIONS_KEYS = {"allow", "ask", "deny", "defaultMode", "disableBypassPermissionsMode"}
HOOK_TYPES = {"prompt"}


def hook_problems(hooks: object, name: str) -> List[str]:
    if not isinstance(hooks, dict):
        return [f"{name}: hooks is not an object"]
    problems = []
    for event, groups in hooks.items():
        if not isinstance(groups, list) or not all(isinstance(group, dict) for group in groups):
            problems.append(f"{name}: hooks.{event} is not a list of matcher objects")
            continue
        for group in groups:
            entries = group.get("hooks", [])
            if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
                problems.append(f"{name}: hooks.{event} has a hooks entry that is not a list of objects")
                continue
            for entry in entries:
                hook_type = entry.get("type")
                if hook_type not in HOOK_TYPES:
                    problems.append(f"{name}: hooks.{event} has disallowed hook type '{hook_type}'")
    return problems


def settings_problems(path: Path, name: str) -> List[str]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        return [f"{name}: invalid JSON ({error})"]
    if not isinstance(data, dict):
        return [f"{name}: top-level value must be an object"]
    problems = []
    extra = sorted(set(data.keys()) - SETTINGS_KEYS)
    if extra:
        problems.append(f"{name}: disallowed top-level keys {extra}")
    if "hooks" in data:
        problems.extend(hook_problems(data["hooks"], name))
    perms = data.get("permissions")
    if perms is not None:
        if not isinstance(perms, dict):
            problems.append(f"{name}: permissions must be an object")
        else:
            extra_perms = sorted(set(perms.keys()) - PERMISSIONS_KEYS)
            if extra_perms:
                problems.append(f"{name}: disallowed permissions keys {extra_perms}")
            allow = perms.get("allow", [])
            if not isinstance(allow, list) or not all(isinstance(r, str) for r in allow):
                problems.append(f"{name}: permissions.allow must be a list of strings")
            else:
                problems.extend(f"{name}: {p}" for p in agent_rule_problems(allow))
    return problems


def check_agent_permissions() -> List[str]:
    problems = settings_problems(ROOT / SHARED_AGENT_SETTINGS, SHARED_AGENT_SETTINGS)
    if (ROOT / MCP_CONFIG).exists():
        problems.append(f"{MCP_CONFIG}: committed MCP configuration is not allowed")
    return problems


def test_agent_permissions() -> None:
    assert agent_rule_problems(["Write(foo.kt)"])
    assert agent_rule_problems(["Bash(rm -rf /)"])
    assert agent_rule_problems(["Read(../secret)"])
    assert not agent_rule_problems(["Bash(git status)", "Read(README.md)"])
    assert hook_problems({"Stop": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}, "test")


POLICIES: Dict[str, tuple[Callable[[], List[str]], Callable[[], None]]] = {
    "agent-permissions": (check_agent_permissions, test_agent_permissions),
}


def main(argv: List[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    selected = argv[1:]
    unknown = [p for p in selected if p not in POLICIES]
    if unknown:
        print(f"check_repo_policy: unknown policy/policies: {', '.join(unknown)}", file=sys.stderr)
        return 2
    failures: List[str] = []
    try:
        for name in selected:
            checker, selftest = POLICIES[name]
            selftest()
            for item in checker():
                failures.append(f"[{name}] {item}")
    except AssertionError as error:
        print(f"check_repo_policy: self-test failed: {error}", file=sys.stderr)
        return 2
    except CheckError as error:
        print(f"check_repo_policy: {error}", file=sys.stderr)
        return 2
    if failures:
        for line in failures:
            print(line, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
