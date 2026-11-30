#!/usr/bin/env python3
"""Summarise one scripts/verify.sh run.

Reads build/verify/run.json, then only the JUnit XML, Paparazzi failure images and desktop
screenshot diffs written after the run started. Prints a per-module, per-target table and every
failure, writes build/verify/summary.md and summary.json, and exits 1 (RED) when Gradle failed, a
test failed or errored, a test let an exception escape on another thread, a requested target ran
zero tests (skipped tests do not count), a requested target has nothing to check, a --full run's
publish step left a coordinate out of its scratch repository, or the local gitleaks scan found or
failed. A scan that could not run (no gitleaks on PATH) is shown, not passed.

With --self-test it instead runs its publish check against fixture repositories and exits 1 if the
check misjudges one; the lint target runs that as :checkVerifyReportRules.

Standard library only; run with `python3 -I`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCREENSHOT_MODULE = "cameraKScreenshotTests"
SAMPLE_MODULE = "Sample"
TASK_TARGETS = {
    "desktopTest": "desktop",
    "testDebugUnitTest": "android",
    "iosSimulatorArm64Test": "ios",
}
TEST_TARGETS = ("desktop", "android", "ios", "screenshots", "sample")
LINT_CHECKS_FILE = ROOT / "build" / "verify" / "lint-checks.txt"
TASK_EVIDENCE = {
    "sample": [
        ":Sample:compileKotlinDesktop",
        ":Sample:assembleDebug",
        ":Sample:compileKotlinIosSimulatorArm64",
        ":Sample:compileKotlinIosArm64",
    ],
}
COMPILE_EVIDENCE = {
    "android": ["compileReleaseKotlinAndroid"],
    "ios": ["compileKotlinIosArm64"],
}
UNCAUGHT = re.compile(r'^Exception in thread "[^"]*" (.*)$', re.MULTILINE)


@dataclass
class Cell:
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0


@dataclass
class Failure:
    module: str
    target: str
    test: str
    kind: str
    first_line: str


@dataclass
class Report:
    cells: dict[tuple[str, str], Cell] = field(default_factory=dict)
    failures: list[Failure] = field(default_factory=list)
    stale_files: int = 0
    unreadable: list[str] = field(default_factory=list)
    uncaught: list[Failure] = field(default_factory=list)

    def cell(self, module: str, target: str) -> Cell:
        return self.cells.setdefault((module, target), Cell())


def first_line(text: str | None) -> str:
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:300]
    return "(no message)"


def target_for(module: str, task_dir: str, classname: str) -> str | None:
    if module == SCREENSHOT_MODULE:
        return "screenshots"
    if module == SAMPLE_MODULE:
        return "sample" if task_dir in TASK_TARGETS else None
    target = TASK_TARGETS.get(task_dir)
    if target == "desktop" and ".screenshots." in f".{classname}.":
        return "screenshots"
    return target


def parse_results(modules: list[str], start: float, report: Report) -> None:
    for module in modules:
        results_dir = ROOT / module / "build" / "test-results"
        if not results_dir.is_dir():
            continue
        for xml_path in sorted(results_dir.rglob("*.xml")):
            task_dir = xml_path.relative_to(results_dir).parts[0]
            if xml_path.stat().st_mtime < start:
                report.stale_files += 1
                continue
            try:
                root = ET.parse(xml_path).getroot()
            except ET.ParseError as error:
                report.unreadable.append(f"{xml_path.relative_to(ROOT)}: {error}")
                continue
            suites = [root] if root.tag == "testsuite" else root.iter("testsuite")
            for suite in suites:
                suite_target = target_for(module, task_dir, suite.get("name", "")) or task_dir
                for err in suite.iter("system-err"):
                    for match in UNCAUGHT.finditer(err.text or ""):
                        report.uncaught.append(
                            Failure(module, suite_target, suite.get("name", "?"), "uncaught", match.group(0)[:300])
                        )
                for case in suite.iter("testcase"):
                    classname = case.get("classname", "")
                    target = target_for(module, task_dir, classname)
                    if target is None:
                        continue
                    cell = report.cell(module, target)
                    cell.tests += 1
                    name = f"{classname}.{case.get('name', '?')}"
                    for kind in ("failure", "error"):
                        node = case.find(kind)
                        if node is not None:
                            if kind == "failure":
                                cell.failures += 1
                            else:
                                cell.errors += 1
                            report.failures.append(
                                Failure(module, target, name, kind, first_line(node.get("message") or node.text))
                            )
                    if case.find("skipped") is not None:
                        cell.skipped += 1


def fresh_files(directory: Path, start: float, pattern: str = "*.png") -> list[str]:
    if not directory.is_dir():
        return []
    return sorted(str(p.relative_to(ROOT)) for p in directory.rglob(pattern) if p.stat().st_mtime >= start)


def gradle_error_excerpt(log: Path) -> list[str]:
    if not log.is_file():
        return [f"Gradle log {log} is missing"]
    lines = log.read_text(errors="replace").splitlines()
    excerpt: list[str] = [line for line in lines if line.startswith("e: ")][:20]
    for index, line in enumerate(lines):
        if line.startswith("* What went wrong:"):
            block = []
            for follow in lines[index + 1 : index + 12]:
                if follow.startswith("* Try:"):
                    break
                block.append(follow)
            excerpt.extend(line for line in block if line.strip())
    return excerpt[:40] or [line for line in lines[-15:] if line.strip()]


def credential_hygiene_excerpt(log: Path) -> list[str]:
    if not log.is_file():
        return []
    lines = log.read_text(errors="replace").splitlines()
    for index, line in enumerate(lines):
        if "Credential hygiene check failed" in line:
            block: list[str] = []
            for follow in lines[index + 1 : index + 200]:
                text = follow.strip()
                if not text:
                    continue
                block.append(text if text.startswith(("ok ", "FAIL", "ERROR", "credential hygiene:")) else "  " + text)
                if text.startswith("credential hygiene:"):
                    break
            return block
    return []


def secret_scan_status(scan: dict) -> tuple[str, str | None]:
    status, detail = scan.get("status", "not requested"), scan.get("detail", "")
    if status == "not run":
        return f"not run ({detail})", None
    if status == "clean":
        return "ran over full history: no findings", None
    if status == "leaks":
        try:
            count = len(json.loads(Path(detail).read_text()))
        except (OSError, ValueError) as error:
            return f"found leaks; report {detail} unreadable: {error}", f"gitleaks found leaks; report unreadable: {error}"
        report = os.path.relpath(detail, ROOT)
        return f"{count} finding(s), values redacted, in `{report}`", f"gitleaks found {count} secret(s) in history"
    return f"failed: {detail}", f"gitleaks failed: {detail}"


def lint_check_list(start: float) -> tuple[list[str], str | None]:
    try:
        if LINT_CHECKS_FILE.stat().st_mtime < start:
            return [], f"the build did not write {LINT_CHECKS_FILE.relative_to(ROOT)} in this run"
        checks = [line.strip() for line in LINT_CHECKS_FILE.read_text().splitlines() if line.strip()]
    except OSError as error:
        return [], f"cannot read the build's lint check list: {error.strerror}"
    if not checks:
        return [], f"{LINT_CHECKS_FILE.relative_to(ROOT)} lists no lint check"
    return checks, None


PUBLISHED_COORDINATES_FILE = ROOT / "build" / "verify" / "published-coordinates.json"
PUBLISHED_TARGETS = ("android", "desktop", "iosarm64", "iossimulatorarm64")
RESOURCE_ARTIFACTS = ("camerak-ocr-tessdata-eng",)


def publish_problems(repo: Path, expected: dict) -> list[str]:
    group_dir = repo.joinpath(*expected["group"].split("."))
    version = expected["version"]
    problems: list[str] = []

    def require(artifact: str, extensions: tuple[str, ...]) -> None:
        for extension in extensions:
            path = group_dir / artifact / version / f"{artifact}-{version}.{extension}"
            if not path.is_file():
                problems.append(f"{expected['group']}:{artifact}:{version} has no .{extension}")

    for artifact, targets in sorted(expected["modules"].items()):
        if sorted(targets) != sorted(PUBLISHED_TARGETS):
            problems.append(f"{artifact} builds the targets {sorted(targets)}, not {list(PUBLISHED_TARGETS)}")
        require(artifact, ("module", "pom"))
        for target in PUBLISHED_TARGETS:
            require(f"{artifact}-{target}", ("module", "pom"))
    resources = expected.get("resourceArtifacts", [])
    if sorted(resources) != sorted(RESOURCE_ARTIFACTS):
        problems.append(f"the build publishes the resource artifacts {sorted(resources)}, not {list(RESOURCE_ARTIFACTS)}")
    for artifact in RESOURCE_ARTIFACTS:
        require(artifact, ("module", "pom", "jar"))
    require(expected["bom"], ("module", "pom"))
    return problems


def write_publication(repo: Path, group: str, artifact: str, version: str, extensions: tuple[str, ...]) -> None:
    directory = repo.joinpath(*group.split("."), artifact, version)
    directory.mkdir(parents=True, exist_ok=True)
    for extension in extensions:
        (directory / f"{artifact}-{version}.{extension}").write_text("{}\n" if extension == "module" else "<project/>\n")


def publish_check_self_test() -> list[str]:
    group, version = "io.example", "2.0"
    every_target = ["android", "desktop", "iosarm64", "iossimulatorarm64"]
    problems: list[str] = []
    with tempfile.TemporaryDirectory() as scratch:
        def repository(
            name: str,
            targets: list[str],
            resource: tuple[str, ...] = ("module", "pom", "jar"),
        ) -> Path:
            repo = Path(scratch) / name
            for artifact in ("lib", "bom"):
                write_publication(repo, group, artifact, version, ("module", "pom"))
            for artifact in RESOURCE_ARTIFACTS:
                write_publication(repo, group, artifact, version, resource)
            for target in targets:
                write_publication(repo, group, f"lib-{target}", version, ("module", "pom"))
            return repo

        def expected(targets: list[str], resources: tuple[str, ...] = RESOURCE_ARTIFACTS) -> dict:
            return {
                "group": group,
                "version": version,
                "modules": {"lib": targets},
                "resourceArtifacts": list(resources),
                "bom": "bom",
            }

        found = publish_problems(repository("complete", every_target), expected(every_target))
        if found:
            problems.append(f"a complete repository is rejected: {found}")
        no_ios = ["android", "desktop"]
        found = publish_problems(repository("no-ios", no_ios), expected(no_ios))
        if not any("lib-iosarm64" in p for p in found) or not any("lib-iossimulatorarm64" in p for p in found):
            problems.append(f"a module that dropped its iOS targets is accepted: {found}")
        found = publish_problems(repository("no-jar", every_target, ("module", "pom")), expected(every_target))
        if len(found) != len(RESOURCE_ARTIFACTS) or not all(p.endswith("has no .jar") for p in found):
            problems.append(f"a resource artifact without its .jar is misjudged: {found}")
        found = publish_problems(repository("unlisted", every_target), expected(every_target, ()))
        if len(found) != 1 or "resource artifacts" not in found[0]:
            problems.append(f"a build that no longer lists a resource artifact is misjudged: {found}")
    return problems


def executed_tasks(log: Path) -> set[str]:
    if not log.is_file():
        return set()
    pattern = re.compile(r"^> Task (\S+)")
    return {m.group(1) for line in log.read_text(errors="replace").splitlines() if (m := pattern.match(line))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--run", default=str(ROOT / "build" / "verify" / "run.json"))
    parser.add_argument("--self-test", action="store_true", help="check the publish check against fixtures")
    args = parser.parse_args()
    if args.self_test:
        misjudged = publish_check_self_test()
        for problem in misjudged:
            print(f"verify_report self-test: {problem}")
        if not misjudged:
            print("verify_report self-test: OK")
        return 1 if misjudged else 0

    run = json.loads(Path(args.run).read_text())
    start = float(run["start_epoch"])
    modules: list[str] = run["modules"]
    targets: list[str] = run["targets"]
    log = Path(run["log"])
    gradle_exit = run.get("gradle_exit")
    record = bool(run.get("record"))

    scanned = (
        modules
        + ([SCREENSHOT_MODULE] if "cameraK" in modules else [])
        + ([SAMPLE_MODULE] if "sample" in targets else [])
    )
    report = Report()
    parse_results(scanned, start, report)

    expected: list[tuple[str, str]] = []
    for module in modules:
        for target in ("desktop", "android", "ios"):
            if target in targets:
                expected.append((module, target))
    if "screenshots" in targets and "cameraK" in modules:
        expected += [("cameraK", "screenshots"), (SCREENSHOT_MODULE, "screenshots")]
    if "sample" in targets:
        expected.append((SAMPLE_MODULE, "sample"))
    for key in expected:
        report.cell(*key)

    problems: list[str] = []
    if gradle_exit is None:
        problems.append("Gradle did not finish (no exit code recorded)")
    elif gradle_exit != 0:
        problems.append(f"Gradle exited with {gradle_exit}")
    checked = {target for _, target in expected} | {t for t in [*TASK_EVIDENCE, "lint"] if t in targets}
    for target in targets:
        if target not in checked:
            problems.append(f"{target}: requested but nothing to run for modules {', '.join(modules)}")
    for module, target in expected:
        cell = report.cells[(module, target)]
        if cell.tests - cell.skipped == 0:
            skipped = f" ({cell.skipped} skipped)" if cell.skipped else ""
            problems.append(f"{module} / {target}: requested but ran 0 tests{skipped}")
    total = Cell()
    for cell in report.cells.values():
        total.tests += cell.tests
        total.failures += cell.failures
        total.errors += cell.errors
        total.skipped += cell.skipped
    if total.failures or total.errors:
        problems.append(f"{total.failures} test failure(s), {total.errors} error(s)")
    if report.uncaught:
        problems.append(f"{len(report.uncaught)} exception(s) escaped on a background thread while tests passed")
    for path in report.unreadable:
        problems.append(f"unreadable result file {path}")

    tasks = executed_tasks(log)
    task_checks: dict[str, str] = {}
    evidence_by_target = dict(TASK_EVIDENCE)
    if "lint" in targets:
        lint_checks, lint_problem = lint_check_list(start)
        if lint_problem:
            task_checks["lint"] = lint_problem
            problems.append(f"lint: {lint_problem}")
        else:
            evidence_by_target["lint"] = lint_checks
    for target, evidence in evidence_by_target.items():
        if target not in targets:
            continue
        missing = [task for task in evidence if task not in tasks]
        task_checks[target] = f"ran ({len(evidence)} tasks)" if not missing else "did not run: " + ", ".join(missing)
        if missing:
            problems.append(f"{target}: requested but {task_checks[target]}")
    for target, names in COMPILE_EVIDENCE.items():
        if target not in targets:
            continue
        evidence = [f":{module}:{name}" for module in modules for name in names]
        key = f"{target} compile (release/device)"
        missing = [task for task in evidence if task not in tasks]
        task_checks[key] = "ran" if not missing else "did not run: " + ", ".join(missing)
        if missing:
            problems.append(f"{key}: requested but {task_checks[key]}")

    publish_repo = run.get("publish_repo")
    publish_missing: list[str] = []
    if publish_repo:
        try:
            if PUBLISHED_COORDINATES_FILE.stat().st_mtime < start:
                raise OSError(0, f"the build did not write {PUBLISHED_COORDINATES_FILE.relative_to(ROOT)} in this run")
            expected_coordinates = json.loads(PUBLISHED_COORDINATES_FILE.read_text())
        except (OSError, ValueError) as error:
            reason = getattr(error, "strerror", None) or str(error)
            task_checks["publish"] = f"cannot check: {reason}"
            problems.append(f"publish: cannot check published coordinates: {reason}")
        else:
            publish_missing = publish_problems(Path(publish_repo), expected_coordinates)
            if publish_missing:
                task_checks["publish"] = f"missing {len(publish_missing)} artifact(s)"
                problems.extend(f"publish: {item}" for item in publish_missing)
            else:
                task_checks["publish"] = f"verified ({len(expected_coordinates.get('modules', {}))} modules)"

    scan_line, scan_problem = secret_scan_status(run.get("secret_scan", {}))
    if scan_problem:
        problems.append(scan_problem)

    paparazzi_failures = fresh_files(ROOT / SCREENSHOT_MODULE / "build" / "paparazzi" / "failures", start)
    desktop_diffs = fresh_files(ROOT / "build" / "verify" / "desktop-screenshot-diffs", start)
    for image_path in paparazzi_failures + desktop_diffs:
        problems.append(f"screenshot diff: {image_path}")

    out_dir = ROOT / "build" / "verify"
    out_dir.mkdir(parents=True, exist_ok=True)
    verdict = "RED" if problems else "GREEN"

    lines = [
        f"# Verify Summary ({verdict})",
        "",
        f"- Gradle exit: `{gradle_exit}`",
        f"- Secret scan: {scan_line}",
    ]
    for key, status in task_checks.items():
        lines.append(f"- {key}: {status}")
    lines.extend([
        "",
        "| Module | Target | Tests | Failures | Errors | Skipped |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ])
    for (module, target), cell in sorted(report.cells.items()):
        lines.append(f"| {module} | {target} | {cell.tests} | {cell.failures} | {cell.errors} | {cell.skipped} |")
    if problems:
        lines.extend(["", "## Problems", *(f"- {item}" for item in problems)])
    if report.failures or report.uncaught:
        lines.extend(["", "## Failures"])
        for fail in report.failures + report.uncaught:
            lines.append(f"- [{fail.module}/{fail.target}] `{fail.test}` ({fail.kind}): {fail.first_line}")
    if gradle_exit not in (0, None):
        hygiene = credential_hygiene_excerpt(log)
        if hygiene:
            lines.extend(["", "## Credential Hygiene", *hygiene])
        excerpt = gradle_error_excerpt(log)
        if excerpt:
            lines.extend(["", "## Gradle Error Excerpt", *excerpt])

    summary_md = "\n".join(lines) + "\n"
    (out_dir / "summary.md").write_text(summary_md)
    (out_dir / "summary.json").write_text(
        json.dumps(
            {
                "verdict": verdict,
                "gradle_exit": gradle_exit,
                "record": record,
                "problems": problems,
                "task_checks": task_checks,
                "secret_scan": scan_line,
                "totals": {
                    "tests": total.tests,
                    "failures": total.failures,
                    "errors": total.errors,
                    "skipped": total.skipped,
                    "uncaught": len(report.uncaught),
                },
                "paparazzi_failures": paparazzi_failures,
                "desktop_screenshot_diffs": desktop_diffs,
                "publish_missing": publish_missing,
            },
            indent=2,
        )
        + "\n"
    )

    print(summary_md, end="")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
