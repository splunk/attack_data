#!/usr/bin/env python3
"""Check that file paths in dataset YAML files exist in this repository."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIRECTORY = REPOSITORY_ROOT / "datasets"


@dataclass(frozen=True)
class Finding:
    location: str
    referenced_path: str
    issue: str


def find_path_values(value: Any):
    """Yield every value stored under a ``path`` key in a YAML structure."""
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "path":
                yield child
            else:
                yield from find_path_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from find_path_values(child)


def resolve_reference(reference: str, yaml_file: Path) -> Path:
    """Resolve repository-rooted and YAML-relative dataset paths."""
    if PureWindowsPath(reference).is_absolute():
        raise ValueError("Windows absolute paths are not repository paths")

    # Dataset descriptors conventionally use /datasets/...; the leading slash
    # is repository-rooted, not an operating-system filesystem path.
    normalized = reference.replace("\\", "/")
    if normalized.startswith("/datasets/"):
        candidate = REPOSITORY_ROOT / normalized.lstrip("/")
    elif normalized.startswith("datasets/"):
        candidate = REPOSITORY_ROOT / normalized
    elif normalized.startswith("/"):
        candidate = REPOSITORY_ROOT / normalized.lstrip("/")
    else:
        candidate = yaml_file.parent / normalized

    root = REPOSITORY_ROOT.resolve()
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root):
        raise ValueError("path resolves outside the repository")
    return resolved


def inspect_yaml_files() -> tuple[int, int, list[Finding]]:
    yaml_files = sorted(
        yaml_file
        for yaml_file in [
            *DATASETS_DIRECTORY.rglob("*.yml"),
            *DATASETS_DIRECTORY.rglob("*.yaml"),
        ]
        if not yaml_file.name.lower().startswith("template")
    )
    reference_count = 0
    findings: list[Finding] = []
    referenced_files: set[Path] = set()

    for yaml_file in yaml_files:
        relative_yaml = yaml_file.relative_to(REPOSITORY_ROOT).as_posix()
        try:
            with yaml_file.open(encoding="utf-8") as stream:
                document = yaml.safe_load(stream)
        except (OSError, UnicodeError, yaml.YAMLError) as error:
            message = " ".join(str(error).splitlines())
            findings.append(Finding(relative_yaml, "—", f"could not read YAML: {message}"))
            continue

        if not isinstance(document, dict):
            continue

        references_in_yaml: dict[Path, str] = {}
        for value in find_path_values(document):
            reference_count += 1
            if not isinstance(value, str) or not value.strip():
                findings.append(Finding(relative_yaml, repr(value), "path must be a non-empty string"))
                continue

            try:
                target = resolve_reference(value.strip(), yaml_file)
            except ValueError as error:
                findings.append(Finding(relative_yaml, value, str(error)))
                continue

            if target in references_in_yaml:
                findings.append(
                    Finding(
                        relative_yaml,
                        value,
                        f"duplicate reference (already listed as {references_in_yaml[target]})",
                    )
                )
            else:
                references_in_yaml[target] = value

            if not target.is_file():
                findings.append(Finding(relative_yaml, value, "file does not exist"))
            else:
                referenced_files.add(target)

    yaml_read_errors = any(item.issue.startswith("could not read YAML:") for item in findings)
    if not yaml_read_errors:
        data_files = {
            path.resolve()
            for path in DATASETS_DIRECTORY.rglob("*")
            if path.is_file()
            and path.suffix.lower() not in {".yml", ".yaml"}
            and path.name != ".gitkeep"
        }
        unreferenced_files = sorted(data_files - referenced_files)
        for path in unreferenced_files:
            findings.append(
                Finding(
                    "—",
                    path.relative_to(REPOSITORY_ROOT).as_posix(),
                    "file is not referenced by any YAML path",
                )
            )

    return len(yaml_files), reference_count, findings


def print_findings(findings: list[Finding]) -> None:
    headers = ("Descriptor / file", "Referenced path", "Issue")
    rows = [(item.location, item.referenced_path, item.issue) for item in findings]
    widths = [max(len(headers[index]), *(len(row[index]) for row in rows)) for index in range(3)]

    def format_row(row: tuple[str, str, str]) -> str:
        return "  " + "  |  ".join(value.ljust(widths[index]) for index, value in enumerate(row))

    print(format_row(headers))
    print("  " + "--".join("-" * width for width in widths))
    for row in rows:
        print(format_row(row))


def main() -> int:
    yaml_count, reference_count, findings = inspect_yaml_files()
    print("Dataset file reference check")
    print("=" * 28)
    print(f"YAML files scanned: {yaml_count}")
    print(f"Dataset paths checked: {reference_count}")

    if findings:
        unreferenced_count = sum("file is not referenced" in item.issue for item in findings)
        duplicate_count = sum(item.issue.startswith("duplicate reference") for item in findings)
        print(f"Duplicate references: {duplicate_count}")
        print(f"Unreferenced data files: {unreferenced_count}")
        print(f"Other path issues: {len(findings) - unreferenced_count - duplicate_count}")
        if any(item.issue.startswith("could not read YAML:") for item in findings):
            print("Unreferenced file check skipped because a YAML file could not be read.")
        print()
        print_findings(findings)
        return 1

    print("Duplicate references: 0")
    print("Unreferenced data files: 0")
    print("Result: all referenced files exist")
    return 0


if __name__ == "__main__":
    sys.exit(main())
