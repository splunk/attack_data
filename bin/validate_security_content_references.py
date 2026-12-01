#!/usr/bin/env python3
"""Check Security Content detection test data against Attack Data descriptors."""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

import yaml


REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
DATASETS_DIRECTORY = REPOSITORY_ROOT / "datasets"


@dataclass
class DetectionReference:
    path: str
    source: str
    sourcetype: str
    detections: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    details: str
    detections: tuple[str, ...] = ()
    source: str = ""
    sourcetype: str = ""
    descriptor_entries: tuple[str, ...] = ()


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def canonical_dataset_path(value: Any) -> str | None:
    """Return a repository-relative path for a local Attack Data reference."""
    if not isinstance(value, str) or not value.strip():
        return None

    parsed = urlparse(value.strip())
    raw_path = unquote(parsed.path)
    marker = "/datasets/"
    marker_index = raw_path.find(marker)
    if marker_index >= 0:
        raw_path = raw_path[marker_index + 1 :]
    elif raw_path.startswith("datasets/"):
        pass
    else:
        return None

    normalized = PurePosixPath(raw_path).as_posix()
    if normalized.startswith("../") or normalized == "..":
        return None
    return normalized


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def load_attack_data_index() -> tuple[dict[str, list[tuple[str, str, str]]], list[str]]:
    index: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
    errors: list[str] = []
    descriptors = sorted(
        [*DATASETS_DIRECTORY.rglob("*.yml"), *DATASETS_DIRECTORY.rglob("*.yaml")]
    )

    for descriptor in descriptors:
        if descriptor.name.lower().startswith("template"):
            continue
        relative_descriptor = descriptor.relative_to(REPOSITORY_ROOT).as_posix()
        try:
            document = load_yaml(descriptor)
        except (OSError, UnicodeError, yaml.YAMLError) as error:
            errors.append(f"{relative_descriptor}: could not read YAML: {' '.join(str(error).splitlines())}")
            continue

        if not isinstance(document, dict) or "author" not in document:
            continue
        for item in as_list(document.get("datasets")):
            if not isinstance(item, dict):
                continue
            data_path = canonical_dataset_path(item.get("path"))
            if data_path is None:
                continue
            index[data_path].append(
                (
                    str(item.get("source", "")),
                    str(item.get("sourcetype", "")),
                    relative_descriptor,
                )
            )

    return index, errors


def is_deprecated(document: dict[str, Any], detection_file: Path) -> bool:
    if str(document.get("status", "")).strip().casefold() == "deprecated":
        return True
    return any(part.casefold() == "deprecated" for part in detection_file.parts)


def collect_detection_references(security_content_dir: Path) -> tuple[list[DetectionReference], int, list[str]]:
    detection_files = sorted(
        [*security_content_dir.rglob("*.yml"), *security_content_dir.rglob("*.yaml")]
    )
    references: dict[tuple[str, str, str], DetectionReference] = {}
    parse_errors: list[str] = []
    detection_count = 0

    for detection_file in detection_files:
        relative_detection = detection_file.relative_to(security_content_dir.parent).as_posix()
        try:
            document = load_yaml(detection_file)
        except (OSError, UnicodeError, yaml.YAMLError) as error:
            parse_errors.append(
                f"{relative_detection}: could not read YAML: {' '.join(str(error).splitlines())}"
            )
            continue

        if not isinstance(document, dict) or is_deprecated(document, detection_file):
            continue

        tests = as_list(document.get("tests"))
        if not tests:
            continue
        detection_count += 1

        for test in tests:
            if not isinstance(test, dict):
                continue
            for attack_data in as_list(test.get("attack_data")):
                if not isinstance(attack_data, dict):
                    continue
                data_path = canonical_dataset_path(attack_data.get("data"))
                if data_path is None:
                    continue
                source = attack_data.get("source")
                sourcetype = attack_data.get("sourcetype")
                if not isinstance(source, str) or not source.strip():
                    parse_errors.append(
                        f"{relative_detection}: test attack_data for {data_path} has no source"
                    )
                    continue
                if not isinstance(sourcetype, str) or not sourcetype.strip():
                    parse_errors.append(
                        f"{relative_detection}: test attack_data for {data_path} has no sourcetype"
                    )
                    continue

                key = (data_path, source.strip(), sourcetype.strip())
                reference = references.setdefault(
                    key,
                    DetectionReference(data_path, source.strip(), sourcetype.strip()),
                )
                reference.detections.add(relative_detection)

    return list(references.values()), detection_count, parse_errors


def compare_references(
    references: list[DetectionReference],
    attack_data_index: dict[str, list[tuple[str, str, str]]],
) -> list[Finding]:
    findings: list[Finding] = []
    for reference in references:
        entries = attack_data_index.get(reference.path, [])
        if not entries:
            payload_exists = (REPOSITORY_ROOT / reference.path).is_file()
            detail = (
                "file exists in Attack Data but has no YAML entry"
                if payload_exists
                else "file and YAML entry are both missing from Attack Data"
            )
            findings.append(
                Finding(
                    "MISSING YAML ENTRY",
                    reference.path,
                    detail,
                    tuple(sorted(reference.detections)),
                    reference.source,
                    reference.sourcetype,
                )
            )
            continue

        if not any(
            source == reference.source and sourcetype == reference.sourcetype
            for source, sourcetype, _ in entries
        ):
            descriptor_entries = tuple(
                sorted(
                    f"{descriptor}: source={source!r}, sourcetype={sourcetype!r}"
                    for source, sourcetype, descriptor in entries
                )
            )
            findings.append(
                Finding(
                    "METADATA MISMATCH",
                    reference.path,
                    "source and/or sourcetype differ from the Attack Data YAML",
                    tuple(sorted(reference.detections)),
                    reference.source,
                    reference.sourcetype,
                    descriptor_entries,
                )
            )
    return findings


def find_descriptor_for_path(data_path: str) -> tuple[Path | None, str | None]:
    """Find one unambiguous dataset descriptor beside a payload file."""
    payload = REPOSITORY_ROOT / data_path
    candidates: list[Path] = []
    for descriptor in sorted(
        [*payload.parent.glob("*.yml"), *payload.parent.glob("*.yaml")]
    ):
        if descriptor.name.lower().startswith("template"):
            continue
        try:
            document = load_yaml(descriptor)
        except (OSError, UnicodeError, yaml.YAMLError):
            continue
        if isinstance(document, dict) and "author" in document and isinstance(document.get("datasets"), list):
            candidates.append(descriptor)

    matching_name = [path for path in candidates if path.stem.casefold() == payload.parent.name.casefold()]
    if len(matching_name) == 1:
        return matching_name[0], None
    if len(candidates) == 1:
        return candidates[0], None
    if not candidates:
        return None, "no dataset descriptor was found beside the payload"
    return None, "multiple descriptors are present, so the target is ambiguous"


def append_dataset_entry(descriptor: Path, entry: dict[str, str]) -> None:
    """Append a dataset entry while preserving the descriptor's existing text."""
    original = descriptor.read_text(encoding="utf-8")
    document = yaml.safe_load(original)
    if not isinstance(document, dict) or not isinstance(document.get("datasets"), list):
        raise ValueError(f"{descriptor} does not have a datasets list")

    target_path = canonical_dataset_path(entry["path"])
    if any(
        isinstance(item, dict) and canonical_dataset_path(item.get("path")) == target_path
        for item in document["datasets"]
    ):
        return

    lines = original.splitlines()
    datasets_index = next(
        (index for index, line in enumerate(lines) if line.startswith("datasets:") and not line.startswith(" ")),
        None,
    )
    if datasets_index is None:
        raise ValueError(f"{descriptor} has no top-level datasets key")

    next_key_index = next(
        (
            index
            for index in range(datasets_index + 1, len(lines))
            if lines[index] and not lines[index][0].isspace()
            and ":" in lines[index]
            and not lines[index].lstrip().startswith("#")
        ),
        len(lines),
    )
    serialized = yaml.safe_dump({"datasets": [entry]}, sort_keys=False, allow_unicode=True).splitlines()[1:]
    insert_lines = serialized
    if next_key_index == len(lines) and lines and not lines[-1].strip():
        while next_key_index > datasets_index + 1 and not lines[next_key_index - 1].strip():
            next_key_index -= 1

    lines[next_key_index:next_key_index] = insert_lines
    newline = "\r\n" if "\r\n" in original else "\n"
    updated = newline.join(lines)
    if original.endswith(("\n", "\r")):
        updated += newline
    descriptor.write_text(updated, encoding="utf-8", newline="")


def apply_missing_entry_fixes(findings: list[Finding]) -> tuple[list[str], list[str]]:
    """Add safe, unambiguous missing entries for payloads present in the checkout."""
    by_path: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        if finding.kind == "MISSING YAML ENTRY":
            by_path[finding.path].append(finding)

    fixed: list[str] = []
    skipped: list[str] = []
    for data_path, path_findings in sorted(by_path.items()):
        payload = REPOSITORY_ROOT / data_path
        if not payload.is_file():
            skipped.append(f"{data_path}: payload file is absent from this checkout")
            continue

        metadata = {(item.source, item.sourcetype) for item in path_findings}
        if len(metadata) != 1:
            skipped.append(f"{data_path}: detections expect conflicting source/sourcetype values")
            continue

        descriptor, reason = find_descriptor_for_path(data_path)
        if descriptor is None:
            skipped.append(f"{data_path}: {reason}")
            continue

        source, sourcetype = next(iter(metadata))
        entry = {
            "name": PurePosixPath(data_path).stem,
            "path": f"/{data_path}",
            "sourcetype": sourcetype,
            "source": source,
        }
        try:
            append_dataset_entry(descriptor, entry)
        except (OSError, UnicodeError, ValueError, yaml.YAMLError) as error:
            skipped.append(f"{data_path}: could not update {descriptor}: {error}")
            continue
        fixed.append(f"{data_path} -> {descriptor.relative_to(REPOSITORY_ROOT).as_posix()}")

    return fixed, skipped


def print_table(title: str, headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    print(f"\n{title} ({len(rows)})")
    print("-" * (len(title) + len(str(len(rows))) + 3))
    widths = [max(len(headers[index]), *(len(row[index]) for row in rows)) for index in range(len(headers))]

    def format_row(row: tuple[str, ...]) -> str:
        return "| " + " | ".join(value.ljust(widths[index]) for index, value in enumerate(row)) + " |"

    print(format_row(headers))
    print("| " + " | ".join("-" * width for width in widths) + " |")
    for row in rows:
        print(format_row(row))


def print_missing_entry_table(findings: list[Finding]) -> None:
    rows = [
        (
            finding.path,
            finding.source,
            finding.sourcetype,
            finding.details,
            f"{len(finding.detections)} detection(s)",
        )
        for finding in findings
    ]
    print_table(
        "Missing YAML entries",
        ("Data path", "Source", "Sourcetype", "Payload status", "Used by"),
        rows,
    )


def print_metadata_mismatch_table(findings: list[Finding]) -> None:
    rows = [
        (
            finding.path,
            f"{finding.source} / {finding.sourcetype}",
            f"{len(finding.descriptor_entries)} YAML entry/entries",
            f"{len(finding.detections)} detection(s)",
        )
        for finding in findings
    ]
    print_table(
        "Metadata mismatches",
        ("Data path", "Security Content expects", "Attack Data has", "Used by"),
        rows,
    )
    for number, finding in enumerate(findings, start=1):
        print(f"\n[{number}] {finding.path}")
        print("    Current Attack Data entries:")
        for entry in finding.descriptor_entries:
            print(f"      - {entry}")
        print("    Detected in:")
        for detection in finding.detections:
            print(f"      - {detection}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare active Security Content test data with Attack Data YAML entries.",
        epilog=(
            "Examples:\n"
            "  %(prog)s --security-content-dir /path/to/security_content\n"
            "  %(prog)s --security-content-dir /path/to/security_content/detections"
        ),
    )
    parser.add_argument(
        "--security-content-dir",
        type=Path,
        default=REPOSITORY_ROOT / "security_content" / "detections",
        help="Path to the Security Content repository root or its detections directory.",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Add missing entries when the payload exists and one descriptor can be identified safely.",
    )
    args = parser.parse_args()

    security_content_dir = args.security_content_dir
    if (security_content_dir / "detections").is_dir():
        security_content_dir = security_content_dir / "detections"

    if not security_content_dir.is_dir():
        print(f"Security Content detections directory not found: {security_content_dir}", file=sys.stderr)
        return 2

    attack_data_index, attack_data_errors = load_attack_data_index()
    references, detection_count, detection_errors = collect_detection_references(
        security_content_dir
    )
    findings = compare_references(references, attack_data_index)
    fixed: list[str] = []
    skipped_fixes: list[str] = []
    if args.fix:
        if attack_data_errors:
            skipped_fixes.append(
                "Auto-fix was skipped because one or more Attack Data YAML files could not be read."
            )
        else:
            fixed, skipped_fixes = apply_missing_entry_fixes(findings)
            if fixed:
                attack_data_index, attack_data_errors = load_attack_data_index()
                findings = compare_references(references, attack_data_index)
    all_errors = attack_data_errors + detection_errors

    print("Security Content test data cross-check")
    print("=" * 39)
    print(f"Active detections scanned: {detection_count}")
    print(f"Unique test data references: {len(references)}")
    print(f"Missing YAML entries: {sum(item.kind == 'MISSING YAML ENTRY' for item in findings)}")
    print(f"Metadata mismatches: {sum(item.kind == 'METADATA MISMATCH' for item in findings)}")
    print(f"YAML or metadata errors: {len(all_errors)}")

    missing_entries = [item for item in findings if item.kind == "MISSING YAML ENTRY"]
    metadata_mismatches = [item for item in findings if item.kind == "METADATA MISMATCH"]
    if missing_entries:
        print_missing_entry_table(missing_entries)
    if metadata_mismatches:
        print_metadata_mismatch_table(metadata_mismatches)
    if all_errors:
        print("\nRead/metadata errors\n=====================")
        for error in all_errors:
            print(f"  - {error}")

    if fixed:
        print(f"\nAuto-fix applied {len(fixed)} dataset entr{'y' if len(fixed) == 1 else 'ies'}:")
        for item in fixed:
            print(f"  - {item}")
    if skipped_fixes:
        print("\nAuto-fix skipped:")
        for item in skipped_fixes:
            print(f"  - {item}")
    if missing_entries and not args.fix:
        print("\nTip: rerun with --fix to add missing entries when the payload and target descriptor are unambiguous.")
    elif missing_entries and args.fix:
        print("\nTip: review the remaining missing entries above; auto-fix only changed safe, unambiguous cases.")

    if findings or all_errors:
        return 1
    print("Result: all active Security Content test data matches Attack Data YAML entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
