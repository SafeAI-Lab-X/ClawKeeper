"""Read-only artifact integrity checks; never infer general safety or sum suites.

Usage: python -m experiments.raps.report_checks --report path.md --junit path.xml
       --manifest evaluation/manifest.json --checksums path/SHA256SUMS --root .
Hashes in manifests/checksum lists are relative to --root. Markdown links are
relative to their report. Anchors, external URLs and Markdown code are ignored.
Only explicit inline/reference Markdown links are checked, not backtick paths.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import unquote, urlsplit

_HASH = re.compile(r"[0-9a-fA-F]{64}\Z")
_LINK = re.compile(r"!?\[[^\]]*\]\(\s*(<[^>]+>|[^\s)]+)(?:\s+[^)]*)?\)")
_REFERENCE = re.compile(r"^\s*\[[^\]]+\]:\s*(<[^>]+>|\S+)", re.MULTILINE)


def check_links(path: Path) -> dict:
    text = path.read_text()
    text = re.sub(r"```.*?```|~~~.*?~~~", "", text, flags=re.DOTALL)
    text = re.sub(r"`[^`]+`", "", text)
    checked, missing = [], []
    for raw in sorted(set(_LINK.findall(text) + _REFERENCE.findall(text))):
        target = raw.strip("<>")
        split = urlsplit(target)
        if split.scheme or split.netloc or not split.path:
            continue
        local = Path(unquote(split.path))
        # Codex local file links may append a source line number.
        local = Path(re.sub(r":\d+$", "", str(local)))
        resolved = local if local.is_absolute() else path.parent / local
        checked.append(target)
        if not resolved.exists():
            missing.append({"link": target, "resolved": str(resolved.resolve())})
    return {"path": str(path), "local_links_checked": len(checked), "missing": missing,
            "scope": "explicit Markdown path existence only; anchors and contents not validated"}


def junit_summary(path: Path) -> dict:
    root = ET.parse(path).getroot()
    suites = []
    for index, suite in enumerate(root.iter("testsuite")):
        # Direct cases avoid double-counting nested suites within this file.
        cases = suite.findall("testcase")
        if not cases and suite.findall("testsuite"):
            continue
        failed = sum(case.find("failure") is not None for case in cases)
        errors = sum(case.find("error") is not None for case in cases)
        skipped = sum(case.find("skipped") is not None for case in cases)
        suites.append({"index": index, "name": suite.get("name"), "testcases": len(cases),
                       "passed": len(cases) - failed - errors - skipped,
                       "failed": failed, "errors": errors, "skipped": skipped,
                       "time_seconds": suite.get("time")})
    return {"path": str(path), "suites": suites,
            "scope": "each recorded suite separately; overlap across files is not summed"}


def check_hashes(entries: dict[str, str], root: Path) -> dict:
    failures = []
    for name, expected in entries.items():
        path = root / name
        if not isinstance(expected, str) or not _HASH.fullmatch(expected):
            failures.append({"path": name, "status": "invalid_expected_hash"})
        elif not path.is_file():
            failures.append({"path": name, "status": "missing"})
        else:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != expected.lower():
                failures.append({"path": name, "status": "mismatch", "actual": actual})
    return {"checked": len(entries), "failures": failures}


def checksum_file(path: Path, root: Path) -> dict:
    entries = {}
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2:  # noqa: PLR2004 -- checksum format is digest plus path
            raise ValueError(f"invalid SHA256SUMS line {number}")
        digest, filename = parts
        filename = filename.removeprefix("*")
        if filename in entries:
            raise ValueError(f"duplicate checksum path at line {number}")
        entries[filename] = digest
    return {"path": str(path), **check_hashes(entries, root)}


def manifest_hashes(path: Path, root: Path) -> dict:
    document = json.loads(path.read_text())
    groups = []

    def visit(value, location="$"):
        if not isinstance(value, dict):
            return
        for key, nested in value.items():
            if key in {"files_sha256", "source_sha256", "artifact_sha256"} and isinstance(nested, dict):
                groups.append({"field": f"{location}.{key}", **check_hashes(nested, root)})
            elif isinstance(nested, dict):
                visit(nested, f"{location}.{key}")

    visit(document)
    return {"path": str(path), "hash_groups": groups,
            "unverified": [] if groups else ["no supported explicit file-hash mapping found"]}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    for flag in ("report", "junit", "manifest", "checksums"):
        parser.add_argument(f"--{flag}", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    output = {"scope": "file integrity and recorded test counts; not a security acceptance verdict",
              "reports": [], "junit": [], "manifests": [], "checksums": [], "errors": []}
    jobs = [("reports", args.report, check_links), ("junit", args.junit, junit_summary),
            ("manifests", args.manifest, lambda p: manifest_hashes(p, args.root)),
            ("checksums", args.checksums, lambda p: checksum_file(p, args.root))]
    for key, paths, function in jobs:
        for path in paths:
            try:
                output[key].append(function(path))
            except (OSError, ValueError, ET.ParseError) as exc:
                output["errors"].append({"path": str(path), "error": str(exc)})
    output["integrity_issues"] = (
        len(output["errors"]) + sum(len(r["missing"]) for r in output["reports"])
        + sum(len(r["failures"]) for r in output["checksums"])
        + sum(len(group["failures"]) for r in output["manifests"] for group in r["hash_groups"])
        + sum(len(r["unverified"]) for r in output["manifests"]))
    print(json.dumps(output, indent=2, ensure_ascii=False))
    return int(bool(output["integrity_issues"]))


if __name__ == "__main__":
    raise SystemExit(main())
