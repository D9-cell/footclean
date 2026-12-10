from __future__ import annotations

import argparse
import bz2
import gzip
import io
import json
import lzma
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO


CHUNK_SIZE = 1024 * 1024
OVERLAP = 2048
ARCHIVE_BUDGET = 128 * 1024 * 1024
ARCHIVE_DEPTH = 3
MARKERS = {
    "coauthor": rb"co-authored-by:[ \t]*[^\r\n]{0,180}?(?:\bclaude\b|@anthropic\.com\b)",
    "session": rb"claude[ -]session[ \t]*:|\bclaude\.ai/code/session[_/-]",
    "bot": rb"\bclaude(?:-code)?\[bot\]",
    "generated": rb"\bgenerated[ \t]+(?:by|with)[ \t]+\[?claude\b",
}
REFERENCES = {
    "tool": rb"\bclaude[ -]code\b|\banthropics/claude-code-action@",
    "domain": rb"\b(?:claude\.ai|anthropic\.com)\b",
}
CODECS = (("utf-16-le", 2), ("utf-16-be", 2), ("utf-32-le", 4), ("utf-32-be", 4))
VENDOR = re.compile(rb"claude|anthropic", re.I)
COMPRESSED = ((b"\x1f\x8b", gzip.GzipFile), (b"BZh", bz2.BZ2File), (b"\xfd7zXZ\x00", lzma.LZMAFile))
READ_ERRORS = (
    OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile,
    tarfile.TarError, lzma.LZMAError, zlib.error,
)
GIT_ENV = {
    **os.environ,
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
}


# Accumulate findings and report incomplete reads separately.
@dataclass
class Report:
    findings: list[dict[str, str | int]] = field(default_factory=list)
    incomplete: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # Record a rule and location without exposing the matched content.
    def add(self, kind: str, rule: str, location: str, offset: int | None = None) -> None:
        finding: dict[str, str | int] = {"kind": kind, "rule": rule, "location": location}
        if offset is not None:
            finding["byte_offset"] = offset
        self.findings.append(finding)

    # Record a file or object the scanner could not fully inspect.
    def skip(self, location: str, reason: str) -> None:
        self.incomplete.append({"location": location, "reason": reason})


# Return the first byte offset for each rule in a window of file content.
def find_matches(data: bytes, pattern: re.Pattern[bytes]) -> dict[str, int]:
    matches: dict[str, int] = {}
    if VENDOR.search(data):
        for match in pattern.finditer(data):
            matches.setdefault(match.lastgroup or "", match.start())
    if b"\0" not in data:
        return matches

    for codec, width in CODECS:
        shift = 0 if codec.endswith("le") else width - 1
        for alignment in range(width):
            lane = data[alignment + shift :: width]
            if not VENDOR.search(lane):
                continue
            normalized = bytearray(lane)
            for index in range(len(lane)):
                unit = data[alignment + index * width : alignment + (index + 1) * width]
                if len(unit) < width or any(unit[:shift] + unit[shift + 1 :]):
                    normalized[index] = 0
            for match in pattern.finditer(normalized):
                start = alignment + match.start() * width
                end = alignment + match.end() * width
                if match.group().decode("latin-1").encode(codec) == data[start:end]:
                    rule = match.lastgroup or ""
                    matches[rule] = min(matches.get(rule, start), start)
    return matches


# Scan an input stream in bounded chunks and report each matching rule once.
def scan_bytes(stream: BinaryIO, location: str, pattern: re.Pattern[bytes], report: Report) -> None:
    seen: set[str] = set()
    previous = b""
    current = stream.read(CHUNK_SIZE)
    position = 0
    while current:
        following = stream.read(CHUNK_SIZE)
        window = previous + current + following[:OVERLAP]
        for rule, offset in find_matches(window, pattern).items():
            if rule not in seen and offset < len(previous) + len(current):
                seen.add(rule)
                kind = "marker" if rule in MARKERS else "reference"
                report.add(kind, rule, location, position - len(previous) + offset)
        position += len(current)
        previous, current = current[-OVERLAP:], following


# Recognize paths used by the tool, including files ignored by Git.
def scan_name(name: str, location: str, report: Report) -> None:
    parts = name.casefold().replace("\\", "/").split("/")
    if ".claude" in parts or parts[-1] in {"claude.md", "claude.local.md"}:
        report.add("marker", "tool-path", location)


# Inspect one archive member using a shared decompression budget.
def scan_member(
    stream: BinaryIO, location: str, pattern: re.Pattern[bytes], report: Report,
    depth: int, budget: list[int],
) -> None:
    with tempfile.SpooledTemporaryFile(max_size=CHUNK_SIZE) as copy:
        while chunk := stream.read(min(CHUNK_SIZE, budget[0] + 1)):
            if len(chunk) > budget[0]:
                budget[0] = 0
                report.skip(location, "archive expansion limit reached")
                return
            budget[0] -= len(chunk)
            copy.write(chunk)
        copy.seek(0)
        scan_stream(copy, location, pattern, report, depth, budget)


# Inspect raw bytes and unpack supported containers without extracting their paths.
def scan_stream(
    stream: BinaryIO, location: str, pattern: re.Pattern[bytes], report: Report,
    depth: int = 0, budget: list[int] | None = None,
) -> None:
    if budget is None:
        budget = [ARCHIVE_BUDGET]
    head = stream.read(512)
    stream.seek(0)
    scan_bytes(stream, location, pattern, report)
    stream.seek(0)

    is_zip = head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))
    is_tar = head[257:262] == b"ustar" or location.casefold().endswith(".tar")
    compression = next((opener for magic, opener in COMPRESSED if head.startswith(magic)), None)
    if not (is_zip or is_tar or compression):
        return
    if depth >= ARCHIVE_DEPTH:
        report.skip(location, "nested archive depth limit reached")
        return

    if is_zip:
        with zipfile.ZipFile(stream) as archive:
            for entry in archive.infolist():
                if entry.is_dir():
                    continue
                member = f"{location}!/{entry.filename}"
                scan_name(entry.filename, member, report)
                if entry.file_size > budget[0]:
                    report.skip(member, "archive expansion limit reached")
                    continue
                try:
                    with archive.open(entry) as source:
                        scan_member(source, member, pattern, report, depth + 1, budget)
                except READ_ERRORS as error:
                    report.skip(member, type(error).__name__)
    elif compression:
        opener = gzip.GzipFile(fileobj=stream) if compression is gzip.GzipFile else compression(stream)
        with opener as source:
            scan_member(source, f"{location}!/decompressed", pattern, report, depth + 1, budget)
    else:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for entry in archive:
                member = f"{location}!/{entry.name}"
                scan_name(entry.name, member, report)
                if entry.size > budget[0]:
                    report.skip(member, "archive expansion limit reached")
                    break
                if entry.isfile() and (source := archive.extractfile(entry)) is not None:
                    with source:
                        scan_member(source, member, pattern, report, depth + 1, budget)


# Run a read-only Git command with lazy fetching and external transports disabled.
def git_command(root: Path, *args: str) -> list[str]:
    return ["git", "--no-pager", "-C", str(root), "-c", "core.fsmonitor=false", *args]


# Read Git output without invoking a shell.
def git(root: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(
        git_command(root, *args), input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=GIT_ENV, check=True,
    ).stdout


# Enumerate tracked and unignored files along with ignored tool-specific paths.
def git_files(root: Path) -> list[Path]:
    files = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    ignored = git(
        root, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--",
        ":(glob,icase)**/.claude/**", ":(glob,icase)**/claude.md", ":(glob,icase)**/claude.local.md",
    )
    paths = {root / os.fsdecode(name) for name in (files + ignored).split(b"\0") if name}
    if (root / ".claude").is_dir():
        paths.add(root / ".claude")
    return sorted(paths)


# Enumerate filesystem entries without traversing Git internals or directory symlinks.
def walk_files(root: Path, report: Report) -> list[Path]:
    paths = []
    for directory, dirs, files in os.walk(
        root, onerror=lambda error: report.skip(str(error.filename), type(error).__name__)
    ):
        dirs[:] = sorted(name for name in dirs if name != ".git")
        paths.extend(Path(directory) / name for name in sorted(files) if name != ".git")
        paths.extend(Path(directory) / name for name in dirs if name.casefold() == ".claude")
    return paths


# Scan each reachable commit message and annotated tag's metadata.
def scan_git_metadata(root: Path, pattern: re.Pattern[bytes], report: Report) -> None:
    commits = git(
        root, "log", "--all", "--no-show-signature", "--no-notes",
        "--format=%H%x00%an <%ae>%n%cn <%ce>%n%B", "-z",
    )
    records = commits.removesuffix(b"\0").split(b"\0") if commits else []
    for object_id, contents in zip(records[::2], records[1::2]):
        scan_bytes(io.BytesIO(contents), f"commit {object_id.decode('ascii')}", pattern, report)
    tags = git(root, "for-each-ref", "--format=%(objecttype) %(objectname) %(refname)", "refs/tags")
    for line in tags.splitlines():
        kind, object_id, name = line.split(b" ", 2)
        scan_name(os.fsdecode(name), f"ref {os.fsdecode(name)}", report)
        if kind == b"tag":
            contents = git(root, "cat-file", "tag", object_id.decode("ascii"))
            scan_bytes(io.BytesIO(contents), f"tag {os.fsdecode(name)}", pattern, report)
    if git(root, "rev-parse", "--is-shallow-repository").strip() == b"true":
        report.notes.append("Shallow checkout. History coverage is limited to locally available commits.")


# Read each unique reachable historical blob through Git's batch interface.
def scan_git_blobs(root: Path, pattern: re.Pattern[bytes], report: Report) -> None:
    objects = git(root, "rev-list", "--objects", "--all")
    entries = git(root, "cat-file", "--batch-check=%(objectname) %(objecttype) %(rest)", data=objects)
    with subprocess.Popen(
        git_command(root, "cat-file", "--batch"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=GIT_ENV,
    ) as process:
        assert process.stdin is not None and process.stdout is not None
        with process.stdin as requests:
            for line in entries.split(b"\n"):
                object_id, _, details = line.partition(b" ")
                kind, _, path = details.partition(b" ")
                if kind == b"missing":
                    report.skip(f"object {object_id.decode('ascii')}", "historical object unavailable locally")
                if kind != b"blob":
                    continue
                location = f"blob {object_id.decode('ascii')} {os.fsdecode(path)}".rstrip()
                scan_name(os.fsdecode(path), location, report)
                requests.write(object_id + b"\n")
                requests.flush()
                header = process.stdout.readline().split()
                if len(header) == 2 and header[1] == b"missing":
                    report.skip(location, "historical blob unavailable locally")
                    continue
                if len(header) != 3 or header[1] != b"blob":
                    raise ValueError("unexpected Git object header")
                remaining = int(header[2])
                with tempfile.SpooledTemporaryFile(max_size=CHUNK_SIZE) as blob:
                    while remaining:
                        chunk = process.stdout.read(min(CHUNK_SIZE, remaining))
                        if not chunk:
                            raise EOFError("incomplete Git object")
                        blob.write(chunk)
                        remaining -= len(chunk)
                    process.stdout.read(1)
                    blob.seek(0)
                    try:
                        scan_stream(blob, location, pattern, report)
                    except READ_ERRORS as error:
                        report.skip(location, type(error).__name__)
        if process.wait():
            report.skip(str(root), "Git object reader failed")


# Inspect the requested file or folder and any Git history in the checkout.
def scan(target: Path, args: argparse.Namespace, pattern: re.Pattern[bytes], report: Report) -> None:
    is_checkout = target.is_dir() and (target / ".git").exists()
    is_bare = target.is_dir() and (target / "HEAD").is_file() and (target / "objects").is_dir()
    is_repo = is_checkout or is_bare
    if args.history_files and not is_repo:
        report.skip(str(target), "--history-files requires a Git checkout root or bare repository")

    try:
        if is_repo:
            scan_git_metadata(target, pattern, report)
            if args.history_files or is_bare:
                scan_git_blobs(target, pattern, report)
        if is_bare:
            return
        if is_checkout and not args.all_files:
            paths = git_files(target)
        else:
            paths = walk_files(target, report) if target.is_dir() else [target]
    except (subprocess.SubprocessError, OSError, EOFError, ValueError) as error:
        report.skip(str(target), f"Git scan failed ({type(error).__name__})")
        if is_bare:
            return
        paths = walk_files(target, report) if target.is_dir() else [target]

    root = target if target.is_dir() else target.parent
    if target.is_dir() and target.name.casefold() == ".claude":
        scan_name(target.name, str(target), report)
    for path in paths:
        name = str(path.relative_to(root))
        scan_name(name if target.is_dir() else str(target), name, report)
        try:
            if not path.resolve().is_relative_to(root) or path.is_symlink() or not path.is_file():
                if path == target and not path.is_dir() and not path.is_symlink():
                    report.skip(name, "input is missing or is not a regular file")
                continue
            with path.open("rb") as file:
                scan_stream(file, name, pattern, report)
        except READ_ERRORS as error:
            report.skip(name, type(error).__name__)


# Compile the marker and reference rules shared by scanning and cleanup.
def build_pattern(mentions: bool = False) -> re.Pattern[bytes]:
    rules = MARKERS | REFERENCES
    if mentions:
        rules["mention"] = rb"\b(?:claude|anthropic)\b"
    expressions = [b"(?P<" + name.encode() + b">" + value + b")" for name, value in rules.items()]
    return re.compile(b"|".join(expressions), re.I)


# Parse options, run the audit, and report whether the scan finished with findings.
def main() -> int:
    parser = argparse.ArgumentParser(
        prog="footclean-scan",
        description="Scan local files and Git history for explicit Claude Code attribution and references.",
        epilog="Exit codes: 0 clean, 1 findings, 2 incomplete or invalid input. Never contacts a remote.",
    )
    parser.add_argument("target", type=Path, help="Local checkout root, bare repository, folder, or file")
    parser.add_argument("--history-files", action="store_true", help="Inspect historical Git file blobs")
    parser.add_argument("--all-files", action="store_true", help="Include all ignored checkout files")
    parser.add_argument("--mentions", action="store_true", help="Include standalone vendor and tool names")
    parser.add_argument("--json", action="store_true", help="Emit a machine-readable report")
    args = parser.parse_args()

    report = Report()
    scan(args.target.resolve(), args, build_pattern(args.mentions), report)
    if args.json:
        print(json.dumps(vars(report), indent=2))
    else:
        for finding in report.findings:
            offset = f":{finding['byte_offset']}" if "byte_offset" in finding else ""
            print(f"{str(finding['kind']).upper()} {finding['rule']} {finding['location']!r}{offset}")
        for entry in report.incomplete:
            print(f"INCOMPLETE {entry['location']!r} ({entry['reason']})", file=sys.stderr)
        for note in report.notes:
            print(note, file=sys.stderr)
        print(f"{len(report.findings)} finding(s), {len(report.incomplete)} incomplete input(s)")
    return 2 if report.incomplete else int(bool(report.findings))


if __name__ == "__main__":
    raise SystemExit(main())
