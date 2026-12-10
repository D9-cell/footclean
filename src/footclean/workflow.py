from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import scanner
from .content import MAX_EDIT_BYTES, clean_file, clean_prose, decode_text, is_prose, remove_name
from .history import History
from .terminal import display_location, print_findings, proposed_action, styled


# Identify a standalone checkout or a bare Git repository.
def is_repository(path: Path) -> bool:
    return path.is_dir() and ((path / ".git").exists() or (
        (path / "HEAD").is_file() and (path / "objects").is_dir() and (path / "refs").is_dir()
    ))


# Run the scanner with historical and ignored-file coverage where applicable.
def audit(path: Path, target_name: str, strip_invisible: bool) -> dict:
    report = scanner.Report()
    args = argparse.Namespace(history_files=is_repository(path), all_files=True)
    scanner.scan(path, args, scanner.build_pattern(), report)
    if path.is_file() and path.name != target_name:
        for entry in report.findings + report.incomplete:
            location = str(entry["location"])
            if location == path.name or location.startswith(f"{path.name}!/"):
                entry["location"] = target_name + location[len(path.name):]
    if path.is_dir() and args.history_files and not (path / ".git").exists():
        return vars(report)
    for directory, dirs, files in os.walk(path):
        if Path(directory) != path and (".git" in dirs or ".git" in files):
            report.skip(str(Path(directory).relative_to(path)), "nested Git checkout requires its own cleanup")
        dirs[:] = [name for name in dirs if name != ".git"]
    if strip_invisible:
        paths = scanner.walk_files(path, report) if path.is_dir() else [path]
        for item in paths:
            name = item.name if path.is_dir() else target_name
            location = str(item.relative_to(path)) if path.is_dir() else target_name
            if item.is_symlink() or not item.is_file() or not is_prose(name):
                continue
            try:
                if item.stat().st_size <= MAX_EDIT_BYTES:
                    text, _ = decode_text(item.read_bytes())
                    if "\0" not in text and clean_prose(text, True) != clean_prose(text, False):
                        report.add("marker", "invisible-character", location)
            except UnicodeError:
                continue
            except OSError as error:
                report.skip(location, type(error).__name__)
    return vars(report)


# Record entry identities and timestamps to catch changes during staging.
def snapshot(path: Path) -> dict[Path, tuple[int, ...]]:
    result = {}
    pending = [path]
    while pending:
        entry = pending.pop()
        info = entry.lstat()
        result[entry.relative_to(path)] = (
            info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
        )
        if stat.S_ISDIR(info.st_mode):
            pending.extend(entry.iterdir())
    return result


# Clean working files and drop Claude-specific paths from the staging copy.
def clean_working_copy(stage: Path, target: Path, before: dict, strip_invisible: bool) -> list[dict[str, str]]:
    actions = []
    if is_repository(stage) and not (stage / ".git").exists():
        return actions
    findings = {str(hit["location"]).split("!/", 1)[0] for hit in before["findings"]}
    pending = list(stage.iterdir()) if stage.is_dir() else [stage]
    while pending:
        path = pending.pop()
        name = path.name if stage.is_dir() else target.name
        location = str(path.relative_to(stage)) if stage.is_dir() else target.name
        if name == ".git":
            continue
        if path != stage and not path.is_symlink() and is_repository(path):
            continue
        if path != stage and remove_name(name):
            if path.is_symlink() or not path.is_dir():
                path.unlink()
            else:
                shutil.rmtree(path)
            actions.append({"action": "remove tool-specific path", "location": location})
        elif not path.is_symlink() and path.is_dir():
            pending.extend(path.iterdir())
        elif not path.is_symlink() and path.is_file() and (strip_invisible or location in findings):
            if path.stat().st_size > MAX_EDIT_BYTES:
                continue
            original = path.read_bytes()
            cleaned = clean_file(name, original, strip_invisible)
            if cleaned != original:
                mode = stat.S_IMODE(path.stat().st_mode)
                if not mode & stat.S_IWUSR:
                    path.chmod(mode | stat.S_IWUSR)
                try:
                    path.write_bytes(cleaned)
                finally:
                    path.chmod(mode)
                actions.append({"action": "clean explicit attribution or text markers", "location": location})
    return actions


# Exchange the names and restore the original if the second rename fails.
def replace(source: Path, replacement: Path, backup: Path) -> None:
    if backup.exists() or backup.is_symlink():
        raise FileExistsError(f"backup path already exists: {backup}")
    source.rename(backup)
    try:
        replacement.rename(source)
    except OSError:
        backup.rename(source)
        raise


# Persist a uniquely named audit report beside the original target.
def save_report(target: Path, report: dict) -> Path:
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=target.parent, prefix=f"{target.name}.footprint-report-",
        suffix=".json", delete=False,
    ) as output:
        json.dump(report, output, indent=2)
        output.write("\n")
        return Path(output.name)


# Stage and validate changes before placing the cleaned copy at the original path.
def clean_target(target: Path, stage: Path, previous: Path, args: argparse.Namespace, color: bool) -> int:
    report: dict = {"target": str(target), "stage": str(stage), "previous": str(previous), "status": "scanning"}
    result = 2
    title = styled(f"Footclean · {'Preview' if args.dry_run else 'Cleanup'}", "1;36", color)
    print(f"{title}\nTarget  {display_location(str(target))}", flush=True)
    try:
        state = snapshot(target)
        before = audit(target, target.name, args.strip_invisible)
        report["before"] = before
        report["plan"] = [finding | {"proposed_action": proposed_action(finding, target)} for finding in before["findings"]]
        print_findings("Findings", report["plan"], before["incomplete"], color)
        if args.strip_invisible or any(not item["proposed_action"].startswith("review") for item in report["plan"]):
            next_label = styled("Next", "1;32", color)
            print(f"\n{next_label}  Verify the cleaned copy and keep the original as a .previous backup.", flush=True)
        if args.dry_run or (not before["findings"] and not args.strip_invisible):
            report["status"] = "preview" if args.dry_run else "no changes"
            return 2 if before["incomplete"] else int(bool(before["findings"]))

        for path in (stage, previous):
            if path.exists() or path.is_symlink():
                raise FileExistsError(f"sibling path already exists: {path}")
        if target.is_dir():
            shutil.copytree(target, stage, symlinks=True)
        else:
            shutil.copy2(target, stage)
        actions = clean_working_copy(stage, target, before, args.strip_invisible)
        report["actions"] = actions
        history_changes = 0
        if is_repository(stage):
            candidates = {str(hit["location"]).split(" ", 2)[1].encode() for hit in before["findings"]
                          if str(hit["location"]).startswith("blob ")}
            history = History(
                stage, remove_name, lambda name, data: clean_file(name, data, args.strip_invisible),
                lambda message: clean_prose(message.decode("utf-8", "surrogateescape"), args.strip_invisible)
                .encode("utf-8", "surrogateescape"), candidates, args.strip_invisible,
            ).run()
            report["history"] = history
            history_changes = history["updated_refs"] + history["updated_index_entries"]
        after = audit(stage, target.name, args.strip_invisible)
        if not target.is_dir() and remove_name(target.name):
            after["findings"].append({"kind": "marker", "rule": "tool-path", "location": target.name})
        if target.is_dir() and target.name.casefold() == ".claude":
            after["findings"].append({"kind": "marker", "rule": "tool-path", "location": target.name})
        report["after"] = after
        remaining = bool(after["findings"] or after["incomplete"])
        if not actions and not history_changes:
            if stage.is_dir():
                shutil.rmtree(stage)
            else:
                stage.unlink()
            report["status"] = "no supported changes"
            print(f"\n{styled('Result', '1;33', color)}  No supported changes")
            if remaining:
                print_findings("Needs review", after["findings"], after["incomplete"], color)
            return 2 if remaining else 0
        if snapshot(target) != state:
            raise ValueError("the original changed during cleanup; the staging copy was kept")
        replace(target, stage, previous)
        result = 2 if remaining else 0
        report["status"] = "replaced with remaining findings" if remaining else "replaced"
        result_label = styled("Result", "1;33" if remaining else "1;32", color)
        print(f"\n{result_label}  {'Cleaned with findings to review' if remaining else 'Cleanup complete'}")
        print(f"Backup  {display_location(str(previous))}")
        if remaining:
            print_findings("Needs review", after["findings"], after["incomplete"], color)
    except (OSError, ValueError, subprocess.SubprocessError, shutil.Error) as error:
        report["status"] = "cleanup stopped"
        report["error"] = str(error) if not isinstance(error, subprocess.SubprocessError) else "local Git command failed"
        print(f"{styled('Cleanup stopped', '1;31', color)} ({report['error']})", file=sys.stderr)
    finally:
        print(f"\n{styled('Report', '1;36', color)}  {display_location(str(save_report(target, report)))}")
    return result
