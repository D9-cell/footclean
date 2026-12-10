from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .terminal import styled
from .workflow import clean_target, replace


# Run preview, cleanup, or rollback without overwriting an earlier backup.
def main() -> int:
    parser = argparse.ArgumentParser(
        prog="footclean", description="Clean a local file or folder and keep its previous version beside it."
    )
    parser.add_argument("target", nargs="?", type=Path, help="File or folder to clean. Prompts in a terminal if omitted.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Scan and report without copying or replacing the target")
    mode.add_argument("--rollback", action="store_true", help="Restore the .previous version and keep the current copy")
    parser.add_argument("--strip-invisible", action="store_true", help="Remove selected invisible characters from prose")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="Control terminal colors")
    args = parser.parse_args()
    color = args.color == "always" or (
        args.color == "auto" and sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    )
    if args.target is None:
        if not sys.stdin.isatty():
            parser.error("provide the target file or folder")
        try:
            entered = input("Enter the target file or folder path\n> ")
        except (EOFError, KeyboardInterrupt):
            return 2
        if not entered.strip():
            parser.error("provide the target file or folder")
        args.target = Path(entered)
    request = args.target.expanduser().absolute()
    target = request.resolve()
    if request.is_symlink() or not target.name or target.name == ".git":
        parser.error("use a regular file or a repository root, folder, or bare clone")
    if not (target.is_file() or target.is_dir()) and (not args.rollback or target.exists()):
        parser.error("target must be an existing regular file or folder")
    stage = target.with_name(f"{target.name}.cleaned")
    previous = target.with_name(f"{target.name}.previous")
    lock = target.with_name(f".{target.name}.footprint-lock")
    try:
        lock.mkdir()
        try:
            if args.rollback:
                if previous.is_symlink() or not previous.exists():
                    raise ValueError(f"matching previous version required: {previous}")
                if not target.exists():
                    previous.rename(target)
                    print(f"{styled('Restored', '1;32', color)} {target}")
                    return 0
                if target.is_dir() != previous.is_dir():
                    raise ValueError(f"matching previous version required: {previous}")
                replace(target, previous, stage)
                print(f"{styled('Restored', '1;32', color)} {target}\nCleaned version kept at {stage}")
                return 0
            return clean_target(target, stage, previous, args, color)
        finally:
            lock.rmdir()
    except (ValueError, OSError) as error:
        print(f"{styled('Operation stopped', '1;31', color)} ({error})", file=sys.stderr)
        return 2
