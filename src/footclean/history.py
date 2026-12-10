from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path


# Rewrite reachable Git objects inside the staging copy.
class History:
    # Keep the staging repository and content cleanup rules together.
    def __init__(
        self, root: Path, remove_name: Callable[[str], bool],
        clean_file: Callable[[str, bytes], bytes], clean_message: Callable[[bytes], bytes],
        candidates: set[bytes], strip_invisible: bool,
    ) -> None:
        self.root = root
        self.remove_name = remove_name
        self.clean_file = clean_file
        self.clean_message = clean_message
        self.candidates = candidates
        self.strip_invisible = strip_invisible
        self.trees: dict[bytes, bytes] = {}
        self.blobs: dict[tuple[str, bytes], bytes] = {}
        self.objects: dict[bytes, bytes] = {}
        self.signatures_removed = 0

    # Invoke Git with local paths, transports, and hooks controlled by the cleanup.
    def git(self, *args: str, data: bytes | None = None) -> bytes:
        env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
        return subprocess.run(
            ["git", "--no-pager", "-C", str(self.root), "-c", f"core.hooksPath={os.devnull}",
             "-c", "core.fsmonitor=false", "-c", "gc.auto=0", *args],
            input=data, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
        ).stdout

    # Confirm Git data and the working tree belong to the staging copy.
    def verify_isolation(self) -> bool:
        git_dir = self.root / ".git"
        bare = not git_dir.exists()
        if bare:
            git_dir = self.root
        if git_dir.is_symlink() or not git_dir.is_dir():
            raise ValueError("linked worktrees and external Git directories require a standalone copy")
        for path in git_dir.rglob("*"):
            if path.is_symlink():
                raise ValueError("Git data contains symlinks")
        for relative in ("commondir", "objects/info/alternates", "objects/info/http-alternates", "shallow"):
            if (git_dir / relative).exists():
                raise ValueError(f"standalone, full Git data required ({relative} found)")
        if (git_dir / "worktrees").is_dir() and any((git_dir / "worktrees").iterdir()):
            raise ValueError("Git has linked worktrees")
        for relative in ("rebase-merge", "rebase-apply", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_START"):
            if (git_dir / relative).exists():
                raise ValueError(f"Git operation in progress ({relative} found)")
        actual = Path(os.fsdecode(self.git("rev-parse", "--absolute-git-dir").rstrip(b"\n")))
        if actual.resolve() != git_dir or (not bare and Path(os.fsdecode(
            self.git("rev-parse", "--show-toplevel").rstrip(b"\n")
        )).resolve() != self.root):
            raise ValueError("Git points outside the staging copy")
        return bare

    # Clean a tracked file blob only when its path or scan findings call for it.
    def blob(self, name: str, object_id: bytes, force: bool = False) -> bytes:
        key = (name, object_id)
        if key not in self.blobs:
            new_id = object_id
            if force or self.strip_invisible or object_id in self.candidates:
                size = int(self.git("cat-file", "-s", object_id.decode()))
                if size <= 32 * 1024 * 1024:
                    original = self.git("cat-file", "blob", object_id.decode())
                    changed = self.clean_file(name, original)
                    if changed != original:
                        new_id = self.git("hash-object", "-t", "blob", "-w", "--stdin", data=changed).strip()
            self.blobs[key] = new_id
        return self.blobs[key]

    # Replace only affected tree entries and keep other object IDs intact.
    def tree(self, object_id: bytes) -> bytes:
        if object_id not in self.trees:
            original = self.git("ls-tree", "-z", object_id.decode())
            entries = []
            for entry in original.split(b"\0")[:-1]:
                header, name = entry.split(b"\t", 1)
                mode, kind, child = header.split()
                filename = os.fsdecode(name)
                if kind != b"commit" and self.remove_name(filename):
                    continue
                if kind == b"tree":
                    child = self.tree(child)
                elif mode.startswith(b"100"):
                    child = self.blob(filename, child)
                entries.append(b" ".join((mode, kind, child)) + b"\t" + name + b"\0")
            changed = b"".join(entries)
            self.trees[object_id] = (
                self.git("mktree", "-z", "--missing", data=changed).strip() if changed != original else object_id
            )
        return self.trees[object_id]

    # Rewrite a commit or annotated tag while retaining its identity and dates.
    def rewrite_object(self, object_id: bytes, kind: str) -> bytes:
        if object_id in self.objects:
            return self.objects[object_id]
        if kind == "tree":
            return self.tree(object_id)
        if kind not in {"commit", "tag"}:
            return object_id

        original = self.git("cat-file", kind, object_id.decode())
        header, separator, message = original.partition(b"\n\n")
        fields = re.split(rb"\n(?! )", header)
        changed_fields = []
        for field in fields:
            key, _, value = field.partition(b" ")
            if key == b"tree":
                field = key + b" " + self.tree(value)
            elif key == b"parent":
                field = key + b" " + self.objects[value]
            elif key == b"object":
                target_kind = next(item.removeprefix(b"type ").decode() for item in fields if item.startswith(b"type "))
                field = key + b" " + self.rewrite_object(value, target_kind)
            changed_fields.append(field)

        tag_signature = re.search(rb"(?m)^-----BEGIN (?:PGP |SSH |SIGNED )", message) if kind == "tag" else None
        body = message[:tag_signature.start()] if tag_signature else message
        changed_body = self.clean_message(body)
        if changed_fields == fields and changed_body == body:
            self.objects[object_id] = object_id
            return object_id

        kept = [field for field in changed_fields if not field.startswith((b"gpgsig ", b"gpgsig-sha256 ", b"mergetag "))]
        self.signatures_removed += len(changed_fields) - len(kept) + int(tag_signature is not None)
        changed = b"\n".join(kept) + separator + changed_body
        new_id = self.git("hash-object", "-t", kind, "-w", "--stdin", data=changed).strip()
        self.objects[object_id] = new_id
        return new_id

    # Apply Git object and staged file changes without checking out a tree.
    def run(self) -> dict[str, int]:
        bare = self.verify_isolation()
        staged = b"" if bare else self.git("ls-files", "--stage", "-z")
        index_updates = []
        for entry in staged.split(b"\0")[:-1]:
            header, name = entry.split(b"\t", 1)
            mode, object_id, stage = header.split()
            if stage != b"0":
                raise ValueError("Git index has unresolved conflicts")
            filename = os.fsdecode(name)
            if mode == b"160000":
                continue
            if any(self.remove_name(part) for part in filename.split("/")):
                index_updates.append(b"0 " + b"0" * len(object_id) + b"\t" + name + b"\0")
            elif mode.startswith(b"100"):
                new_id = self.blob(Path(filename).name, object_id, force=True)
                if new_id != object_id:
                    index_updates.append(mode + b" " + new_id + b"\t" + name + b"\0")

        refs = self.git("for-each-ref", "--format=%(objectname) %(objecttype) %(refname) %(symref)")
        for object_id in self.git("rev-list", "--all", "--reverse", "--topo-order").splitlines():
            self.rewrite_object(object_id, "commit")

        updates = []
        for line in refs.splitlines():
            object_id, kind, name, symbolic = line.split(b" ", 3)
            if symbolic:
                continue
            new_id = self.rewrite_object(object_id, kind.decode())
            if new_id != object_id:
                updates.append(b"update " + name + b" " + new_id + b" " + object_id + b"\n")
        head = (self.root / ("HEAD" if bare else ".git/HEAD")).read_bytes().strip()
        if head in self.objects and self.objects[head] != head:
            updates.append(b"update HEAD " + self.objects[head] + b" " + head + b"\n")
        if updates:
            self.git("update-ref", "--no-deref", "-m", "Local footprint cleanup", "--stdin", data=b"".join(updates))
        if index_updates:
            self.git("update-index", "-z", "--index-info", data=b"".join(index_updates))
        return {
            "updated_refs": len(updates), "updated_index_entries": len(index_updates),
            "rewritten_commits_and_tags": sum(old != new for old, new in self.objects.items()),
            "removed_signature_fields": self.signatures_removed,
        }
