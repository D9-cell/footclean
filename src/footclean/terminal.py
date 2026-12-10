from __future__ import annotations

import re
from pathlib import Path

from .content import OFFICE_EXTENSIONS, is_prose


FINDING_LABELS = {
    "coauthor": "Co-author trailer",
    "session": "Session link",
    "bot": "Bot identifier",
    "generated": "Generation notice",
    "tool": "Tool reference",
    "domain": "Vendor reference",
    "tool-path": "Tool settings path",
    "invisible-character": "Invisible character",
}
FINDING_GROUPS = {
    "history": ("Git history", "1;36"),
    "settings": ("Tool settings", "1;35"),
    "files": ("File contents", "1;94"),
    "invisible": ("Invisible characters", "1;96"),
    "review": ("Manual review", "1;33"),
}
SCAN_ISSUE_LABELS = {
    "BadZipFile": "Invalid or unreadable ZIP archive",
    "PermissionError": "Permission denied",
    "FileNotFoundError": "File not found",
    "EOFError": "Unexpected end of file",
}


# Describe the available cleanup for a reported location.
def proposed_action(finding: dict, target: Path) -> str:
    location = str(finding["location"])
    rule = finding["rule"]
    if location.startswith(("commit ", "tag ")):
        return "remove supported attribution and session links from Git messages"
    if location.startswith("ref "):
        return "review the branch or tag name"
    if rule == "tool-path":
        return "remove Claude settings and instruction files" if target.is_dir() else "review the original filename"
    if rule == "invisible-character":
        return "remove selected invisible characters from supported prose"
    if location.startswith("blob "):
        location = location.split(" ", 2)[-1]
    name = location.split("!/", 1)[0]
    if is_prose(name):
        return "clean attribution and supported references in prose"
    if Path(name).suffix.casefold() in {".py", ".pyw"}:
        return "clean attribution in Python comments"
    if Path(name).suffix.casefold() in OFFICE_EXTENSIONS | {".zip"}:
        return "clean supported archive fields or members"
    return "review this content manually"


# Format commit IDs and paths for the terminal while keeping full IDs in the report.
def display_location(location: str) -> str:
    commit = re.fullmatch(r"commit ([0-9a-f]{40}|[0-9a-f]{64})", location)
    if commit:
        return f"Commit {commit[1][:12]}"
    return location if location.isprintable() else repr(location)


# Apply a terminal emphasis style when color is enabled.
def styled(text: str, code: str, color: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if color else text


# Choose the category that describes where a finding came from or how to handle it.
def finding_group(finding: dict) -> str:
    location = str(finding["location"])
    if str(finding.get("proposed_action", "")).startswith("review") or location.startswith("ref "):
        return "review"
    if finding["rule"] == "tool-path":
        return "settings"
    if location.startswith(("commit ", "tag ", "blob ")):
        return "history"
    if finding["rule"] == "invisible-character":
        return "invisible"
    return "files"


# Show categories, grouped locations, and the actions that apply to each group.
def print_findings(title: str, findings: list[dict], incomplete: list[dict], color: bool) -> None:
    locations = {str(finding["location"]) for finding in findings}
    count = len(findings)
    place_count = len(locations)
    place = "commit" if locations and all(location.startswith("commit ") for location in locations) else "location"
    summary = (f"{count} {'match' if count == 1 else 'matches'} across "
               f"{place_count} {place}{'' if place_count == 1 else 's'}") if count else "No matches"
    lines = [f"\n{styled(title, '1', color)} · {summary}"]
    groups: dict[str, list[dict]] = {}
    for finding in findings:
        groups.setdefault(finding_group(finding), []).append(finding)
    action_label = styled("Action", "1;32", color)
    for group, (heading, tone) in FINDING_GROUPS.items():
        entries = groups.get(group)
        if not entries:
            continue
        grouped: dict[str, dict[str, None]] = {}
        for entry in entries:
            rule = str(entry["rule"])
            grouped.setdefault(str(entry["location"]), {})[FINDING_LABELS.get(rule, rule)] = None
        lines.append(f"\n  {styled(heading, tone, color)} · {len(grouped)} {'item' if len(grouped) == 1 else 'items'}")
        actions = dict.fromkeys(str(entry["proposed_action"]) for entry in entries if "proposed_action" in entry)
        for action in actions:
            label = styled("Action", "1;33", color) if group == "review" else action_label
            lines.append(f"    {label}  {action[0].upper()}{action[1:]}.")
        if actions and (group == "history" or (group == "settings" and any(
            location.startswith("blob ") for location in grouped
        ))):
            lines.append(f"    {action_label}  Update affected local Git refs.")
        for location, labels in grouped.items():
            lines.append(f"    {display_location(location)}  |  {', '.join(labels)}")
    if findings and not any("proposed_action" in finding for finding in findings):
        lines.append(f"\n  {styled('Review', '1;33', color)}  Inspect the remaining matches in the JSON report.")
    if incomplete:
        lines.append(f"\n  {styled('Incomplete scans', '1;31', color)} · {len(incomplete)}")
        for issue in incomplete:
            reason = str(issue["reason"])
            lines.append(f"    {display_location(str(issue['location']))}  |  {SCAN_ISSUE_LABELS.get(reason, reason)}")
        lines.append(f"    {styled('Review', '1;33', color)}  Check the reason and scan the affected path again.")
    print("\n".join(lines), flush=True)
