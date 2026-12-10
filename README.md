# Footclean

Footclean is an offline command-line tool for finding and removing explicit Claude Code attribution and tooling traces from local files, folders, and Git repositories. It previews findings by category, writes a JSON report, and keeps a sibling backup when it applies changes.

Footclean requires Python 3.9 or newer and uses Git for repository operations. The running tool uses only the Python standard library and local Git commands.

## Quick start

Open a terminal in this checkout. You can run the tool directly from source, including on an offline machine.

```sh
./footclean /path/to/target --dry-run  # Preview findings
./footclean /path/to/target            # Clean and keep a backup
./footclean /path/to/target --rollback # Restore the backup
```

On Windows, replace `./footclean` with `py -3 footclean`. To install the `footclean` and `footclean-scan` commands in an isolated environment, use [pipx](https://pipx.pypa.io/) from this checkout.

```sh
pipx install .
footclean . --dry-run
```

The first package install may download the setuptools build backend. For fully offline use, run from source. Run `footclean` with no arguments to enter a path interactively. Use `--color never` for plain text or `--color always` to preserve colors when piping the output.

## What happens during cleanup

1. Footclean scans the target and shows an action for each category of findings.
2. It writes supported changes to a sibling `target.cleaned` copy and scans that copy again.
3. It renames the original to `target.previous` and puts the cleaned copy at `target`.
4. It writes `target.footprint-report-*.json` beside the target with full locations, applied edits, and any remaining findings.

Rollback restores `target.previous` and keeps the cleaned version at `target.cleaned`. Footclean stops before overwriting either sibling. If you run cleanup on your current directory, re-enter it with `cd -- "$PWD"` afterward so the shell points to the cleaned copy.

| Exit code | Meaning |
| --- | --- |
| `0` | No findings in preview, or cleanup completed with no remaining findings. |
| `1` | Preview found markers or references. |
| `2` | Review is needed or the operation stopped. Check the JSON report's `status` and any findings in `after`. |

## Coverage

| Category | What the cleaner handles |
| --- | --- |
| Git history | Explicit attribution lines and session links in messages, supported historical file edits, and local refs. Original authors and dates are retained. |
| Claude settings | Dedicated paths such as `.claude/`, `CLAUDE.md`, and `CLAUDE.local.md` inside a target directory. |
| File contents | Supported attribution and links in prose, Python comment tokens, supported ZIP members, and matching author fields in unsigned Office documents. |
| Invisible characters | With `--strip-invisible`, selected invisible characters in supported prose. These characters can be intentional and their presence alone cannot identify a model. |
| Manual review | Unsupported file formats or metadata, encrypted content, and markers the tool cannot safely edit. |

For a separate read-only audit, use the scanner. Pass `--history-files` to inspect old file versions, `--all-files` to include ignored files, or `--mentions` to include standalone vendor names.

```sh
footclean-scan /path/to/repo --history-files --json
PYTHONPATH=src python3 -m footclean.scanner /path/to/file
```

The tools detect explicit traces. A clean scan leaves authorship undetermined. Statistical watermarks and text rendered in images are outside the tool's coverage. A scan of Footclean's own checkout may flag the example strings in its documentation and test fixtures.

### Git and GitHub

Use a full local checkout or bare clone. Clean nested repositories individually, and use a standalone clone in place of a linked worktree. Git history changes create new object IDs and may invalidate signatures. Older objects and reflogs may still be present in Git storage. The backup contains the original state.

Publishing rewritten history is a separate Git operation. If you choose to publish, verify the remote branch tip first and use a force-with-lease tied to that original tip. GitHub's contributor display can take about 24 hours after a rewrite to catch up. [GitHub's contributor refresh guidance](https://docs.github.com/en/repositories/viewing-activity-and-data-for-your-repository/viewing-a-projects-contributors#contributor-data-is-stale-after-history-changes)

## Development

| Module | Responsibility |
| --- | --- |
| `cli.py` | Command options, interactive path input, and rollback dispatch. |
| `scanner.py` | File, archive, and Git metadata inspection. |
| `content.py` | Format-aware cleanup of supported file bytes. |
| `history.py` | Rewriting Git objects and refs inside the staged copy. |
| `workflow.py` | Staging, verifying, switching folders, and writing reports. |
| `terminal.py` | Categories, per-category actions, and optional colors. |

Run the standard-library tests from the project root.

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Footclean is released under the [MIT License](LICENSE).
