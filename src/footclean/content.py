from __future__ import annotations

import codecs
import io
import re
import tokenize
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from . import scanner


MAX_EDIT_BYTES = 32 * 1024 * 1024
PROSE_EXTENSIONS = {".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc"}
PROSE_NAMES = {"readme", "changelog", "contributing", "authors"}
OFFICE_EXTENSIONS = {".docx", ".xlsx", ".pptx", ".dotx", ".xltx", ".potx"}
ATTRIBUTION = re.compile(
    r"^[ \t]*(?:co-authored-by:[ \t]*(?:claude\b.*|[^<]*<[^>]+@anthropic\.com>[ \t]*)"
    r"|claude[ -]session[ \t]*:.*|(?:🤖[ \t]*)?generated (?:by|with)[ \t]+\[?claude\b.*)[ \t]*$",
    re.I,
)
CLAUDE_LINK = re.compile(r"https?://(?:www\.)?claude\.ai/(?:artifact/|code/session[_/-])[^\s<>\])]+", re.I)
MARKDOWN_LINK = re.compile(r"\[([^\]\n]+)\]\((" + CLAUDE_LINK.pattern + r")\)", re.I)
TOOL_LABEL = re.compile(r"\bClaude Code\b", re.I)
INVISIBLE = str.maketrans("", "", "\u200b\u2060\u2063\ufeff")
IDENTITY = re.compile(r"^claude(?: code| opus[\d. ]*|\[bot\])?$|@anthropic\.com\b", re.I)


# Identify files and directories dedicated to editor-specific instructions.
def remove_name(name: str) -> bool:
    return name.casefold() in {".claude", "claude.md", "claude.local.md"}


# Identify prose formats that can be edited without rewriting source code.
def is_prose(name: str) -> bool:
    return Path(name).suffix.casefold() in PROSE_EXTENSIONS or name.casefold() in PROSE_NAMES


# Decode common text encodings while preserving their byte order marks.
def decode_text(data: bytes) -> tuple[str, str]:
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        little = data.startswith(codecs.BOM_UTF32_LE)
        codec = "utf-32-le" if little else "utf-32-be"
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        little = data.startswith(codecs.BOM_UTF16_LE)
        codec = "utf-16-le" if little else "utf-16-be"
    else:
        codec = "utf-8"
    return data.decode(codec), codec


# Remove explicit attribution lines and neutralize artifact references in prose.
def clean_prose(text: str, strip_invisible: bool) -> str:
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    lines = text[len(bom):].splitlines(keepends=True)
    output = []
    fence = ""
    for line in lines:
        marker = re.match(r"^[ \t]*(`{3,}|~{3,})", line)
        if marker:
            delimiter = marker.group(1)
            if not fence:
                fence = delimiter
            elif delimiter.startswith(fence):
                fence = ""
            output.append(line)
            continue
        if fence:
            output.append(line)
            continue
        if strip_invisible:
            line = line.translate(INVISIBLE)
        attribution = line.strip()
        if attribution.startswith("<!--") and attribution.endswith("-->"):
            attribution = attribution[4:-3].strip()
        if ATTRIBUTION.fullmatch(attribution):
            continue
        line = MARKDOWN_LINK.sub(r"\1", line)
        line = CLAUDE_LINK.sub("", line)
        output.append(TOOL_LABEL.sub("coding assistant", line))
    return bom + "".join(output)


# Remove attribution from Python comment tokens while preserving executable tokens.
def clean_python(data: bytes) -> bytes:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        lines = data.decode(encoding).splitlines(keepends=True)
        tokens = list(tokenize.tokenize(io.BytesIO(data).readline))
    except (SyntaxError, UnicodeError, tokenize.TokenError):
        return data
    for token in reversed(tokens):
        if token.type == tokenize.COMMENT and ATTRIBUTION.fullmatch(token.string[1:].strip()):
            line, column = token.start
            end_column = token.end[1]
            lines[line - 1] = lines[line - 1][:column] + lines[line - 1][end_column:]
    return "".join(lines).encode(encoding)


# Remove matching authorship fields from an Office document's core properties.
def clean_office_properties(data: bytes) -> bytes:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return data
    changed = False
    for child in root:
        if child.tag.rsplit("}", 1)[-1] in {"creator", "lastModifiedBy"} and IDENTITY.search((child.text or "").strip()):
            child.text = None
            changed = True
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) if changed else data


# Clean supported ZIP members without extracting paths or editing signed packages.
def clean_zip(data: bytes, office: bool, strip_invisible: bool) -> bytes:
    result = io.BytesIO()
    changed = False
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if sum(entry.file_size for entry in entries) > scanner.ARCHIVE_BUDGET or any(
            entry.flag_bits & 1 or entry.filename.casefold().startswith("_xmlsignatures/") for entry in entries
        ):
            return data
        with zipfile.ZipFile(result, "w") as output:
            output.comment = archive.comment
            for entry in entries:
                name = Path(entry.filename)
                if not office and any(remove_name(part) for part in name.parts):
                    changed = True
                    continue
                original = archive.read(entry)
                cleaned = original
                if office and entry.filename == "docProps/core.xml":
                    cleaned = clean_office_properties(original)
                elif not office and not entry.is_dir() and not stat.S_ISLNK(entry.external_attr >> 16):
                    cleaned = clean_file(name.name, original, strip_invisible, allow_zip=False)
                changed |= original != cleaned
                output.writestr(entry, cleaned)
    return result.getvalue() if changed else data


# Apply only format-aware edits to a single file's bytes.
def clean_file(name: str, data: bytes, strip_invisible: bool, allow_zip: bool = True) -> bytes:
    extension = Path(name).suffix.casefold()
    if is_prose(name):
        try:
            text, encoding = decode_text(data)
        except UnicodeError:
            return data
        if "\0" not in text:
            return clean_prose(text, strip_invisible).encode(encoding)
    elif extension in {".py", ".pyw"}:
        return clean_python(data)
    elif allow_zip and (extension == ".zip" or extension in OFFICE_EXTENSIONS):
        try:
            return clean_zip(data, extension in OFFICE_EXTENSIONS, strip_invisible)
        except scanner.READ_ERRORS:
            return data
    return data
