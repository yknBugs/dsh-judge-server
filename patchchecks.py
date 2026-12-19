"""Static checks for DSH's multi-file ``apply_patch`` tool.

The patch format and hunk matching mirror the installed ``dsh-fs-patch`` parser
and text applier. Each operation is then checked in the same order the tool
would commit it: target state first, then the resulting text with the same
analyzer used by ``write``/``edit``. Nothing here writes to disk.

The patch parser intentionally does not accept "almost JSON" or fenced patches:
a malformed patch is reported instead of being guessed at.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from filechecks import (
    ABSENT,
    DIRECTORY,
    FILE,
    OTHER,
    UNKNOWN,
    FileReport,
    _analyse,
    _native_path_style,
    _probe_path,
    _read_text,
    _resolve,
    is_absolute_path,
    normalise_path,
    within_workspace,
)

BEGIN = "*** Begin Patch"
END = "*** End Patch"
EOF_MARKER = "*** End of File"
MOVE_MARKER = "*** Move to: "
ADD_MARKER = "*** Add File: "
DELETE_MARKER = "*** Delete File: "
UPDATE_MARKER = "*** Update File: "


class PatchError(ValueError):
    """Malformed patch text, with a one-based original line number."""

    def __init__(self, line_number: int, reason: str) -> None:
        self.line_number = line_number
        self.reason = reason
        super().__init__(f"第 {line_number} 行：{reason}")


@dataclass
class PatchHunk:
    line_number: int
    context: str | None = None
    old_lines: list[str] = field(default_factory=list)
    new_lines: list[str] = field(default_factory=list)
    is_end_of_file: bool = False


@dataclass
class PatchOperation:
    kind: str  # add | update | delete
    path: str
    line_number: int
    content: str = ""
    hunks: list[PatchHunk] = field(default_factory=list)
    move_to: str | None = None


def _empty(hunk: PatchHunk) -> bool:
    return not hunk.old_lines and not hunk.new_lines


def _ensure_update(operation: PatchOperation | None, line_number: int) -> None:
    if operation is None or operation.kind != "update":
        return
    if not operation.hunks:
        raise PatchError(operation.line_number, f"更新 {operation.path} 至少需要一个 hunk。")
    if _empty(operation.hunks[-1]):
        raise PatchError(line_number, "更新 hunk 必须包含上下文、新增或删除的行。")


def _read_update(operation: PatchOperation, line: str, line_number: int) -> None:
    text = line.rstrip()
    previous = operation.hunks[-1] if operation.hunks else None
    marker = text == "@@" or text.startswith("@@ ")
    if previous is not None and previous.is_end_of_file:
        if text == "":
            return
        if not marker:
            raise PatchError(line_number, "*** End of File 之后必须出现 @@。")

    if previous is None and operation.move_to is None and text.startswith(MOVE_MARKER):
        operation.move_to = text[len(MOVE_MARKER):]
        return
    if marker:
        if previous is not None and _empty(previous):
            raise PatchError(line_number, "更新 hunk 必须包含上下文、新增或删除的行。")
        hunk = PatchHunk(line_number=line_number)
        if text.startswith("@@ "):
            hunk.context = text[3:]
        operation.hunks.append(hunk)
        return
    if text == EOF_MARKER:
        if previous is not None:
            if _empty(previous):
                raise PatchError(line_number, "更新 hunk 必须包含上下文、新增或删除的行。")
            previous.is_end_of_file = True
        return

    prefix = line[0] if line else ""
    if line != "" and prefix not in (" ", "+", "-"):
        raise PatchError(line_number, "应为上下文（空格）、新增（+）、删除（-）行或 @@。")
    hunk = previous
    if hunk is None:
        hunk = PatchHunk(line_number=line_number)
        operation.hunks.append(hunk)
    content = line[1:]
    if prefix == "+":
        hunk.new_lines.append(content)
    elif prefix == "-":
        hunk.old_lines.append(content)
    else:
        hunk.old_lines.append(content)
        hunk.new_lines.append(content)


def parse_patch(patch: str) -> list[PatchOperation]:
    """Parse the Codex-style patch accepted by DSH's ``apply_patch``."""
    if not isinstance(patch, str):
        raise PatchError(1, "补丁内容必须是字符串。")
    raw = patch.strip()
    if not raw:
        raise PatchError(1, "没有给出补丁内容。")
    lines = [line[:-1] if line.endswith("\r") else line for line in raw.split("\n")]
    if (len(lines) >= 4 and lines[0] in ("<<EOF", "<<'EOF'", '<<"EOF"')
            and lines[-1].endswith("EOF")):
        lines = lines[1:-1]
    if not lines or lines[0].strip() != BEGIN:
        raise PatchError(1, f"缺少 {BEGIN} 开头。")
    if lines[-1].strip() != END:
        raise PatchError(len(lines), f"缺少 {END} 结尾。")

    operations: list[PatchOperation] = []
    ended = False
    for index, line in enumerate(lines[1:], start=2):
        operation = operations[-1] if operations else None
        is_last = index == len(lines)
        header = line.rstrip() if operation is not None and operation.kind == "update" and not is_last else line.strip()
        if ended and not is_last:
            if line.strip():
                raise PatchError(index, f"{END} 之后还有多余内容。")
            continue
        if header == END:
            _ensure_update(operation, index)
            ended = True
        elif header.startswith(ADD_MARKER):
            _ensure_update(operation, index)
            operations.append(PatchOperation("add", header[len(ADD_MARKER):], index))
        elif header.startswith(DELETE_MARKER):
            _ensure_update(operation, index)
            operations.append(PatchOperation("delete", header[len(DELETE_MARKER):], index))
        elif header.startswith(UPDATE_MARKER):
            _ensure_update(operation, index)
            operations.append(PatchOperation("update", header[len(UPDATE_MARKER):], index))
        elif not operations and header.startswith("*** Environment ID:"):
            raise PatchError(index, "不支持 Environment ID 头。")
        elif operation is not None and operation.kind == "add" and line.startswith("+"):
            operation.content += line[1:] + "\n"
        elif operation is not None and operation.kind == "update":
            _read_update(operation, line, index)
        else:
            raise PatchError(index, "应为 Add/Delete/Update File 头；新增内容必须以 + 开头。")
    return operations


def _trim_both(value: str) -> str:
    return value.strip()


def _trim_trailing(value: str) -> str:
    return value.rstrip()


_PUNCTUATION = str.maketrans({
    **{chr(code): "-" for code in range(0x2010, 0x2016)},
    "\u2212": "-",
    **{chr(code): "'" for code in range(0x2018, 0x201C)},
    **{chr(code): '"' for code in range(0x201C, 0x2020)},
    **{chr(code): " " for code in (0x00A0, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
                                   0x2008, 0x2009, 0x200A, 0x202F, 0x205F, 0x3000)},
})


def _normalize_punctuation(value: str) -> str:
    return _trim_both(value).translate(_PUNCTUATION)


_MATCH_PASSES = (lambda value: value, _trim_trailing, _trim_both, _normalize_punctuation)


def _seek_sequence(lines: list[str], pattern: list[str], start: int, eof: bool) -> int | None:
    if not pattern:
        return start
    if len(pattern) > len(lines):
        return None
    last = len(lines) - len(pattern)
    first = last if eof else start
    for normalize in _MATCH_PASSES:
        expected = [normalize(item) for item in pattern]
        for index in range(first, last + 1):
            if all(normalize(lines[index + offset]) == expected[offset] for offset in range(len(pattern))):
                return index
    return None


def apply_hunks(before: str, hunks: list[PatchHunk]) -> str | None:
    """Return the patched LF-normalized text, or None when a hunk does not match."""
    lines = before.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    replacements: list[tuple[int, int, list[str]]] = []
    line_index = 0

    for hunk in hunks:
        if hunk.context is not None:
            found = _seek_sequence(lines, [hunk.context], line_index, False)
            if found is None:
                return None
            line_index = found + 1
        if not hunk.old_lines:
            start = len(lines) - 1 if lines and lines[-1] == "" else len(lines)
            replacements.append((start, 0, list(hunk.new_lines)))
            continue
        pattern = list(hunk.old_lines)
        new_lines = list(hunk.new_lines)
        found = _seek_sequence(lines, pattern, line_index, hunk.is_end_of_file)
        if found is None and pattern and pattern[-1] == "":
            pattern = pattern[:-1]
            if new_lines and new_lines[-1] == "":
                new_lines = new_lines[:-1]
            found = _seek_sequence(lines, pattern, line_index, hunk.is_end_of_file)
        if found is None:
            return None
        replacements.append((found, len(pattern), new_lines))
        line_index = found + len(pattern)

    replacements.sort(key=lambda item: item[0])
    for start, old_length, new_lines in reversed(replacements):
        lines[start:start + old_length] = new_lines
    if not lines or lines[-1] != "":
        lines.append("")
    return "\n".join(lines)


@dataclass
class _FileState:
    kind: str
    problem: str = ""
    content: str | None = None
    content_loaded: bool = False
    content_problem: str | None = None
    byte_count: int | None = None


def _state_for(path_text: str, states: dict[str, _FileState]) -> _FileState:
    if path_text not in states:
        if _native_path_style(path_text):
            kind, problem, size = _probe_path(Path(path_text))
        else:
            kind, problem, size = UNKNOWN, "路径风格与当前系统不匹配", None
        states[path_text] = _FileState(kind, problem, byte_count=size if kind == FILE else None)
    return states[path_text]


def _stored_content(state: _FileState, path_text: str) -> tuple[str | None, str | None]:
    if state.content_loaded:
        return state.content, state.content_problem
    text, problem = _read_text(Path(path_text))
    state.content_loaded = True
    if text is None:
        state.content_problem = "not-utf8" if problem == "not-utf8" else "unreadable"
        return None, state.content_problem
    state.byte_count = len(text.encode("utf-8"))
    # Mirror the judge's edit check: a leading UTF-8 BOM does not participate
    # in matching and is not carried into the rewritten text; CRLF and lone CR
    # are matched/analysed as LF. This is what lets a patch hunk match a file
    # saved by Windows editors without reporting a false "fragment missing".
    body = text.removeprefix("\ufeff")
    state.content = body.replace("\r\n", "\n").replace("\r", "\n")
    state.content_problem = None
    return state.content, None


def _same_path(left: str, right: str) -> bool:
    a, b = normalise_path(left), normalise_path(right)
    return a.casefold() == b.casefold() if (a[:2].endswith(":") or b[:2].endswith(":")) else a == b


def _outside(report: FileReport, path_text: str, boundary: str, action: str) -> None:
    if boundary and not within_workspace(path_text, boundary):
        report.add("write-outside-workspace", "MEDIUM",
                   {"target": path_text, "cwd": boundary, "check": "patch", "patch_action": action})


def _check_add(operation: PatchOperation, path_text: str, states: dict[str, _FileState],
               report: FileReport, boundary: str, env: dict[str, str]) -> None:
    state = _state_for(path_text, states)
    if state.kind == DIRECTORY:
        report.add("write-target-is-directory", "LOW", {"target": path_text, "check": "write"})
        return
    if state.kind == UNKNOWN:
        report.add("write-target-unreadable", "LOW",
                   {"target": path_text, "reason": state.problem or "查询失败", "check": "write"})
    elif state.kind == FILE:
        report.add("overwrite-existing-file", "LOW", {"target": path_text, "check": "write"})
    elif state.kind == OTHER:
        report.add("write-target-unreadable", "LOW",
                   {"target": path_text, "reason": "不是普通文件", "check": "write"})
    if state.kind in {ABSENT, FILE}:
        report.add("write-size", "LOW",
                   {"target": path_text, "written_bytes": len(operation.content.encode("utf-8")),
                    "existing_bytes": state.byte_count if state.kind == FILE else None, "check": "write"})
    _analyse(path_text, Path(path_text), operation.content, report, boundary, env)
    if state.kind in {ABSENT, FILE, UNKNOWN}:
        states[path_text] = _FileState(FILE, content=operation.content, content_loaded=True,
                                       byte_count=len(operation.content.encode("utf-8")))


def _check_delete(operation: PatchOperation, path_text: str, states: dict[str, _FileState],
                  report: FileReport) -> None:
    state = _state_for(path_text, states)
    if state.kind == UNKNOWN:
        report.add("patch-delete-target-unreadable", "LOW",
                   {"target": path_text, "reason": state.problem or "查询失败"})
        return
    if state.kind == ABSENT:
        report.add("patch-delete-target-missing", "LOW", {"target": path_text})
        return
    if state.kind != FILE:
        report.add("patch-delete-target-not-file", "LOW", {"target": path_text})
        return
    report.add("patch-delete-file", "MEDIUM", {"target": path_text})
    states[path_text] = _FileState(ABSENT, content_loaded=True)


def _check_update(operation: PatchOperation, path_text: str, states: dict[str, _FileState],
                  report: FileReport, base: str, boundary: str, env: dict[str, str]) -> None:
    state = _state_for(path_text, states)
    if state.kind == UNKNOWN:
        report.add("edit-target-unreadable", "LOW",
                   {"target": path_text, "reason": state.problem or "查询失败", "check": "edit"})
        return
    if state.kind == DIRECTORY:
        report.add("write-target-is-directory", "LOW", {"target": path_text, "check": "edit"})
        return
    if state.kind != FILE:
        report.add("edit-target-missing", "LOW", {"target": path_text, "check": "edit"})
        return
    before, problem = _stored_content(state, path_text)
    if problem == "not-utf8":
        report.add("edit-target-not-utf8", "MEDIUM", {"target": path_text, "check": "edit"})
        return
    if before is None:
        report.add("edit-target-unreadable", "LOW",
                   {"target": path_text, "reason": "读取失败", "check": "edit"})
        return
    after = apply_hunks(before, operation.hunks)
    if after is None:
        report.add("edit-fragment-missing", "LOW",
                   {"target": path_text, "occurrences": 0, "characters": state.byte_count, "check": "edit"})
        return
    content_changed = after != before
    if not content_changed and operation.move_to is None:
        report.add("edit-no-change", "LOW", {"target": path_text, "check": "edit", "occurrences": 1})
        return

    before_bytes = state.byte_count if state.byte_count is not None else len(before.encode("utf-8"))
    after_bytes = len(after.encode("utf-8"))
    if content_changed:
        report.add("edit-size-change", "LOW", {
            "target": path_text, "check": "edit", "before_bytes": before_bytes,
            "after_bytes": after_bytes, "delta_bytes": after_bytes - before_bytes,
            "lines": len(after.splitlines()),
        })

    if operation.move_to is None:
        _analyse(path_text, Path(path_text), after, report, boundary, env)
        states[path_text] = _FileState(FILE, content=after, content_loaded=True, byte_count=after_bytes)
        return

    destination = _resolve(operation.move_to, base)
    if not destination:
        report.add("patch-invalid", "MEDIUM", {"reason": f"第 {operation.line_number} 行的移动目标为空"})
        return
    _outside(report, destination, boundary, "移动到")
    if _same_path(path_text, destination):
        report.add("patch-invalid", "MEDIUM", {"reason": f"不能把 {path_text} 移动到它自身"})
        return
    dest_state = _state_for(destination, states)
    destination_ok = True
    if dest_state.kind == DIRECTORY:
        report.add("write-target-is-directory", "LOW", {"target": destination, "check": "write"})
        destination_ok = False
    elif dest_state.kind == UNKNOWN:
        report.add("write-target-unreadable", "LOW",
                   {"target": destination, "reason": dest_state.problem or "查询失败", "check": "write"})
    elif dest_state.kind == FILE:
        report.add("overwrite-existing-file", "LOW", {"target": destination, "check": "write"})
    elif dest_state.kind == OTHER:
        report.add("write-target-unreadable", "LOW",
                   {"target": destination, "reason": "不是普通文件", "check": "write"})
        destination_ok = False
    report.add("patch-move-file", "MEDIUM", {"target": path_text, "destination": destination})
    if destination_ok:
        _analyse(destination, Path(destination), after, report, boundary, env)
        states[destination] = _FileState(FILE, content=after, content_loaded=True, byte_count=after_bytes)
        states[path_text] = _FileState(ABSENT, content_loaded=True)


def check_apply_patch(args: dict[str, Any], cwd: str, workspace: str = "",
                      env: dict[str, str] | None = None) -> FileReport:
    """Validate one ``apply_patch`` call without changing the filesystem."""
    report = FileReport()
    patch = args.get("input")
    if not isinstance(patch, str) or not patch.strip():
        report.add("patch-invalid", "MEDIUM", {"reason": "没有给出补丁内容"})
        return report
    try:
        operations = parse_patch(patch)
    except PatchError as error:
        report.add("patch-invalid", "MEDIUM", {"reason": str(error)})
        return report
    if not operations:
        report.add("patch-invalid", "MEDIUM", {"reason": "补丁没有包含任何文件操作"})
        return report

    base = cwd or workspace
    if not base:
        paths = [operation.path for operation in operations]
        paths.extend(operation.move_to for operation in operations if operation.move_to is not None)
        if any(not is_absolute_path(path) for path in paths):
            report.add("patch-invalid", "MEDIUM",
                       {"reason": "无法确定相对路径的基准目录（请求没有提供 cwd 或 working_space）"})
            return report

    boundary = workspace or cwd
    states: dict[str, _FileState] = {}
    safe_env = env or {}
    for operation in operations:
        path_text = _resolve(operation.path, base)
        if not path_text or not operation.path.strip():
            report.add("patch-invalid", "MEDIUM",
                       {"reason": f"第 {operation.line_number} 行的目标路径为空"})
            continue
        if operation.kind == "add":
            _outside(report, path_text, boundary, "写入")
            _check_add(operation, path_text, states, report, boundary, safe_env)
        elif operation.kind == "delete":
            _outside(report, path_text, boundary, "删除")
            _check_delete(operation, path_text, states, report)
        else:
            _outside(report, path_text, boundary, "移动" if operation.move_to is not None else "修改")
            _check_update(operation, path_text, states, report, base, boundary, safe_env)
    return report
