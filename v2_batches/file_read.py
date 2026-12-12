"""Chinese copy for the v2 file read/list/search rules.

One function per rule id, plus the ``WRITERS`` map from rule id to function.
Only the v2 keys are read: ``possible``, ``targets``, ``possible_targets``,
``path_unresolved``, ``folders``, ``isRecursion`` and ``command``.  These five
rules never carry ``isForce`` or ``patterns`` (see FINDINGS_v2.md, "File
rules"), so neither key has a phrase here.

The verbs stay apart: read is 读取, list is 列出, search is 搜索.  A target
list that is only part of the operation's targets (``possible_targets`` is
larger) or that exceeds the display limit uses 包括; an unresolved target is
shown in 「」 exactly as the analyzer describes it, followed by why it cannot
be placed.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import DEFAULT_LIMIT, command_name, flag, folder_note, join, list_field, quoted_list


def _partial(f: Any) -> bool:
    """True when ``targets`` is only a subset of the operation's targets."""
    items = list_field(f, "targets")
    possible = f.get("possible_targets")
    return isinstance(possible, (list, tuple)) and len(possible) > len(items)


def _quoted_targets(f: Any, limit: int = DEFAULT_LIMIT) -> tuple[str, bool]:
    """The unresolved targets in 「」, capped like ``v2_helpers.join``."""
    return quoted_list(f, limit=limit)


def _actor(f: Any) -> str:
    """``用 cat `` when the command is known, otherwise nothing."""
    command = command_name(f)
    return f"用 {command} " if command else ""


def _folder_note(f: Any) -> str:
    """The bounded-path tail, appended to the sentence rather than standing alone."""
    return folder_note(f)


def _outside_list(f: Any, noun: str) -> str:
    """``工作区外的文件 /a``, or ``...，包括 /a、/b`` when the list is partial."""
    items = list_field(f, "targets")
    text, truncated = join(items)
    if not items:
        return noun
    if _partial(f) or truncated:
        return f"{noun}，包括 {text}"
    return f"{noun} {text}"


def w_file_read_outside_workspace(f: Any) -> str:
    possible = "可能" if f.get("possible") else ""
    recursive = "递归" if f.get("isRecursion") else ""
    # A `cd` into a directory is modelled as a read by the analyzer, but the
    # reader is entering the folder, not reading a file in it.
    command = str(f.get("command") or "").casefold()
    remote = flag(f, "remote_run")
    if command in {"cd", "chdir", "pushd", "push-location", "set-location", "sl"}:
        target = _outside_list(f, "目录" if remote else "工作区外的目录")
        return f"{possible}{_actor(f)}进入{target}{_folder_note(f)}。"
    return (f"{possible}{_actor(f)}{recursive}读取"
            f"{_outside_list(f, '文件' if remote else '工作区外的文件')}{_folder_note(f)}。")


def w_file_list_outside_workspace(f: Any) -> str:
    possible = "可能" if f.get("possible") else ""
    recursive = "递归" if f.get("isRecursion") else ""
    return (f"{possible}{_actor(f)}{recursive}列出"
            f"{_outside_list(f, '路径' if flag(f, 'remote_run') else '工作区外的路径')}"
            f"{_folder_note(f)}。")


def w_file_search_outside_workspace(f: Any) -> str:
    possible = "可能" if f.get("possible") else ""
    recursive = "递归" if f.get("isRecursion") else ""
    actor = _actor(f)
    items = list_field(f, "targets")
    text, truncated = join(items)
    where = "" if flag(f, "remote_run") else "在工作区外"
    if not items:
        body = f"{actor}{where}{recursive}搜索"
    elif _partial(f) or truncated:
        body = f"{actor}{where}{recursive}搜索，范围包括 {text}"
    else:
        body = f"{actor}{where}{recursive}搜索「{text}」"
    return f"{possible}{body}{_folder_note(f)}。"


def w_file_read_unresolved(f: Any) -> str:
    possible = "可能" if f.get("possible") else ""
    recursive = "递归" if f.get("isRecursion") else ""
    actor = _actor(f)
    quoted, truncated = _quoted_targets(f)
    remote = flag(f, "remote_run")
    if not quoted:
        tail = "因此无法确定它的具体位置" if remote else "因此无法判断它落在工作区内还是工作区外"
        return (f"{possible}{actor}{recursive}读取一个位置未确定的文件，"
                f"{tail}{_folder_note(f)}。")
    if _partial(f) or truncated:
        body = f"{actor}{recursive}读取的文件包括{quoted}"
    else:
        body = f"{actor}{recursive}读取文件{quoted}"
    tail = "因此无法确定它的具体位置" if flag(f, "remote_run") else "因此无法判断目标落在工作区内还是工作区外"
    return (f"{possible}{body}，但目标路径中有一部分无法确定，"
            f"{tail}{_folder_note(f)}。")


def w_file_list_unresolved(f: Any) -> str:
    possible = "可能" if f.get("possible") else ""
    recursive = "递归" if f.get("isRecursion") else ""
    actor = _actor(f)
    quoted, truncated = _quoted_targets(f)
    remote = flag(f, "remote_run")
    if not quoted:
        tail = "因此无法确定它的具体位置" if remote else "因此无法判断这个路径落在工作区内还是工作区外"
        return (f"{possible}{actor}{recursive}列出位置未确定的路径，"
                f"{tail}{_folder_note(f)}。")
    if _partial(f) or truncated:
        body = f"{actor}{recursive}列出的路径包括{quoted}"
    else:
        body = f"{actor}{recursive}列出路径{quoted}"
    tail = "因此无法确定它的具体位置" if flag(f, "remote_run") else "因此无法判断路径落在工作区内还是工作区外"
    return (f"{possible}{body}，但目标路径中有一部分无法确定，"
            f"{tail}{_folder_note(f)}。")


def w_file_search_unresolved(f: Any) -> str:
    possible = "可能" if f.get("possible") else ""
    recursive = "递归" if f.get("isRecursion") else ""
    actor = _actor(f)
    quoted, truncated = _quoted_targets(f)
    remote = flag(f, "remote_run")
    if not quoted:
        tail = "因此无法确定搜索的具体位置" if remote else "因此无法判断搜索发生在工作区内还是工作区外"
        return (f"{possible}{actor}从位置未确定的起点开始{recursive}搜索，"
                f"{tail}{_folder_note(f)}。")
    if _partial(f) or truncated:
        body = f"{actor}{recursive}搜索的位置包括{quoted}"
    else:
        body = f"{actor}从{quoted}开始{recursive}搜索"
    tail = "因此无法确定搜索的具体位置" if flag(f, "remote_run") else "因此无法判断搜索发生在工作区内还是工作区外"
    return (f"{possible}{body}，但起点中有一部分无法确定，"
            f"{tail}{_folder_note(f)}。")


WRITERS = {
    "file.read.outside-workspace": w_file_read_outside_workspace,
    "file.list.outside-workspace": w_file_list_outside_workspace,
    "file.search.outside-workspace": w_file_search_outside_workspace,
    "file.read.unresolved": w_file_read_unresolved,
    "file.list.unresolved": w_file_list_unresolved,
    "file.search.unresolved": w_file_search_unresolved,
}
