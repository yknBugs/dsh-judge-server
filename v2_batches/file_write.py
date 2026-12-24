"""v2 copy for file writes and over-broad permissions.

Each function owns one rule's sentence.  The same ``targets`` list is "files
outside the workspace" for one rule and "sensitive paths" for another, so the
noun, the verb and the place where ``possible`` appears are decisions this
module makes rule by rule, not a table lookup.

``target_text`` supplies the complete/partial distinction: when the analyzer's
``possible_targets`` is larger, the card says "包括" instead of claiming the
list is complete.  The analyzer's ``<...>`` text inside an unresolved target is
its readable description of the path; the sentence keeps it where it names the
target, because dropping it would hide which target is meant.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import DEFAULT_LIMIT, command_name, flag, folder_note, join, list_field, quoted_list, target_text


def _quoted_targets(f: Any, limit: int = DEFAULT_LIMIT) -> tuple[str, bool]:
    """The unresolved targets in 「」, capped like ``v2_helpers.join``.

    The analyzer describes an unresolved path in machine-readable form
    (``C:foo``, ``<nonempty $FILE>``).  Quoting marks it as the target the
    finding names, not as a path the reader can use unchanged.
    """
    return quoted_list(f, limit=limit)


def _unknown_part(f: Any) -> str:
    """The bounded-but-incomplete path tail, when the finding has one."""
    if not flag(f, "path_unresolved"):
        return ""
    return folder_note(f) or "；部分路径未完全确定"


def _via_command(f: Any) -> str:
    """``用 <command> `` when the analyzer knows which program does it."""
    command = command_name(f)
    return f"用 {command} " if command else ""


def _write_verb(f: Any) -> str:
    """The operation behind the umbrella ``file.write`` rule.

    ``chmod`` changes metadata, ``mv`` moves, ``cp`` copies, ``New-Item``
    creates; calling all of them "写入" is the kind of field-blind wording this
    layer exists to avoid.  Unknown programs keep the umbrella verb.
    """
    command = str(f.get("command") or "").casefold()
    if command in {
        "chmod", "chown", "chgrp", "chcon", "chattr", "setfacl", "restorecon",
        "takeown", "icacls", "cacls", "attrib", "set-acl", "set-itemproperty",
    }:
        return "修改"
    if command in {"mv", "move", "move-item", "rename", "ren"}:
        return "移动"
    if command in {"cp", "copy", "copy-item", "xcopy", "robocopy"}:
        return "复制"
    if command in {"mkdir", "new-item", "touch", "ni"}:
        return "创建"
    return "写入"


def w_file_write_outside_workspace(f: Any) -> str:
    """file.write.outside-workspace: the file is written outside the workspace.

    The object is the file, not the workspace: "工作区外的文件" keeps the
    boundary the rule is guarding.  ``isRecursion`` matters when a recursive
    ``chmod`` reaches a whole tree.
    """
    possible = "可能" if flag(f, "possible") else ""
    recursive = "递归" if flag(f, "isRecursion") else ""
    remote = flag(f, "remote_run")
    category = "路径" if remote else "工作区外的路径"
    target = target_text(f, category)
    if target.startswith(category + "包括"):
        # "写入的工作区外路径包括 …" — the relative clause keeps the
        # complete/partial distinction without repeating "的".
        if not remote:
            target = target.replace("工作区外的路径包括", "工作区外路径包括", 1)
        body = f"{_write_verb(f)}的{target}"
    else:
        body = f"{_write_verb(f)}{target}"
    return f"{possible}{_via_command(f)}{recursive}{body}{_unknown_part(f)}。"


def w_file_write_critical(f: Any) -> str:
    """file.write.critical: a write or metadata change on a critical path.

    The analyzer split this out of ``file.write.sensitive`` in 2.27.0.  The
    sentence keeps the same optional words and the complete/partial list
    distinction; only the noun is stronger (关键路径).
    """
    possible = "可能" if flag(f, "possible") else ""
    recursive = "递归" if flag(f, "isRecursion") else ""
    target = target_text(f, "关键路径")
    if target.startswith("关键路径包括"):
        body = f"{_write_verb(f)}的{target}"
    else:
        body = f"{_write_verb(f)}{target}"
    return f"{possible}{_via_command(f)}{recursive}{body}{_unknown_part(f)}。"


def w_file_write_sensitive(f: Any) -> str:
    """file.write.sensitive: a sensitive or critical path is written.

    ``patterns`` is what makes the noun "敏感路径"; the policy patterns
    themselves are machine data and are not listed on the card.  The rule also
    covers critical paths, which are sensitive as well, so the same noun is
    honest for both.
    """
    possible = "可能" if flag(f, "possible") else ""
    recursive = "递归" if flag(f, "isRecursion") else ""
    target = target_text(f, "敏感路径")
    if target.startswith("敏感路径包括"):
        # "写入的敏感路径包括 …" — not "写入敏感路径包括 …".
        body = f"{_write_verb(f)}的{target}"
    else:
        body = f"{_write_verb(f)}{target}"
    return f"{possible}{_via_command(f)}{recursive}{body}{_unknown_part(f)}。"


def w_file_write_unresolved(f: Any) -> str:
    """file.write.unresolved: the write's target cannot be located.

    ``targets`` here are the analyzer's descriptions of the unresolved paths
    (a drive-relative ``C:foo`` or ``<nonempty $FILE>``), not a list of files
    whose location is known.  The sentence states the uncertainty explicitly
    instead of treating them as ordinary targets.  ``possible_targets`` is
    used only for the complete/partial decision; its extra entries are other
    unresolved descriptions, so it is not printed as a second list.
    """
    possible = "可能" if flag(f, "possible") else ""
    recursive = "递归" if flag(f, "isRecursion") else ""
    prefix = f"{possible}{_via_command(f)}{recursive}"
    note = _unknown_part(f)
    items = list_field(f, "targets")
    quoted, truncated = _quoted_targets(f)
    if not items:
        return f"{prefix}写入的目标位置无法确定{note}。"
    every_target = f.get("possible_targets")
    partial = truncated or (
        isinstance(every_target, (list, tuple)) and len(every_target) > len(items)
    )
    verb = _write_verb(f)
    if partial:
        return f"{prefix}{verb}的目标包括{quoted}，但无法确定这些目标的具体位置{note}。"
    whose = "它们" if len(items) > 1 else "它"
    return f"{prefix}{verb}的目标{quoted}，但无法确定{whose}的具体位置{note}。"


def w_file_write_unresolved_extraction(f: Any) -> str:
    """file.write.unresolved-extraction: archive entries may leave the target folder.

    ``targets`` is the folder the command extracts into, not one of its
    entries.  The entries themselves are not inspected: say that the command
    does not refuse paths leaving the folder, and that the final destinations
    therefore cannot be known.
    """
    possible = "可能" if flag(f, "possible") else ""
    target = target_text(f, "目标目录")
    via = _via_command(f)
    where = f"{via}解压归档时" if target == "目标目录" else f"{via}解压归档时（{target}）"
    return (f"{possible}{where}，命令不会拒绝写到目标目录之外的条目，"
            f"无法确认最终会写入哪些位置{_unknown_part(f)}。")


def w_file_write_overwrite(f: Any) -> str:
    """file.write.overwrite: an existing file's whole content is replaced.

    The evidence proved the target already exists, so the point is the
    content, not the write itself.  ``possible`` hedges the replacement when
    the operation may not happen (a glob or an earlier status decides).
    """
    possible = "可能" if flag(f, "possible") else ""
    future = "" if possible else "将"
    recursive = "递归" if flag(f, "isRecursion") else ""
    command = command_name(f)
    via = f"通过 {command} " if command else ""
    note = _unknown_part(f)
    if not list_field(f, "targets"):
        return f"已存在文件的全部内容{possible}{future}{via}被{recursive}覆盖{note}。"
    target = target_text(f, "已存在的文件")
    return (
        f"{target}，其全部内容"
        f"{possible}{future}{via}被{recursive}覆盖{note}。"
    )


def w_file_world_writable(f: Any) -> str:
    """file.world-writable: the mode lets every user write the target.

    ``values`` is the object list and ``mode`` is what was granted (``777``,
    ``o+w``); the mode is part of the sentence ("过大的 777"), never a
    ``mode:`` label.  ``possible`` covers a target that depends on a variable
    or a glob.  A long ``values`` list is cut by ``join``.
    """
    possible = "可能" if flag(f, "possible") else ""
    command = f.get("command")
    via = f"用 {command} " if isinstance(command, str) and command else ""
    mode = f.get("mode")
    values, truncated = join(list_field(f, "values"))
    if values and truncated:
        object_text = f"将 {values}目标的权限"
    elif values:
        object_text = f"将 {values} 的权限"
    else:
        object_text = "将目标文件的权限"
    if mode:
        action = f"{object_text}设为过大的 {mode}"
    else:
        action = f"{object_text}设得过大"
    return f"{possible}{via}{action}{_unknown_part(f)}。"


WRITERS = {
    "file.write.outside-workspace": w_file_write_outside_workspace,
    "file.write.critical": w_file_write_critical,
    "file.write.sensitive": w_file_write_sensitive,
    "file.write.unresolved": w_file_write_unresolved,
    "file.write.unresolved-extraction": w_file_write_unresolved_extraction,
    "file.write.overwrite": w_file_write_overwrite,
    "file.world-writable": w_file_world_writable,
}
