"""v2 copy for a delete that cannot happen, an unknown command name, and a
rejected read-only assignment.

One function per rule; the sentence is assembled here, not by a table.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import flag, folder_note, join, list_field, target_text


def w_file_delete_missing(f: Any) -> str:
    """file.delete.missing: the target does not exist, so nothing is deleted.

    ``possible`` means the deletion itself may not be reached, not that the
    target may exist: the evidence said it does not.  ``target_text`` already
    decides between the definite list and ``包括`` (more ``possible_targets``,
    or more than 20 targets).
    """
    hedge = "可能" if flag(f, "possible") else ""
    force = "强制" if flag(f, "isForce") else ""
    recursion = "递归" if flag(f, "isRecursion") else ""
    target = target_text(f, "目标")
    if target == "目标":
        line = f"{hedge}要{force}{recursion}删除的目标不存在"
    elif target.startswith("目标 "):
        missing = "都不存在" if len(list_field(f, "targets")) > 1 else "不存在"
        line = f"{hedge}要{force}{recursion}删除的{target} {missing}"
    else:
        # "目标包括 …": the list is only part of what the operation could hit;
        # only the listed paths are known to be missing, so the pronoun means these.
        targets = list_field(f, "targets")
        missing = "它们都不存在" if len(targets) > 1 else "它不存在"
        line = f"{hedge}要{force}{recursion}删除的{target}，{missing}"
    if flag(f, "path_unresolved"):
        line += folder_note(f) or "；部分路径未完全确定"
    return line + "。"


def w_file_operation_unresolved(f: Any) -> str:
    """file.operation.unresolved: the command name may name a file operation.

    ``file_commands`` are the possible names that operate on files; the rest of
    ``candidates`` are other possible names, so they are alternatives to the
    file commands rather than a separate fact.  The card already prints the full
    candidate list on the execution line, so only a few alternatives are shown
    here before "等 N 个其他名字".
    """
    command = f.get("command") or ""
    subject = f"命令 {command} " if command else "这条命令"
    file_commands = list_field(f, "file_commands")
    names, _ = join(file_commands)
    candidates = list_field(f, "candidates")
    others_text, others_cut = join(
        [name for name in dict.fromkeys(candidates) if name not in set(file_commands)], 5
    )
    # Any alternative name means the command name itself is not settled, so the
    # sentence hedges even if the analyzer's possible flag is off.
    uncertain = flag(f, "possible") or bool(others_text)
    if names:
        opening = f"{subject}可能是 {names} 这类文件操作命令" if uncertain \
            else f"{subject}是 {names} 这类文件操作命令"
    else:
        # No name is known to be a file operation: do not claim that it is one.
        opening = f"{subject}可能是会操作文件的命令"
    if others_text:
        opening += f"，也可能叫 {others_text}"
        if others_cut:
            opening += "其他名字"
    return opening + "，无法确定它会对哪些文件做什么。"


def w_syntax_assignment_failed(f: Any) -> str:
    """syntax.assignment-failed: the variable kept its old value.

    ``value`` is what the assignment tried to put there; it is not the value a
    later command uses, so the sentence names it as the failed assignment and
    then says later operations keep the old one.
    """
    variable = f.get("variable") or ""
    target = f"只读变量 {variable}" if variable else "只读变量"
    failure = "可能没有生效" if flag(f, "possible") else "没有生效"
    value = f.get("value")
    if value not in (None, ""):
        line = f"把 {value} 赋给{target} {failure}，后续操作仍使用它原来的值"
    else:
        gap = " " if variable else ""
        line = f"向{target}{gap}赋值{failure}，后续操作仍使用它原来的值"
    return line + "。"


WRITERS = {
    "file.delete.missing": w_file_delete_missing,
    "file.operation.unresolved": w_file_operation_unresolved,
    "syntax.assignment-failed": w_syntax_assignment_failed,
}
