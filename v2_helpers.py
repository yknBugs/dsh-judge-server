"""Small grammar helpers shared by per-rule v2 copy functions.

Nothing here decides what a rule means: each rule has its own function and owns
its sentence.  These helpers only join the pieces that many rules need (the
optional words, the target list, the folder note).
"""
from __future__ import annotations

import re
from typing import Any

#: How many targets a card line may list before it says "等 N 个".  The JSON
#: keeps the full list; the card is allowed to stop.
DEFAULT_LIMIT = 20
#: Total characters a list may occupy before it stops.  Windows paths are long;
#: counting only items would still produce a 500-character line.
DEFAULT_CHARS = 120


def readable_target(item: str) -> str:
    """A machine placeholder inside a path that has a known Chinese wording."""
    return str(item).replace("<safe a file the source lacks>", "<源中不存在的文件>")


_SAFE_DEVICE = re.compile(r"<safe (.*?)>")
_PHYSICAL_DRIVE = re.compile(r"\\\\\.\\PhysicalDrive(\d+)")
_PARTITION = re.compile(r"partition (\d+) of (.+)")


def readable_device(raw: Any) -> str:
    """Describe a disk/volume target without its English machine placeholder.

    PowerShell's Storage cmdlets and DiskPart can name a disk that has no
    known number (a piped disk, a drive letter's disk, a mounted image).  The
    analyzer marks those with ``<safe ...>``; this turns each known description
    into Chinese.  A real device path (``\\\\.\\PhysicalDrive1``) is unchanged.
    """
    text = "" if raw in (None, "") else str(raw).strip()
    partition = _PARTITION.fullmatch(text)
    if partition:
        number, parent = partition.groups()
        disk = _PHYSICAL_DRIVE.fullmatch(parent)
        if disk:
            return f"物理磁盘 {disk.group(1)} 的第 {number} 个分区"
        return f"{readable_device(parent)} 的第 {number} 个分区"
    match = _SAFE_DEVICE.search(text)
    if not match:
        return text
    description = match.group(1).strip()
    while description.startswith(("the ", "a ")):
        description = description.split(" ", 1)[1]
    if description.startswith("drive of "):
        source = description[len("drive of "):].strip()
        if source == "disk image":
            return "磁盘映像挂载的驱动器（盘符未知）"
        if "/" in source or "\\" in source:
            return f"磁盘映像 {source} 挂载的驱动器（盘符未知）"
        return f"{source} 对应的驱动器（盘符未知）"
    if description.startswith("disk holding "):
        return f"{description[len('disk holding '):].strip()} 所在的磁盘（编号未知）"
    if description.startswith("disk of "):
        return f"{description[len('disk of '):].strip()} 所在的磁盘（编号未知）"
    if description.startswith("disk piped to "):
        return f"{description[len('disk piped to '):].strip()} 通过管道收到的磁盘（编号未知）"
    if description.startswith("volume piped to "):
        return f"{description[len('volume piped to '):].strip()} 通过管道收到的卷（盘符未知）"
    if description == "disk not known":
        return "编号未知的磁盘"
    if description.startswith("disk "):
        return "编号未知的磁盘"
    if description.startswith("volume "):
        return f"卷 {description[len('volume '):].strip()}（盘符未知）"
    if description in {"partition", "volume", "disk image"}:
        return {"partition": "一个分区", "volume": "一个卷", "disk image": "一个磁盘映像"}[description]
    return "编号或盘符未知的设备"


def flag(f: Any, *names: str) -> bool:
    """True when any of the given data keys is truthy.

    v2 writes ``isForce`` / ``isRecursion``; some judge-generated findings
    still use ``force`` / ``recursive``.  Both spellings are accepted.
    """
    return any(bool(f.get(name)) for name in names)


def words(*pairs: tuple[bool, str]) -> str:
    """Concatenate the words whose condition is true, in the given order."""
    return "".join(word for present, word in pairs if present)


def list_field(f: Any, key: str = "targets") -> list[str]:
    """A list-valued data key as plain strings; a scalar becomes one item."""
    raw = f.get(key)
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw if item not in (None, "")]
    if isinstance(raw, str) and raw:
        return [raw]
    return []


def join(items: list[str], limit: int = DEFAULT_LIMIT,
         chars: int = DEFAULT_CHARS) -> tuple[str, bool]:
    """Join with 、, truncating by item count and total characters.

    Returns ``(text, truncated)``.  The character budget matters for Windows
    paths: twenty of them are still a wall of text, even under the item limit.
    """
    shown: list[str] = []
    used = 0
    for raw in items:
        item = readable_target(raw)
        extra = len(item) + (1 if shown else 0)
        if shown and (len(shown) >= limit or used + extra > chars):
            break
        shown.append(item)
        used += extra
    text = "、".join(shown)
    if len(shown) < len(items):
        return f"{text} 等 {len(items)} 个", True
    return text, False


def target_text(f: Any, category: str, *, limit: int = DEFAULT_LIMIT) -> str:
    """``<category> <targets>``, or ``<category>包括 <targets>`` when partial.

    ``possible_targets`` is the analyzer's signal that this rule's ``targets``
    is only a subset of the operation's possible targets, so the sentence must
    not claim the list is complete.
    """
    items = list_field(f, "targets")
    if not items:
        return category
    possible = f.get("possible_targets")
    partial = isinstance(possible, (list, tuple)) and len(possible) > len(items)
    text, truncated = join(items, limit)
    if partial or truncated:
        return f"{category}包括 {text}"
    return f"{category} {text}"


def folders(f: Any) -> str:
    """``folders`` as a 、-joined string."""
    return "、".join(list_field(f, "folders"))


def folder_note(f: Any, *, limit: int = 2, chars: int = 80) -> str:
    """The bounded-path tail: where the unknown part is certainly located.

    Capped like the target list: a Windows path can be 150 characters on its
    own, and three of them turn the tail into the whole line.
    """
    items = list_field(f, "folders")
    if not items:
        return ""
    shown, truncated = join(items, limit=limit, chars=chars)
    if truncated:
        return f"；部分路径未完全确定，可能位于 {shown}位置"
    return f"；部分路径未完全确定，可能位于 {shown} 下"


def quoted_list(f: Any, *, limit: int = DEFAULT_LIMIT,
                chars: int = DEFAULT_CHARS) -> tuple[str, bool]:
    """``「a」、「b」`` with the same count/character budget as ``join``."""
    items = list_field(f, "targets")
    parts: list[str] = []
    used = 0
    for raw in items:
        piece = f"「{readable_target(raw)}」"
        extra = len(piece) + (1 if parts else 0)
        if parts and (len(parts) >= limit or used + extra > chars):
            break
        parts.append(piece)
        used += extra
    text = "、".join(parts)
    if len(parts) < len(items):
        return f"{text} 等 {len(items)} 个", True
    return text, False


#: Names that are the *language* of a written script, not a program the script
#: runs.  ``Analyzer.analyze(..., language="python")`` puts ``python`` in
#: ``data.command``; saying "用 python 写入" would misread the script as the
#: actor.  The provenance note on the card already says the script would do it.
LANGUAGE_COMMANDS = frozenset({
    "python", "python3", "javascript", "node", "nodejs",
    "bash", "sh", "pwsh", "powershell", "cmd", "sql",
})


def command_name(f: Any) -> str:
    """The program to name, or '' when it is only the content language."""
    command = f.get("command") or f.get("program")
    if not isinstance(command, str) or not command:
        return ""
    if f.get("written_file") and command.casefold() in LANGUAGE_COMMANDS:
        return ""
    return command
