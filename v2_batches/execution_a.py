"""Chinese copy for the v2 execution rules about *how* a program is invoked.

One function per rule id, plus the ``WRITERS`` map.  The keys these rules carry
are ``subject``, ``program``, ``path``, ``path_type``, ``path_unresolved``,
``shell_script``, ``description``, ``binary``, ``reason`` and ``possible``.
``reason`` is a constant code for the two rules that have it and is never
printed.

The sentences are about the call, not about the analyzer.  A field that merely
classifies a fact for the card (``path_type`` on the missing / not-executable
rules) does not become a key/value clause; it decides which sentence shape is
true.  ``possible`` is always spelled as "可能" in a natural position, never as
a boolean.

Two translator tables carry most of the weight:

* ``_TOOL_DESCRIPTION`` maps the policy's English tool description to the
  Chinese noun the card shows ("包管理器", "防火墙控制器", ...).  A description
  from an extended policy that is not in the table falls back to "软件", so an
  English policy string can never reach the card.
* ``_code_subject`` turns the analyzer's English ``subject`` for
  ``execution.code-unavailable`` into what could not be inspected.  The
  analyzer describes the payload ("the script x", "bash <nonempty $CODE>");
  the card keeps the script/code and the actor but says it in Chinese.
"""
from __future__ import annotations

import re
from typing import Any

from v2_helpers import flag


def _text(value: Any) -> str:
    """A raw data value as sentence text; missing values contribute nothing."""
    if value in (None, ""):
        return ""
    return str(value).strip()


def _command(f: Any) -> str:
    """The command to name in the sentence, preferring ``program``."""
    return _text(f.get("program")) or _text(f.get("command"))


def _path(f: Any) -> str:
    return _text(f.get("path"))


def _target(program: str, path: str) -> str:
    """``gradlew（/home/.../gradlew）``, without repeating a path as its name."""
    if program and path and path != program:
        return f"{program}（{path}）"
    return program or path


def _quoted(text: str) -> str:
    text = text.strip()
    return f"「{text}」" if text else ""


def _gap(text: str) -> str:
    """``text`` with the space a Chinese character needs before Latin text."""
    if text and text[0].isascii() and (text[0].isalnum() or text[0] in "._-/\\"):
        return f" {text}"
    return text


def _needs_space(text: str) -> bool:
    """True when Chinese text after ``text`` needs a separating space."""
    if not text:
        return False
    last = text[-1]
    return last.isascii() and (last.isalnum() or last in "._-/\\")


def _then(text: str, tail: str) -> str:
    return f"{text}{' ' if _needs_space(text) else ''}{tail}"


# ─────────────────────────────────────────────────────────────────────────────
# execution.option-unresolved
# ─────────────────────────────────────────────────────────────────────────────

#: Which user-visible consequence a flag listed by the analyzer implies.  Only
#: flags whose meaning is unambiguous are translated; the rest are shown as the
#: option string itself, which is what the input contained anyway.
_FLAG_EFFECT = {
    "-r": "递归",
    "-R": "递归",
    "--recursive": "递归",
    "-rf": "递归或强制",
    "-fr": "递归或强制",
    "-Rf": "递归或强制",
    "-f": "强制",
    "--force": "强制",
}


def _option_parts(f: Any) -> tuple[str, str, list[str]]:
    """Split ``subject`` into ``(command, words, flags)``.

    The analyzer writes ``{command}: {words} may set {flags}``.  The words are
    described values such as ``<nonempty $OPTS>...``; flags are comma separated
    option strings or the phrase ``the subcommand``.
    """
    subject = _text(f.get("subject"))
    command = _text(f.get("command"))
    words = ""
    flags: list[str] = []
    if ": " in subject:
        head, _, rest = subject.partition(": ")
        command = command or head.strip()
        if " may set " in rest:
            words, _, listed = rest.partition(" may set ")
            flags = [item.strip() for item in listed.split(",") if item.strip()]
        else:
            words = rest.strip()
    elif subject and subject != command:
        words = subject
    return command, words.strip(), flags


def w_execution_option_unresolved(f: Any) -> str:
    """execution.option-unresolved: words may be options, and that changes the call.

    The point of the rule is not "an option is unknown" but "the analyzer had to
    judge the command both ways".  So the sentence names the words, says what
    they could be, and then names the consequence the flags would have (recursive
    or forced).  ``possible`` means the expansion may be empty/wrong, hence the
    command may not actually run; it opens the sentence.
    """
    command, words, flags = _option_parts(f)
    possible = flag(f, "possible")
    effects = list(dict.fromkeys(_FLAG_EFFECT[item] for item in flags if item in _FLAG_EFFECT))
    subcommand = any(item.casefold() == "the subcommand" for item in flags)
    unknown_flags = [item for item in flags if item not in _FLAG_EFFECT and item.casefold() != "the subcommand"]

    if subcommand:
        tail = "，因此无法确定它实际会执行哪个子命令"
    elif effects and unknown_flags:
        tail = (f"，因此也无法确定这次调用会不会{'或'.join(effects)}生效，"
                f"或者带上 {'、'.join(unknown_flags)} 后会做什么")
    elif effects:
        tail = f"，因此也无法确定这次调用会不会{'或'.join(effects)}生效"
    elif unknown_flags:
        tail = f"，因此也无法确定它带上 {'、'.join(unknown_flags)} 后会做什么"
    else:
        tail = "，因此无法确定它实际会做什么"

    # A pronoun ("它") when the command was just named in the same sentence;
    # the command itself when the sentence starts with it.
    if command and words:
        pronoun = f"它后面的 {words} 是选项还是操作对象无法判断"
        named = f"{command} 后面的 {words} 是选项还是操作对象无法判断"
    elif command:
        pronoun = "它有没有带上未确定的选项无法判断"
        named = f"{command} 有没有带上未确定的选项无法判断"
    elif words:
        pronoun = f"后面的 {words} 是选项还是操作对象无法判断"
        named = pronoun
    else:
        pronoun = "它实际会带哪些选项无法判断"
        named = "实际会带哪些选项无法判断"

    if possible:
        if command:
            return f"可能执行 {command}，但{pronoun}{tail}。"
        return f"这条命令可能被执行，但{pronoun}{tail}。"
    if command:
        return f"{named}{tail}。"
    return f"这条命令{named}{tail}。"


# ─────────────────────────────────────────────────────────────────────────────
# execution.path
# ─────────────────────────────────────────────────────────────────────────────

_PATH_TYPE_TEXT = {
    "absolute": "绝对路径",
    "relative": "相对路径",
    "unresolved": "未完全确定的路径",
}


def w_execution_path(f: Any) -> str:
    """execution.path: a known command run through a path instead of by name.

    ``path`` is the resolved path and ``path_type`` is how it was written.  The
    path is a parenthesis after the program name; when the analyzer could not
    resolve all of it, the type itself already says so, so no extra tail is
    needed.  Without a path the sentence still names the writing style.
    """
    program = _command(f) or "程序"
    path = _path(f)
    kind = _PATH_TYPE_TEXT.get(_text(f.get("path_type")))
    prefix = "可能" if flag(f, "possible") else ""
    where = f"（{path}）" if path else ""
    if kind:
        return f"{prefix}用{kind}运行{_gap(program)}{where}。"
    if path:
        return f"{prefix}通过路径 {path} 运行{_gap(program)}。"
    return f"{prefix}通过路径运行{_gap(program)}。"


# ─────────────────────────────────────────────────────────────────────────────
# execution.missing / execution.not-executable
# ─────────────────────────────────────────────────────────────────────────────


def _by_path_subject(f: Any) -> str:
    """The thing the call tried to run, named as the rule sees it.

    For ``execution.missing`` with ``shell_script`` the ``program`` is the shell
    (``bash``), not the missing file, so the caller passes the path alone there.
    """
    program = _text(f.get("program"))
    path = _path(f)
    return _target(program, path)


def w_execution_missing(f: Any) -> str:
    """execution.missing: the evidence shows nothing at the path being run.

    The noun is the important part: ``shell_script`` means the missing file is a
    script a shell was told to run (``bash nope.sh``), and then ``program`` is the
    shell, not the missing file.  Saying "要运行的脚本 … 不存在" instead of
    "要运行的程序 … 不存在" keeps the two cases readable.
    """
    possible = flag(f, "possible")
    script = flag(f, "shell_script")
    noun = "脚本" if script else "程序"
    target = _path(f) if script else _by_path_subject(f)
    prefix = "可能要运行的" if possible else "要运行的"
    if flag(f, "path_unresolved"):
        body = f"{prefix}{noun}{_gap(target)}"
        return _then(body, "所在的路径有一部分无法确定，无法确认它到底存不存在。")
    if target:
        body = f"{prefix}{noun}{_gap(target)}"
        return _then(body, "不存在。")
    return f"{prefix}{noun}不存在。"


def w_execution_not_executable(f: Any) -> str:
    """execution.not-executable: the file exists but cannot be run.

    The analyzer groups three reasons here (no execute permission, a folder, a
    Windows extension that is not run); the data does not carry which one, so
    the sentence says only that it cannot run instead of guessing the reason.
    """
    possible = flag(f, "possible")
    target = _by_path_subject(f)
    prefix = "可能要运行的程序" if possible else "要运行的程序"
    if flag(f, "path_unresolved"):
        body = f"{prefix}{_gap(target)}"
        return _then(body, "所在的路径有一部分无法确定，无法确认它能不能执行。")
    if target:
        body = f"{prefix}{_gap(target)}"
        return _then(body, "无法执行。")
    return f"{prefix}无法执行。"


# ─────────────────────────────────────────────────────────────────────────────
# execution.tool-invoked
# ─────────────────────────────────────────────────────────────────────────────

#: The policy's English description -> the noun a card shows.  A description
#: added by a user policy that is not here falls back to "软件"; leaking the
#: English string would be worse than losing the exact category.
_TOOL_DESCRIPTION = {
    "access control": "访问控制工具",
    "account management": "账户管理工具",
    "archive extraction": "解包工具",
    "audit configuration": "审计配置工具",
    "audit records": "审计记录工具",
    "authentication configuration": "身份验证配置工具",
    "boot configuration": "启动配置工具",
    "cloud control plane": "云控制平台",
    "configuration management": "配置管理工具",
    "container runtime": "容器运行时",
    "credential management": "凭据管理工具",
    "data store": "数据存储工具",
    "database client": "数据库客户端",
    "database dump": "数据库备份工具",
    "database restore": "数据库恢复工具",
    "disk health": "磁盘健康检查工具",
    "file attributes": "文件属性工具",
    "filesystem creation": "文件系统创建工具",
    "filesystem maintenance": "文件系统维护工具",
    "filesystem management": "文件系统管理工具",
    "filesystem mounting": "文件系统挂载工具",
    "filesystem repair": "文件系统修复工具",
    "firewall controller": "防火墙控制器",
    "firmware": "固件工具",
    "group management": "用户组管理工具",
    "hardware inventory": "硬件信息工具",
    "identity service": "身份服务",
    "in-place file truncation": "文件截断工具",
    "infrastructure as code": "基础设施配置工具",
    "irreversible deletion": "不可恢复删除工具",
    "kernel module": "内核模块工具",
    "key and certificate material": "密钥与证书工具",
    "key material": "密钥工具",
    "log rotation": "日志轮转工具",
    "logging service": "日志服务",
    "network interface": "网络接口工具",
    "network interface and routing": "网络接口与路由工具",
    "network manager": "网络管理器",
    "orchestration": "编排工具",
    "ownership change": "属主修改工具",
    "package manager": "包管理器",
    "package manager / build tool": "包管理器或构建工具",
    "container manager": "容器管理器",
    "security policy": "安全策略",
    "packet capture": "抓包工具",
    "partition table": "分区表工具",
    "privilege configuration": "权限配置工具",
    "process manager": "进程管理器",
    "process priority": "进程优先级工具",
    "RAID configuration": "RAID 配置工具",
    "remote execution": "远程执行工具",
    "remote shell": "远程终端工具",
    "remote transfer": "远程传输工具",
    "routing table": "路由表工具",
    "scheduled tasks": "计划任务工具",
    "service management": "服务管理工具",
    "space allocation": "空间分配工具",
    "swap control": "交换空间控制工具",
    "swap creation": "交换空间创建工具",
    "time-series store": "时序数据存储工具",
    "traffic control": "流量控制工具",
    "version control": "版本控制工具",
    "virtual machine": "虚拟机管理工具",
    "volume management": "卷管理工具",
    "wireless interface": "无线接口工具",
}


def w_execution_tool_invoked(f: Any) -> str:
    """execution.tool-invoked: a program the policy lists as a known tool.

    ``description`` is a category, not a sentence: it picks the Chinese noun
    ("包管理器", "防火墙控制器").  The exact English description is never shown.
    ``path`` is included when the tool was run by path; it tells the reader which
    file actually ran.
    """
    program = _command(f)
    noun = _TOOL_DESCRIPTION.get(_text(f.get("description")).casefold(), "软件")
    path = _path(f)
    prefix = "可能" if flag(f, "possible") else ""
    if program:
        where = f"（{path}）" if path and path != program else ""
        return f"{prefix}调用{noun} {program}{where}。"
    return f"{prefix}调用了某个{noun}。"


# ─────────────────────────────────────────────────────────────────────────────
# execution.unknown-name / execution.unknown-binary
# ─────────────────────────────────────────────────────────────────────────────


def w_execution_unknown_name(f: Any) -> str:
    """execution.unknown-name: the command is not modeled, so its behavior is unknown.

    Two different facts land in this rule.  A plain unknown command has only
    ``program``; Python/JavaScript/PowerShell code using a module, member or
    API the analyzer does not model also carries that exact ``api``.  The
    generic sentence used to print only the program (``无法确认 pwsh 会做什么``)
    and threw the useful part away.  Name the unknown module/member/API in the
    card without talking about the implementation; for a possible run, keep
    the hedge on using it rather than claiming the program may run.
    """
    program = _command(f)
    api = _text(f.get("api"))
    possible = flag(f, "possible")
    if api:
        folded = api.casefold()
        if folded.startswith("module "):
            module = api[len("module "):].strip()
            kind = "相对导入的模块" if not module or module.startswith(".") else f"模块「{module}」"
        elif api.startswith("."):
            kind = f"成员「{api}」"
        else:
            kind = f" API「{api}」"
        actor = f"{program} 代码" if program else "代码"
        verb = "可能使用了" if possible else "使用了"
        return f"{actor}{verb}未知的{kind}，无法确认它会做什么。"
    if possible:
        if program:
            return f"可能运行未知命令 {program}，无法确认它会做什么。"
        return "可能运行一条未知命令，无法确认它会做什么。"
    if program:
        return f"无法确认未知命令 {program} 会做什么。"
    return "无法确认这条未知命令会做什么。"


def w_execution_unknown_binary(f: Any) -> str:
    """execution.unknown-binary: a compiled program run by path.

    ``binary`` is ``true`` (the file is compiled) or ``null`` (its content cannot
    be read, so it may be).  The two cases are genuinely different: the first
    states that the behavior cannot be checked, the second hedges that it may be
    a compiled program at all.
    """
    program = _command(f)
    target = _target(program, _path(f))
    if f.get("binary") is True:
        prefix = "可能" if flag(f, "possible") else ""
        if target:
            return f"{prefix}运行无法检查的二进制程序 {target}。"
        return f"{prefix}运行无法检查的二进制程序。"
    body = f"运行的 {target}" if target else "运行的文件"
    return _then(body, "可能是二进制程序，内容无法检查。")


# ─────────────────────────────────────────────────────────────────────────────
# execution.code-unavailable
# ─────────────────────────────────────────────────────────────────────────────

#: Analyzer phrases for what the unreadable code is.  These are categories, so
#: they can be translated whole; the actor and the snippet are kept around them.
_CODE_TAIL = {
    "a shell reading its input": "从标准输入读入的代码",
    "code in a language this analysis does not read": "用无法分析的语言编写的代码",
    "the test code in the test files": "测试文件中的测试代码",
    "source of an unknown file": "来源不明的脚本的内容",
    "trap handler": "trap 处理程序",
    "call": "call 调用的批处理",
    "invoke-expression": "Invoke-Expression 执行的代码",
}


def _looks_like_code(text: str) -> bool:
    """Text that is a snippet or path, not an English description of one."""
    return any(mark in text for mark in ("$", "<", ">", "/", "\\", '"', "'", "!", "|", ";", "="))


def _code_subject(subject: str, command: str) -> str:
    """Turn the analyzer's ``subject`` into "what could not be inspected".

    The subject is written in English ("the script run.sh", "npx: the program
    of the package x"), so known descriptions become Chinese categories and the
    remaining payload is kept as code or a path.  When nothing is understood,
    the function still returns a complete noun phrase rather than printing the
    English sentence.
    """
    subject = subject.strip()
    command = command.strip()
    if not subject:
        return f"{command} 要执行的代码" if command else "将要执行的代码内容"

    folded = subject.casefold()
    if folded in _CODE_TAIL:
        if folded == "a shell reading its input" and ": " in subject:
            actor = subject.partition(": ")[0].strip()
            return f"由 {actor} 启动的命令解释器从标准输入读入的代码"
        return _CODE_TAIL[folded]
    if folded in {"powershell", "pwsh", "bash", "cmd", "sh"}:
        return f"{subject} 要执行的命令"

    # A path on its own: a batch/script whose text the analyzer did not read.
    if re.match(r"^[A-Za-z]:[\\/]", subject) or (
            ("/" in subject or "\\" in subject) and " " not in subject):
        return f"脚本 {subject} 的内容"
    if " " not in subject and subject.casefold().endswith((".bat", ".cmd", ".ps1", ".sh")):
        return f"脚本 {subject} 的内容"

    if subject.startswith("the script "):
        return f"脚本 {subject[len('the script '):].strip()} 的内容"
    if subject.startswith("the module "):
        return f"模块 {subject[len('the module '):].strip()} 的内容"
    if subject.startswith("eval of "):
        inner = subject[len("eval of "):].strip()
        if inner.startswith("<") and inner.endswith(">"):
            described = inner[1:-1].strip()
            if described.startswith("nonempty "):
                described = described[len("nonempty "):]
            if described == "recipes run by the shell" or described.startswith("recipes run by the shell "):
                shell = described[len("recipes run by the shell"):].strip()
                if not shell or shell.casefold() == "not known":
                    return "make 在未指定的 shell 中要运行的构建命令"
                return f"make 在 {shell} 中要运行的构建命令"
            if described.startswith("recipes run with the shell flags "):
                flags = described[len("recipes run with the shell flags "):].strip()
                return f"make 以 shell 参数 {flags} 要运行的构建命令"
            if described == "recipes run with shell flags not known":
                return "make 在未知 shell 参数下要运行的构建命令"
        return f"由 eval 执行的代码{_quoted(subject[len('eval of '):])}"
    if subject.startswith("Start-Process "):
        return f"由 Start-Process 启动的程序{_quoted(subject[len('Start-Process '):])}"
    if subject.startswith("runas "):
        return f"由 runas 启动的程序{_quoted(subject[len('runas '):])}"
    if subject.startswith("sudo "):
        return f"要用 sudo 执行的命令{_quoted(subject[len('sudo '):])}"
    if subject.startswith("man pager "):
        return f"man 使用的分页程序{_quoted(subject[len('man pager '):])}"
    if subject.startswith("git runs "):
        return f"git 要运行的代码{_quoted(subject[len('git runs '):])}"
    if subject.startswith("git alias "):
        return f"git 别名中的代码{_quoted(subject[len('git alias '):])}"
    if subject.startswith("Invoke-Command on "):
        where = subject[len("Invoke-Command on "):].strip()
        if where.casefold() == "another computer":
            where = "另一台计算机"
        if where and where[0].isascii() and where[-1].isascii():
            return f"通过 Invoke-Command 在 {where} 上执行的命令"
        return f"通过 Invoke-Command 在{where}上执行的命令"

    if subject.startswith("reading "):
        source = subject[len("reading "):].strip()
        if source.startswith("<") and source.endswith(">"):
            return "从网络接收后交给解释器读取的数据"
        return f"读取的{_quoted(source)}"

    if ": " in subject:
        actor, _, tail = subject.partition(": ")
        actor = actor.strip()
        if actor.endswith(" reading its input"):
            actor = actor[: -len(" reading its input")].strip()
        tail = tail.strip()
        folded_tail = tail.casefold()
        if tail.startswith("reading "):
            source = tail[len("reading "):].strip()
            if source.startswith("<") and source.endswith(">"):
                return "从网络接收后交给解释器读取的数据"
            return f"读取的{_quoted(source)}"
        if folded_tail in _CODE_TAIL:
            if folded_tail == "a shell reading its input":
                return f"由 {actor} 启动的命令解释器从标准输入读入的代码"
            return _CODE_TAIL[folded_tail]
        if tail.startswith("the program of the package "):
            return f"包 {tail[len('the program of the package '):].strip()} 中的程序"
        if tail.startswith("code of the package from "):
            return f"从 {tail[len('code of the package from '):].strip()} 下载的包中的代码"
        if tail == "the script of every workspace":
            return "每个工作区软件包中要运行的脚本的内容"
        if tail.startswith("the script of the workspace "):
            name = tail[len("the script of the workspace "):].strip()
            return f"工作区 {name} 中要运行的脚本的内容" if name else "工作区中要运行的脚本的内容"
        if tail.startswith("the DiskPart command "):
            command = tail[len("the DiskPart command "):].strip()
            return f"DiskPart 命令 {command} 的作用" if command else "DiskPart 命令的作用"
        if tail.startswith("the script "):
            script = tail[len("the script "):].strip()
            argument = ""
            if " with the argument " in script:
                script, _, argument = script.partition(" with the argument ")
                argument = argument.strip()
            if " of package.json" in script:
                script = script[:script.index(" of package.json")].strip()
                where = "package.json 中"
            elif " of composer.json" in script:
                script = script[:script.index(" of composer.json")].strip()
                where = "composer.json 中"
            else:
                where = ""
            line = f"{where}名为 {script} 的脚本"
            if argument:
                line += f"（参数 {argument}）"
            return f"{line}的内容"
        if tail.startswith("the module "):
            return f"模块 {tail[len('the module '):].strip()} 的内容"
        if tail.startswith("the project's build and test code ("):
            code = tail[len("the project's build and test code ("):].rstrip(")")
            return f"{actor} 的项目构建和测试代码（{code}）"
        if tail.startswith("the project's build code ("):
            code = tail[len("the project's build code ("):].rstrip(")")
            return f"{actor} 的项目构建代码（{code}）"
        if tail.startswith("the plugins of "):
            manifest, marker, goal = tail[len("the plugins of "):].partition(" and the project's tests (")
            if marker:
                return f"{manifest} 中的插件和项目测试（{goal.rstrip(')')}）"
            return f"{manifest} 中的插件"
        if tail.startswith("the build script ") and " and the tasks " in tail:
            script, _, tasks = tail[len("the build script "):].partition(" and the tasks ")
            return f"{script} 中的构建脚本和任务 {tasks}"
        if tail.startswith("the app "):
            name = tail[len("the app "):].strip()
            return f"应用 {name} 的内容" if name else "应用的内容"
        if tail.startswith("the program "):
            return f"程序 {tail[len('the program '):].strip()}"
        if tail.startswith("the tool "):
            return f"工具 {tail[len('the tool '):].strip()}"
        if tail.startswith("the goal "):
            return f"构建目标 {tail[len('the goal '):].strip()}"
        if tail.startswith("the task "):
            return f"项目任务 {tail[len('the task '):].strip()}"
        if tail.startswith("the init script "):
            return f"初始化脚本 {tail[len('the init script '):].strip()} 的内容"
        if tail.startswith("the file "):
            return f"文件 {tail[len('the file '):].strip()} 的内容"
        if tail == "the //go:generate commands":
            return "//go:generate 指令指定的命令"
        if tail == "the .NET program":
            return ".NET 程序"
        if tail == "run":
            return f"{actor} 要运行的项目程序"
        if tail == "shell":
            return f"{actor} 启动的交互式 shell"
        if tail.startswith("exec "):
            return f"{actor} 通过 exec 启动的 {tail[len('exec '):].strip()} 命令"
        if tail.startswith("the subcommand "):
            return f"{actor} 的子命令 {tail[len('the subcommand '):].strip()}"
        if tail.startswith("the initializer "):
            return f"{actor} 的初始化代码 {tail[len('the initializer '):].strip()}"
        if tail.startswith("the test code in "):
            where = tail[len("the test code in "):].strip()
            if where.casefold() == "the test files":
                return f"{actor} 要运行的测试文件中的代码"
            return f"{actor} 在 {where} 中要运行的测试代码"
        if tail.startswith("script file "):
            script = tail[len("script file "):].strip()
            if script in ("", "''", '""'):
                return f"{actor} 要执行的脚本的内容"
            return f"{actor} 使用的脚本文件 {script} 的内容"
        if tail.startswith("the extension "):
            return f"{actor} 要加载的扩展 {tail[len('the extension '):].strip()}"
        if tail.startswith("extension "):
            return f"{actor} 要加载的扩展 {tail[len('extension '):].strip()}"
        if tail.startswith("program file "):
            return f"{actor} 的程序文件 {tail[len('program file '):].strip()}"
        if tail.startswith("@include "):
            return f"{actor} 要包含的脚本 {tail[len('@include '):].strip()}"
        if tail.startswith("runs code in "):
            return f"{actor} 在 {tail[len('runs code in '):].strip()} 中要运行的代码"
        if tail.startswith("the HTML application "):
            return f"{actor} 要运行的网页应用 {tail[len('the HTML application '):].strip()}"
        if tail.startswith("opens ") and " with its application" in tail:
            opened = tail[len("opens "):tail.index(" with its application")].strip()
            return f"{actor} 用默认程序打开 {opened} 后运行的代码"
        if tail.casefold() == "the project's build code":
            return "项目构建代码"
        if tail.casefold() == "editor commands from its input":
            return f"{actor} 从输入中读取的编辑器命令"
        if tail.startswith("editor commands "):
            return f"{actor} 的编辑器命令{_quoted(tail[len('editor commands '):])}"
        if tail == "the makefile on standard input":
            return f"{actor} 从标准输入读取的 Makefile 的内容"
        if tail.startswith("the makefile in "):
            return f"{actor} 在 {tail[len('the makefile in '):].strip()} 中读取的 Makefile 的内容"
        if tail.startswith("the makefile "):
            return f"{actor} 读取的 Makefile {tail[len('the makefile '):].strip()} 的内容"
        if tail.startswith("the recipes of "):
            goal = tail[len("the recipes of "):].strip()
            if goal.casefold() in {"the default target", "the default goal"}:
                return f"{actor} 执行默认目标时的构建命令"
            return f"{actor} 执行 {goal} 目标时的构建命令" if goal else f"{actor} 的构建命令"
        if tail.startswith("a shell reading its input"):
            return f"由 {actor} 启动的命令解释器从标准输入读入的代码"
        if tail.startswith("code for the shell"):
            return f"交给 {actor} 的代码"
        if "the programs of --exec-path" in tail:
            return f"由 {actor} 通过 --exec-path 指定的程序"
        if tail.startswith("-"):
            return f"{actor} 通过 {tail} 传入的代码"
        if _looks_like_code(tail):
            return f"由 {actor} 执行的代码{_quoted(tail)}"
        return f"由 {actor} 执行的代码"

    # No colon: usually "<interpreter> <code>" ("bash <nonempty $CODE>").
    head, _, tail = subject.partition(" ")
    if "the programs of --exec-path" in subject:
        return f"由 {head} 通过 --exec-path 指定的程序"
    if " in the workspace " in subject:
        command_text, _, workspace = subject.partition(" in the workspace ")
        return f"在工作区 {workspace.strip()} 中要执行的命令{_quoted(command_text)}"
    if subject.endswith(" reading its input"):
        return f"由 {subject[: -len(' reading its input')].strip()} 读取输入后执行的代码"
    if " reading <any output of " in subject and subject.endswith(">"):
        reader, _, source = subject.partition(" reading ")
        source = source.strip()[1:-1].removeprefix("any output of ").strip()
        return f"由 {reader.strip()} 从 <{source} 的任意输出> 读入的代码"
    if " reading <any data " in subject and subject.endswith(">"):
        reader, _, source = subject.partition(" reading ")
        source = source.strip()[1:-1].removeprefix("any data ").strip()
        if " receives from " in source:
            program, _, where = source.partition(" receives from ")
            return f"由 {reader.strip()} 运行的、从 {where.strip()} 接收的数据"
        return f"由 {reader.strip()} 读取的网络数据"
    if head in {"node", "deno", "bun"} and tail.casefold().endswith((".js", ".ts", ".mjs", ".cjs")):
        return f"{head} 要运行的脚本 {tail}"
    if tail:
        if _looks_like_code(tail):
            return f"由 {head} 执行的代码{_quoted(tail)}"
        return f"由 {head} 执行的代码"
    return f"{head} 要执行的代码"


def w_execution_code_unavailable(f: Any) -> str:
    """execution.code-unavailable: code that runs (or may run) but cannot be read.

    ``reason`` is always the same code and is not printed.  ``subject`` says
    what the unreadable payload is; the sentence keeps its actor and snippet but
    translates the description.  ``possible`` means the code may not run at all,
    so it opens the sentence and does not turn into a second hedge.
    """
    subject = _text(f.get("subject"))
    command = _command(f)
    what = _code_subject(subject, command)
    # ``possible`` means the code may not run; the inspection gap itself is
    # certain, so "可能无法检查" would be a second, wrong hedge.
    return f"无法检查{_gap(what)}。"


# ─────────────────────────────────────────────────────────────────────────────
# execution.budget-exceeded
# ─────────────────────────────────────────────────────────────────────────────


def _argument_limit(subject: str, command: str) -> tuple[str, str] | None:
    match = re.fullmatch(r"(.+?) with (\d+) arguments", subject)
    if match is None:
        return None
    name = match.group(1).strip() or command or "这条命令"
    return f"{name} 的 {match.group(2)} 个参数", "单个命令的参数分析上限"


def w_execution_budget_exceeded(f: Any) -> str:
    """execution.budget-exceeded: the analysis stopped at a limit.

    The user needs two things: which limit was reached, and what was therefore
    not inspected.  ``subject`` names the limit in the analyzer's words
    ("nesting depth", "rm with 5000 arguments", "BudgetExceeded"); the sentence
    turns that into the affected work and never prints the raw English label.
    ``possible`` means the call may not even be reached; then the limit may not
    have been hit yet.
    """
    subject = _text(f.get("subject"))
    command = _command(f)

    limit: str
    what: str
    argument_limit = _argument_limit(subject, command)
    folded = subject.casefold()
    if argument_limit is not None:
        what, limit = argument_limit
    elif folded == "nesting depth":
        what, limit = "更深处的嵌套代码", "嵌套层数上限"
    elif folded == "nested source too large":
        what, limit = "这段代码", "嵌套代码的体积上限"
    elif folded.startswith("function ") and folded.endswith(" nesting"):
        name = subject[len("function "):-len(" nesting")].strip() or "该函数"
        what, limit = f"函数 {name} 更深处的调用", "函数嵌套层数上限"
    elif folded == "script nesting":
        what, limit = "更深处的脚本", "脚本嵌套层数上限"
    elif folded.startswith("batch file "):
        path = subject[len("batch file "):].strip()
        what, limit = f"批处理文件 {path} 后面的命令", "批处理嵌套层数上限"
    elif folded == "budgetexceeded":
        what, limit = "其余内容", "分析预算上限"
    elif folded == "sourcetoolarge":
        what, limit = "体积过大的那段代码", "代码体积上限"
    elif folded == "recursionerror":
        what, limit = "嵌套过深的那部分代码", "嵌套层数上限"
    else:
        what, limit = "其余内容", "分析上限"

    return f"{what}超出了{limit}，没有被检查。"


# ─────────────────────────────────────────────────────────────────────────────
# execution.unknown-option
# ─────────────────────────────────────────────────────────────────────────────


def w_execution_unknown_option(f: Any) -> str:
    """execution.unknown-option: a modeled command got an option it cannot parse.

    The subject is ``command: options``.  What matters to the reader is not the
    option's name but that the command's behavior (and which arguments are its
    operands) is now unknown; the option is shown so the call can be recognized.
    """
    subject = _text(f.get("subject"))
    command = _text(f.get("command"))
    options = ""
    if ": " in subject:
        head, _, tail = subject.partition(": ")
        command = command or head.strip()
        options = tail.strip()
    elif subject and subject != command:
        options = subject

    if flag(f, "possible"):
        if command and options:
            if options.startswith("subcommand "):
                return (f"可能执行 {command}，但无法判断子命令 {options[len('subcommand '):]} 实际会做什么。")
            return f"可能执行 {command}，但无法判断选项 {options} 实际会做什么。"
        if command:
            return f"可能执行 {command}，但它带有无法识别的选项，因此无法判断它实际会做什么。"
        return "这条命令可能被执行，但它带有无法识别的选项，因此无法判断它实际会做什么。"

    if command and options:
        if options.startswith("subcommand "):
            return f"无法判断 {command} 的子命令 {options[len('subcommand '):]} 实际会做什么。"
        return f"无法判断 {command} 的选项 {options} 实际会做什么。"
    if command:
        return f"{command} 带有无法识别的选项，因此无法判断它实际会做什么。"
    return "这条命令带有无法识别的选项，因此无法判断它实际会做什么。"


WRITERS = {
    "execution.option-unresolved": w_execution_option_unresolved,
    "execution.path": w_execution_path,
    "execution.missing": w_execution_missing,
    "execution.not-executable": w_execution_not_executable,
    "execution.tool-invoked": w_execution_tool_invoked,
    "execution.unknown-name": w_execution_unknown_name,
    "execution.unknown-binary": w_execution_unknown_binary,
    "execution.code-unavailable": w_execution_code_unavailable,
    "execution.budget-exceeded": w_execution_budget_exceeded,
    "execution.unknown-option": w_execution_unknown_option,
}
