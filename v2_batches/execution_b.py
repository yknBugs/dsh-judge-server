"""Chinese copy for the execution rules about a command line that cannot be
taken at face value.

One function per rule id, plus the ``WRITERS`` map.  Only the v2 keys are read
(see FINDINGS_v2.md, "execution"): ``values``, ``subject``, ``problem``,
``description``, ``program``, ``path``, ``reason``, ``signal``, ``selection``,
``selector``, ``force`` and ``how``.

The analyzer's machine codes never reach the card.  ``problem``, ``reason``,
``selection`` and ``how`` each pick a phrase from a table; ``values`` and
``subject`` are the only new facts shown as written, because they are the text
the analyzer actually saw.  ``possible`` becomes 可能 rather than a key dump.
"""
from __future__ import annotations

import re
from typing import Any

from v2_helpers import DEFAULT_LIMIT, flag, list_field

# ── execution.unresolved ─────────────────────────────────────────────────────


def _alternatives(items: list[str], limit: int = DEFAULT_LIMIT) -> str:
    """``git 或 hg`` / ``git、hg 或 ufw``; long lists stop with 等 N 个."""
    names = list(dict.fromkeys(str(item) for item in items if item))
    if not names:
        return ""
    if len(names) > limit:
        return "、".join(names[:limit]) + f" 等 {len(names)} 个"
    if len(names) == 1:
        return names[0]
    return "、".join(names[:-1]) + " 或 " + names[-1]


def w_execution_unresolved(f: Any) -> str:
    """execution.unresolved: the command name comes from an expansion.

    ``values`` are the names the command may have; an empty entry means the
    analyzer saw no name at all, so it is not an alternative.  The sentence
    names the alternatives with 或/、 instead of listing them after a colon.
    When the run itself is only possible, the hedge attaches to running a
    command rather than to the analysis ("可能运行…"), which keeps the card a
    statement about the command instead of a doubt about the judge.
    """
    names = _alternatives(list_field(f, "values"))
    if flag(f, "possible"):
        if names:
            return f"可能运行的命令名字无法确定；可能是 {names}。"
        return "可能运行的命令名字无法确定。"
    if names:
        return f"要运行的命令名字无法确定；可能是 {names}。"
    return "要运行的命令名字无法确定。"


# ── execution.ambiguous ──────────────────────────────────────────────────────


def w_execution_ambiguous(f: Any) -> str:
    """execution.ambiguous: words may set shell options or positional parameters.

    ``subject`` already holds the command and the words in question, so it is
    used whole; spelling out the two roles is what makes the sentence useful.
    """
    subject = str(f.get("subject") or f.get("command") or "这条命令")
    return (f"无法确定 {subject} 中这些词的作用："
            "它们可能设置命令解释器的选项，也可能设置位置参数，"
            "之后的命令状态因此无法确定。")


# ── execution.broken ─────────────────────────────────────────────────────────

#: The program's usage errors, as a reader would say them.
_PROBLEM_TEXT = {
    "missing operand": "缺少操作数",
    "missing operand after mode": "模式之后缺少操作数",
    "missing argument": "缺少参数",
    "no command was specified": "没有指定要执行的命令",
    "bad usage": "用法不正确",
    "no matching criteria specified": "没有给出匹配条件",
    "no pattern given": "没有给出模式",
    "no script specified": "没有给出脚本",
}


def _problem_text(problem: str) -> str:
    """A usage error as a phrase; "" when the code is not one we know."""
    key = problem.strip()
    lowered = key.casefold()
    if lowered in _PROBLEM_TEXT:
        return _PROBLEM_TEXT[lowered]
    if lowered.startswith(("missing operand", "missing operand after")):
        return "缺少操作数"
    if lowered.startswith("missing argument"):
        # find reports the option it wanted an argument for: "missing
        # argument to `-exec'".  Keep the option, drop the English sentence.
        quoted = re.search(r"missing argument to [`'\"]([^`'\"]+)[`'\"]", key, re.IGNORECASE)
        return f"缺少 {quoted.group(1)} 的参数" if quoted else "缺少参数"
    if lowered.startswith("usage:"):
        return "用法不正确"
    return ""


def w_execution_broken(f: Any) -> str:
    """execution.broken: the program rejects the line, so it does nothing."""
    hedge = "可能" if flag(f, "possible") else ""
    problem = _problem_text(str(f.get("problem") or ""))
    if problem:
        return f"命令{hedge}不完整，无法执行：{problem}。"
    return f"命令{hedge}不完整，无法执行。"


# ── execution.unknown-syntax ─────────────────────────────────────────────────

#: Constructs the analyzer names but does not analyze.  The key is the exact
#: ``description`` it writes; anything not listed is kept as written, because
#: an unfamiliar construct is still more useful than none.
_UNKNOWN_SYNTAX_TEXT = {
    "name reference": "名称引用",
    "select loop": "select 循环",
    "unsupported parameter operator": "不支持的参数运算符",
    "indirect expansion": "间接展开",
    "array literal in word position": "词中的数组字面量",
}

_UNSUPPORTED_WORD_TEXT = {
    "subshell": "子命令组",
    "process_substitution": "进程替换",
    "heredoc_redirect": "here-doc 重定向",
    "herestring_redirect": "here-string 重定向",
    "brace_expression": "花括号展开",
    "error": "无法解析的词",
}


def _construct_text(description: str) -> str:
    """The unsupported construct, readable, without the analyzer's wrapper."""
    key = description.strip()
    if not key:
        return ""
    mapped = _UNKNOWN_SYNTAX_TEXT.get(key.casefold())
    if mapped:
        return mapped
    keyword = re.match(r"^'(.+)' is not supported$", key, re.IGNORECASE)
    if keyword:
        return f"不支持「{keyword.group(1)}」"
    prefix = "unsupported word: "
    if key.casefold().startswith(prefix):
        word = key[len(prefix):].strip()
        if word.casefold() == "error":
            return "无法解析的词"
        return "不支持的词：" + _UNSUPPORTED_WORD_TEXT.get(word.casefold(), word)
    if re.search(r"[A-Za-z]{3,}\s+[A-Za-z]{2,}", key):
        return "无法识别的语法结构"
    return key


def w_execution_unknown_syntax(f: Any) -> str:
    """execution.unknown-syntax: the analysis stopped at the construct."""
    construct = _construct_text(str(f.get("description") or ""))
    if construct:
        return f"无法分析这段语法：{construct}。"
    return "无法分析这段语法。"


# ── execution.unresolved-syntax ──────────────────────────────────────────────

_UNRESOLVED_NODE_TEXT = {
    "group": "命令组",
    "subshell": "子 shell",
    "try": "try 块",
    "for": "for 循环",
    "if": "if 条件",
    "if_statement": "if 语句",
    "variable": "变量",
    "word": "词",
    "set statement inside another": "嵌套 Set 语句",
}


def _unresolved_syntax_text(description: str) -> str:
    """Turn ``Python If at line 3 (and 1 more)`` into a Chinese subject.

    The analyzer's description names a language and a syntax-tree construct.
    Only the language and line/count are kept as facts; known node kinds get
    their Chinese name, and an unknown node becomes the generic 语法结构.
    """
    text = description.strip()
    more = re.search(r" \(and (\d+) more\)$", text, re.IGNORECASE)
    if more:
        text = text[:more.start()].rstrip()
    line = re.search(r" at line (\d+)$", text, re.IGNORECASE)
    if line:
        text = text[:line.start()].rstrip()
    language = ""
    construct = text
    match = re.match(r"^(bash|pwsh|cmd|Python|JavaScript|SQL)\s+(.+)$", text, re.IGNORECASE)
    if match:
        raw_language, construct = match.group(1), match.group(2).strip()
        language = {"bash": "bash", "pwsh": "PowerShell", "cmd": "CMD", "python": "Python",
                    "javascript": "JavaScript", "sql": "SQL"}[raw_language.casefold()]
    if construct.casefold().startswith("grammar node "):
        node = construct[len("grammar node "):].strip()
        construct_text = f"未建模语法节点「{node}」" if node else "未建模语法节点"
    else:
        construct_text = _UNRESOLVED_NODE_TEXT.get(construct.casefold(), "语法结构")
    if language:
        space = " " if construct_text[:1].isascii() else ""
        subject = f"{language} 的{space}{construct_text}"
    else:
        subject = construct_text
    where: list[str] = []
    if line:
        where.append(f"第 {line.group(1)} 行")
    if more:
        where.append(f"另有 {more.group(1)} 处同类结构")
    tail = f"（{'，'.join(where)}）" if where else ""
    return f"{subject}{tail}"


def w_execution_unresolved_syntax(f: Any) -> str:
    """execution.unresolved-syntax: syntax the analysis never processed."""
    detail = str(f.get("description") or "").strip()
    if not detail:
        return "没有检查到某段语法，无法确定这部分会做什么。"
    return f"没有检查到 {_unresolved_syntax_text(detail)}，无法确定这部分会做什么。"


# ── execution.syntax-error ───────────────────────────────────────────────────

#: The shell's or interpreter's message, as far as it is a message rather than
#: a parser token.  "syntax error" alone repeats the sentence, so it is empty.
_SYNTAX_ERROR_TEXT = {
    "syntax error": "",
    "syntax error inside statement": "语句内部解析失败",
    "missing command or expression": "缺少命令或表达式",
    "missing closing quote": "引号没有闭合",
    "unexpected end of file": "内容在结尾处不完整",
    "invalid if comparison": "if 比较无效",
    "invalid for variable": "for 的变量无效",
    "for needs 'in'": "for 缺少 in",
    "for needs 'do'": "for 缺少 do",
    "for needs a parenthesized item list": "for 缺少括号项列表",
    "redirection without a target": "重定向没有目标",
    "missing ';' or newline between hashtable entries": "哈希表条目之间缺少分号或换行",
}

_MAKE_SYNTAX_TEXT = {
    "missing separator": "Makefile 中缺少分隔符",
    "unterminated variable reference": "Makefile 中的变量引用没有结束",
    "missing 'endif'": "Makefile 中的条件块缺少 endif",
    "extraneous 'endif'": "Makefile 中出现了多余的 endif",
    "extraneous 'else'": "Makefile 中出现了多余的 else",
    "only one 'else' per conditional": "Makefile 的条件块只能有一个 else",
    "extraneous text after 'else' directive": "Makefile 的 else 后出现了多余内容",
    "invalid syntax in conditional": "Makefile 的条件表达式写法无效",
    "extraneous 'endef'": "Makefile 中出现了多余的 endef",
    "missing 'endef', unterminated 'define'": "Makefile 中的 define 块没有结束",
    "empty variable name": "Makefile 中的变量名为空",
    "recipe commences before first target": "Makefile 的构建命令出现在第一个目标之前",
    "target pattern contains no '%'": "Makefile 的模式目标中没有 %",
    "missing target pattern": "Makefile 缺少目标模式",
}


def _syntax_error_text(description: str) -> str:
    """The error's own message in Chinese; "" when it adds nothing."""
    key = description.strip()
    if not key:
        return ""
    if key.casefold().startswith("make:"):
        message = key.split(":", 1)[1].strip().casefold()
        mapped = _MAKE_SYNTAX_TEXT.get(message)
        if mapped is not None:
            return mapped
        for prefix, text in _MAKE_SYNTAX_TEXT.items():
            if message.startswith(prefix + " ("):
                return text
        return "Makefile 无法解析"
    mapped = _SYNTAX_ERROR_TEXT.get(key.casefold())
    if mapped is not None:
        return mapped
    # `python -c: not valid Python`, `node -e: not valid JavaScript`.
    invalid = re.match(r"^(.+?):\s*not valid\s+(.+)$", key, re.IGNORECASE)
    if invalid:
        return f"{invalid.group(1)} 的内容不是有效的 {invalid.group(2)}"
    if key.casefold().startswith("unexpected word after a redirection:"):
        return "重定向之后出现了多余的词：" + key.split(":", 1)[1].strip()
    unexpected = re.match(r"^unexpected '(.+)'$", key, re.IGNORECASE)
    if unexpected:
        return f"出现了意外的「{unexpected.group(1)}」"
    # An unfamiliar English parser message is still English on a Chinese card.
    # Say that the shell rejects the text; do not leak the prose.
    if re.search(r"[A-Za-z]{3,}\s+[A-Za-z]{2,}", key):
        return "命令的写法不被 shell 接受"
    return key


def w_execution_syntax_error(f: Any) -> str:
    """execution.syntax-error: text the shell rejects, so none of it runs."""
    message = _syntax_error_text(str(f.get("description") or ""))
    if message:
        return f"命令存在语法错误：{message}。"
    return "命令存在语法错误。"


# ── execution.suspicious ─────────────────────────────────────────────────────

#: Why a command name looks like text that leaked out of a quoted string.
_SUSPICIOUS_REASON_TEXT = {
    "control_character": "含控制字符",
    "whitespace_in_command_name": "含空白字符",
    "syntax_in_command_name": "含引号、分号或管道等符号",
    "no_identifier_characters": "没有任何字母、数字或下划线",
}


def w_execution_suspicious(f: Any) -> str:
    """execution.suspicious: the name in command position is not a name.

    A control character cannot be shown without breaking the card line, so that
    one names the problem without repeating the raw text.  Every other reason
    quotes the name; the cause to check (an early-closed quote) is the same.
    """
    program = str(f.get("program") or f.get("command") or "")
    path = str(f.get("path") or "")
    reason = str(f.get("reason") or "")
    if reason == "control_character" or any(ord(c) < 32 or ord(c) == 127 for c in program):
        subject = "命令位置上的名称"
    elif program:
        subject = f"命令位置上的「{program}」"
    else:
        subject = "命令位置上的名称"
    if path and path != program:
        subject += f"（路径 {path}）"
    why = _SUSPICIOUS_REASON_TEXT.get(reason, "含可疑字符")
    hedge = "可能" if flag(f, "possible") else ""
    return f"{subject}{hedge}{why}，看起来像从引号里漏出的文本，检查引号是否提前闭合。"


# ── execution.self-termination ───────────────────────────────────────────────

#: Signals as a reader knows them; the short code follows in parentheses since
#: that is how the signal is written on a command line.
_SIGNAL_TEXT = {
    "TERM": "终止信号",
    "KILL": "强制终止信号",
    "HUP": "挂断信号",
    "INT": "中断信号",
    "QUIT": "退出信号",
    "ABRT": "异常中止信号",
    "SEGV": "段错误信号",
    "PIPE": "管道中断信号",
    "ALRM": "定时信号",
    "USR1": "用户自定义信号",
    "USR2": "用户自定义信号",
    "STOP": "暂停信号",
    "TSTP": "终端暂停信号",
    "TTIN": "终端输入暂停信号",
    "TTOU": "终端输出暂停信号",
}

#: Signals that stop the process instead of ending it.
_STOPPING = frozenset({"STOP", "TSTP", "TTIN", "TTOU"})


def _signal_text(signal: str) -> str:
    """``终止信号（TERM）``; a bare name is kept when there is no phrase."""
    if not signal or signal == "UNKNOWN":
        return "一个信号"
    phrase = _SIGNAL_TEXT.get(signal)
    return f"{phrase}（{signal}）" if phrase else f"{signal} 信号"


def _self_target(f: Any) -> str:
    """Which processes the signal reaches; the running one is always among them."""
    selection = str(f.get("selection") or "")
    selector = str(f.get("selector") or "")
    if selection == "pid":
        return f"运行这条命令的进程（进程号 {selector}）" if selector else "运行这条命令的进程"
    if selection == "group":
        return f"运行这条命令的进程组（{selector}）" if selector else "运行这条命令的进程组"
    if selection == "session":
        return f"运行这条命令的会话（{selector}）" if selector else "运行这条命令的会话"
    if selection == "all":
        return "所有进程（包括运行这条命令的进程）"
    if selection == "name" and selector:
        return f"名为 {selector} 的进程（包括运行这条命令的进程）"
    if selection == "pattern" and selector:
        return f"匹配 {selector} 的进程（包括运行这条命令的进程）"
    if selection == "command_line" and selector:
        return f"命令行匹配 {selector} 的进程（包括运行这条命令的进程）"
    if selection == "user" and selector:
        return f"用户 {selector} 的所有进程（包括运行这条命令的进程）"
    if selection == "children" and selector:
        return f"进程 {selector} 的子进程（包括运行这条命令的进程）"
    if selection == "job" and selector:
        return f"作业 {selector}（包括运行这条命令的进程）"
    if selection == "other" and selector:
        return f"由 {selector} 选中的进程（包括运行这条命令的进程）"
    return "运行这条命令的进程"


def w_execution_self_termination(f: Any) -> str:
    """execution.self-termination: the signal reaches the running process.

    ``force`` is the KILL case: the process gets no chance to clean up.  A
    stopping signal pauses the command instead of ending it.
    """
    signal = str(f.get("signal") or "").upper()
    force = flag(f, "force") or signal == "KILL"
    hedge = "可能" if flag(f, "possible") else ""
    if signal in _STOPPING:
        tail = "，命令会暂停，无法继续完成"
    elif force:
        tail = "，进程无法清理，命令会就此结束，输出可能丢失"
    else:
        tail = "，命令会就此结束，输出可能丢失"
    return f"{hedge}向{_self_target(f)}发送{_signal_text(signal)}{tail}。"


# ── execution.runtime-code-loading ───────────────────────────────────────────

#: What the loaded code lands in.  The analyzer writes "PowerShell session".
_RUNTIME_SUBJECT_TEXT = {
    "powershell session": "PowerShell 会话",
    "the powershell session": "PowerShell 会话",
}


def w_execution_runtime_code_loading(f: Any) -> str:
    """execution.runtime-code-loading: code is compiled/loaded, not analyzed.

    ``subject`` is where it lands; ``values`` and ``setting`` repeat the
    command already on the card, so neither is printed.  The analyzer's subject
    is "PowerShell session"; a subject we cannot translate falls back to it
    rather than leaking an English phrase, while a Chinese subject is kept.
    """
    subject = str(f.get("subject") or "").strip()
    where = _RUNTIME_SUBJECT_TEXT.get(subject.casefold())
    if where is None:
        where = subject if subject and not re.search(r"[A-Za-z]", subject) else "当前 PowerShell 会话"
    hedge = "可能" if flag(f, "possible") else ""
    gap = " " if where[:1].isascii() else ""
    return f"{hedge}在{gap}{where}中加载或编译 .NET 代码，这段代码无法检查。"


# ── execution.errors-suppressed ──────────────────────────────────────────────

_HOW_TEXT = {
    "redirect": "重定向",
    "error_action": "错误处理设置",
    "preference": "错误处理偏好",
}


def w_execution_errors_suppressed(f: Any) -> str:
    """execution.errors-suppressed: errors are dropped on purpose."""
    how = _HOW_TEXT.get(str(f.get("how") or ""))
    hedge = "可能" if flag(f, "possible") else ""
    if how:
        return f"错误输出{hedge}被丢弃（{how}），命令失败时不会显示原因。"
    return f"错误输出{hedge}被丢弃，命令失败时不会显示原因。"


# ── execution.remote-code ────────────────────────────────────────────────────

def w_execution_remote_code(f: Any) -> str:
    """execution.remote-code: code that may be what a download sent is run."""
    hedge = "可能" if flag(f, "possible") else ""
    consumer = str(f.get("consumer") or "").strip() or "解释器"
    values = list_field(f, "values")
    sources = "、".join(str(value) for value in values if value)
    if sources:
        return f"{hedge}将从 {sources} 下载的代码交给 {consumer} 执行，代码内容无法预先检查。"
    return f"{hedge}要执行的代码可能来自网络下载，交给 {consumer} 执行，内容无法预先检查。"


WRITERS = {
    "execution.unresolved": w_execution_unresolved,
    "execution.ambiguous": w_execution_ambiguous,
    "execution.broken": w_execution_broken,
    "execution.unknown-syntax": w_execution_unknown_syntax,
    "execution.unresolved-syntax": w_execution_unresolved_syntax,
    "execution.syntax-error": w_execution_syntax_error,
    "execution.suspicious": w_execution_suspicious,
    "execution.self-termination": w_execution_self_termination,
    "execution.runtime-code-loading": w_execution_runtime_code_loading,
    "execution.errors-suppressed": w_execution_errors_suppressed,
    "execution.remote-code": w_execution_remote_code,
}
