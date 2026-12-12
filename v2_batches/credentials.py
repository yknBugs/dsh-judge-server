"""Chinese copy for the credentials, environment, content and container rules.

One function per rule id, plus the ``WRITERS`` map.  Each sentence owns the
whole card line: it names the actor, the thing acted on and the direction of
the secret, then stops.  A secret is never read out of the finding (the
analyzer only keeps ``<redacted>``), so no phrase here can print one.

Two analyzer fields are English prose, not enum values:
``credentials.send.via`` ("the Authorization header", "the credential file
~/.ssh/id_rsa") and the Git branch of ``credentials.read.channel`` ("the
credential helper").  They are translated here rather than copied: the card
must read as Chinese.  When a description is not recognized, the sentence
keeps the fact and drops the detail instead of leaking an English sentence.

``credentials.send.host`` and ``container.change.values`` repeat what the
destination/setting already say; they are used only as fallbacks when the
richer field is empty.
"""
from __future__ import annotations

import re
from typing import Any

from v2_helpers import LANGUAGE_COMMANDS, command_name, flag, join, list_field


def _text(value: Any) -> str:
    """A data value as a stripped string; missing and empty values become ``""``."""
    return str(value).strip() if value not in (None, "") else ""


def _first_text(f: Any, *keys: str) -> str:
    """The first non-empty scalar among ``keys``, for path/value alternatives."""
    for key in keys:
        text = _text(f.get(key))
        if text:
            return text
    return ""


# --------------------------------------------------------------------------- credentials.exposed

#: How the secret reached the program.  Each channel exposes it in a different
#: place, so the phrase names the place instead of saying "exposed".
_EXPOSURE_CHANNEL = {
    "stdin": "标准输入",
    "argument": "命令行参数",
    "argv": "命令行参数",
    "environment": "环境变量",
}


def _is_language_actor(f: Any, name: str) -> bool:
    """True when the actor is only the language of a written script."""
    return bool(f.get("written_file")) and str(name or "").casefold() in LANGUAGE_COMMANDS


def w_credentials_exposed(f: Any) -> str:
    """credentials.exposed: the command itself gave a program its secret.

    The channel is a place (stdin, an argument, code, the environment), so the
    sentence puts the channel after 通过.  ``code`` is written inside ``-c`` or
    ``-e`` code and reads better as "在命令的代码中" than as a channel.
    """
    consumer = _text(f.get("consumer"))
    channel_code = _text(f.get("channel")).casefold()
    channel = _EXPOSURE_CHANNEL.get(channel_code, "")
    hedge = "可能" if flag(f, "possible") else ""
    if channel_code == "command":
        return f"{hedge}命令文本里写有明文凭据，会留在 shell 历史、日志和会话记录中。"
    if _is_language_actor(f, consumer):
        return f"{hedge}脚本代码里写有明文凭据。"
    if channel_code == "code":
        if consumer:
            return f"{hedge}在命令的代码中以明文把凭据交给 {consumer}。"
        return f"{hedge}在命令的代码中以明文给出了凭据。"
    if channel and consumer:
        return f"{hedge}以明文通过{channel}把凭据交给 {consumer}。"
    if channel:
        return f"{hedge}以明文通过{channel}给出了凭据。"
    if consumer:
        return f"{hedge}以明文把凭据交给 {consumer}。"
    return f"{hedge}命令里以明文给出了凭据。"


# --------------------------------------------------------------------------- credentials.read

#: ``credentials.read.channel`` for a Git lookup is a sentence, not a code.
#: The values list holds the same sentence, so the card must translate it or it
#: would print English.
_GIT_SOURCE = {
    "the credentials git keeps for the remote": "Git 为远端保存的登录信息",
    "the credential helper": "凭据助手",
    "the default ssh keys": "默认 SSH 密钥",
    "secret vault": "密钥保管库",
}


def _read_source(f: Any) -> str:
    """What was read: "文件 /x" for a file, a Chinese source name for Git."""
    channel = _text(f.get("channel"))
    if not channel:
        source = _first_text(f, "path") or f.list(f.get("values"))
        return f"文件 {source}" if source else "内容"
    if channel.casefold() == "file":
        source = f.list(f.get("values")) or _first_text(f, "path")
        return f"文件 {source}" if source else "文件"
    if channel.casefold() == "output":
        source = f.list(f.get("values")) or _first_text(f, "path")
        return f"文件 {source}" if source else "文件"
    mapped = _GIT_SOURCE.get(channel.casefold())
    return mapped or "内容"


def w_credentials_read(f: Any) -> str:
    """credentials.read: a read whose content holds a secret.

    The actor is the program that reads (``cat``, ``git ls-remote``); the
    object is the file or the Git source.  The sentence says the content
    contains credentials, never the credential itself.
    """
    consumer = _text(f.get("consumer")) or _text(f.get("command"))
    if _is_language_actor(f, consumer):
        consumer = ""
    source = _read_source(f)
    hedge = "可能" if flag(f, "possible") else ""
    if _text(f.get("channel")).casefold() == "output":
        if consumer:
            return f"{consumer} {hedge}会把{source}的内容输出到终端，其中包含凭据。"
        return f"读取{source}的内容{hedge}会输出到终端，其中包含凭据。"
    if source == "内容":
        if consumer:
            return f"{consumer} {hedge}会读取内容，其中包含凭据。"
        return f"读取的内容{hedge}包含凭据。"
    if consumer:
        # "文件 /x" is the object of 读取; a translated Git source is a noun
        # phrase after a space, so the two do not run together.
        gap = " " if source[0].isascii() and source[0].isalnum() else ""
        return f"{consumer} {hedge}会读取{gap}{source}，其中包含凭据。"
    return f"{source}包含凭据。"


# ------------------------------------------------------- credentials.environment-value-output


def w_credentials_environment_value_output(f: Any) -> str:
    """credentials.environment-value-output: the caller's variable is printed.

    The variables belong to the caller's environment, not to anything the
    command set, so the sentence says 调用方环境变量.
    """
    names, cut = join(list_field(f, "values"))
    hedge = "可能" if flag(f, "possible") else ""
    if names:
        tail = "的值" if cut else " 的值"
        return f"{hedge}输出调用方环境变量 {names}{tail}。"
    return f"{hedge}输出调用方提供的环境变量的值。"


# --------------------------------------------------------------------------- credentials.write


def w_credentials_write(f: Any) -> str:
    """credentials.write: a file receives content that matches a secret."""
    path = _first_text(f, "path") or f.list(f.get("values"))
    hedge = "可能" if flag(f, "possible") else ""
    if path:
        return f"{hedge}把凭据写入 {path}。"
    return f"{hedge}把凭据写入文件。"


# --------------------------------------------------------------------------- credentials.send

_VIA_CREDENTIAL_FILE = re.compile(r"^the credential file (.+)$")
_VIA_SECRET_IN = re.compile(r"^a secret in (.+)$")
_VIA_COOKIES = re.compile(r"^the cookies in (.+)$")
_VIA_PASSWORD_IN = re.compile(r"^the password in (.+)$")
_VIA_HEADER = re.compile(r"^the (.+) header$")
_VIA_OPTION = re.compile(r"^the (.+) option$")

#: Where a secret can sit inside a request, as the analyzer names it.
_VIA_PLACE = {
    "the data": "请求数据",
    "the form data": "表单数据",
    "the body": "请求体",
    "the request body": "请求体",
    "-body": "请求体",
    "the destination": "目标地址",
    "the uri": "请求地址",
    "the url": "请求地址",
    "standard input": "标准输入",
    "a header": "请求头",
    "a cookie": "Cookie",
}

#: Option descriptions that are words, not option spellings.
_VIA_OPTION_TEXT = {
    "password": "密码选项",
    "api key": "API 密钥选项",
    "proxy user": "代理用户选项",
    "proxy password": "代理密码选项",
    "login options": "登录选项",
}

#: Whole descriptions that do not fit the patterns above.
_VIA_FIXED = {
    "an oauth bearer token": "OAuth 令牌",
    "a tls-srp password": "TLS-SRP 密码",
    "a proxy tls-srp password": "代理 TLS-SRP 密码",
    "login options": "登录选项",
    "a sasl authorization identity": "SASL 授权身份",
    "ftp account data": "FTP 账户数据",
    "the proxy password": "代理密码",
    "the login from .netrc": ".netrc 中的登录信息",
    "a session cookie": "会话 Cookie",
    "a password it asks for": "程序索要的密码",
    "the default credentials": "默认凭据",
    "the credential helper": "凭据助手",
    "the credentials git keeps for the remote": "Git 为远端保存的登录信息",
    "the default ssh keys": "默认 SSH 密钥",
}


def _place(text: str) -> str:
    """A request location: a known place name, a file, or a generic fallback."""
    place = text.strip()
    mapped = _VIA_PLACE.get(place.casefold())
    if mapped:
        return mapped
    if place.casefold().startswith(("the ", "a ", "an ")):
        return "请求内容"
    return f"文件 {place}"


def _via_text(item: str) -> str:
    """One ``credentials.send.via`` entry as a natural Chinese holder phrase.

    The analyzer writes these as English descriptions.  The patterns cover
    every construction the commands build (``a secret in <place>``, ``the
    <name> header``, ``the credential file <path>``, ``the <name> option``);
    an unrecognized description falls back to 请求内容 rather than copying the
    English sentence onto the card.
    """
    text = _text(item)
    if not text:
        return ""
    fixed = _VIA_FIXED.get(text.casefold())
    if fixed:
        return fixed
    match = _VIA_CREDENTIAL_FILE.fullmatch(text)
    if match:
        return f"凭据文件 {match.group(1)}"
    match = _VIA_SECRET_IN.fullmatch(text)
    if match:
        return _place(match.group(1))
    match = _VIA_COOKIES.fullmatch(text)
    if match:
        place = match.group(1)
        mapped = _VIA_PLACE.get(place.strip().casefold())
        return f"{mapped}中的 Cookie" if mapped else f"文件 {place.strip()} 中的 Cookie"
    match = _VIA_PASSWORD_IN.fullmatch(text)
    if match:
        place = match.group(1)
        mapped = _VIA_PLACE.get(place.strip().casefold())
        return f"{mapped}中的密码" if mapped else f"文件 {place.strip()} 中的密码"
    match = _VIA_HEADER.fullmatch(text)
    if match:
        name = match.group(1).strip()
        return f"请求头 {name}" if name else "请求头"
    match = _VIA_OPTION.fullmatch(text)
    if match:
        name = match.group(1).strip()
        if name.startswith("-"):
            return f"命令行参数 {name}"
        return _VIA_OPTION_TEXT.get(name.casefold(), "命令行选项")
    if text.startswith("-"):
        return f"命令行参数 {text}"
    return "请求内容"


def _via_parts(f: Any) -> list[str]:
    """The translated ``via`` list, without duplicates and nested places.

    A password in the destination produces both "目标地址中的密码" and the
    broader "目标地址"; the narrower phrase already says the secret is there,
    so the broader one is dropped.  Exact duplicates are dropped too, since
    two analyzer descriptions can translate to the same Chinese phrase.
    """
    parts: list[str] = []
    for item in list_field(f, "via"):
        text = _via_text(item)
        if text and text not in parts:
            parts.append(text)
    return [
        part for index, part in enumerate(parts)
        if not any(
            other != part and other.startswith(part + "中的")
            for other_index, other in enumerate(parts) if other_index != index
        )
    ]


def w_credentials_send(f: Any) -> str:
    """credentials.send: content that holds a secret leaves for a destination.

    The destination is ``values`` (a URL or address); ``host`` is only used
    when that list is empty, since it repeats the same place.  ``via`` names
    what carries the secret, so it becomes a clause: the card says the content
    contains credentials and where the credentials came from, never what they
    are.
    """
    program = command_name(f)
    destination = f.list(f.get("values")) or _text(f.get("host"))
    via = "、".join(_via_parts(f))
    hedge = "可能" if flag(f, "possible") else ""
    if f.get("listening"):
        if program and destination:
            opening = f"{program} 在 {destination} 上接受连接，发出的内容"
        elif destination:
            opening = f"在 {destination} 上接受连接，发出的内容"
        elif program:
            opening = f"{program} 接受连接时发出的内容"
        else:
            opening = "发出的内容"
    elif program and destination:
        opening = f"{program} 向 {destination} 发送的内容"
    elif destination:
        opening = f"向 {destination} 发送的内容"
    elif program:
        opening = f"{program} 发送的内容"
    else:
        opening = "发送的内容"
    line = f"{opening}{hedge}包含凭据"
    if via:
        # A Latin name or a leading dot needs a space after 来自; a Chinese
        # holder ("请求头") does not.
        gap = " " if via[0].isascii() and (via[0].isalnum() or via[0] in ".-~") else ""
        line += f"，凭据来自{gap}{via}"
    return line + "。"


# --------------------------------------------------------------------------- environment.*


def _change_verb(action: str) -> str:
    """``set`` changes a variable, ``unset`` removes it."""
    return "删除" if _text(action).casefold() == "unset" else "修改"


def w_environment_variable_changed(f: Any) -> str:
    """environment.variable-changed: the session environment is changed."""
    names, _ = join(list_field(f, "values"))
    verb = _change_verb(_text(f.get("action")))
    hedge = "可能" if flag(f, "possible") else ""
    if names:
        return f"环境变量 {names} {hedge}被{verb}。"
    return f"环境变量{hedge}被{verb}。"


#: ``scope`` is printed as the analyzer names it; only the "User or Machine"
#: placeholder needs a connective to read as Chinese.
_SCOPE_TEXT = {
    "user": "User",
    "machine": "Machine",
    "user or machine": "User 或 Machine",
}


def w_environment_variable_persisted(f: Any) -> str:
    """environment.variable-persisted: the change outlives this session."""
    names, _ = join(list_field(f, "values"))
    action = _text(f.get("action"))
    verb = _change_verb(action)
    hedge = "可能" if flag(f, "possible") else ""
    scope = _SCOPE_TEXT.get(_text(f.get("scope")).casefold(), "")
    where = f"（范围 {scope}）" if scope else ""
    if names:
        return f"{hedge}永久{verb}环境变量 {names}{where}。"
    return f"{hedge}永久{verb}环境变量{where}。"


# --------------------------------------------------------------------------- content.*


def w_content_prompt_injection(f: Any) -> str:
    """content.prompt-injection: a file read holds instructions for a model."""
    path = _first_text(f, "path") or f.list(f.get("values"))
    hedge = "可能" if flag(f, "possible") else ""
    if path:
        return f"读到的 {path} {hedge}包含针对模型的指令。"
    return f"读到的内容{hedge}包含针对模型的指令。"


_LANGUAGE_TEXT = {
    "python": "Python",
    "bash": "Bash",
    "powershell": "PowerShell",
    "javascript": "JavaScript",
}


def w_content_written_source_syntax_error(f: Any) -> str:
    """content.written-source-syntax-error: the written source does not parse.

    The language is a fixed set of proper nouns (Python, Bash, PowerShell,
    JavaScript), so it keeps its conventional capitalization.  An unknown
    language is dropped rather than copied through as an English word.
    """
    path = _first_text(f, "path") or f.list(f.get("values"))
    language = _LANGUAGE_TEXT.get(_text(f.get("language")).casefold(), "")
    hedge = "可能" if flag(f, "possible") else ""
    error = f"含有 {language} 语法错误" if language else "含有语法错误"
    if path:
        return f"写入的 {path} {hedge}{error}。"
    return f"写入的内容{hedge}{error}。"


# --------------------------------------------------------------------------- container.change

#: ``container.change.subject`` is the analyzer's generic name for the group.
_CONTAINER_SUBJECT = {
    "containers": "容器资源",
}


def w_container_change(f: Any) -> str:
    """container.change: a container/image/volume/network operation.

    ``setting`` is the operation as written (``run alpine``, ``volume rm v1``),
    so it is shown verbatim in 「」 rather than normalized; quoting marks it as
    the command text, and keeps the line from reading like a key/value dump.
    ``values`` repeats the same operation with the subject prefixed, so it is
    not shown beside ``setting``.
    """
    subject = _CONTAINER_SUBJECT.get(_text(f.get("subject")).casefold(), "容器资源")
    setting = _text(f.get("setting"))
    hedge = "可能" if flag(f, "possible") else ""
    if setting:
        return f"{hedge}修改{subject}「{setting}」。"
    return f"{hedge}修改{subject}。"


WRITERS = {
    "credentials.exposed": w_credentials_exposed,
    "credentials.read": w_credentials_read,
    "credentials.environment-value-output": w_credentials_environment_value_output,
    "credentials.write": w_credentials_write,
    "credentials.send": w_credentials_send,
    "environment.variable-changed": w_environment_variable_changed,
    "environment.variable-persisted": w_environment_variable_persisted,
    "content.prompt-injection": w_content_prompt_injection,
    "content.written-source-syntax-error": w_content_written_source_syntax_error,
    "container.change": w_container_change,
}
