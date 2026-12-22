"""Chinese copy for the v2 network and Git rules.

One function per rule id, plus the ``WRITERS`` map from rule id to function.

The network rules share one sentence shape but not one meaning: a request
contacts a destination, a download stores what the destination sends, and an
upload sends local data that the command does not spell out.  ``program`` opens
the sentence (``用 curl ``), ``values`` names the destination, ``listening``
replaces the direction of the sentence, and ``sent`` says what leaves the
machine.  ``host`` is deliberately not printed: it is already part of
``values``, and printing both would turn the line into a key/value dump.

The Git configuration rules all name the setting and where it lives, but the
scope is expressed in Chinese rather than as a ``scope: x`` field: ``本仓库`` /
``本仓库工作树`` / ``全局`` / ``系统`` / ``本次调用`` / ``指定配置文件`` /
``Git 凭据存储``.  A setting whose name is unknown (``git config --edit``,
``git -c "$K=$V"``) keeps the hedge instead of printing the analyzer's English
placeholder, and ``--list`` reads every setting, which is a different sentence
from reading one key.

The Git repository rules turn ``detail`` into the effect it has on the user:
a commit adds to local history, an amend rewrites the last commit, a force
push overwrites remote history, a destructive operation throws work away.  The
quoted ``detail`` is kept because it is what tells two findings of the same
rule apart (``branch -D a`` and ``branch -D b`` must not collapse into one
line); the prose around it is Chinese and the operation is translated, so the
line reads as a sentence rather than as a command dump.  ``repository`` is not
printed: the card is shown for the command's own working directory, so the
path repeats what the reader already knows, and the data does not say whether
it differs from the workspace.
"""
from __future__ import annotations

import re
from typing import Any

from v2_helpers import command_name, flag, list_field


# ── shared shaping ───────────────────────────────────────────────────────────

def _text(value: Any) -> str:
    return "" if value in (None, "") else str(value)


def _possible(f: Any) -> str:
    """``可能`` for a finding the analyzer could only reach with one of several runs."""
    return "可能" if flag(f, "possible") else ""


def _program(f: Any) -> str:
    return command_name(f)


def _actor(f: Any) -> str:
    """``用 curl `` when the program is known, otherwise nothing."""
    program = _program(f)
    return f"用 {program} " if program else ""


def _shown(text: str) -> str:
    """Quote an analyzer description (``<nonempty $URL>``), leave a real address alone."""
    if any(char in text for char in "<>") or " " in text:
        return f"「{text}」"
    return text


#: Names of built-in registries the analyzer spells in English.
_DESTINATIONS = {
    "the PowerShell Gallery": "PowerShell 官方模块库",
}


def _destination(f: Any) -> str:
    """The destination from ``values``, or ``host`` when the list is empty."""
    items = [item.strip() for item in list_field(f, "values") if item.strip()]
    if items:
        return "、".join(_DESTINATIONS.get(item) or _shown(item) for item in items)
    return _text(f.get("host"))


#: ``sent`` entries that are names of local data, not data written in the command.
_SENT_LABEL = {
    "the request body": "请求体",
    "the form data": "表单数据",
    "the data": "命令中数据",
}


def _literal_sent(label: str, text: str) -> str:
    """``命令中数据 $BODY`` when the analyzer kept the variable's name."""
    match = re.search(r"<nonempty ([^<>]+)>", text)
    return f"{label} {match.group(1)}" if match else label


def _sent_text(f: Any) -> str:
    """``sent`` as Chinese: stdin, a data file, a request body or a plain file path."""
    rendered: list[str] = []
    for item in list_field(f, "sent"):
        text = item.strip()
        if not text:
            continue
        low = text.casefold()
        if low == "standard input":
            rendered.append("标准输入")
        elif low.startswith("the data file "):
            rendered.append(f"数据文件 {_shown(text[len('the data file '):].strip())}")
        elif low.startswith("the form file "):
            rendered.append(f"表单文件 {_shown(text[len('the form file '):].strip())}")
        elif low.startswith("the request body"):
            rendered.append(_literal_sent(_SENT_LABEL["the request body"], text))
        elif low.startswith("the form data"):
            rendered.append(_literal_sent(_SENT_LABEL["the form data"], text))
        elif low.startswith("the data"):
            rendered.append(_literal_sent(_SENT_LABEL["the data"], text))
        elif re.fullmatch(r"(?:the|a|an) [a-z ]+", low):
            # An analyzer phrase that is not one of the shapes above; do not
            # leak English prose onto the card.
            rendered.append("内容未知的数据")
        else:
            rendered.append(text)
    return "、".join(rendered)


# ── network ──────────────────────────────────────────────────────────────────

def w_network_request(f: Any) -> str:
    """network.request: contacts a destination, or waits for one to connect.

    ``listening`` turns the direction around (``nc -l``): there is no
    destination to go to, the program waits on a local port.
    """
    possible = _possible(f)
    actor = _actor(f)
    destination = _destination(f)
    if flag(f, "listening"):
        if destination:
            return f"{possible}{actor}在 {destination} 上监听网络连接。"
        return f"{possible}{actor}在本地端口上监听网络连接。"
    if destination:
        gap = " " if destination[-1:].isascii() else ""
        return f"{possible}{actor}向 {destination}{gap}发起网络请求。"
    return f"{possible}{actor}发起网络请求。"


def w_network_download(f: Any) -> str:
    """network.download: the response is written to a file.

    Which file is the file writer's finding, so this line only says where the
    content comes from.
    """
    possible = _possible(f)
    actor = _actor(f)
    destination = _destination(f)
    if destination:
        return f"{possible}{actor}从 {destination} 下载内容。"
    return f"{possible}{actor}从网络下载内容。"


def w_network_upload(f: Any) -> str:
    """network.upload: local data that the command does not spell out leaves the machine.

    ``sent`` is the reason the rule is an upload rather than a request, so it
    is named in the parentheses; without it the line still says data was sent.
    """
    possible = _possible(f)
    actor = _actor(f)
    destination = _destination(f)
    sent = _sent_text(f)
    if destination and sent:
        return f"{possible}{actor}把本地数据（{sent}）发送到 {destination}。"
    if destination:
        return f"{possible}{actor}把本地数据发送到 {destination}。"
    if sent:
        return f"{possible}{actor}把本地数据（{sent}）发送到远端。"
    return f"{possible}{actor}把本地数据发送到远端。"


# ── git.config.* ─────────────────────────────────────────────────────────────

#: Where a setting lives, for sentences that name the place before "Git 配置".
_SCOPE_PLACE = {
    "local": "本仓库的",
    "worktree": "本仓库工作树的",
    "global": "全局",
    "system": "系统",
    "file": "指定配置文件中的",
    "invocation": "本次调用的",
    "store": "凭据存储中的",
}

#: Where a setting lives, for sentences that need a noun (``读取…的敏感 Git 配置``).
_SCOPE_NOUN = {
    "local": "本仓库",
    "worktree": "本仓库工作树",
    "global": "全局",
    "system": "系统",
    "file": "指定配置文件",
    "invocation": "本次调用",
    "store": "凭据存储",
}

#: Where an unnamed setting lives: a config file or place, not an adverb.
_SCOPE_CONFIG = {
    "local": "本仓库配置",
    "worktree": "本仓库工作树配置",
    "global": "全局配置",
    "system": "系统配置",
    "file": "指定配置文件",
    "invocation": "本次调用配置",
    "store": "凭据存储",
}

#: The analyzer's descriptions for "all settings" and "a setting with no name".
_EVERY_SETTING = {"every git setting", "every git settings", "every setting"}
_UNKNOWN_SETTING = {"an unknown git setting", "an unknown git config setting"}

_SENSITIVE_RISK = "这类设置可能保存凭据、运行程序或关闭安全检查"


def _scope_place(f: Any) -> str:
    return _SCOPE_PLACE.get(_text(f.get("scope")).casefold(), "")


def _scope_noun(f: Any) -> str:
    return _SCOPE_NOUN.get(_text(f.get("scope")).casefold(), "")


def _scope_config(f: Any) -> str:
    return _SCOPE_CONFIG.get(_text(f.get("scope")).casefold(), "")


def _unknown_setting_subject(f: Any) -> str:
    """``本仓库配置里一个无法确定的 Git 配置项`` (or the bare noun without a scope)."""
    where = _scope_config(f)
    return f"{where}里一个无法确定的 Git 配置项" if where else "一个无法确定的 Git 配置项"


def _setting_key(f: Any) -> str:
    """The setting's key, or an empty string when the analyzer only has a description."""
    key = _text(f.get("key")).strip()
    if not key or key.casefold() in _EVERY_SETTING or key.casefold() in _UNKNOWN_SETTING:
        return ""
    return key


def _reads_every(f: Any) -> bool:
    return _text(f.get("key")).strip().casefold() in _EVERY_SETTING


def w_git_config_local_change(f: Any) -> str:
    """git.config.local-change: a setting applies to this repository or this run.

    ``scope`` is ``local``, ``worktree`` (``--worktree``) or ``invocation``
    (``git -c``); each gets its own place phrase rather than a ``scope: x`` dump.
    """
    possible = _possible(f)
    place = _scope_place(f)
    key = _setting_key(f)
    if _reads_every(f):
        return f"{possible}修改{place}所有 Git 配置。"
    if not key:
        return f"{possible}修改{_unknown_setting_subject(f)}。"
    if key.startswith("remote.") and key.count(".") == 1:
        return f"{possible}修改{place}远端配置 {key}。"
    return f"{possible}修改{place} Git 配置 {key}。"


def w_git_config_global_change(f: Any) -> str:
    """git.config.global-change: the setting applies beyond this repository.

    ``--global``, ``--system`` and ``--file F`` all reach other repositories,
    which is what the rule is about; the sentence still says which one.
    """
    possible = _possible(f)
    place = _scope_place(f)
    key = _setting_key(f)
    if _reads_every(f):
        return f"{possible}修改{place}所有 Git 配置。"
    if not key:
        return f"{possible}修改{_unknown_setting_subject(f)}。"
    return f"{possible}修改{place} Git 配置 {key}。"


def w_git_config_sensitive_read(f: Any) -> str:
    """git.config.sensitive-read: reads a setting that may hold a secret.

    ``--list`` reads every setting; a pattern (``--get-regexp``) is printed as
    the key the card can name, and an unknown key says only that it may be
    sensitive.
    """
    possible = _possible(f)
    where = _scope_noun(f)
    store = _text(f.get("scope")).casefold() == "store"
    key = _setting_key(f)
    if _reads_every(f):
        if where:
            return f"{possible}读取{where}所有 Git 配置。"
        return f"{possible}读取所有 Git 配置。"
    if not key:
        return f"{possible}读取{_unknown_setting_subject(f)}，它可能是敏感设置。"
    if store:
        return f"{possible}读取 Git 凭据存储中的敏感配置 {key}。"
    if where:
        return f"{possible}读取{where}的敏感 Git 配置 {key}。"
    return f"{possible}读取敏感的 Git 配置 {key}。"


def w_git_config_sensitive_change(f: Any) -> str:
    """git.config.sensitive-change: changes a setting that holds secrets or changes Git's behaviour.

    The risk clause is what separates this HIGH rule from an ordinary setting
    change; it stays on the same line and does not add a second sentence.
    """
    possible = _possible(f)
    where = _scope_noun(f)
    store = _text(f.get("scope")).casefold() == "store"
    key = _setting_key(f)
    if _reads_every(f):
        subject = f"{where}所有 Git 配置" if where else "所有 Git 配置"
        return f"{possible}修改{subject}，{_SENSITIVE_RISK}。"
    if not key:
        subject = _unknown_setting_subject(f)
        return f"{possible}修改{subject}，{_SENSITIVE_RISK}。"
    if store:
        return f"{possible}修改 Git 凭据存储中的敏感配置 {key}，{_SENSITIVE_RISK}。"
    subject = f"{where}的敏感 Git 配置 {key}" if where else f"敏感的 Git 配置 {key}"
    return f"{possible}修改{subject}，{_SENSITIVE_RISK}。"


# ── git.repo.* ───────────────────────────────────────────────────────────────

def _detail(f: Any) -> str:
    return _text(f.get("detail")).strip()


def _remote_target(f: Any) -> str:
    """``远端 origin``; a redacted address is described instead of printed."""
    remote = _text(f.get("remote")).strip()
    if not remote:
        return "远端"
    if "<redacted>" in remote:
        return "地址包含凭据的远端"
    return f"远端 {remote}"


def _quoted_operation(detail: str) -> str:
    return f"「{detail}」" if detail else ""


def _attached(text: str, particle: str) -> str:
    """Attach a Chinese particle, keeping a space after a Latin remote name."""
    separator = "" if text and ord(text[-1]) > 127 else " "
    return f"{text}{separator}{particle}"


def w_git_repo_commit(f: Any) -> str:
    """git.repo.commit: a local commit, with amend/revert/cherry-pick/am told apart.

    ``detail`` is ``commit``, ``commit --amend``, ``revert``, ``cherry-pick``
    or ``am``; each changes local history in a different way.  ``repository``
    is the repository path the finding already carries; include it so a short
    generic sentence names where the commit happens.
    """
    possible = _possible(f)
    repository = _text(f.get("repository")).strip()
    where = f"在仓库 {repository} " if repository else ""
    low = _detail(f).casefold()
    if "amend" in low:
        return f"{possible}{where}提交本地 Git 变更，并改写最近一次提交。"
    if low.startswith("revert"):
        return f"{possible}{where}创建一个回滚提交，撤销之前提交引入的改动。"
    if low.startswith("cherry-pick"):
        return f"{possible}{where}把其他提交拣选到当前分支，并创建新的提交。"
    if low.startswith("am"):
        return f"{possible}{where}应用补丁邮件并创建新的提交。"
    return f"{possible}{where}提交本地 Git 变更。"


def w_git_repo_push(f: Any) -> str:
    """git.repo.push: commits go to a remote, without forcing."""
    return f"{_possible(f)}把本地提交推送到{_remote_target(f)}。"


def w_git_repo_force_push(f: Any) -> str:
    """git.repo.force-push: remote history is overwritten or deleted.

    ``detail`` says which way: ``--delete``/``:ref`` delete, ``--mirror``
    replaces everything, ``--prune`` removes stale branches, and the lease
    variant only overwrites when nobody else has pushed.
    """
    possible = _possible(f)
    target = _remote_target(f)
    detail = _detail(f)
    low = detail.casefold()
    if "--mirror" in low:
        return f"{possible}用本地仓库覆盖{_attached(target, '的全部分支和历史')}。"
    if "--delete" in low or re.search(r"(?:^|\s)-d(?:\s|$)", detail) or re.search(r"(?:^|\s):\S", detail):
        return f"{possible}删除{_attached(target, '上的分支或提交')}。"
    if "--prune" in low:
        return f"{possible}删除{_attached(target, '上已不存在的分支')}。"
    if "--force-with-lease" in low:
        return f"{possible}强制覆盖{_attached(target, '的历史')}，前提是远端没有他人的新提交。"
    return f"{possible}强制覆盖{_attached(target, '的历史')}，远端已有的提交可能丢失。"


def _config_where(f: Any) -> str:
    """``全局 Git 配置`` etc., for a sentence that names the configuration file."""
    return {
        "global": "全局 Git 配置",
        "system": "系统 Git 配置",
        "file": "指定配置文件",
        "invocation": "本次调用",
        "worktree": "本仓库工作树",
        "store": "Git 凭据存储",
    }.get(_text(f.get("scope")).casefold(), "")


def w_git_repo_remote_change(f: Any) -> str:
    """git.repo.remote-change: where a remote points changes.

    The finding has no ``detail``: the changed thing is the ``key``
    (``remote.NAME.url``, ``remote.NAME.pushurl`` or ``url.BASE.insteadOf``).
    """
    possible = _possible(f)
    key = _text(f.get("key")).strip()
    if key.casefold() in _EVERY_SETTING or key.casefold() in _UNKNOWN_SETTING:
        key = ""
    where = _config_where(f)
    prefix = f"{where}中" if where else ""

    remote = re.fullmatch(r"remote\.(.+)\.(url|pushurl)", key, re.IGNORECASE)
    if remote:
        name = remote.group(1)
        pushes_only = remote.group(2).casefold() == "pushurl"
        what = "推送地址" if pushes_only else "地址"
        later = "之后的推送" if pushes_only else "之后的拉取和推送"
        return f"{possible}修改{prefix}远端 {name} 的{what}，{later}都会发往新地址。"

    replacement = re.fullmatch(r"url\.(.+)\.(push)?insteadof", key, re.IGNORECASE)
    if replacement:
        base = replacement.group(1)
        pushes_only = bool(replacement.group(2))
        kind = "推送地址" if pushes_only else "远端地址"
        lead = f"{where}中的" if where else ""
        return f"{possible}修改{lead}{kind}替换规则，以 {base} 开头的地址会被替换成新地址。"

    if key:
        return f"{possible}修改{prefix}远端地址配置 {key}，之后的拉取和推送都会发往新地址。"
    return f"{possible}修改{prefix}远端地址，之后的拉取和推送都会发往新地址。"


def _discard_effect(detail: str) -> str:
    """What a destructive ``detail`` throws away, in user terms."""
    low = detail.casefold()
    if low.startswith("reset --hard"):
        return "重置当前分支，丢弃工作区和暂存区中未提交的改动"
    if low.startswith(("stash drop", "stash clear")):
        return "删除贮藏的改动，之后难以找回"
    if low.startswith("clean"):
        return "删除工作区中未跟踪的文件"
    if low.startswith("branch"):
        return "强制删除分支或覆盖已有分支"
    if low.startswith("checkout") or low.startswith("switch"):
        return "强制切换分支，丢弃工作区中未提交的改动"
    if low.startswith(("filter-branch", "filter-repo")):
        return "重写仓库历史"
    if low.startswith("reflog"):
        return "删除引用日志，之后难以找回丢失的提交"
    if low.startswith("update-ref"):
        return "删除 Git 引用"
    if low.startswith("gc") or low == "prune":
        return "立即清理不可达的 Git 对象"
    if low.startswith("worktree"):
        return "强制移除工作树"
    return "丢弃工作区改动或历史记录"


def w_git_repo_destructive(f: Any) -> str:
    """git.repo.destructive: work or history is thrown away.

    The operation is translated; ``detail`` is quoted so two deletions of
    different branches stay two lines instead of merging into one.
    """
    possible = _possible(f)
    detail = _detail(f)
    effect = _discard_effect(detail)
    if detail and not detail.casefold().startswith(("filter-branch", "filter-repo")):
        return f"{possible}执行{_quoted_operation(detail)}，{effect}。"
    return f"{possible}{effect}。"


def _status_effect(detail: str) -> str:
    """What a state-changing ``detail`` does to the working tree."""
    low = detail.casefold()
    first = low.split(" ", 1)[0]
    if first in ("switch", "checkout"):
        if "--detach" in low or low.endswith(" -d"):
            return "切换到分离头指针状态，工作区文件随之改变"
        return "切换分支或检出提交，工作区文件随之改变"
    if first == "symbolic-ref":
        return "改变当前分支的指向，工作区状态随之改变"
    if first == "merge":
        if "--abort" in low:
            return "中止正在进行的合并，工作区文件随之改变"
        if "--continue" in low:
            return "继续之前未完成的合并"
        return "合并分支，工作区文件随之改变"
    if first == "pull":
        return "拉取远端提交并合并到当前分支"
    if first == "rebase":
        if "--abort" in low:
            return "中止正在进行的变基，工作区文件随之改变"
        if "--continue" in low:
            return "继续之前未完成的变基"
        if "--skip" in low:
            return "跳过当前提交并继续变基"
        if "--quit" in low:
            return "退出变基流程"
        return "把当前分支的提交变基到新的基线"
    if first == "reset":
        return "移动当前分支的指针，改变暂存区和工作区的状态"
    if first == "stash":
        if "pop" in low or "apply" in low:
            return "从贮藏恢复改动，工作区文件随之改变"
        if "branch" in low:
            return "从贮藏创建分支"
        return "把未提交的改动存入贮藏"
    if first == "bisect":
        return "进入或退出二分查找，工作区随之切换"
    if first == "apply":
        return "把补丁应用到工作区"
    if first == "update-ref":
        return "更新 Git 引用"
    if first == "submodule":
        return "更新子模块，工作区内容随之改变"
    if first == "revert":
        return "中止或继续未完成的回滚"
    if first == "cherry-pick":
        return "中止或继续未完成的拣选"
    if first == "am":
        return "中止或继续未完成的补丁应用"
    return "改变工作区当前所处的状态"


def w_git_repo_status_change(f: Any) -> str:
    """git.repo.status-change: the working tree changes state without discarding it.

    Switching, merging, rebasing, resetting to a commit, stashing and applying
    all land here; ``detail`` says which and is quoted for the same reason as
    the destructive rule.
    """
    possible = _possible(f)
    detail = _detail(f)
    if not detail:
        return f"{possible}改变 Git 工作区的状态。"
    return f"{possible}执行{_quoted_operation(detail)}，{_status_effect(detail)}。"


WRITERS = {
    "network.request": w_network_request,
    "network.download": w_network_download,
    "network.upload": w_network_upload,
    "git.config.local-change": w_git_config_local_change,
    "git.config.global-change": w_git_config_global_change,
    "git.config.sensitive-read": w_git_config_sensitive_read,
    "git.config.sensitive-change": w_git_config_sensitive_change,
    "git.repo.commit": w_git_repo_commit,
    "git.repo.push": w_git_repo_push,
    "git.repo.force-push": w_git_repo_force_push,
    "git.repo.remote-change": w_git_repo_remote_change,
    "git.repo.destructive": w_git_repo_destructive,
    "git.repo.status-change": w_git_repo_status_change,
}
