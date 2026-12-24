"""v2 copy for system policy, account, volume, backup, log and package rules.

Each function owns one rule's sentence.  The analyzer sends the same
``subject``/``values``/``setting`` triple for all of them, but the triple means
something different every time: a security policy and its new value, an account
or group, a volume, a shadow-copy selector, a log name, an ecosystem and the
packages in it.  The noun, the verb and the consequence are therefore decided
rule by rule.

``values`` repeats the title (``subject`` plus ``setting``); it is only read as
a fallback when ``setting`` is absent, so the card never prints the same noun
twice.  ``setting`` is quoted when it is an option or command fragment rather
than a name.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import flag, list_field, readable_device

#: The security policy families the analyzer names, in Chinese.
_SECURITY_SUBJECTS = {
    "execution policy": "执行策略",
    "antivirus (defender)": "Defender 防病毒",
    "firewall": "防火墙",
}

#: Package-manager subjects, so the card names the ecosystem in Chinese.
_PACKAGE_SUBJECTS = {
    "npm packages": "npm 软件包",
    "python packages": "Python 软件包",
    "conda packages": "conda 软件包",
    "conda packages or environments": "conda 软件包或环境",
    "package": "软件包",
    "packages": "软件包",
    "programs": "程序",
    "powershell module": "PowerShell 模块",
    ".net packages or tools": ".NET 软件包或工具",
    ".net packages": ".NET 软件包",
    ".net workloads": ".NET 工作负载",
    ".net package sources, packages or workloads": ".NET 包源、软件包或工作负载",
    "conda packages, environments or configuration": "conda 的软件包、环境或配置",
    "gh extensions": "gh 扩展",
    "editor extension": "编辑器扩展",
    "rust packages": "Rust 软件包",
    "go packages": "Go 软件包",
    "ruby gems": "Ruby gems",
    "php packages": "PHP 软件包",
    "maven packages": "Maven 软件包",
    "gradle packages": "Gradle 软件包",
    "nuget": "NuGet 软件包",
    "terraform providers and modules": "Terraform 的 providers 和 modules",
    "pulumi plugins": "Pulumi 插件",
    "helm plugins": "Helm 插件",
    "gcloud components": "gcloud 组件",
    "az extensions": "az 扩展",
}

#: Package-related subjects that are configuration/tool state, not an ecosystem.
_PACKAGE_CONFIG_SUBJECTS = {
    "go environment": "Go 环境配置",
    "gem sources": "gem 源配置",
    "bundler configuration": "Bundler 配置",
    "pyproject.toml": "pyproject.toml 配置",
    "poetry configuration": "Poetry 配置",
    "composer configuration": "Composer 配置",
    "nuget package sources": "NuGet 包源",
    "nuget configuration": "NuGet 配置",
    "nuget caches": "NuGet 缓存",
    "the local maven repository": "本地 Maven 仓库",
    "pom.xml or the local maven repository": "Maven 项目配置或本地仓库",
    "the gradle build": "Gradle 构建配置",
    "package lists": "软件包列表",
    "package sources": "软件包源配置",
    "package signing keys": "软件包签名密钥",
    "package database": "软件包数据库",
    "solution membership": "解决方案成员",
    "package file database": "软件包文件数据库",
    "terraform providers and modules": "Terraform providers 和 modules 配置",
    "pulumi plugins": "Pulumi 插件",
    "gcloud components": "gcloud 组件",
    "az extensions": "az 扩展",
}

#: Settings that are operations on a project, not package names.
_PACKAGE_OPERATION_TEXT = {
    "update": "更新软件包索引或已安装的软件包",
    "fetch": "刷新软件包元数据",
    "vendor": "把依赖复制到项目的 vendor 目录",
    "generate-lockfile": "生成依赖锁定文件",
    "lock": "更新依赖锁定文件",
    "new": "创建新的包项目",
    "init": "初始化包项目",
    "fmt": "格式化项目文件",
    "fix": "自动修复项目文件",
    "dump-autoload": "重新生成 Composer 自动加载文件",
    "restore": "还原项目依赖",
    "package": "构建项目包",
    "patch": "更新项目版本号（patch）",
    "minor": "更新项目版本号（minor）",
    "major": "更新项目版本号（major）",
}

#: ``go clean`` flags that empty a named cache.
_GO_CACHE_TEXT = {
    "-cache": "构建缓存",
    "-modcache": "模块缓存",
    "-testcache": "测试缓存",
    "-fuzzcache": "模糊测试缓存",
}

#: Windows elevators default to an administrator; the rest default to root.
_WINDOWS_ELEVATORS = frozenset({"runas", "start-process"})

#: Event logs whose Windows names have a conventional Chinese form.
_EVENT_LOGS = {
    "security": "安全日志",
    "system": "系统日志",
    "application": "应用程序日志",
}


def _text(f: Any, key: str) -> str:
    """A scalar data key as trimmed text; absent values become ''."""
    value = f.get(key)
    if value in (None, "", [], {}, ()):
        return ""
    return str(value).strip().rstrip("。")


def _values_object(f: Any) -> str:
    """``values`` with the leading subject removed.

    ``values`` holds one entry equal to ``<subject> <setting>``.  It is only
    consulted when ``setting`` is missing, and the subject is stripped so the
    sentence does not say, for example, "shadow copies shadow copies".  An
    entry that is exactly the subject (``npm update``) adds no object at all.
    """
    items = list_field(f, "values")
    if not items:
        return ""
    text = items[0].strip().rstrip("。")
    subject = _text(f, "subject")
    if subject and text.casefold() == subject.casefold():
        return ""
    if subject and text.casefold().startswith(subject.casefold() + " "):
        text = text[len(subject) + 1:].strip()
    return text


def _setting(f: Any) -> str:
    """What the finding changed, preferring ``setting`` over ``values``."""
    return _text(f, "setting") or _values_object(f)


def _package_names(text: str) -> str:
    """A space-separated operand list as a 、-joined list."""
    return text.replace(" ", "、")


def _ecosystem(subject: Any) -> str:
    """The subject as a Chinese ecosystem noun, or 软件包."""
    return _PACKAGE_SUBJECTS.get(str(subject or "").casefold(), "软件包")


def _after_verb(ecosystem: str) -> str:
    """`` npm 软件包`` when the noun starts with Latin letters, else the noun.

    Chinese needs no space after the verb, but "安装npm 软件包" runs the
    Chinese verb into a Latin word.
    """
    first = ecosystem[:1]
    return f" {ecosystem}" if first.isascii() else ecosystem


def _dependency_noun(ecosystem: str) -> str:
    """The ecosystem as a dependency noun: npm 软件包 -> npm 依赖."""
    base = ecosystem.removesuffix("软件包").strip()
    return f"{base} 依赖" if base else "依赖"


def _bind(prefix: str, name: str, suffix: str = "") -> str:
    """Join Chinese around a name, spacing only when the name is Latin."""
    spaced = name[:1].isascii()
    body = f"{prefix} {name}" if spaced else f"{prefix}{name}"
    if not suffix:
        return body
    return f"{body} {suffix}" if spaced else f"{body}{suffix}"


def _quoted(text: str) -> str:
    """Quote a setting that is an option or command fragment, not a name."""
    return f"「{text}」" if text else ""


def w_system_security_policy_change(f: Any) -> str:
    """system.security-policy-change: a protection is weakened or changed.

    ``subject`` names the policy family (execution policy, Defender antivirus,
    firewall); ``setting`` is the new policy value or the option that changed.
    Both are needed: the family says what protection, the setting says what was
    changed.  The analyzer does not send the option's value for Defender
    preferences, so the option name is the concrete object there.
    """
    possible = "可能" if flag(f, "possible") else ""
    subject = str(f.get("subject") or "")
    setting = _setting(f)
    family = _SECURITY_SUBJECTS.get(subject.casefold())
    if family == "执行策略":
        if setting:
            return f"{possible}把执行策略改为{_quoted(setting)}。"
        return f"{possible}修改执行策略。"
    if family == "Defender 防病毒":
        if setting:
            return f"{possible}修改 Defender 防病毒设置{_quoted(setting)}。"
        return f"{possible}修改 Defender 防病毒设置。"
    if family == "防火墙":
        if setting:
            return f"{possible}修改防火墙策略，操作是{_quoted(setting)}。"
        return f"{possible}修改防火墙策略。"
    # An unfamiliar policy family: keep the sentence usable without printing
    # the analyzer's English subject.
    if setting:
        return f"{possible}修改安全策略{_quoted(setting)}。"
    return f"{possible}修改安全策略。"


def w_system_account_change(f: Any) -> str:
    """system.account-change: an account or a group is changed.

    ``subject`` is ``account`` or ``group`` and ``setting`` is the account or
    group name.  The analyzer does not keep the switch (``/add``, ``/delete``,
    a password), so the sentence names the affected identity and the rights
    boundary the change moves, instead of guessing the operation.
    """
    possible = "可能" if flag(f, "possible") else ""
    name = _setting(f)
    if str(f.get("subject") or "").casefold() == "group":
        if name:
            return f"{possible}{_bind('修改', name, '组的成员')}，成员权限随之改变。"
        return f"{possible}修改用户组的成员，成员权限随之改变。"
    if name:
        return f"{possible}{_bind('修改账户', name)}，登录与该账户的权限随之改变。"
    return f"{possible}修改账户，登录与该账户的权限随之改变。"


def w_system_volume_format(f: Any) -> str:
    """system.volume-format: formatting erases every file on the volume."""
    possible = "可能" if flag(f, "possible") else ""
    volume = readable_device(_setting(f))
    if volume and volume.startswith("物理磁盘 "):
        return f"{possible}格式化{volume}，该分区上的数据会被全部清除。"
    if volume:
        return f"{possible}格式化卷 {volume}，卷上的数据会被全部清除。"
    return f"{possible}格式化卷，卷上的数据会被全部清除。"


def w_system_backup_delete(f: Any) -> str:
    """system.backup-delete: volume shadow copies are removed.

    ``setting`` is ``/all``, a ``/for=VOLUME`` selector, ``resize
    shadowstorage``, or the fallback ``shadow copies`` the analyzer uses when
    it knows only that shadows are targeted.  A selector is translated into
    "the volume it names"; an unrecognised one is quoted as written.
    """
    possible = "可能" if flag(f, "possible") else ""
    setting = _setting(f)
    folded = setting.casefold()
    consequence = "回滚和恢复点随之消失。"
    if not setting or folded == "shadow copies":
        return f"{possible}删除卷影副本，{consequence}"
    if folded == "/all":
        return f"{possible}删除所有卷影副本，{consequence}"
    if folded == "resize shadowstorage":
        return f"{possible}调整卷影副本存储空间，部分卷影副本会被删除，{consequence}"
    if folded.startswith("/for="):
        volume = setting[len("/for="):].strip()
        if volume:
            return f"{possible}删除卷 {volume} 上的卷影副本，{consequence}"
    return f"{possible}删除卷影副本{_quoted(setting)}，{consequence}"


def w_system_free_space_wipe(f: Any) -> str:
    """system.free-space-wipe: free space is overwritten, so deleted data stays gone."""
    possible = "可能" if flag(f, "possible") else ""
    target = readable_device(_setting(f))
    if target and target.startswith("物理磁盘 "):
        return f"{possible}覆写{target}的空闲空间，已删除的数据无法恢复。"
    if target:
        return f"{possible}覆写 {target} 所在卷的空闲空间，已删除的数据无法恢复。"
    return f"{possible}覆写卷的空闲空间，已删除的数据无法恢复。"


def w_system_event_log_clear(f: Any) -> str:
    """system.event-log-clear: a named log is cleared and its audit trail lost."""
    possible = "可能" if flag(f, "possible") else ""
    command = str(f.get("command") or "").casefold()
    subject = str(f.get("subject") or "").casefold()
    if command == "dmesg" or subject == "kernel log":
        return f"{possible}清除内核环形缓冲区的日志，之前的启动和内核消息会被丢弃。"
    if command == "logcat":
        return f"{possible}清除 Android 的日志缓冲区，之前的日志会被丢弃。"
    log = _setting(f)
    known = _EVENT_LOGS.get(log.casefold())
    if known:
        return f"{possible}清除{known}，审计记录随之丢失。"
    if log:
        return f"{possible}清除事件日志{_quoted(log)}，审计记录随之丢失。"
    return f"{possible}清除事件日志，审计记录随之丢失。"


def w_system_package_install(f: Any) -> str:
    """system.package-install: packages are installed, and their code then runs.

    ``subject`` is the ecosystem, ``setting`` the package names.  Three
    settings are not names: ``from package.json``/``from FILE`` mean the
    dependency list in a file, ``system upgrade`` means a whole-repository
    upgrade, and ``.`` means the current project.
    """
    possible = "可能" if flag(f, "possible") else ""
    subject = str(f.get("subject") or "")
    folded_subject = subject.casefold()
    ecosystem = _ecosystem(subject)
    setting = _setting(f)
    if folded_subject == "wsl distribution":
        name = setting or "未指定名称的"
        return f"{possible}安装 WSL 发行版 {name}。" if setting else f"{possible}安装 WSL 发行版。"
    if folded_subject == "wsl":
        return f"{possible}更新 WSL 运行环境。"
    if folded_subject == "ruby gems" and setting.casefold() == "installed gems":
        return f"{possible}更新已安装的 Ruby gems。"
    if folded_subject == "the local maven repository" and setting.casefold() == "the project":
        return f"{possible}构建当前项目并安装到本地 Maven 仓库。"
    if folded_subject == "terraform providers and modules" and setting.casefold() == "from the configuration":
        return f"{possible}根据 Terraform 配置安装 providers 和 modules。"
    if folded_subject == "pulumi plugins" and setting.casefold().startswith("resource "):
        return f"{possible}安装 Pulumi 资源插件 {setting[len('resource '):]}。"
    if setting.casefold() == "packages listed in the brewfile":
        return f"{possible}安装 Brewfile 中列出的软件包。"
    if setting.casefold() == "packages listed in a file":
        return f"{possible}安装文件中列出的软件包。"
    if not setting:
        return f"{possible}安装{_after_verb(ecosystem)}。"
    folded = setting.casefold()
    if folded == "from package.json":
        return f"{possible}安装 npm 项目的 package.json 中的依赖。"
    if folded.startswith("from "):
        source = setting[len("from "):].strip()
        if source.casefold() == "the configuration":
            return f"{possible}根据配置安装{_after_verb(_dependency_noun(ecosystem))}。"
        if source:
            return f"{possible}安装 {source} 中声明的{_after_verb(_dependency_noun(ecosystem))}。"
    if folded == "system upgrade":
        return f"{possible}升级系统软件包。"
    if setting == ".":
        return f"{possible}安装当前目录中的{_after_verb(ecosystem)}。"
    return f"{possible}安装{_after_verb(ecosystem)} {_package_names(setting)}。"


def w_system_package_uninstall(f: Any) -> str:
    """system.package-uninstall: software is removed.

    The analyzer split uninstalling out of ``system.package-change`` in 2.33.0
    and raised it to HIGH.  ``subject`` is the ecosystem, ``setting`` the
    package or extension; some managers put the operation in the setting
    (``uninstall foo``), so it is stripped before the names are listed.
    """
    possible = "可能" if flag(f, "possible") else ""
    subject = str(f.get("subject") or "")
    ecosystem = _ecosystem(subject)
    setting = _setting(f)
    if setting.casefold() == "packages not in the brewfile":
        return f"{possible}卸载不在 Brewfile 中的软件包，依赖它们的程序或项目可能无法运行。"
    for prefix in ("uninstall ", "remove ", "delete "):
        if setting.casefold().startswith(prefix):
            setting = setting[len(prefix):].strip()
            break
    if subject.casefold() == "wsl distribution":
        if setting:
            return f"{possible}卸载并删除 WSL 发行版 {setting}，发行版中的文件会一并丢失。"
        return f"{possible}卸载并删除 WSL 发行版，发行版中的文件会一并丢失。"
    if setting:
        return (f"{possible}卸载{_after_verb(ecosystem)} {_package_names(setting)}，"
                "依赖它的程序或项目可能无法运行。")
    return f"{possible}卸载{_after_verb(ecosystem)}，依赖它的程序或项目可能无法运行。"


def w_system_package_change(f: Any) -> str:
    """system.package-change: updates or reconfigures, never uninstalls.

    The analyzer moved uninstall to ``system.package-uninstall`` in 2.33.0;
    saying "修改或移除" here would take the new HIGH rule's meaning.
    ``subject`` says whether it is a package list, a config file or a conda
    environment, and ``setting`` names the package, key or operation.  Config
    subjects get "修改配置"; package subjects get "更新或修改".
    """
    possible = "可能" if flag(f, "possible") else ""
    subject = str(f.get("subject") or "")
    folded_subject = subject.casefold()
    setting = _setting(f)
    if folded_subject in ("pip config", "npm configuration"):
        config = "pip" if folded_subject == "pip config" else "npm"
        if setting:
            return f"{possible}修改 {config} 配置{_quoted(setting)}。"
        return f"{possible}修改 {config} 配置。"
    if folded_subject.startswith("conda "):
        if setting:
            return f"{possible}更新或修改 conda 的软件包、环境或配置 {setting}。"
        return f"{possible}更新或修改 conda 的软件包或环境。"
    if folded_subject == "wsl":
        return f"{possible}更新 WSL 运行环境。"
    if folded_subject == "go caches":
        names = [_GO_CACHE_TEXT.get(token, f"「{token}」") for token in setting.split() if token]
        if names:
            return f"{possible}清理 Go 的{'、'.join(names)}。"
        return f"{possible}清理 Go 的缓存。"
    config_noun = _PACKAGE_CONFIG_SUBJECTS.get(folded_subject)
    if config_noun:
        if setting:
            return f"{possible}修改{_after_verb(config_noun)}{_quoted(setting)}。"
        return f"{possible}修改{_after_verb(config_noun)}。"
    operation = _PACKAGE_OPERATION_TEXT.get(setting.casefold())
    if operation:
        return f"{possible}{operation}。"
    command = str(f.get("command") or "").casefold()
    if command == "snap" and setting:
        return f"{possible}修改 snap 软件包「{setting}」的启用或禁用状态。"
    if command == "nuget" and setting.casefold().endswith(".sln"):
        return f"{possible}还原 .NET 解决方案 {setting} 的依赖。"
    if command == "apt" and setting.casefold() in {"clean", "autoclean"}:
        return f"{possible}清理 apt 的软件包缓存。"
    if command in {"dnf", "yum"} and setting.isdigit():
        return f"{possible}修改 {command} 的历史记录 {setting}。"
    if setting.casefold().startswith("package "):
        setting = setting[len("package "):].strip()
    if setting == "package.json":
        return f"{possible}修改 npm 项目的 package.json 配置。"
    ecosystem = _ecosystem(subject)
    if setting:
        return f"{possible}更新或修改{_after_verb(ecosystem)} {_package_names(setting)}。"
    return f"{possible}更新或修改{_after_verb(ecosystem)}。"


def w_system_privilege_escalation(f: Any) -> str:
    """system.privilege-escalation: a program runs the rest as another identity.

    ``program`` elevates; ``user`` and ``group`` are the identity.  A null
    ``user`` means the program's default (root on Unix, an administrator on
    Windows), and must never be printed as a null.  An analyzer description
    such as ``<nonempty the account of -Credential>`` is summarised as
    "指定账户" rather than echoed in English.
    """
    possible = "可能" if flag(f, "possible") else ""
    program = _text(f, "program") or _text(f, "command")
    user = _text(f, "user")
    group = _text(f, "group")
    if user.startswith("<") and user.endswith(">"):
        user = "指定账户"
    if user and group:
        identity = f"{_bind('以', user, '身份')}（{_bind('组', group)}）"
    elif user:
        identity = _bind("以", user, "身份")
    elif group:
        identity = _bind("以", group, "组的身份")
    else:
        default = "管理员" if program.casefold() in _WINDOWS_ELEVATORS else "root"
        identity = _bind("以", default, "身份")
    lead = f"通过 {program} " if program else ""
    return f"{possible}{lead}{identity}执行后续命令。"


WRITERS = {
    "system.security-policy-change": w_system_security_policy_change,
    "system.account-change": w_system_account_change,
    "system.volume-format": w_system_volume_format,
    "system.backup-delete": w_system_backup_delete,
    "system.free-space-wipe": w_system_free_space_wipe,
    "system.event-log-clear": w_system_event_log_clear,
    "system.package-install": w_system_package_install,
    "system.package-uninstall": w_system_package_uninstall,
    "system.package-change": w_system_package_change,
    "system.privilege-escalation": w_system_privilege_escalation,
}
