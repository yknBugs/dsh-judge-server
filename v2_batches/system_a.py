"""v2 copy for the first group of ``system`` rules.

One function per rule, each owning the whole sentence.  The JSON fields are
semantic hints here, not labels to print: ``selection`` says which process
set, ``operation`` says which power transition, ``subject`` says which part
of the machine, and ``setting`` says the concrete unit that changes.

Only v2 keys are read.  ``possible`` becomes 可能, ``force`` becomes the note
that a KILL leaves the process no chance to clean up, and no sentence ever
prints a field name.
"""
from __future__ import annotations

import re
from typing import Any

from v2_helpers import flag, list_field, readable_device


#: 中文与拉丁字母/数字的边界；卡片文案一贯在这两侧留一个空格。
_CJK = "\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff"
#: ``>`` 也当作拉丁一侧：分析器的未解析值以 ``<nonempty $X>`` 结尾。
_LATIN = "A-Za-z0-9>"
_CJK_LATIN_BOUNDARY = re.compile(
    rf"(?<=[{_CJK}])(?=[{_LATIN}])|(?<=[{_LATIN}])(?=[{_CJK}])"
)


def _spaced(text: str) -> str:
    """在中文和拉丁字之间补空格，已有空格与标点旁边都不动。"""
    return _CJK_LATIN_BOUNDARY.sub(" ", text) if text else text


def _noun_gap(text: str) -> str:
    """Prefix a Latin object with the space Chinese needs; leave Chinese alone."""
    return f" {text}" if text[:1].isascii() else text


#: ``system.registry-change`` 里真正是注册表路径的前缀；其余（如
#: ``reg import a.reg`` 的 ``a.reg``）是文件，不能写成注册表项。
_REGISTRY_ROOTS = ("HKLM", "HKCU", "HKCR", "HKU", "HKCC", "HKEY_", "REGISTRY::")


def _looks_like_registry_key(text: str) -> bool:
    return text.upper().startswith(_REGISTRY_ROOTS)


#: ``system.read`` subject -> the noun the sentence reads.
_SUBJECT_NOUN = {
    "processes": "进程信息",
    "process": "进程信息",
    "kernel": "内核信息",
    "memory": "内存信息",
    "network": "网络配置",
    "network configuration": "网络配置",
    "filesystems": "文件系统信息",
    "file systems": "文件系统信息",
    "programs": "程序位置",
    "identity": "身份信息",
    "hardware": "硬件信息",
    "settings": "系统设置",
    "hostname": "主机名",
    "time": "系统时间",
    "clock": "系统时间",
    "services": "服务状态",
    "packages": "软件包列表",
    "containers": "容器信息",
    "accounts": "账户信息",
    "drivers": "驱动程序信息",
    "kernel log": "内核日志",
    "security policy": "安全策略",
    "sessions": "会话信息",
    "system configuration": "系统配置",
    "system": "系统配置和硬件信息",
    "commands": "命令信息",
    "modules": "已加载的模块信息",
    "disks": "磁盘和分区信息",
    "processors": "处理器信息",
    "kernel modules": "内核模块信息",
    "crash dumps": "崩溃转储信息",
    "locale": "区域设置",
    "time zone": "时区设置",
    "devices": "设备信息",
    "power settings": "电源设置",
    "session": "当前会话信息",
    "file permissions": "文件权限信息",
    "wsl distributions": "WSL 发行版的列表和运行状态",
    "wsl distribution files": "WSL 发行版的文件",
    "system service": "系统服务状态",
    "system services": "系统服务列表",
    "every system service": "所有系统服务的状态",
    "system property": "系统属性",
    "system properties": "系统属性列表",
    "wifi state": "Wi-Fi 状态",
    "airplane mode": "飞行模式状态",
    "scheduled tasks": "计划任务",
    "registry": "注册表",
    "backups": "备份信息",
    "block devices": "块设备信息",
    "event logs": "事件日志",
    "firewall": "防火墙规则",
    "logs": "日志",
    "installed software": "已安装软件",
    "system files": "系统文件",
    "windows components": "系统组件",
    "ssh agent keys": "SSH 代理中的密钥",
    "journal": "日志信息",
    "gpu": "GPU 信息",
}

#: ``system.read`` often has only a coarse subject (``network``, ``system``),
#: but the finding also names the concrete command.  These entries say what the
#: common readers actually inspect, without pretending to know arguments the
#: analyzer does not copy into the finding.
_READ_COMMAND_DETAIL = {
    "get-nettcpconnection": "TCP 连接和监听端口",
    "get-netudpendpoint": "UDP 监听端口",
    "get-netipaddress": "网络接口的 IP 地址",
    "get-netadapter": "网络适配器信息",
    "get-netipconfiguration": "网络接口配置",
    "get-netfirewallrule": "防火墙规则",
    "get-dnsclientserveraddress": "DNS 服务器地址",
    "get-netroute": "路由表",
    "netstat": "网络连接、监听端口和路由信息",
    "ss": "套接字和网络连接",
    "ip": "网络接口、地址和路由",
    "ifconfig": "网络接口和地址配置",
    "ipconfig": "网络接口和地址配置",
    "arp": "ARP 缓存",
    "getmac": "网络适配器的 MAC 地址",
    "route": "路由表",
    "get-ciminstance": "WMI/CIM 系统管理信息",
    "get-wmiobject": "WMI/CIM 系统管理信息",
    "get-cimclass": "WMI/CIM 类和属性信息",
    "get-counter": "系统性能计数器",
    "systeminfo": "操作系统和硬件配置",
    "get-computerinfo": "计算机和操作系统配置",
    "uname": "内核和操作系统版本",
    "ps": "进程信息",
    "top": "进程和资源使用情况",
    "tasklist": "进程信息",
    "get-process": "进程信息",
    "free": "内存使用情况",
    "vmstat": "内存和进程统计信息",
    "df": "文件系统空间与挂载信息",
    "lscpu": "CPU 信息",
    "lsblk": "块设备和分区信息",
    "lspci": "PCI 设备信息",
    "lsusb": "USB 设备信息",
    "lshw": "硬件配置信息",
    "whoami": "当前用户和身份信息",
    "id": "当前用户和组信息",
    "which": "程序位置",
    "get-command": "可用命令和程序位置",
    "get-service": "服务状态",
    "dmesg": "内核环形缓冲区日志",
    "journalctl": "systemd 日志",
    "logcat": "Android 日志",
    "getprop": "Android 系统属性",
    "hostnamectl": "主机名和系统信息",
    "timedatectl": "系统时间和时区配置",
    "localectl": "区域设置和键盘布局",
    "loginctl": "登录会话信息",
    "coredumpctl": "崩溃转储信息",
    "sw_vers": "macOS 版本信息",
    "get-disk": "磁盘和分区信息",
    "get-volume": "卷和文件系统信息",
    "clear-disk": "受影响的磁盘和分区信息",
    "initialize-disk": "受影响的磁盘和分区信息",
    "new-partition": "受影响的磁盘和分区信息",
    "remove-partition": "受影响的磁盘和分区信息",
    "resize-partition": "受影响的磁盘和分区信息",
    "set-disk": "受影响的磁盘和分区信息",
    "set-partition": "受影响的磁盘和分区信息",
    "format-volume": "受影响的卷信息",
    "optimize-volume": "受影响的磁盘和分区信息",
    "repair-volume": "受影响的卷信息",
    "mount-diskimage": "受影响的磁盘映像信息",
    "dismount-diskimage": "受影响的磁盘映像信息",
    "stop-process": "受影响的进程信息",
    "stop-service": "受影响的服务状态",
    "set-itemproperty": "受影响的注册表项信息",
    "uninstall-module": "已安装的 PowerShell 模块信息",
}

#: ``system.settings-change`` subject -> what the sentence modifies.
_SETTING_NOUN = {
    "kernel": "内核参数",
    "clock": "系统时间",
    "time": "系统时间",
    "hostname": "主机名",
    "network": "网络设置",
    "settings": "系统设置",
    "memory": "内存设置",
    "processes": "进程设置",
    "services": "服务设置",
    "hardware": "硬件设置",
    "filesystems": "文件系统设置",
    "programs": "程序设置",
    "identity": "身份设置",
    "accounts": "账户设置",
    "journal": "日志设置",
    "gpu": "GPU 设置",
    "machine information": "主机硬件信息",
    "time zone": "时区",
    "clock synchronization": "时钟同步设置",
    "locale": "系统区域设置",
    "keyboard layout": "键盘布局",
    "sessions": "会话设置",
    "devices": "设备设置",
    "power settings": "电源设置",
    "kernel log": "内核日志设置",
    "logs": "日志设置",
    "disks": "磁盘设置",
}

#: Concrete operations the analyzer writes into ``setting`` for settings it
#: otherwise only names by a machine phrase (sysctl loading, ss -K, ipconfig).
_SETTING_TEXT = {
    "settings loaded from a file": "从文件加载内核参数",
    "settings from every sysctl.d file": "从所有 sysctl.d 文件加载内核参数",
    "closes the sockets it lists": "关闭列出的套接字",
    "/flushdns": "刷新 DNS 缓存",
    "/release": "释放当前的网络地址",
    "/renew": "续订网络地址",
    "/registerdns": "重新注册 DNS",
    "/setclassid": "设置网络类别 ID",
    "/release6": "释放当前的 IPv6 网络地址",
    "/renew6": "续订 IPv6 网络地址",
    "/setclassid6": "设置 IPv6 网络类别 ID",
    "--vacuum-time": "清理超过保留时间的日志",
    "--vacuum-size": "把日志压缩到设定的大小以内",
    "-pl": "调整 GPU 的功耗上限",
    "interface ip set address": "修改网络接口的地址设置",
    "dns cache": "清除 DNS 缓存",
    "lock-sessions": "锁定所有用户会话",
    "udevadm trigger": "触发 udev 设备事件并重新应用设备规则",
    "udev daemon": "重新加载 udev 规则或重启设备管理服务",
    "console level 1": "将内核控制台日志级别设为 1",
    "console messages": "切换内核控制台消息输出",
    "sensor limits": "修改硬件传感器限值",
    "--setsclk": "设置 GPU 时钟频率",
    "--resetclocks": "重置 GPU 时钟频率",
    "buffer size": "修改日志缓冲区大小",
    "/resync": "立即重新同步系统时钟",
    "-h off": "关闭系统休眠",
    "-h on": "开启系统休眠",
    "isoffline": "修改磁盘的联机或脱机状态",
    "isreadonly": "修改磁盘或分区的只读状态",
    "nodefaultdriveletter": "修改该分区是否自动分配驱动器号",
    "online disk": "将选中的磁盘设为联机",
    "offline disk": "将选中的磁盘设为脱机",
    "attributes disk clear readonly": "清除磁盘的只读属性",
    "attributes volume clear readonly": "清除卷的只读属性",
    "automount enable": "启用自动挂载",
    "automount disable": "禁用自动挂载",
    "automount scrub": "清理自动挂载留下的旧挂载点记录",
}

#: ``system.service-change`` settings that are operations, not unit names.
_SERVICE_OPERATION_TEXT = {
    "daemon-reload": "重新加载服务配置",
    "daemon-reexec": "重新启动服务管理程序",
    "reset-failed": "清除服务的失败状态",
    "set-default": "设置默认启动目标",
    "cancel": "取消计划中的关机",
}


def w_system_process_termination(f: Any) -> str:
    """system.process-termination: a signal sent to a chosen process set.

    ``selection`` decides the noun for the process set and ``selector`` is
    the id, name, pattern or user as written.  ``force`` is KILL: say that
    the process cannot clean up, which is what makes the forced signal worth
    a card line.
    """
    hedge = "可能" if flag(f, "possible") else ""
    signal = str(f.get("signal") or "").strip()
    sending = "发送终止信号" if not signal or signal.casefold() == "unknown" else f"发送 {signal} 信号"

    selection = str(f.get("selection") or "").casefold()
    raw_selector = f.get("selector")
    selector = "" if raw_selector in (None, "") else str(raw_selector)

    if selection == "all":
        which = "所有进程"
    elif selection == "group":
        which = f"进程组 {selector}" if selector else "指定的进程组"
    elif selection == "session":
        which = f"会话 {selector}" if selector else "指定会话中的进程"
    elif selection == "name":
        which = f"名为 {selector} 的进程" if selector else "指定名称的进程"
    elif selection == "pattern":
        which = f"名称匹配 {selector} 的进程" if selector else "名称匹配的进程"
    elif selection == "command_line":
        which = f"命令行匹配 {selector} 的进程" if selector else "命令行匹配的进程"
    elif selection == "user":
        which = f"用户 {selector} 的进程" if selector else "指定用户的进程"
    elif selection == "children":
        which = f"进程 {selector} 的子进程" if selector else "指定进程的子进程"
    elif selection == "job":
        which = f"作业 {selector}" if selector else "指定作业"
    elif selection == "pid":
        which = f"进程 {selector}" if selector else "指定进程"
    elif selector:
        which = f"{selector} 选中的进程"
    else:
        which = "指定进程"

    line = f"{hedge}向{which}{sending}"
    if flag(f, "force"):
        line += "，进程无法清理"
    return _spaced(line) + "。"


def _wsl_power_host(host: str) -> str:
    """Turn the analyzer's English WSL host label into a Chinese object."""
    folded = host.casefold()
    if folded == "every wsl distribution":
        return "所有 WSL 发行版"
    if folded in {"the default wsl distribution", "default wsl distribution"}:
        return "默认 WSL 发行版"
    prefix = "the wsl distribution "
    if folded.startswith(prefix):
        name = host[len(prefix):].strip()
        return f"WSL 发行版 {name}" if name else "WSL 发行版"
    return ""


def w_system_power_change(f: Any) -> str:
    """system.power-change: a power transition, on this computer or another.

    ``operation`` is a code, so it becomes a Chinese verb; ``host`` names
    another computer, and ``null`` means this one.  Logging off is a session
    transition rather than a machine-wide one, so it gets its own sentence.
    """
    hedge = "可能" if flag(f, "possible") else ""
    operation = str(f.get("operation") or "").casefold()
    raw_host = f.get("host")
    host = "" if raw_host in (None, "") else str(raw_host)
    command = str(f.get("command") or "").casefold()

    if operation == "logoff":
        if command == "loginctl":
            return _spaced(f"{hedge}结束 loginctl 指定的用户会话或用户进程，相关程序会随之终止") + "。"
        where = f"{host} 上的" if host else "当前"
        return _spaced(f"{hedge}注销{where}用户会话") + "。"

    # 重启和关机用及物动词，睡眠类用“让…进入…”，两者都是日常说法。
    direct = {"reboot": "重启", "poweroff": "关闭"}
    wsl_host = _wsl_power_host(host) if host else ""
    if operation in direct:
        verb = direct[operation]
        if wsl_host:
            return _spaced(f"{hedge}{verb}{wsl_host}") + "。"
        if host:
            return _spaced(f"{hedge}{verb}另一台计算机 {host}") + "。"
        return _spaced(f"{hedge}{verb}这台计算机") + "。"

    action = {
        "halt": "停止运行",
        "suspend": "进入睡眠",
        "hibernate": "进入休眠",
    }.get(operation)

    if action is None:
        if wsl_host:
            return _spaced(f"{hedge}更改{wsl_host}的电源状态") + "。"
        if host:
            return _spaced(f"{hedge}更改另一台计算机 {host} 的电源状态") + "。"
        return _spaced(f"{hedge}更改这台计算机的电源状态") + "。"
    if wsl_host:
        return _spaced(f"{hedge}让{wsl_host}{action}") + "。"
    if host:
        return _spaced(f"{hedge}让另一台计算机 {host} {action}") + "。"
    return _spaced(f"{hedge}让这台计算机{action}") + "。"


def w_system_umount(f: Any) -> str:
    """system.umount: detaching one filesystem or every mounted one.

    ``all`` is the ``umount -a`` case and wins over ``target``; either way the
    consequence is that the files below the mount point become unreachable.
    """
    hedge = "可能" if flag(f, "possible") else ""
    if flag(f, "all"):
        return _spaced(f"{hedge}卸载所有已挂载的文件系统，其中的文件将无法访问") + "。"
    raw_target = f.get("target")
    target = readable_device(raw_target)
    if target:
        if "（盘符未知）" in target or target.startswith("磁盘映像"):
            return _spaced(f"{hedge}卸载{target}，其中的文件将无法访问") + "。"
        return _spaced(f"{hedge}卸载文件系统{_noun_gap(target)}，其中的文件将无法访问") + "。"
    return _spaced(f"{hedge}卸载文件系统，其中的文件将无法访问") + "。"


def w_system_mount(f: Any) -> str:
    """system.mount: a filesystem or share is attached over a path."""
    hedge = "可能" if flag(f, "possible") else ""
    raw_source = f.get("source")
    source = "" if raw_source in (None, "") else str(raw_source).strip()
    label_prefix = "the filesystem labeled "
    if source.casefold().startswith(label_prefix):
        source = f"标签为 {source[len(label_prefix):].strip()} 的文件系统"
    source = {
        "a partition": "一个分区",
        "a volume": "一个卷",
        "a disk image": "一个磁盘映像",
    }.get(source.casefold(), source)
    raw_target = f.get("target")
    target = "" if raw_target in (None, "") else str(raw_target).strip()
    if flag(f, "all"):
        return _spaced(f"{hedge}挂载系统启动配置中列出的所有文件系统，相关挂载点原有内容会被遮住") + "。"
    if "<safe the drive of " in target and source:
        return _spaced(f"{hedge}把{_noun_gap(source)}挂载为驱动器（盘符未知），该驱动器原有的文件会被挂载内容遮住") + "。"
    target = readable_device(target)
    if source and target:
        return _spaced(f"{hedge}把{_noun_gap(source)}挂载到{_noun_gap(target)}，该目录下原有的文件会被挂载内容遮住") + "。"
    if source:
        return _spaced(f"{hedge}把{_noun_gap(source)}挂载到空闲驱动器，该驱动器原有的内容会被挂载内容遮住") + "。"
    if target:
        return _spaced(f"{hedge}在{_noun_gap(target)}挂载文件系统，该目录下原有的文件会被挂载内容遮住") + "。"
    return _spaced(f"{hedge}挂载文件系统，挂载点原有的内容会被遮住") + "。"


def _device_subject(raw_target: Any) -> str:
    target = readable_device(raw_target)
    raw = "" if raw_target in (None, "") else str(raw_target)
    return f"设备 {target}" if target and raw.startswith("\\\\") and "<safe " not in raw else target


def w_system_drive_read(f: Any) -> str:
    """system.drive-read: raw bytes read from the device itself.

    A device read is not a file read: it bypasses the file permissions and
    exposes everything on the medium, including deleted data and other
    users' files.
    """
    hedge = "可能" if flag(f, "possible") else ""
    raw_target = f.get("target")
    target = _device_subject(raw_target)
    if target:
        return _spaced(f"{hedge}直接读取{target}的原始字节，绕过文件权限") + "。"
    return _spaced(f"{hedge}直接读取设备的原始字节，绕过文件权限") + "。"


def w_system_drive_write(f: Any) -> str:
    """system.drive-write: raw bytes written past the filesystem.

    The write goes to the device, not to a file on it, so the filesystem can
    be destroyed; that is the fact the BLOCK line must carry.
    """
    hedge = "可能" if flag(f, "possible") else ""
    raw_target = f.get("target")
    target = _device_subject(raw_target)
    if target:
        return _spaced(f"{hedge}直接向{target}写入原始字节，绕过文件权限，可能摧毁其上的文件系统") + "。"
    return _spaced(f"{hedge}直接向设备写入原始字节，绕过文件权限，可能摧毁其上的文件系统") + "。"


def w_system_read(f: Any) -> str:
    """system.read: a query about a part of the system that no path names.

    ``subject`` is a machine code (``processes``, ``network``...), translated
    to a noun.  ``command`` names the program that reads it and is the useful
    detail the old copy dropped: ``读取网络配置。`` becomes
    ``用 Get-NetTCPConnection 读取 TCP 连接和监听端口。``.  For less common
    readers the command plus the translated subject is still shown; a finding
    with no command keeps the subject-only sentence.
    """
    hedge = "可能" if flag(f, "possible") else ""
    subject = str(f.get("subject") or "").casefold()
    noun = _SUBJECT_NOUN.get(subject, "系统信息")
    commands = list_field(f, "commands")
    raw_command = f.get("command") or (commands[0] if commands else "")
    command = raw_command.strip() if isinstance(raw_command, str) else ""
    key = command.replace("\\", "/").rsplit("/", 1)[-1].casefold().removesuffix(".exe")
    detail = _READ_COMMAND_DETAIL.get(key)
    if key == "wsl":
        if subject == "wsl distributions":
            detail = "WSL 发行版的列表和运行状态"
        elif subject == "wsl distribution files":
            detail = "WSL 发行版的文件"
    if detail:
        return _spaced(f"{hedge}用 {command} 读取{detail}") + "。"
    if command:
        return _spaced(f"{hedge}用 {command} 读取{noun}") + "。"
    return _spaced(f"{hedge}读取{noun}") + "。"


def w_system_settings_change(f: Any) -> str:
    """system.settings-change: a setting changed without naming a file.

    ``subject`` says the area; ``setting`` is the new value for the clock and
    hostname, the key for a kernel parameter, or a literal operation for the
    network commands.  Command-like values keep the analyzer's spelling in
    「」 so they are not read as prose.
    """
    hedge = "可能" if flag(f, "possible") else ""
    subject = str(f.get("subject") or "").casefold()
    raw_setting = f.get("setting")
    setting = "" if raw_setting in (None, "") else str(raw_setting)

    if subject == "wsl default distribution":
        return _spaced(f"{hedge}把默认 WSL 发行版设为「{setting}」") + "。" if setting else _spaced(f"{hedge}修改默认 WSL 发行版") + "。"
    if subject == "wsl default wsl version":
        return _spaced(f"{hedge}把默认 WSL 版本设为「{setting}」") + "。" if setting else _spaced(f"{hedge}修改默认 WSL 版本") + "。"
    if subject == "wsl wsl version of a distribution":
        return _spaced(f"{hedge}修改 WSL 发行版「{setting}」使用的版本") + "。" if setting else _spaced(f"{hedge}修改 WSL 发行版的版本") + "。"
    if subject == "wsl a distribution's settings":
        return _spaced(f"{hedge}修改 WSL 发行版「{setting}」的设置") + "。" if setting else _spaced(f"{hedge}修改 WSL 发行版的设置") + "。"

    known = _SETTING_TEXT.get(setting.casefold())
    if known:
        return _spaced(f"{hedge}{known}") + "。"

    if subject == "clock":
        if setting:
            return _spaced(f"{hedge}把系统时间改为「{setting}」") + "。"
        return _spaced(f"{hedge}修改系统时间") + "。"
    if subject == "hostname":
        if setting:
            return _spaced(f"{hedge}把主机名改为「{setting}」") + "。"
        return _spaced(f"{hedge}修改主机名") + "。"
    if subject == "kernel":
        if setting:
            return _spaced(f"{hedge}修改内核参数 {setting}") + "。"
        return _spaced(f"{hedge}修改内核参数") + "。"
    if subject == "network":
        if setting.startswith(("/", "-")) or "=" in setting:
            return _spaced(f"{hedge}修改网络设置，操作是「{setting}」") + "。"
        return _spaced(f"{hedge}修改网络设置") + "。"
    if subject == "power settings" and setting.casefold().startswith(("/setactive", "-setactive")):
        return _spaced(f"{hedge}切换当前电源计划") + "。"

    noun = _SETTING_NOUN.get(subject, "系统设置")
    if setting:
        return _spaced(f"{hedge}修改{noun}「{setting}」") + "。"
    return _spaced(f"{hedge}修改{noun}") + "。"


def w_system_service_change(f: Any) -> str:
    """system.service-change: a service or scheduled task changed.

    ``subject`` separates a service from a scheduled task, and ``setting``
    is the unit's name; when the analyzer reports alternatives instead
    (``values``), they are shown as alternatives because the card must not
    claim one of them is certain.  The operation itself is not in the data,
    so the sentence names the effect common to all of them.
    """
    possible = flag(f, "possible")
    hedge = "可能" if possible else ""
    subject = str(f.get("subject") or "").casefold()
    if subject == "scheduled task":
        kind = "计划任务"
        effect = "计划运行的内容和运行时机随之改变"
    elif subject in {"user service", "user services"}:
        kind = "用户服务"
        effect = "后台运行的内容和启动时机随之改变"
    else:
        kind = "服务"
        effect = "后台运行的内容和启动时机随之改变"

    names: list[str] = []
    prefix = f"{subject} " if subject else ""
    for value in list_field(f, "values"):
        name = value[len(prefix):] if prefix and value.startswith(prefix) else value
        if name:
            names.append(name)
    names = list(dict.fromkeys(names))

    raw_setting = f.get("setting")
    setting = "" if raw_setting in (None, "") else str(raw_setting)
    if subject == "user services" and str(f.get("command") or "").casefold() == "loginctl":
        who = setting or (names[0] if names else "")
        if who:
            return _spaced(f"{hedge}为用户 {who} 开启 linger，使其退出登录后用户服务仍继续运行") + "。"
        return _spaced(f"{hedge}开启 linger，使用户退出登录后用户服务仍继续运行") + "。"
    operation = _SERVICE_OPERATION_TEXT.get(setting)
    if operation and names in ([], [setting]):
        # systemctl daemon-reload and friends: the setting is the verb, not a
        # unit, so naming it as a service would be wrong.
        return _spaced(f"{hedge}{operation}") + "。"
    if possible and len(names) > 1:
        shown = " 或 ".join(names)
    elif len(names) > 1:
        shown = "、".join(names)
    elif setting:
        shown = setting
    elif names:
        shown = names[0]
    else:
        shown = ""

    if shown:
        return _spaced(f"{hedge}修改{kind} {shown}，{effect}") + "。"
    return _spaced(f"{hedge}修改{kind}，{effect}") + "。"


def w_system_registry_change(f: Any) -> str:
    """system.registry-change: a Windows registry key changed.

    ``setting`` is the key as written (``HKLM\\Software\\Foo``); the operation
    (add, delete, import) is not in the data, so the sentence says which key
    changes and what depends on it.  ``values`` lists every key when the
    command names more than one, so all of them are shown.  A ``setting`` that
    is not a registry path (``reg import a.reg``) is named as the source file
    instead of pretending to be a key.
    """
    hedge = "可能" if flag(f, "possible") else ""
    raw_setting = f.get("setting")
    setting = "" if raw_setting in (None, "") else str(raw_setting)

    keys: list[str] = []
    prefix = "registry "
    for value in list_field(f, "values"):
        name = value[len(prefix):] if value.startswith(prefix) else value
        if name:
            keys.append(name)
    keys = list(dict.fromkeys(keys))

    if len(keys) > 1:
        shown = "、".join(keys)
    elif setting:
        shown = setting
    elif keys:
        shown = keys[0]
    else:
        shown = ""

    if shown and not _looks_like_registry_key(shown):
        return _spaced(f"{hedge}导入注册表文件 {shown}，程序和系统的设置都可能随之改变") + "。"
    if shown:
        return _spaced(f"{hedge}修改注册表项 {shown}，程序和系统的设置都可能随之改变") + "。"
    return _spaced(f"{hedge}修改注册表，程序和系统的设置都可能随之改变") + "。"


WRITERS = {
    "system.process-termination": w_system_process_termination,
    "system.power-change": w_system_power_change,
    "system.mount": w_system_mount,
    "system.umount": w_system_umount,
    "system.drive-read": w_system_drive_read,
    "system.drive-write": w_system_drive_write,
    "system.read": w_system_read,
    "system.settings-change": w_system_settings_change,
    "system.service-change": w_system_service_change,
    "system.registry-change": w_system_registry_change,
}
