"""Chinese copy for the Android rules (analyzer 2.31+).

One function per rule.  The analyzer sends ``subject`` (what kind of thing),
``values`` (the same as the title), and optional ``name``/``app``/``namespace``/
``value``/``user``/``keep_data``.  The sentences name the object and the new
state; the machine ``subject`` codes never reach the card.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import flag, list_field

_NAMESPACES = {"global": "全局", "system": "系统", "secure": "安全"}

_MODES = {
    "granted": "授予",
    "revoked": "撤销",
    "default": "默认",
    "allow": "允许",
    "ignore": "忽略",
    "deny": "拒绝",
    "errored": "报错",
    "foreground": "仅前台",
}


def _text(f: Any, key: str) -> str:
    value = f.get(key)
    return "" if value in (None, "", [], {}, ()) else str(value).strip()


def _name(f: Any) -> str:
    return _text(f, "name") or _text(f, "app")


def _app(f: Any) -> str:
    return _text(f, "app") or _text(f, "name")


def _namespace(f: Any) -> str:
    namespace = _text(f, "namespace")
    return _NAMESPACES.get(namespace.casefold(), namespace) if namespace else ""


def _setting(f: Any) -> str:
    namespace = _namespace(f)
    name = _text(f, "name")
    if namespace and name:
        return f"{namespace}设置 {name}"
    if namespace:
        return f"{namespace}设置"
    if name:
        return f"设置 {name}"
    return "设置"


def _user(f: Any) -> str:
    user = _text(f, "user")
    return f"（用户 {user}）" if user else ""


def _hedge(f: Any) -> str:
    return "可能" if flag(f, "possible") else ""


def _gap(text: str) -> str:
    return " " if text and text[0].isascii() and text[0].isalnum() else ""


def _android_scope(f: Any) -> str:
    """``在 Android 上`` only when the finding is not already scoped remotely."""
    return "" if flag(f, "remote_run") or _text(f, "remote_kind").casefold() == "android" else "在 Android 上"


def _mode(value: Any) -> str:
    text = "" if value is None else str(value).strip()
    return _MODES.get(text.casefold(), text or "默认")


def w_android_settings_read(f: Any) -> str:
    """android.settings-read: reads Android state."""
    subject = _text(f, "subject").casefold()
    name = _text(f, "name")
    app = _text(f, "app")
    user = _user(f)
    hedge = _hedge(f)
    if subject == "installed apps":
        return f"{hedge}列出 Android 上已安装的应用{user}。"
    if subject == "setting":
        return f"{hedge}读取 Android {_setting(f)}{user}。"
    if subject == "settings":
        return f"{hedge}读取 Android {_namespace(f) or ''}设置{user}。"
    if subject == "app path":
        return f"{hedge}读取 Android 应用 {name} 的安装路径{user}。"
    if subject == "app state":
        return f"{hedge}读取 Android 应用 {name} 的状态{user}。"
    if subject == "device features":
        return f"{hedge}读取 Android 设备的硬件特性。"
    if subject == "app components":
        return f"{hedge}查询 Android 应用组件。"
    if subject in {"app op", "app ops"}:
        if app and name:
            return f"{hedge}读取 Android 应用 {app} 的应用操作 {name}。"
        if name:
            return f"{hedge}读取 Android 应用操作 {name}。"
        return f"{hedge}读取 Android 应用操作。"
    if subject == "system service":
        return f"{hedge}读取 Android 系统服务 {name} 的状态。" if name else f"{hedge}读取 Android 系统服务的状态。"
    if subject == "system services":
        return f"{hedge}列出 Android 系统服务。"
    if subject == "every system service":
        return f"{hedge}读取所有 Android 系统服务的状态。"
    if subject == "system properties":
        return f"{hedge}读取 Android 系统属性列表。"
    if subject == "system property":
        return f"{hedge}读取 Android 系统属性 {name}。" if name else f"{hedge}读取 Android 系统属性。"
    if subject == "wifi state":
        return f"{hedge}读取 Android Wi-Fi 状态。"
    if subject == "airplane mode":
        return f"{hedge}读取 Android 飞行模式状态。"
    if subject == "activity manager state":
        return (f"{hedge}读取 Android Activity Manager 状态（{name}）。" if name
                else f"{hedge}读取 Android Activity Manager 状态。")
    return f"{hedge}读取 Android 状态。"


def w_android_settings_change(f: Any) -> str:
    """android.settings-change: changes an Android setting."""
    subject = _text(f, "subject").casefold()
    name = _text(f, "name")
    value = f.get("value")
    user = _user(f)
    hedge = _hedge(f)
    if subject == "settings":
        target = _setting(f)
        return f"{hedge}重置 Android {target}{user}。"
    if subject == "setting":
        if value is None:
            return f"{hedge}删除 Android {_setting(f)}{user}。"
        if value == "":
            return f"{hedge}清除 Android {_setting(f)}{user}。"
        return f"{hedge}修改 Android {_setting(f)}（新值 {value}）{user}。"
    if subject == "app (enabled state)":
        return f"{hedge}在 Android 上启用或停用应用 {name}{user}。"
    if subject == "install location":
        return f"{hedge}修改 Android 的默认安装位置（值 {name}）{user}。"
    if subject == "app caches":
        return f"{hedge}清理 Android 应用缓存（{name}）{user}。"
    if subject == "compiled code":
        return f"{hedge}重新编译 Android 应用的代码（模式 {name}）{user}。"
    if subject == "cache of":
        return f"{hedge}清除 Android 应用 {name} 的缓存{user}。"
    if subject == "app links":
        return f"{hedge}修改 Android 应用链接设置（值 {name}）{user}。"
    if subject == "system property":
        if value is None:
            return f"{hedge}修改 Android 系统属性 {name}{user}。"
        return f"{hedge}把 Android 系统属性 {name} 设为「{value}」{user}。"
    if subject in {"battery optimization exemption added", "battery optimization exemption removed"}:
        app = _app(f)
        action = "加入" if subject.endswith(" added") else "移出"
        return f"{hedge}将 Android 应用 {app} {action}电池优化白名单。" if app else f"{hedge}修改 Android 电池优化白名单。"
    if subject == "battery state":
        return f"{hedge}修改 Android 电池状态属性 {name}{user}。" if name else f"{hedge}修改 Android 电池状态{user}。"
    if subject == "battery statistics":
        return f"{hedge}重置 Android 电池统计信息{user}。" if name == "--reset" else f"{hedge}修改 Android 电池统计信息{user}。"
    if subject == "device idle (Doze) state":
        return f"{hedge}修改 Android Doze 状态（{name}）{user}。"
    if subject == "saved wifi networks":
        return f"{hedge}忘记 Android 已保存的 Wi-Fi 网络{user}。" if name == "forget-network" else f"{hedge}修改 Android 已保存的 Wi-Fi 网络（{name}）{user}。"
    if subject == "wifi":
        if name in {"enabled", "disabled"}:
            return f"{hedge}{'启用' if name == 'enabled' else '停用'} Android 的 Wi-Fi{user}。"
        return f"{hedge}修改 Android Wi-Fi 状态（{name}）{user}。"
    if subject == "airplane mode":
        if name in {"enable", "disable"}:
            return f"{hedge}{'开启' if name == 'enable' else '关闭'} Android 的飞行模式{user}。"
        return f"{hedge}修改 Android 飞行模式状态（{name}）{user}。"
    if subject == "bluetooth":
        if name in {"enable", "disable"}:
            return f"{hedge}{'启用' if name == 'enable' else '停用'} Android 的蓝牙{user}。"
        return f"{hedge}修改 Android 蓝牙状态（{name}）{user}。"
    if subject.startswith("activity manager ("):
        operation = subject[len("activity manager ("):].rstrip(")")
        if name:
            return f"{hedge}修改 Android Activity Manager 状态（{operation}：{name}）{user}。"
        return f"{hedge}修改 Android Activity Manager 状态（{operation}）{user}。"
    return f"{hedge}修改 Android 设置{user}。"


def w_android_security_policy_change(f: Any) -> str:
    """android.security-policy-change: changes a protection setting."""
    subject = _text(f, "subject").casefold()
    name = _text(f, "name")
    value = f.get("value")
    user = _user(f)
    hedge = _hedge(f)
    if subject == "setting":
        if value is None:
            return (f"{hedge}删除 Android {_setting(f)}{user}，"
                    "设备的调试、验证或锁屏保护可能随之改变。")
        if value == "":
            return (f"{hedge}清除 Android {_setting(f)}{user}，"
                    "设备的调试、验证或锁屏保护可能随之改变。")
        return (f"{hedge}修改 Android {_setting(f)}（新值 {value}）{user}，"
                "设备的调试、验证或锁屏保护可能随之改变。")
    if subject == "user restriction":
        detail = f"（新值 {value}）" if value not in (None, "") else ""
        return f"{hedge}修改 Android 用户限制 {name}{detail}{user}，调试或验证保护可能随之改变。"
    if subject == "permission enforcement":
        return f"{hedge}修改 Android 权限强制设置 {name}{user}。"
    if subject == "system property":
        if value is None:
            return f"{hedge}修改 Android 系统属性 {name}{user}，调试或验证保护可能随之改变。"
        return f"{hedge}把 Android 系统属性 {name} 设为「{value}」{user}，调试或验证保护可能随之改变。"
    return f"{hedge}修改 Android 安全策略{user}。"


def w_android_permission_change(f: Any) -> str:
    """android.permission-change: grants, revokes or resets a permission."""
    subject = _text(f, "subject").casefold()
    name = _text(f, "name")
    app = _app(f)
    value = f.get("value")
    hedge = _hedge(f)
    if subject == "permission":
        who = f"Android 应用 {app} " if app else "Android 应用"
        if value == "granted":
            return f"{hedge}授予{_gap(who)}{who}权限 {name}。"
        if value == "revoked":
            return f"{hedge}撤销{_gap(who)}{who}的权限 {name}。"
        if value == "default":
            return f"{hedge}把{_gap(who)}{who}的权限 {name} 重置为默认。"
        return f"{hedge}修改{_gap(who)}{who}的权限 {name}（新状态 {_mode(value)}）。"
    if subject == "all runtime permissions":
        return f"{hedge}为 {app or '应用'} 授予所有运行时权限。"
    if subject == "app op":
        return f"{hedge}把 Android 应用 {app} 的应用操作 {name} 改为{_mode(value)}。"
    if subject == "app ops":
        return f"{hedge}重置 Android 应用 {app} 的所有应用操作。"
    if subject == "runtime permissions of every app":
        return f"{hedge}重置所有 Android 应用的运行时权限。"
    if subject == "setting":
        detail = f"（新值 {value}）" if value not in (None, "") else ""
        return f"{hedge}修改 Android {_setting(f)}{detail}，特殊权限可能随之改变。"
    return f"{hedge}修改 Android 权限。"


def w_android_app_install(f: Any) -> str:
    """android.app-install: installs an Android app."""
    name = _name(f)
    user = _user(f)
    hedge = _hedge(f)
    scope = _android_scope(f)
    if _text(f, "subject").casefold() == "app from":
        if name.casefold().endswith(".apk"):
            return f"{hedge}{scope}安装 APK {name}{user}。"
        return f"{hedge}{scope}安装来自 {name} 的应用{user}。"
    target = f"应用 {name}" if name else "应用"
    return f"{hedge}{scope}安装{target}{user}。"


def w_android_app_uninstall(f: Any) -> str:
    """android.app-uninstall: uninstalls an app and usually its data."""
    name = _name(f)
    user = _user(f)
    hedge = _hedge(f)
    if _text(f, "subject").casefold() == "updates of every system app":
        return f"{hedge}卸载所有系统应用的更新，系统应用会回到出厂版本。"
    tail = "，但保留应用数据" if flag(f, "keep_data") else "，应用数据会一并删除"
    scope = _android_scope(f)
    if name:
        return f"{hedge}{scope}卸载应用 {name}{tail}{user}。"
    return f"{hedge}{scope}卸载应用{tail}{user}。"


def w_android_app_clear(f: Any) -> str:
    """android.app-clear: clears an app's data."""
    name = _name(f)
    user = _user(f)
    hedge = _hedge(f)
    target = f"应用 {name}" if name else "应用"
    return (f"{hedge}清除 Android {target} 的数据，"
            f"包括文件、数据库、设置和账户{user}。")


def w_android_app_disable(f: Any) -> str:
    """android.app-disable: disables an app or component, keeping data."""
    name = _name(f)
    user = _user(f)
    hedge = _hedge(f)
    if _text(f, "subject").casefold() == "component":
        return f"{hedge}禁用 Android 组件 {name}，其数据仍保留{user}。"
    target = f"应用 {name}" if name else "应用"
    return f"{hedge}{_android_scope(f)}禁用{target}，应用数据仍保留{user}。"


def w_android_app_start(f: Any) -> str:
    """android.app-start: starts an app, service, broadcast or instrumentation."""
    subject = _text(f, "subject").casefold()
    name = _name(f)
    if name.casefold() in {"the app for the intent", "an app for the intent"}:
        name = ""
    user = _user(f)
    hedge = _hedge(f)
    scope = _android_scope(f)
    if subject == "service of":
        target = f"应用 {name} 的后台服务" if name else "应用的后台服务"
        return f"{hedge}{scope}启动{target}{user}。"
    if subject == "broadcast to":
        target = f"应用 {name}" if name else "应用"
        gap = " " if name else ""
        return f"{hedge}{scope}向{target}{gap}发送广播，接收方的代码可能随之运行{user}。"
    if subject == "instrumentation of":
        target = f"应用 {name} 的测试插桩（instrumentation）" if name else "应用的测试插桩（instrumentation）"
        return f"{hedge}{scope}运行{target}，应用代码会随之运行{user}。"
    if subject == "an app for the intent":
        if name:
            return f"{hedge}{scope}为 Intent {name} 启动能处理它的 Android 应用，应用代码会运行{user}。"
        return f"{hedge}{scope}为 Intent 启动能处理它的 Android 应用，应用代码会运行{user}。"
    if subject == "app (random events)":
        target = f"应用 {name}" if name else "应用"
        gap = " " if name else ""
        return f"{hedge}{scope}向{target}{gap}发送随机输入事件（monkey），应用会随之启动并运行{user}。"
    if subject == "every app (random events)":
        return f"{hedge}{scope}向所有应用发送随机输入事件（monkey），可能有应用被启动并运行{user}。"
    target = f"应用 {name}" if name else "应用"
    return f"{hedge}{scope}启动{target}，应用代码会运行并可使用已获授权的权限{user}。"


def w_android_app_stop(f: Any) -> str:
    """android.app-stop: stops an app, its background processes or its service."""
    subject = _text(f, "subject").casefold()
    name = _name(f)
    if name.casefold() in {"the app for the intent", "an app for the intent"}:
        name = ""
    user = _user(f)
    hedge = _hedge(f)
    scope = _android_scope(f)
    if subject == "background processes of":
        target = f"应用 {name} 的后台进程" if name else "应用的后台进程"
        return f"{hedge}{scope}结束{target}，未保存的工作可能丢失{user}。"
    if subject == "service of":
        target = f"应用 {name} 的服务" if name else "应用的服务"
        return f"{hedge}{scope}停止{target}，相关任务会中断{user}。"
    if subject == "app (crash)":
        target = f"应用 {name}" if name else "应用"
        return f"{hedge}{scope}让{target}崩溃并停止，未保存的工作可能丢失{user}。"
    target = f"应用 {name}" if name else "应用"
    return f"{hedge}{scope}停止{target}，未保存的工作可能丢失{user}。"


WRITERS = {
    "android.settings-read": w_android_settings_read,
    "android.settings-change": w_android_settings_change,
    "android.security-policy-change": w_android_security_policy_change,
    "android.permission-change": w_android_permission_change,
    "android.app-install": w_android_app_install,
    "android.app-uninstall": w_android_app_uninstall,
    "android.app-clear": w_android_app_clear,
    "android.app-disable": w_android_app_disable,
    "android.app-start": w_android_app_start,
    "android.app-stop": w_android_app_stop,
}
