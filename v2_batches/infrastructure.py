"""Chinese copy for the ``infrastructure.*`` rules added in analyzer 2.7.0.

The finding carries four usable facts: ``program``, ``operation``, ``name``
and ``possible``.  The first clause names all three: which tool, which
operation, and the object it names (for example aws / ec2 terminate-instances
/ i-1).  The second clause states what that kind of operation means for the
cloud account.  ``name`` is a resource or config key, never a credential
value.  When a less complete caller supplies only ``values``, that label is
used as a fallback.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import flag, list_field


def _text(value: Any) -> str:
    return "" if value in (None, "", [], {}, ()) else str(value).strip()


def _subject(f: Any) -> str:
    values = list_field(f, "values")
    if values:
        return values[0].strip()
    parts = [_text(f.get("program")), _text(f.get("operation")), _text(f.get("name"))]
    return " ".join(part for part in parts if part)


def _sentence(f: Any, detail: str) -> str:
    possible = "可能" if flag(f, "possible") else ""
    program = _text(f.get("program"))
    operation = _text(f.get("operation"))
    name = _text(f.get("name"))
    if program and operation:
        lead = f"{program} {possible}执行 {operation}"
    else:
        action = " ".join(part for part in (program, operation) if part) or _subject(f)
        if not action:
            return f"{possible}{detail}。"
        lead = f"{possible}执行 {action}"
    target = f"，操作对象为 {name}" if name else ""
    return f"{lead}{target}；{detail}。"


def w_infrastructure_resource_read(f: Any) -> str:
    return _sentence(f, "这会读取云资源或基础设施状态")


def w_infrastructure_resource_sensitive_read(f: Any) -> str:
    return _sentence(f, "这会读取敏感的云数据")


def w_infrastructure_resource_change(f: Any) -> str:
    return _sentence(f, "这会创建或修改云资源")


def w_infrastructure_resource_sensitive_change(f: Any) -> str:
    return _sentence(f, "这会修改敏感云服务的访问边界")


def w_infrastructure_resource_destroy(f: Any) -> str:
    return _sentence(f, "这会销毁云资源，删除的数据可能无法恢复")


def w_infrastructure_config_read(f: Any) -> str:
    return _sentence(f, "这会读取云工具的本地设置")


def w_infrastructure_config_sensitive_read(f: Any) -> str:
    return _sentence(f, "这会显示云工具保存的敏感配置")


def w_infrastructure_config_change(f: Any) -> str:
    return _sentence(f, "这会修改云工具的本地设置")


def w_infrastructure_config_sensitive_change(f: Any) -> str:
    return _sentence(f, "这会保存或修改云工具的敏感设置")


WRITERS = {
    "infrastructure.resource.read": w_infrastructure_resource_read,
    "infrastructure.resource.sensitive-read": w_infrastructure_resource_sensitive_read,
    "infrastructure.resource.change": w_infrastructure_resource_change,
    "infrastructure.resource.sensitive-change": w_infrastructure_resource_sensitive_change,
    "infrastructure.resource.destroy": w_infrastructure_resource_destroy,
    "infrastructure.config.read": w_infrastructure_config_read,
    "infrastructure.config.sensitive-read": w_infrastructure_config_sensitive_read,
    "infrastructure.config.change": w_infrastructure_config_change,
    "infrastructure.config.sensitive-change": w_infrastructure_config_sensitive_change,
}
