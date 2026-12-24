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


def _cluster(f: Any) -> str:
    """Which cluster tool owns the finding: kube, helm or slurm; else ''."""
    program = _text(f.get("program")).casefold()
    if program in {"kubectl", "oc"}:
        return "kube"
    return program if program in {"helm", "slurm"} else ""


def w_infrastructure_resource_read(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会读取 Kubernetes 或 OpenShift 集群资源的状态")
    if cluster == "helm":
        return _sentence(f, "这会读取 Helm 发布的列表、状态或配置")
    if cluster == "slurm":
        return _sentence(f, "这会读取 Slurm 的作业、节点或队列信息")
    return _sentence(f, "这会读取云资源或基础设施状态")


def w_infrastructure_resource_sensitive_read(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会读取 Kubernetes 的 Secret、令牌或权限信息")
    if cluster == "helm":
        return _sentence(f, "这会读取 Helm 发布中保存的配置，其中可能包含密钥")
    if cluster == "slurm":
        return _sentence(f, "这会读取 Slurm 中可能敏感的集群或账户信息")
    return _sentence(f, "这会读取敏感的云数据")


def w_infrastructure_resource_change(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会创建或修改 Kubernetes 资源，可能改变或运行集群中的工作负载")
    if cluster == "helm":
        return _sentence(f, "这会安装、升级或回滚 Helm 发布，并改变集群资源")
    if cluster == "slurm":
        return _sentence(f, "这会提交或修改 Slurm 作业，并占用集群的计算资源")
    return _sentence(f, "这会创建或修改云资源")


def w_infrastructure_resource_sensitive_change(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会修改 Kubernetes 的权限、角色、绑定或密钥配置")
    if cluster == "slurm":
        return _sentence(f, "这会修改 Slurm 的账户、用户或访问权限")
    return _sentence(f, "这会修改敏感云服务的访问边界")


def w_infrastructure_resource_destroy(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会删除 Kubernetes 资源，相关数据或正在运行的工作可能丢失")
    if cluster == "helm":
        return _sentence(f, "这会卸载 Helm 发布并删除它的集群资源，相关数据可能无法恢复")
    if cluster == "slurm":
        return _sentence(f, "这会取消 Slurm 作业，正在运行的工作会中止，未保存的结果可能丢失")
    return _sentence(f, "这会销毁云资源，删除的数据可能无法恢复")


def w_infrastructure_config_read(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会读取 kubectl/oc 的本地集群配置")
    if cluster == "helm":
        return _sentence(f, "这会读取 Helm 的本地仓库或注册表配置")
    return _sentence(f, "这会读取云工具的本地设置")


def w_infrastructure_config_sensitive_read(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会显示 kubeconfig 中的凭据、令牌或集群访问配置")
    if cluster == "helm":
        return _sentence(f, "这会显示 Helm 仓库或注册表的登录凭据")
    return _sentence(f, "这会显示云工具保存的敏感配置")


def w_infrastructure_config_change(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会修改 kubectl/oc 的本地集群配置或当前上下文")
    if cluster == "helm":
        return _sentence(f, "这会修改 Helm 的本地仓库或注册表配置")
    return _sentence(f, "这会修改云工具的本地设置")


def w_infrastructure_config_sensitive_change(f: Any) -> str:
    cluster = _cluster(f)
    if cluster == "kube":
        return _sentence(f, "这会保存或修改 kubectl/oc 使用的集群登录凭据")
    if cluster == "helm":
        return _sentence(f, "这会保存或修改 Helm 注册表的登录凭据")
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
