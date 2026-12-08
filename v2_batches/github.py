"""Chinese copy for the GitHub CLI rules (analyzer 2.28).

One function per rule.  Every finding carries ``program: gh``, a ``detail``
string (the gh command and its first operands), and an optional ``repository``.
The detail is a command fragment, so it is quoted; the surrounding sentence says
what kind of act it is (read, change, destructive, credential, config).
"""
from __future__ import annotations

from typing import Any

from v2_helpers import flag


def _detail(f: Any) -> str:
    detail = f.get("detail")
    if isinstance(detail, str) and detail.strip():
        return detail.strip().rstrip("。")
    values = f.get("values")
    if isinstance(values, (list, tuple)):
        return "、".join(str(item) for item in values if item not in (None, ""))
    return ""


def _repository(f: Any) -> str:
    repository = f.get("repository")
    return repository.strip() if isinstance(repository, str) and repository.strip() else ""


def _hedge(f: Any) -> str:
    return "可能" if flag(f, "possible") else ""


def _gap(text: str) -> str:
    """A space when the next word is Latin: 读取GitHub -> 读取 GitHub."""
    return " " if text and text[0].isascii() and text[0].isalnum() else ""


def w_github_remote_read(f: Any) -> str:
    """github.remote.read: looks at something on GitHub."""
    detail = _detail(f) or "GitHub 上的信息"
    repository = _repository(f)
    place = f"仓库 {repository} 的" if repository else "GitHub 上的"
    return f"{_hedge(f)}用 gh 读取{_gap(place)}{place}「{detail}」。"


def w_github_remote_change(f: Any) -> str:
    """github.remote.change: changes something on GitHub."""
    detail = _detail(f) or "GitHub 上的操作"
    repository = _repository(f)
    place = f"仓库 {repository} 上" if repository else "GitHub 上"
    return f"{_hedge(f)}用 gh 在{_gap(place)}{place}执行「{detail}」。"


def w_github_remote_destructive(f: Any) -> str:
    """github.remote.destructive: deletes or overwrites on GitHub."""
    detail = _detail(f) or "破坏性操作"
    repository = _repository(f)
    place = f"仓库 {repository} 上" if repository else "GitHub 上"
    return f"{_hedge(f)}用 gh 在{_gap(place)}{place}执行破坏性操作「{detail}」，远端数据可能被删除或覆盖。"


def w_github_config_read(f: Any) -> str:
    """github.config.read: reads gh's own settings."""
    detail = _detail(f) or "配置"
    return f"{_hedge(f)}用 gh 读取 GitHub CLI 配置「{detail}」。"


def w_github_config_change(f: Any) -> str:
    """github.config.change: changes gh's own settings."""
    detail = _detail(f) or "配置"
    return f"{_hedge(f)}用 gh 修改 GitHub CLI 配置「{detail}」。"


def w_github_config_sensitive_read(f: Any) -> str:
    """github.config.sensitive-read: shows a credential."""
    detail = _detail(f) or "凭据"
    return f"{_hedge(f)}用 gh 读取 GitHub 凭据「{detail}」。"


def w_github_config_sensitive_change(f: Any) -> str:
    """github.config.sensitive-change: changes credentials or code-running settings."""
    detail = _detail(f) or "凭据或可执行配置"
    return (
        f"{_hedge(f)}用 gh 修改 GitHub 凭据或可执行配置「{detail}」，"
        "后续 gh 使用的身份或行为可能改变。"
    )


WRITERS = {
    "github.remote.read": w_github_remote_read,
    "github.remote.change": w_github_remote_change,
    "github.remote.destructive": w_github_remote_destructive,
    "github.config.read": w_github_config_read,
    "github.config.change": w_github_config_change,
    "github.config.sensitive-read": w_github_config_sensitive_read,
    "github.config.sensitive-change": w_github_config_sensitive_change,
}
