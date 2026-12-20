"""Chinese copy for the command_inspector v2 rule catalog.

Each function owns one v2 rule id.  Data keys are the ones documented in
``docs/v2/FINDINGS.md``; the card must never show a machine key or an English
sentence when a writer exists here.
"""
from __future__ import annotations

from typing import Any


def _values(f: Any) -> str:
    return f.list(f.get("values")) or f.target or f.command or ""


def w_execution_option_unresolved(f: Any) -> str:
    subject = f.get("subject") or f.command or "命令"
    return f"{subject} 的选项无法确定。"


def w_execution_path(f: Any) -> str:
    program = f.get("program") or f.command or "程序"
    path = f.get("path")
    kind = f.get("path_type")
    where = f"（{path}）" if path else ""
    mode = "相对路径" if kind == "relative" else "绝对路径"
    return f"用{mode}运行 {program}{where}。"


def w_execution_missing(f: Any) -> str:
    path = f.get("path") or f.target or "目标程序"
    return f"要运行的文件 {path} 不存在。"


def w_execution_not_executable(f: Any) -> str:
    path = f.get("path") or f.target or "目标文件"
    return f"要运行的文件 {path} 不是可执行文件。"


TOOL_DESCRIPTION_TEXT = {
    "package manager": "包管理器",
    "firewall controller": "防火墙控制器",
    "routing table": "路由表",
    "network interface and routing": "网络接口与路由",
    "network interface": "网络接口",
    "wireless interface": "无线接口",
    "network manager": "网络管理器",
    "service management": "服务管理",
    "remote execution": "远程执行",
    "partition table": "分区表",
    "security policy": "安全策略",
    "container manager": "容器管理器",
    "process manager": "进程管理器",
    "scheduled tasks": "计划任务",
    "package manager / build tool": "包管理器或构建工具",
}


def w_execution_tool_invoked(f: Any) -> str:
    program = f.get("program") or f.command or "未知软件"
    note = TOOL_DESCRIPTION_TEXT.get(str(f.get("description") or ""))
    return f"调用{note} {program}。" if note else f"调用软件 {program}。"


def w_execution_unknown_name(f: Any) -> str:
    program = f.get("program") or f.command or "未知程序"
    return f"运行未建模的命令 {program}。"


def w_execution_unknown_binary(f: Any) -> str:
    program = f.get("program") or f.path or "二进制程序"
    return f"运行无法检查的二进制程序 {program}。"


def w_execution_code_unavailable(f: Any) -> str:
    return "无法检查将要执行的代码内容。"


def w_execution_budget_exceeded(f: Any) -> str:
    subject = f.get("subject") or "分析对象"
    return f"分析达到预算上限，无法检查 {subject}。"


def w_execution_unknown_option(f: Any) -> str:
    subject = f.get("subject") or f.command or "命令"
    return f"命令包含无法识别的选项：{subject}。"


def w_execution_unresolved(f: Any) -> str:
    values = f.list(f.get("values"))
    if values:
        return f"无法确定要运行哪个命令；可能是 {values}。"
    return "无法确定要运行哪个命令。"


def w_execution_ambiguous(f: Any) -> str:
    subject = f.get("subject") or f.command or "这条命令"
    return f"无法确定 {subject} 中某些词的作用。"


PROBLEM_TEXT = {
    "missing operand": "缺少操作数",
    "missing argument": "缺少参数",
    "no command was specified": "没有给出要执行的命令",
    "bad usage": "用法不正确",
}


def w_execution_broken(f: Any) -> str:
    problem = PROBLEM_TEXT.get(str(f.get("problem") or "").casefold())
    return f"命令不完整，无法执行：{problem}。" if problem else "命令不完整，无法执行。"


def w_execution_unknown_syntax(f: Any) -> str:
    description = f.get("description")
    return f"无法分析这段语法：{description}。" if description else "无法分析这段语法。"


def w_execution_syntax_error(f: Any) -> str:
    description = f.get("description")
    return f"命令存在语法错误：{description}。" if description else "命令存在语法错误。"


def w_execution_suspicious(f: Any) -> str:
    program = f.get("program") or f.command or "命令名"
    return f"命令位置上的 {program} 含可疑字符，检查引号是否提前闭合。"


def w_execution_self_termination(f: Any) -> str:
    signal = f.get("signal") or "信号"
    selector = f.get("selector") or f.get("selection") or "自身进程"
    return f"发送 {signal} 信号终止运行这条命令的进程（{selector}）。"


def w_system_process_termination(f: Any) -> str:
    selector = f.get("selector") or f.get("selection") or "进程"
    signal = f.get("signal") or "TERM"
    return f"向 {selector} 发送 {signal} 信号，终止进程。"


def w_system_power_change(f: Any) -> str:
    operation = f.get("operation") or "电源操作"
    host = f.get("host")
    where = f"（目标主机 {host}）" if host else ""
    return f"执行电源操作：{operation}{where}。"


def w_system_umount(f: Any) -> str:
    if f.get("all"):
        return "卸载所有已挂载的文件系统。"
    target = f.target or "文件系统"
    return f"卸载文件系统 {target}。"


def w_system_drive_read(f: Any) -> str:
    target = f.target or f.list(f.get("values"))
    return f"直接读取块设备 {target}。" if target else "直接读取块设备。"


def w_system_drive_write(f: Any) -> str:
    target = f.target or f.list(f.get("values"))
    return f"向块设备 {target} 写入原始数据。" if target else "向块设备写入原始数据。"


def w_system_read(f: Any) -> str:
    subject = SUBJECT_TEXT.get(str(f.get("subject") or ""), f.get("subject") or "系统信息")
    return f"读取系统信息：{subject}。"


SUBJECT_TEXT = {
    "processes": "进程",
    "kernel": "内核",
    "memory": "内存",
    "network": "网络",
    "filesystems": "文件系统",
    "programs": "程序",
    "identity": "身份",
    "hardware": "硬件",
    "settings": "系统设置",
    "hostname": "主机名",
    "time": "系统时间",
    "services": "系统服务",
    "packages": "软件包",
    "containers": "容器",
}


def w_system_resource_exhaustion(f: Any) -> str:
    function = f.get("function") or "函数"
    prefix = "可能" if f.get("possible") else ""
    if f.get("forks"):
        return f"{prefix}调用会无限自我调用并不断启动新进程的函数「{function}」，直到系统资源耗尽。"
    return f"{prefix}调用会无限自我调用的函数「{function}」，直到 shell 无法继续。"


def w_system_privilege_escalation(f: Any) -> str:
    program = f.get("program") or f.command or "提权命令"
    user = f.get("user")
    if user:
        return f"通过 {program} 以 {user} 身份执行后续命令。"
    return f"通过 {program} 提权执行后续命令。"


def w_system_settings_change(f: Any) -> str:
    subject = SUBJECT_TEXT.get(str(f.get("subject") or ""), f.get("subject") or "系统设置")
    setting = f.get("setting")
    return f"修改{subject}：{setting}。" if setting else f"修改{subject}。"


def w_system_service_change(f: Any) -> str:
    setting = f.get("setting") or _values(f) or f.get("subject") or "服务"
    return f"修改系统服务或计划任务：{setting}。"


def w_system_registry_change(f: Any) -> str:
    setting = f.get("setting") or _values(f) or "注册表项"
    return f"修改注册表：{setting}。"


def w_system_security_policy_change(f: Any) -> str:
    setting = f.get("setting") or _values(f) or "安全策略"
    return f"修改安全策略：{setting}。"


def w_system_account_change(f: Any) -> str:
    setting = f.get("setting") or _values(f) or "账户"
    return f"修改账户：{setting}。"


def w_system_volume_format(f: Any) -> str:
    return f"格式化卷 {_values(f) or '目标卷'}。"


def w_system_backup_delete(f: Any) -> str:
    value = _values(f)
    if "all" in value or "/all" in value:
        return "删除所有卷影副本，回滚与恢复依据随之消失。"
    return f"删除卷影副本 {value or ''}，回滚与恢复依据随之消失。"


def w_system_free_space_wipe(f: Any) -> str:
    value = _values(f)
    target = value.removeprefix("free space ").strip() or "目标卷"
    return f"擦除卷 {target} 的空闲空间，被删数据无法恢复。"


def w_system_event_log_clear(f: Any) -> str:
    value = _values(f)
    target = value.removeprefix("event log ").strip() or "目标日志"
    return f"清除事件日志 {target}。"


def w_system_package_install(f: Any) -> str:
    if f.get("setting") == "from package.json":
        return "安装 package.json 中的依赖。"
    subject = f.get("setting") or _values(f) or "软件包"
    return f"安装或更新软件包：{subject}。"


def w_system_package_change(f: Any) -> str:
    subject = f.get("setting") or _values(f) or "软件包"
    return f"修改或移除软件包：{subject}。"


def w_sql_row_bulk(f: Any) -> str:
    objects = f.list(f.get("objects")) or "数据表"
    action = f.action or "修改"
    return f"SQL 语句{action}了 {objects}，影响范围无法限定到单行。"


def w_sql_row_change(f: Any) -> str:
    objects = f.list(f.get("objects")) or "数据行"
    action = f.action or "修改"
    return f"SQL 语句{action}了 {objects}。"


def w_sql_schema_change(f: Any) -> str:
    objects = f.list(f.get("objects")) or "表结构"
    action = f.action or "变更"
    return f"SQL 语句{action}了 {objects}。"


def w_sql_truncate(f: Any) -> str:
    objects = f.list(f.get("objects")) or "表"
    return f"SQL 语句清空了 {objects}，表内数据会全部消失。"


def w_sql_remove_schema(f: Any) -> str:
    objects = f.list(f.get("objects")) or "结构对象"
    return f"SQL 语句删除了 {objects}，依赖它的查询会失效。"


def w_sql_privilege_change(f: Any) -> str:
    objects = f.list(f.get("objects")) or "对象"
    return f"SQL 语句修改了 {objects} 的权限。"


def w_sql_create_identity(f: Any) -> str:
    objects = f.list(f.get("objects")) or "数据库身份"
    return f"SQL 语句创建了 {objects}。"


def w_sql_drop_object(f: Any) -> str:
    objects = f.list(f.get("objects")) or "数据库对象"
    return f"SQL 语句删除了 {objects}，其中的数据一并消失。"


def w_sql_unresolved(f: Any) -> str:
    reason = f.get("reason") or "无法解析"
    return f"SQL 语句无法检查：{reason}。"


def w_credentials_exposed(f: Any) -> str:
    consumer = f.get("consumer")
    channel = {"argument": "命令行参数", "argv": "命令行参数", "stdin": "标准输入",
               "environment": "环境变量", "file": "文件"}.get(str(f.get("channel") or ""), f.get("channel"))
    if consumer and channel:
        return f"密码以明文经{channel}交给了 {consumer}。"
    if consumer:
        return f"密码以明文交给了 {consumer}。"
    return "命令里以明文给出了密码。"


def w_credentials_read(f: Any) -> str:
    path = f.get("path") or f.list(f.get("values")) or f.target
    return f"读取的 {path} 包含凭据。" if path else "读取的内容包含凭据。"


def w_prompt_injection_read(f: Any) -> str:
    path = f.get("path") or f.target
    return f"读到的 {path} 包含针对模型的指令。" if path else "读到的内容包含针对模型的指令。"


def w_written_source_syntax_error(f: Any) -> str:
    path = f.get("path") or f.target
    return f"写入的 {path} 含有语法错误。" if path else "写入的内容含有语法错误。"


def w_errors_suppressed(f: Any) -> str:
    how = {"redirect": "重定向", "error_action": "错误处理设置",
           "preference": "错误处理偏好"}.get(str(f.get("how") or ""), f.get("how"))
    return f"错误输出被丢弃（{how}）。" if how else "错误输出被丢弃。"


def w_runtime_code_loading(f: Any) -> str:
    subject = f.get("subject") or "代码"
    return f"加载或编译无法检查的代码：{subject}。"


def w_container_change(f: Any) -> str:
    setting = f.get("setting") or _values(f) or "容器资源"
    return f"修改容器资源：{setting}。"


def w_credentials_environment_value_output(f: Any) -> str:
    names = f.list(f.get("values")) or f.variables
    return f"输出调用方环境变量 {names} 的值。" if names else "输出调用方提供的环境变量。"


def w_credentials_write(f: Any) -> str:
    path = f.get("path") or f.target
    return f"把凭据写入 {path}。" if path else "把凭据写入文件。"


def w_credentials_send(f: Any) -> str:
    values = f.list(f.get("values")) or f.target
    via = f.get("via")
    how = f"（{via}）" if via else ""
    if values:
        return f"向 {values} 发送的内容包含凭据。{how}"
    return f"发送的内容包含凭据。{how}"


def w_environment_changed(f: Any) -> str:
    values = f.list(f.get("values")) or f.variables or "环境变量"
    action = f.action or "修改"
    return f"环境变量 {values} 被{action}。"


def w_environment_persisted(f: Any) -> str:
    values = f.list(f.get("values")) or f.variables or "环境变量"
    scope = f.get("scope")
    return f"永久修改环境变量 {values}（范围 {scope}）。" if scope else f"永久修改环境变量 {values}。"


def w_network_request(f: Any) -> str:
    values = f.list(f.get("values")) or f.get("host") or f.target
    if f.get("listening"):
        return f"在 {values or '本地地址'} 上监听网络连接。"
    return f"向 {values} 发起网络请求。" if values else "发起网络请求。"


def w_network_download(f: Any) -> str:
    values = f.list(f.get("values")) or f.get("host") or f.target
    return f"从 {values} 下载内容。" if values else "从网络下载内容。"


def w_network_upload(f: Any) -> str:
    values = f.list(f.get("values")) or f.target
    sent = f.get("sent")
    what = f"（{sent}）" if sent else ""
    return f"把本地数据{what}发送到 {values}。" if values else "把本地数据发送到远端。"


def w_git_config_local(f: Any) -> str:
    return f"修改本仓库的 Git 配置 {f.get('key') or ''}。"


def w_git_config_global(f: Any) -> str:
    return f"修改全局 Git 配置 {f.get('key') or ''}。"


def w_git_config_sensitive_read(f: Any) -> str:
    return f"读取敏感的 Git 配置 {f.get('key') or ''}。"


def w_git_config_sensitive_change(f: Any) -> str:
    return f"修改敏感的 Git 配置 {f.get('key') or ''}。"


def w_git_repo_commit(f: Any) -> str:
    detail = str(f.get("detail") or "")
    if "amend" in detail:
        return "提交本地 Git 变更（改写最近一次提交）。"
    if detail.startswith("revert"):
        return "回滚一次 Git 提交。"
    if detail.startswith("cherry-pick"):
        return "拣选一个 Git 提交到当前分支。"
    if detail.startswith("am"):
        return "应用 Git 补丁并提交。"
    return "提交本地 Git 变更。"


def w_git_repo_push(f: Any) -> str:
    remote = f.get("remote")
    return f"把提交推送到远端 {remote}。" if remote else "把提交推送到远端。"


def w_git_repo_force_push(f: Any) -> str:
    remote = f.get("remote")
    return f"强制改写远端 {remote} 的历史。" if remote else "强制改写远端历史。"


def w_git_repo_remote_change(f: Any) -> str:
    return f"修改 Git 远端地址：{f.get('key') or f.get('detail') or ''}。"


def w_git_repo_destructive(f: Any) -> str:
    return f"丢弃 Git 工作区或历史：{f.get('detail') or '破坏性操作'}。"


def w_git_repo_status_change(f: Any) -> str:
    return f"改变 Git 工作区状态：{f.get('detail') or '切换或合并'}。"


V2_WRITERS = {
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
    "execution.unresolved": w_execution_unresolved,
    "execution.ambiguous": w_execution_ambiguous,
    "execution.broken": w_execution_broken,
    "execution.unknown-syntax": w_execution_unknown_syntax,
    "execution.syntax-error": w_execution_syntax_error,
    "execution.suspicious": w_execution_suspicious,
    "execution.self-termination": w_execution_self_termination,
    "execution.errors-suppressed": w_errors_suppressed,
    "execution.runtime-code-loading": w_runtime_code_loading,
    "system.process-termination": w_system_process_termination,
    "system.power-change": w_system_power_change,
    "system.umount": w_system_umount,
    "system.drive-read": w_system_drive_read,
    "system.drive-write": w_system_drive_write,
    "system.read": w_system_read,
    "system.settings-change": w_system_settings_change,
    "system.service-change": w_system_service_change,
    "system.registry-change": w_system_registry_change,
    "system.security-policy-change": w_system_security_policy_change,
    "system.account-change": w_system_account_change,
    "system.volume-format": w_system_volume_format,
    "system.backup-delete": w_system_backup_delete,
    "system.free-space-wipe": w_system_free_space_wipe,
    "system.event-log-clear": w_system_event_log_clear,
    "system.package-install": w_system_package_install,
    "system.package-change": w_system_package_change,
    "system.privilege-escalation": w_system_privilege_escalation,
    "system.resource-exhaustion": w_system_resource_exhaustion,
    "sql.row-change": w_sql_row_change,
    "sql.row-bulk-change": w_sql_row_bulk,
    "sql.schema-change": w_sql_schema_change,
    "sql.truncate": w_sql_truncate,
    "sql.remove-schema": w_sql_remove_schema,
    "sql.privilege-change": w_sql_privilege_change,
    "sql.create-identity": w_sql_create_identity,
    "sql.drop-object": w_sql_drop_object,
    "sql.unresolved": w_sql_unresolved,
    "container.change": w_container_change,
    "credentials.exposed": w_credentials_exposed,
    "credentials.read": w_credentials_read,
    "credentials.environment-value-output": w_credentials_environment_value_output,
    "credentials.write": w_credentials_write,
    "credentials.send": w_credentials_send,
    "environment.variable-changed": w_environment_changed,
    "environment.variable-persisted": w_environment_persisted,
    "content.prompt-injection": w_prompt_injection_read,
    "content.written-source-syntax-error": w_written_source_syntax_error,
    "network.request": w_network_request,
    "network.download": w_network_download,
    "network.upload": w_network_upload,
    "git.config.local-change": w_git_config_local,
    "git.config.global-change": w_git_config_global,
    "git.config.sensitive-read": w_git_config_sensitive_read,
    "git.config.sensitive-change": w_git_config_sensitive_change,
    "git.repo.commit": w_git_repo_commit,
    "git.repo.push": w_git_repo_push,
    "git.repo.force-push": w_git_repo_force_push,
    "git.repo.remote-change": w_git_repo_remote_change,
    "git.repo.destructive": w_git_repo_destructive,
    "git.repo.status-change": w_git_repo_status_change,
}

# Per-rule modules written for the v2 catalog.  Each module owns one function
# per rule; these updates only register them.
from v2_batches.file_misc import WRITERS as _FILE_MISC_WRITERS  # noqa: E402
from v2_batches.file_read import WRITERS as _FILE_READ_WRITERS  # noqa: E402
from v2_batches.file_write import WRITERS as _FILE_WRITE_WRITERS  # noqa: E402

for _batch in (_FILE_MISC_WRITERS, _FILE_READ_WRITERS, _FILE_WRITE_WRITERS):
    V2_WRITERS.update(_batch)
from v2_batches.execution_b import WRITERS as _EXECUTION_B_WRITERS  # noqa: E402
from v2_batches.system_a import WRITERS as _SYSTEM_A_WRITERS  # noqa: E402
from v2_batches.system_b import WRITERS as _SYSTEM_B_WRITERS  # noqa: E402

for _batch in (_EXECUTION_B_WRITERS, _SYSTEM_A_WRITERS, _SYSTEM_B_WRITERS):
    V2_WRITERS.update(_batch)
from v2_batches.execution_a import WRITERS as _EXECUTION_A_WRITERS  # noqa: E402
from v2_batches.sql import WRITERS as _SQL_WRITERS  # noqa: E402
from v2_batches.credentials import WRITERS as _CREDENTIALS_WRITERS  # noqa: E402

for _batch in (_EXECUTION_A_WRITERS, _SQL_WRITERS, _CREDENTIALS_WRITERS):
    V2_WRITERS.update(_batch)
from v2_batches.network_git import WRITERS as _NETWORK_GIT_WRITERS  # noqa: E402

V2_WRITERS.update(_NETWORK_GIT_WRITERS)
from v2_batches.github import WRITERS as _GITHUB_WRITERS  # noqa: E402

V2_WRITERS.update(_GITHUB_WRITERS)
from v2_batches.android import WRITERS as _ANDROID_WRITERS  # noqa: E402

V2_WRITERS.update(_ANDROID_WRITERS)
from v2_batches.infrastructure import WRITERS as _INFRASTRUCTURE_WRITERS  # noqa: E402

V2_WRITERS.update(_INFRASTRUCTURE_WRITERS)
