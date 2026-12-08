"""Chinese copy for the v2 SQL rules.

One function per rule id, plus the ``WRITERS`` map.  Only the v2 keys are
read: ``client``, ``objects``, ``kind``, ``flags``, ``database``, ``action``,
``has_where``, ``single_target``, ``possible`` and ``reason``.

``kind`` is a classifier, not a word the card may print.  It decides the noun
in front of ``objects`` (表 / 数据库 / 账户 / 列 / 索引 / …) and, at the end of
the sentence, which consequence is true.  A missing object list therefore
falls back to the same noun in its generic form ("数据表", "数据库账户"), never
to ``objects: []``.  ``flags`` and the boolean fields are read to choose the
sentence shape (WHERE / overwrite / grant / revoke / alter); they never appear
as keys or as ``true``/``false``.

``client`` is only named for ``sql.unresolved``, where knowing which client
could not be inspected is useful; elsewhere the statement itself is the
subject.  ``database`` is the connected database and is said as "在数据库 X 中"
except for server-level objects (databases and accounts), where saying it
would describe a nesting that does not exist.
"""
from __future__ import annotations

from typing import Any

from v2_helpers import join, list_field

#: Object kind -> the noun shown before ``objects``.
_NOUN = {
    "table": "表",
    "database": "数据库",
    "user": "账户",
    "login": "账户",
    "role": "账户",
    "schema": "模式",
    "column": "列",
    "index": "索引",
    "view": "视图",
    "function": "函数",
    "procedure": "存储过程",
    "trigger": "触发器",
    "statement": "SQL 语句",
    "object": "SQL 对象",
}

#: Generic noun for a rule whose object list is empty.
_GENERIC = {
    "table": "数据表",
    "database": "数据库",
    "user": "数据库账户",
    "login": "数据库账户",
    "role": "数据库账户",
    "schema": "模式",
    "column": "列",
    "index": "索引",
    "view": "视图",
    "function": "函数",
    "procedure": "存储过程",
    "trigger": "触发器",
    "statement": "SQL 语句",
    "object": "SQL 对象",
}

#: Row action -> Chinese verb.
_ACTION = {
    "insert": "插入",
    "update": "更新",
    "delete": "删除",
    "merge": "合并",
    "change": "修改",
}

#: ``reason`` codes for sql.unresolved.  Anything not listed still gets a
#: human sentence; the code itself is never printed.
_REASON = {
    "missing_parser": "没有可用的 SQL 解析组件",
    "unresolved_source": "这段 SQL 的来源不明",
    "parse_failed": "解析失败",
    "tokenization_failed": "词法分析失败",
    "syntax_budget": "语句过于复杂，超出了分析预算",
    "unsupported_dialect": "不支持这种 SQL 方言",
    "unsupported_statement": "无法识别这条语句的作用",
    "dynamic_sql": "这是动态 SQL，内容要到运行时才能确定",
    "routine_body_uninspected": "这是存储过程或函数的定义，内部语句未检查",
    # The analyzer emits a few narrower codes; the documented nine above are
    # not the only values a finding can carry.
    "incomplete_mutation": "这条修改语句不完整，无法判断它改动了什么",
    "unsupported_nested_statement": "语句中嵌套的部分无法识别",
    "unsupported_pragma": "不支持这条 PRAGMA 语句",
    "unsupported_explain": "无法分析这条 EXPLAIN 语句",
    "unsupported_explain_options": "无法分析 EXPLAIN 的选项",
    "unsupported_explain_subject": "无法分析 EXPLAIN 后面的语句",
    "copy_program": "COPY 通过外部程序读写数据，无法检查",
}

_CLIENTS = frozenset({"psql", "mysql", "mariadb", "sqlite3", "sqlcmd"})

#: Server-level objects: a connected database does not contain them, so the
#: "在数据库 X 中" clause is left out for these kinds.
_NO_DATABASE = frozenset({"database", "user", "login", "role"})


def _kind(f: Any) -> str:
    return str(f.get("kind") or "").casefold()


def _noun(f: Any) -> str:
    kind = _kind(f)
    # A privilege grant/revoke names its securable in ``objects`` and reports
    # kind=privilege; "权限 users" would read as the privilege itself, so the
    # securable is called a 对象 and the sentence says "…的权限".
    if kind == "privilege":
        return "对象"
    return _NOUN.get(kind, "SQL 对象")


def _generic(f: Any) -> str:
    kind = _kind(f)
    if kind == "privilege":
        return "权限"
    return _GENERIC.get(kind, "SQL 对象")


def _objects(f: Any) -> str:
    """``表 users`` / ``表 users、orders`` / the generic noun when empty."""
    items = list_field(f, "objects")
    if not items:
        return _generic(f)
    text, _ = join(items)
    return f"{_noun(f)} {text}"


def _database(f: Any) -> str:
    database = f.get("database")
    if database and _kind(f) not in _NO_DATABASE:
        return f"在数据库 {database} 中"
    return ""


def _possible(f: Any) -> str:
    return "可能" if f.get("possible") else ""


def _flags(f: Any) -> set[str]:
    raw = f.get("flags")
    if not isinstance(raw, (list, tuple)):
        return set()
    return {str(item) for item in raw}


def _action(f: Any) -> str:
    return _ACTION.get(str(f.get("action") or "").casefold(), "修改")


def _gap(text: str) -> str:
    """``text`` with the space a Chinese word needs before Latin text."""
    if text and text[0].isascii() and (text[0].isalnum() or text[0] in "._-/\\"):
        return f" {text}"
    return text


def _then(text: str, tail: str) -> str:
    """Join Chinese text and a following word, keeping Latin words separated.

    Punctuation starts the tail without a space: ``表 users，…`` not
    ``表 users ，…``.
    """
    if (text and tail and text[-1].isascii() and (text[-1].isalnum() or text[-1] in "._-/\\")
            and not tail[0].isspace() and tail[0] not in "，。、；：！？）】」"):
        return f"{text} {tail}"
    return f"{text}{tail}"


def _principals(f: Any) -> list[str]:
    """The principals carried as ``principal:<name>`` flags, in a stable order."""
    names = []
    for item in sorted(_flags(f)):
        if item.startswith("principal:") and item[len("principal:"):]:
            names.append(item[len("principal:"):])
    return names


def w_sql_row_change(f: Any) -> str:
    action = _action(f)
    objects = _objects(f)
    if action == "插入":
        body = _then(f"向{_gap(objects)}", "插入新数据，只新增数据行")
    elif f.get("has_where"):
        body = f"{action}{_gap(objects)}，带 WHERE 条件，只改动符合条件的数据行"
    elif f.get("single_target"):
        body = _then(f"{action}{_gap(objects)}", "中的数据行，改动限于单张表")
    else:
        body = _then(f"{action}{_gap(objects)}", "中的数据行")
    return f"SQL 语句{_possible(f)}{_database(f)}{body}。"


def w_sql_row_bulk_change(f: Any) -> str:
    action = _action(f)
    objects = _objects(f)
    flags = _flags(f)
    if "overwrite" in flags:
        body = _then(f"向{_gap(objects)}", "覆盖插入数据，原有数据会被替换")
    elif action == "合并":
        body = _then(f"合并{_gap(objects)}", "的数据，匹配到的行会成批改动")
    else:
        scope = []
        if not f.get("has_where"):
            scope.append("没有 WHERE 条件，会影响整表")
        if len(list_field(f, "objects")) > 1:
            scope.append("一次涉及多张表")
        detail = f"，{'，'.join(scope)}" if scope else ""
        body = f"{action}{_gap(objects)}{detail}"
    return f"SQL 语句{_possible(f)}{_database(f)}{body}，改动范围无法限定到单行。"


def w_sql_schema_change(f: Any) -> str:
    objects = _objects(f)
    kind = _kind(f)
    flags = _flags(f)
    if "action:select_into" in flags:
        body = f"用查询结果创建{_gap(objects)}"
    elif "action:alter" in flags:
        body = (_then(f"修改{_gap(objects)}", "的结构")
                if kind in {"table", "view", "index"} else f"修改{_gap(objects)}")
    elif "action:drop" in flags:
        body = f"删除{_gap(objects)}"
    elif "action:create" in flags:
        body = f"创建{_gap(objects)}"
    else:
        body = f"变更{_gap(objects)}"
    return f"SQL 语句{_possible(f)}{_database(f)}{body}。"


def w_sql_truncate(f: Any) -> str:
    objects = _objects(f)
    flags = _flags(f)
    if "action:restore" in flags:
        body = f"用备份恢复{_gap(objects)}"
        consequence = "原有数据会被备份内容覆盖"
    elif "replacement" in flags:
        body = f"替换{_gap(objects)}"
        consequence = "原有数据会全部消失"
    else:
        body = f"清空{_gap(objects)}"
        consequence = "表内数据会全部消失" if _kind(f) == "table" else "其中的数据会全部消失"
    return f"SQL 语句{_possible(f)}{_database(f)}{body}，{consequence}。"


def w_sql_remove_schema(f: Any) -> str:
    objects = _objects(f)
    consequence = "依赖这一列的查询会失效" if _kind(f) == "column" else "依赖它的查询会失效"
    return f"SQL 语句{_possible(f)}{_database(f)}删除{_gap(objects)}，{consequence}。"


def w_sql_privilege_change(f: Any) -> str:
    objects = _objects(f)
    has_objects = bool(list_field(f, "objects"))
    principals = "、".join(_principals(f))
    flags = _flags(f)
    if "action:grant" in flags:
        if principals and has_objects:
            body = _then(f"把{_gap(objects)}", f"的权限授予账户 {principals}")
        elif principals:
            body = f"给账户 {principals} 授予权限"
        elif has_objects:
            body = _then(f"修改{_gap(objects)}", "的权限")
        else:
            body = "修改权限"
    elif "action:revoke" in flags:
        if principals and has_objects:
            body = _then(f"撤销账户 {principals} 对{_gap(objects)}", "的权限")
        elif principals:
            body = f"撤销账户 {principals} 的权限"
        elif has_objects:
            body = f"撤销{_gap(objects)}上的权限"
        else:
            body = "撤销权限"
    elif "action:alter" in flags:
        body = _then(f"修改{_gap(objects)}", "的权限或属性")
    else:
        body = _then(f"修改{_gap(objects)}", "的权限") if has_objects else "修改权限"
    return f"SQL 语句{_possible(f)}{_database(f)}{body}。"


def w_sql_create_identity(f: Any) -> str:
    return f"SQL 语句{_possible(f)}创建{_gap(_objects(f))}。"


def w_sql_drop_object(f: Any) -> str:
    kind = _kind(f)
    if kind in {"user", "login", "role"}:
        consequence = "该账户及其权限会一并消失"
    else:
        consequence = "其中的数据会一并消失"
    return f"SQL 语句{_possible(f)}{_database(f)}删除{_gap(_objects(f))}，{consequence}。"


def w_sql_unresolved(f: Any) -> str:
    client = str(f.get("client") or "")
    database = f.get("database")
    lead = ""
    if client in _CLIENTS:
        lead = f"通过 {client} "
    if database:
        lead = f"{lead}在数据库 {database} 中" if lead else f"在数据库 {database} 中"
    if lead:
        lead = f"{lead}执行的 "
    reason = _REASON.get(str(f.get("reason") or "").casefold(), "这条语句无法被完整解析")
    return f"{lead}SQL 语句无法检查：{reason}。"


WRITERS = {
    "sql.row-change": w_sql_row_change,
    "sql.row-bulk-change": w_sql_row_bulk_change,
    "sql.schema-change": w_sql_schema_change,
    "sql.truncate": w_sql_truncate,
    "sql.remove-schema": w_sql_remove_schema,
    "sql.privilege-change": w_sql_privilege_change,
    "sql.create-identity": w_sql_create_identity,
    "sql.drop-object": w_sql_drop_object,
    "sql.unresolved": w_sql_unresolved,
}
