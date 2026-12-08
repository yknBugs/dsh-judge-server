"""Which language a file's CONTENTS are in, by extension, basename, or shebang.

Only languages the analyzer can read as executable or query text are reported. Everything else is
data: writing markdown cannot make anything run, so there is nothing to interpret and no finding
is warranted. Guessing here would be the same mistake as guessing a shell from a path's shape.
"""

from __future__ import annotations

import os
import re

SHELL_EXTENSIONS = {".sh": "bash", ".bash": "bash", ".zsh": "bash", ".ksh": "bash", ".dash": "bash"}
POWERSHELL_EXTENSIONS = {".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell"}
CMD_EXTENSIONS = {".bat": "cmd", ".cmd": "cmd"}
SQL_EXTENSIONS = {".sql": "sql"}

#: Executable files that carry no extension.
SHELL_BASENAMES = {".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".kshrc"}
POWERSHELL_BASENAMES = {"profile.ps1", "microsoft.powershell_profile.ps1"}

#: Python is accepted because the analyzer parses it natively when it arrives through a command;
#: a written .py file is inspected for the same shapes.
PYTHON_EXTENSIONS = {".py": "python"}

#: JavaScript 是分析器 1.10.0 新增的第六门前端。后缀取**和分析器自己那张表一致**的三个
#: （`detectors.py` 的 `language()`：`.js`/`.mjs`/`.cjs`）。`.jsx`/`.ts` 不在里面——tree-sitter-javascript
#: 不认 TypeScript 语法，把它们当 JS 分析只会得到一堆语法错误，那不是"发现"。
JAVASCRIPT_EXTENSIONS = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript"}

_TABLES = (SHELL_EXTENSIONS, POWERSHELL_EXTENSIONS, CMD_EXTENSIONS, SQL_EXTENSIONS,
           PYTHON_EXTENSIONS, JAVASCRIPT_EXTENSIONS)

#: Interpreter names found anywhere in the `#!` line, so
#: `#!/usr/bin/env python3` works as well as `#!/usr/bin/python3`.
_SHEBANG_NAMES = {
    "sh": "bash", "bash": "bash", "zsh": "bash", "ksh": "bash", "dash": "bash",
    "pwsh": "powershell", "powershell": "powershell",
    "python": "python", "python3": "python", "py": "python",
    "node": "javascript", "nodejs": "javascript",
}


def content_language(path: str, content: str | None = None) -> str | None:
    """The dialect of a file's contents, or None when nothing about it is executable."""
    # Normalise both separators first: a Windows path may be judged on a POSIX
    # host, where `os.path.basename` would not split on `\\`.
    base = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in SHELL_BASENAMES:
        return "bash"
    if base in POWERSHELL_BASENAMES:
        return "powershell"
    extension = os.path.splitext(base)[1]
    for table in _TABLES:
        if extension in table:
            return table[extension]
    if content:
        first = content.lstrip("\ufeff").split("\n", 1)[0]
        if first.startswith("#!"):
            for token in re.findall(r"[A-Za-z0-9_.+-]+", first):
                name = token.casefold()
                if name in _SHEBANG_NAMES:
                    return _SHEBANG_NAMES[name]
                if name.startswith("python"):
                    return "python"
    return None


def is_sql(path: str) -> bool:
    return content_language(path) == "sql"
