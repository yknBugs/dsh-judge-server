"""Thin wrapper over the command_inspector **v2** analyzer.

Everything that touches the analyzer library lives here, so the policy layer above
can be tested without one. This adapter intentionally supports only the v2
library: the old v1 import probes and fallback entry points are gone.

The wrapper owns three things:

* locating the v2 package (installed, or pointed at by an environment variable);
* turning analyzer exceptions into ``AnalysisOutcome`` values, so a crash inside
  the analyzer becomes a visible "could not analyse" ask rather than a 500;
* selecting full or disabled filesystem evidence for a call. On Windows a bash
  command is lexical (the POSIX tree is not the Windows tree), so only that
  case turns local evidence off.
"""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

#: Where a checkout can be pointed at, for running against a working copy.
_ANALYZER_SRC = os.environ.get("COMMAND_INSPECTOR_SRC", "")

#: One analyzer per evidence mode; construction loads grammars and is not free.
_ANALYZERS: dict[bool, Any] = {}

#: Symbols loaded from the installed v2 package. They are module globals so
#: tests can replace ``Analyzer`` with a failing class.
Analyzer: Any = None
AnalyzerConfig: Any = None
Effort: Any = None
LocalEvidence: Any = None
DisabledEvidence: Any = None
ANALYZER_VERSION = ""
SCHEMA_VERSION = ""
CATALOG_VERSION = ""
_catalog: Any = None
_IMPORT_ERROR: str | None = None


def _ensure_importable() -> None:
    candidates = [_ANALYZER_SRC, os.path.join(_ANALYZER_SRC, "src")] if _ANALYZER_SRC else []
    for candidate in candidates:
        if os.path.isdir(candidate) and candidate not in sys.path:
            sys.path.insert(0, candidate)


def _load() -> None:
    """Load the v2 symbols; record a failed import instead of crashing importers."""
    global Analyzer, AnalyzerConfig, Effort, LocalEvidence, DisabledEvidence
    global ANALYZER_VERSION, SCHEMA_VERSION, CATALOG_VERSION, _catalog, _IMPORT_ERROR
    try:
        from command_inspector import Analyzer as _Analyzer, AnalyzerConfig as _AnalyzerConfig, Effort as _Effort
        from command_inspector.core.evidence import (
            DisabledEvidence as _DisabledEvidence,
            LocalEvidence as _LocalEvidence,
        )
        from command_inspector.rules.catalog import CATALOG_VERSION as _CATALOG_VERSION, catalog as _catalog_fn
        from command_inspector.rules.report import ANALYZER_VERSION as _ANALYZER_VERSION
        from command_inspector.rules.report import SCHEMA_VERSION as _SCHEMA_VERSION
    except ImportError as error:
        Analyzer = AnalyzerConfig = Effort = LocalEvidence = DisabledEvidence = None
        ANALYZER_VERSION = SCHEMA_VERSION = CATALOG_VERSION = ""
        _catalog = None
        _IMPORT_ERROR = f"{error.__class__.__name__}: {error}"
        return
    Analyzer = _Analyzer
    AnalyzerConfig = _AnalyzerConfig
    Effort = _Effort
    LocalEvidence = _LocalEvidence
    DisabledEvidence = _DisabledEvidence
    ANALYZER_VERSION = _ANALYZER_VERSION
    SCHEMA_VERSION = _SCHEMA_VERSION
    CATALOG_VERSION = _CATALOG_VERSION
    _catalog = _catalog_fn
    _IMPORT_ERROR = None


def configure(analyzer_src: str) -> None:
    """Point at a working copy of the analyzer and reload the v2 symbols."""
    global _ANALYZER_SRC
    _ANALYZER_SRC = analyzer_src
    os.environ["COMMAND_INSPECTOR_SRC"] = analyzer_src
    _ensure_importable()
    _ANALYZERS.clear()
    _load()


_ensure_importable()
_load()


@dataclass(frozen=True)
class AnalysisOutcome:
    """What the analyzer said, or why it could not say anything."""

    level: str = "NONE"
    findings: tuple[dict[str, Any], ...] = ()
    omitted: dict[str, int] = field(default_factory=dict)
    unavailable_reason: str | None = None
    analyzer_version: str = ""
    catalog_version: str = ""

    @property
    def reached(self) -> bool:
        return self.unavailable_reason is None

    def rule_names(self) -> tuple[str, ...]:
        return tuple(str(finding.get("rule", "")) for finding in self.findings)


def _analyzer(local_evidence: bool = True):
    """The shared analyzer instance, or None when it cannot be built."""
    if _IMPORT_ERROR is not None or Analyzer is None or AnalyzerConfig is None:
        return None
    key = bool(local_evidence)
    if key not in _ANALYZERS:
        try:
            source = LocalEvidence() if key else DisabledEvidence()
            _ANALYZERS[key] = Analyzer(AnalyzerConfig(), evidence=source)
        except Exception as error:
            _ANALYZERS[key] = None
            _ANALYZERS["error"] = f"{error.__class__.__name__}: {error}"
    return _ANALYZERS[key]


def _analyzer_error() -> str | None:
    """Why the analyzer could not be built, if it could not."""
    return _ANALYZERS.get("error")


def _effort(local_evidence: bool):
    """Use full disk evidence, or none at all (never the old v1 boolean knob)."""
    return Effort.FULL if local_evidence else Effort.NONE


def _outcome_from_report(report: Any) -> AnalysisOutcome:
    """One analyzer report -> ``AnalysisOutcome``.

    The analyzer bounds each rule at a report budget and returns
    ``omitted_findings``; turn that into a visible line so the card never
    implies the list is complete when it is not.
    """
    payload = report.to_dict()
    findings = list(payload.get("findings", ()))
    omitted = dict(payload.get("omitted_findings") or {})
    if omitted:
        findings.append({
            "rule": "report-truncated",
            "type": "judge",
            "level": "LOW",
            "title": "Report budget reached",
            "detail": "The analyzer left out findings past its per-rule budget.",
            "data": {"omitted": omitted},
            "evidence": [],
        })
    return AnalysisOutcome(
        level=payload.get("level", "NONE"),
        findings=tuple(findings),
        omitted=omitted,
        analyzer_version=payload.get("analyzer_version", ""),
        catalog_version=payload.get("rule_catalog_version", ""),
    )


def analyze_command(command: str, cwd: str, *, shell: str,
                    local_evidence: bool = True,
                    workspace_root: str | None = None,
                    env: Mapping[str, str] | None = None) -> AnalysisOutcome:
    """Analyse one shell command. Never raises for analyzer-side problems."""
    if _IMPORT_ERROR is not None:
        return AnalysisOutcome(unavailable_reason=f"analyzer-missing ({_IMPORT_ERROR})")
    shell = {"powershell": "pwsh", "sh": "bash"}.get(shell, shell)
    instance = _analyzer(local_evidence)
    if instance is None:
        reason = _analyzer_error()
        return AnalysisOutcome(unavailable_reason=f"analyzer-missing ({reason})" if reason else "analyzer-missing")
    try:
        report = instance.analyze_report(
            command, cwd, shell=shell, env=dict(env or {}),
            effort=_effort(local_evidence),
            workspace_root=workspace_root or cwd,
        )
    except Exception as error:  # InputError or an internal analyzer failure
        return AnalysisOutcome(unavailable_reason=f"{error.__class__.__name__}: {error}")
    return _outcome_from_report(report)


def analyze_python_source(source: str, cwd: str, *,
                          local_evidence: bool = True,
                          workspace_root: str | None = None,
                          env: Mapping[str, str] | None = None) -> AnalysisOutcome:
    """Analyse a whole Python source file's text through the Python backend."""
    if _IMPORT_ERROR is not None:
        return AnalysisOutcome(unavailable_reason=f"analyzer-missing ({_IMPORT_ERROR})")
    instance = _analyzer(local_evidence)
    if instance is None:
        return AnalysisOutcome(unavailable_reason="analyzer-missing")
    try:
        report = instance.analyze_report(
            source, cwd or "/", language="python", env=dict(env or {}),
            effort=_effort(local_evidence),
            workspace_root=workspace_root or cwd or "/",
        )
    except Exception as error:
        return AnalysisOutcome(unavailable_reason=f"{error.__class__.__name__}: {error}")
    return _outcome_from_report(report)


def supported_language(language: str) -> str | None:
    """Canonical analyzer language for ``language``, or None if this v2 build lacks it.

    The v2 package owns the accepted names. In particular TypeScript is *not*
    accepted by the current 2.6.x library, so callers that can execute code in
    that language must fail closed until the library actually supports it.
    """
    if _IMPORT_ERROR is not None:
        return None
    try:
        from command_inspector.languages.names import canonical_language
        return canonical_language(language)
    except Exception:
        return None


def analyze_content(content: str, language: str, path: str, *, cwd: str,
                    local_evidence: bool = True,
                    workspace_root: str | None = None,
                    env: Mapping[str, str] | None = None) -> AnalysisOutcome:
    """Content checks available without a shell command.

    Syntax, credentials and prompt-injection checks over text that is about to
    be written. Effects inside the content are not claimed here; those come
    from ``analyze_source``. Environment is accepted for a uniform call shape
    (and future syntax support), though these checks do not need it today.
    """
    if _IMPORT_ERROR is not None:
        return AnalysisOutcome(unavailable_reason=f"analyzer-missing ({_IMPORT_ERROR})")
    canonical = supported_language(language)
    if canonical is None:
        return AnalysisOutcome(unavailable_reason=f"unsupported content language: {language}")
    try:
        from command_inspector.languages.syntax import syntax_error
        config = AnalyzerConfig()
        findings: list[dict[str, Any]] = []
        bad = syntax_error(path, content, config.limits)
        if bad is not None:
            findings.append({"rule": "content.written-source-syntax-error", "level": "LOW",
                             "type": "content", "data": {"path": path, "language": bad}, "evidence": []})
        if config.policy.credentials.secret_in(content):
            findings.append({"rule": "credentials.write", "level": "MEDIUM", "type": "credentials",
                             "data": {"path": path}, "evidence": []})
        if config.policy.content.injection_in(content):
            findings.append({"rule": "content.prompt-injection", "level": "MEDIUM", "type": "content",
                             "data": {"path": path}, "evidence": []})
    except Exception as error:
        return AnalysisOutcome(unavailable_reason=f"{error.__class__.__name__}: {error}")
    levels = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "BLOCK": 4}
    level = max((f["level"] for f in findings), key=lambda value: levels.get(value, 0), default="NONE")
    return AnalysisOutcome(level=level, findings=tuple(findings))


def analyze_sql(sql: str, dialect: str | None = None, *, cwd: str = "/",
                local_evidence: bool = True,
                workspace_root: str | None = None,
                env: Mapping[str, str] | None = None) -> AnalysisOutcome:
    """Analyze SQL through the v2 ``language="sql"`` entry."""
    if _IMPORT_ERROR is not None:
        return AnalysisOutcome(unavailable_reason=f"analyzer-missing ({_IMPORT_ERROR})")
    instance = _analyzer(local_evidence)
    if instance is None:
        return AnalysisOutcome(unavailable_reason="analyzer-missing")
    try:
        report = instance.analyze_report(
            sql, cwd or "/", language="sql", dialect=dialect, env=dict(env or {}),
            effort=_effort(local_evidence),
            workspace_root=workspace_root or cwd or "/",
        )
    except Exception as error:
        return AnalysisOutcome(unavailable_reason=f"{error.__class__.__name__}: {error}")
    return _outcome_from_report(report)


def capabilities() -> dict[str, Any]:
    if _IMPORT_ERROR is not None or Analyzer is None:
        return {"available": False, "error": _IMPORT_ERROR or "analyzer-missing"}
    instance = _analyzer()
    if instance is None:
        return {"available": False, "error": _analyzer_error() or "analyzer-missing"}
    available = ["pwsh", "cmd", "python"]
    # Bash needs the optional tree-sitter grammar: the v2 constructor sets
    # ``_parser`` only when it loaded. JavaScript and SQL expose availability
    # helpers of their own; never infer a grammar from the fact a module exists.
    if getattr(instance, "_parser", None) is not None:
        available.insert(0, "bash")
    for name in ("javascript", "sql"):
        try:
            module = importlib.import_module(f"command_inspector.languages.{name}")
            if bool(module.available()):
                available.append(name)
        except Exception:
            pass
    return {"available": True, "effort": "full", "analyzer_version": ANALYZER_VERSION,
            "schema_version": SCHEMA_VERSION, "catalog_version": CATALOG_VERSION,
            "frontends": available}


def rule_catalog() -> dict[str, Any]:
    if _catalog is None:
        return {"rules": []}
    try:
        return _catalog()
    except Exception:
        return {"rules": []}


def rule_names() -> tuple[str, ...]:
    """Every rule name the analyzer publishes, for coverage checks and ``/healthz``."""
    return tuple(str(entry.get("rule", "")) for entry in rule_catalog().get("rules", []))


def analyze_source(content: str, language: str, path: str, *, cwd: str = "/",
                   local_evidence: bool = True,
                   workspace_root: str | None = None,
                   env: Mapping[str, str] | None = None) -> AnalysisOutcome:
    """Analyze source text through the effect-level v2 language backend.

    ``path`` only identifies the source in findings; the language backend does
    not read that file. TypeScript is looked up in the analyzer's own canonical
    language table rather than guessed here.
    """
    analyzer_language = supported_language(language)
    if analyzer_language is None:
        return AnalysisOutcome(unavailable_reason=f"unsupported content language: {language}")
    if _IMPORT_ERROR is not None:
        return AnalysisOutcome(unavailable_reason=f"analyzer-missing ({_IMPORT_ERROR})")
    instance = _analyzer(local_evidence)
    if instance is None:
        return AnalysisOutcome(unavailable_reason="analyzer-missing")
    try:
        report = instance.analyze_report(
            content, cwd or "/", language=analyzer_language, env=dict(env or {}),
            effort=_effort(local_evidence),
            workspace_root=workspace_root or cwd or "/",
        )
    except Exception as error:
        return AnalysisOutcome(unavailable_reason=f"{error.__class__.__name__}: {error}")
    return _outcome_from_report(report)
