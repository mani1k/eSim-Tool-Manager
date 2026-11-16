"""Intelligent dependency inspection for every configured tool.

For each tool the checker answers, without ever raising for a missing tool:

* is any configured executable on ``PATH`` (or at the configured override),
* where does it really live (symlinks resolved),
* which version does it report,
* does that version satisfy the configured policy,
* are there several independent installations competing on ``PATH``.

All subprocess access goes through :mod:`core.executor`.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core import executor, os_detector, package_managers
from core.logger import utc_now
from core.models import InstallCandidate, SystemInfo, ToolReport, ToolStatus, VersionPolicy
from core.version_manager import (
    classify,
    explain,
    extract_version,
    maintenance_advisory,
    parse_version,
)

MAX_CANDIDATES = 24
MAX_VERSION_PROBES = 4
PROBE_OUTPUT_LIMIT = 2000


class DependencyChecker:
    """Reports the state of configured tools on this host."""

    def __init__(
        self,
        system: Optional[SystemInfo] = None,
        settings: Optional[Dict[str, Any]] = None,
        probe: Optional[Callable[..., executor.ProbeResult]] = None,
        which: Optional[Callable[[str], Optional[str]]] = None,
        system_provider: Optional[Callable[..., SystemInfo]] = None,
    ) -> None:
        self._system = system
        self._settings = settings or {}
        self._probe = probe or executor.probe_argv
        self._which = which or shutil.which
        self._system_provider = system_provider or os_detector.detect_system

    # -- infrastructure ---------------------------------------------------- #
    @property
    def system(self) -> SystemInfo:
        if self._system is None:
            self._system = self._system_provider()
        return self._system

    def reset_system(self, system: Optional[SystemInfo] = None) -> None:
        self._system = system

    @property
    def probe_timeout(self) -> int:
        value = self._settings.get("version_probe_timeout_seconds", 10)
        try:
            return max(1, int(value))
        except (TypeError, ValueError):
            return 10

    def _search_dirs(self) -> List[str]:
        dirs: List[str] = []
        for part in os.environ.get("PATH", "").split(os.pathsep):
            if part:
                dirs.append(part)
        dirs.extend(os_detector.search_prefixes(self.system.os_family))
        seen = set()
        unique: List[str] = []
        for directory in dirs:
            if directory in seen:
                continue
            seen.add(directory)
            unique.append(directory)
        return unique

    def _candidate_names(self, name: str) -> List[str]:
        return os_detector.executable_names(self.system.os_family, name)

    # -- discovery --------------------------------------------------------- #
    def scan_candidates(self, tool_cfg: Dict[str, Any]) -> List[InstallCandidate]:
        """Locate every plausible installation of the tool's executables."""

        names = [name for name in (tool_cfg.get("executables") or []) if isinstance(name, str)]
        paths: List[str] = []
        sources: Dict[str, str] = {}

        override = tool_cfg.get("path_override")
        if override:
            expanded = os.path.expanduser(str(override))
            paths.append(expanded)
            sources[expanded] = "override"

        for name in names:
            for candidate_name in self._candidate_names(name):
                resolved = self._which(candidate_name)
                if resolved:
                    paths.append(resolved)
                    sources.setdefault(resolved, "PATH")
                for directory in self._search_dirs():
                    joined = os.path.join(directory, candidate_name)
                    if os.path.exists(joined) or os.path.islink(joined):
                        paths.append(joined)
                        sources.setdefault(joined, "scan")

        candidates: List[InstallCandidate] = []
        seen_paths = set()
        for path in paths:
            if path in seen_paths:
                continue
            seen_paths.add(path)
            if len(candidates) >= MAX_CANDIDATES:
                break
            exists = os.path.exists(path)
            is_symlink = os.path.islink(path)
            real_path = os.path.realpath(path) if exists else ""
            candidates.append(
                InstallCandidate(
                    path=path,
                    real_path=real_path,
                    exists=exists,
                    is_symlink=is_symlink,
                    broken_symlink=bool(is_symlink and not exists),
                    source=sources.get(path, "scan"),
                    executable=os.access(path, os.X_OK) if exists else False,
                )
            )
        return candidates

    # -- version probing --------------------------------------------------- #
    def version_probe_argv(self, tool_cfg: Dict[str, Any], executable_path: str) -> Optional[List[str]]:
        command = tool_cfg.get("version_command")
        if not isinstance(command, list) or not command:
            return None
        return [str(part).replace("{exe}", executable_path) for part in command]

    def probe_version(self, tool_cfg: Dict[str, Any], executable_path: str) -> Dict[str, Any]:
        argv = self.version_probe_argv(tool_cfg, executable_path)
        if argv is None:
            return {
                "argv": None,
                "version": None,
                "output": "",
                "error": "no version command configured",
                "timed_out": False,
                "duration_ms": 0,
            }
        result = self._probe(argv, timeout=self.probe_timeout)
        output = result.combined_output[:PROBE_OUTPUT_LIMIT]
        version = extract_version(output, tool_cfg.get("version_regex"))
        return {
            "argv": argv,
            "version": version,
            "output": output,
            "error": result.error,
            "timed_out": result.timed_out,
            "duration_ms": result.duration_ms,
            "exit_code": result.exit_code,
        }

    # -- public API -------------------------------------------------------- #
    def check_tool(self, tool_cfg: Dict[str, Any]) -> ToolReport:
        """Inspect one tool.  Missing tools are a status, never an exception."""

        started = time.time()
        tool_id = str(tool_cfg.get("id") or "unknown")
        required = bool(tool_cfg.get("required", True))
        policy_value = str(tool_cfg.get("version_policy") or VersionPolicy.RECOMMENDED.value)

        report = ToolReport(
            tool_id=tool_id,
            name=str(tool_cfg.get("name") or tool_id),
            status=ToolStatus.NOT_INSTALLED if required else ToolStatus.OPTIONAL_MISSING,
            required=required,
            category=str(tool_cfg.get("category") or "core"),
            min_version=tool_cfg.get("min_version"),
            recommended_version=tool_cfg.get("recommended_version"),
            policy=policy_value,
            notes=str(tool_cfg.get("notes") or ""),
            checked_at=utc_now(),
        )

        try:
            candidates = self.scan_candidates(tool_cfg)
            report.candidates = candidates
            existing = [candidate for candidate in candidates if candidate.exists]

            packages = tool_cfg.get("packages") or {}
            manager = self.system.preferred_manager
            report.manager = manager
            package = packages.get(manager) if manager else None
            report.package_available = isinstance(package, dict)
            adapter = package_managers.get_adapter(manager)
            if adapter is not None and isinstance(package, dict):
                report.requires_admin = adapter.effective_privilege(package)

            if not existing:
                broken = [candidate.path for candidate in candidates if candidate.broken_symlink]
                report.status = ToolStatus.NOT_INSTALLED if required else ToolStatus.OPTIONAL_MISSING
                # Required tools always use the standard missing-executable message;
                # their notes are platform/diagnostic context, never the primary
                # reason. Optional tools describe their role instead.
                if required:
                    report.reason = explain(
                        report.status, None, report.min_version, report.recommended_version, policy_value
                    )
                else:
                    report.reason = report.notes or explain(
                        report.status, None, report.min_version, report.recommended_version, policy_value
                    )
                if broken:
                    report.reason += " Broken symlink(s) found: %s" % ", ".join(broken)
                return report

            primary = self._pick_primary(existing)
            report.executable = os.path.basename(primary.path)
            report.path = primary.path
            report.real_path = primary.real_path or primary.path

            probe = self.probe_version(tool_cfg, primary.path)
            report.probe_command = probe.get("argv")
            report.probe_output = probe.get("output") or ""
            report.probe_duration_ms = int(probe.get("duration_ms") or 0)
            report.detected_version_raw = probe.get("version")

            # Version-report for the other distinct installations, so the health
            # doctor can report genuine multi-version conflicts.
            self._annotate_extra_installs(tool_cfg, existing, primary)

            if probe.get("argv") is None:
                report.status = ToolStatus.VERSION_UNKNOWN
                report.error = probe.get("error")
                report.reason = (
                    "No version command is configured for this tool, so its version cannot be "
                    "determined. Add version_command to config/tools_config.json."
                )
                return report

            if probe.get("timed_out"):
                report.status = ToolStatus.DETECTION_ERROR
                report.error = probe.get("error") or "version probe timed out"
                report.reason = "The version command timed out after %ss." % self.probe_timeout
                return report

            if probe.get("error") and not probe.get("output"):
                report.status = ToolStatus.DETECTION_ERROR
                report.error = probe.get("error")
                report.reason = "The version command could not be executed: %s" % probe.get("error")
                return report

            parsed = parse_version(report.detected_version_raw)
            if parsed is None:
                report.status = ToolStatus.VERSION_UNKNOWN
                report.reason = explain(
                    ToolStatus.VERSION_UNKNOWN, None, report.min_version, report.recommended_version
                )
                return report

            report.detected_version = str(report.detected_version_raw)
            report.advisory = maintenance_advisory(report.executable, parsed)
            report.status = classify(parsed, report.min_version, report.recommended_version, policy_value)
            report.reason = explain(
                report.status,
                report.detected_version,
                report.min_version,
                report.recommended_version,
                policy_value,
            )
            return report

        except Exception as exc:  # pragma: no cover - defensive, must never 500
            report.status = ToolStatus.DETECTION_ERROR
            report.error = "%s: %s" % (type(exc).__name__, exc)
            report.reason = "Detection raised an unexpected error."
            report.probe_duration_ms = int((time.time() - started) * 1000)
            return report

    def check_all(self, tools: List[Dict[str, Any]]) -> List[ToolReport]:
        return [self.check_tool(tool) for tool in tools]

    # -- internals --------------------------------------------------------- #
    @staticmethod
    def _pick_primary(existing: List[InstallCandidate]) -> InstallCandidate:
        overrides = [c for c in existing if c.source == "override"]
        if overrides:
            return overrides[0]
        via_path = [c for c in existing if c.source == "PATH"]
        if via_path:
            return via_path[0]
        return existing[0]

    def _annotate_extra_installs(
        self,
        tool_cfg: Dict[str, Any],
        existing: List[InstallCandidate],
        primary: InstallCandidate,
    ) -> None:
        seen_real = {primary.real_path or primary.path}
        probes = 0
        for candidate in existing:
            if candidate is primary:
                continue
            key = candidate.real_path or candidate.path
            if key in seen_real:
                # Same file reached through a different PATH entry.
                continue
            if probes >= MAX_VERSION_PROBES:
                continue
            probes += 1
            seen_real.add(key)
            info = self.probe_version(tool_cfg, candidate.path)
            candidate.version = info.get("version")

    def installs_for(self, report: ToolReport) -> List[InstallCandidate]:
        """Distinct installations, primary first (used by the health doctor)."""

        if not report.candidates:
            return []
        primary_path = report.path
        seen = set()
        installs: List[InstallCandidate] = []
        ordered = sorted(
            [c for c in report.candidates if c.exists],
            key=lambda c: 0 if c.path == primary_path else 1,
        )
        for candidate in ordered:
            key = candidate.real_path or candidate.path
            if key in seen:
                continue
            seen.add(key)
            if candidate.path == primary_path and report.detected_version:
                candidate.version = report.detected_version
            installs.append(candidate)
        return installs


def summarize(reports: List[ToolReport]) -> Dict[str, Any]:
    """Dashboard KPI counts derived from a scan."""

    by_status = {status.value: 0 for status in ToolStatus}
    for report in reports:
        by_status[report.status.value] += 1

    healthy = by_status[ToolStatus.HEALTHY.value]
    update_available = by_status[ToolStatus.UPDATE_AVAILABLE.value]
    incompatible = by_status[ToolStatus.INCOMPATIBLE.value]
    missing = by_status[ToolStatus.NOT_INSTALLED.value]
    optional_missing = by_status[ToolStatus.OPTIONAL_MISSING.value]
    unknown = by_status[ToolStatus.VERSION_UNKNOWN.value]
    errors = by_status[ToolStatus.DETECTION_ERROR.value]
    installed = len(reports) - missing - optional_missing - errors

    return {
        "total": len(reports),
        "healthy": healthy,
        "installed": installed,
        "missing": missing,
        "optional_missing": optional_missing,
        "update_available": update_available,
        "incompatible": incompatible,
        "unknown": unknown,
        "errors": errors,
        "needs_attention": update_available + incompatible + unknown + errors,
        "by_status": by_status,
    }
