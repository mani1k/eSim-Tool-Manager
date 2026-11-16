"""Read-only health diagnostics with a transparent, weighted score.

Score composition (documented and returned with the report):

============================  ======  ==========================================
Component                     Weight  Measured on
============================  ======  ==========================================
Required tool availability       35%  required tools whose executable is present
Version compatibility            25%  required installed tools meeting policy
Dependency integrity             20%  broken links, PATH conflicts, duplicates
Executable accessibility         10%  installed executables that can actually run
Configuration validity           10%  schema + environment-variable checks
============================  ======  ==========================================

Optional tools are reported but never scored as required dependencies.  The
doctor never edits PATH, shell configuration or packages: remediation is text
and, for privileged managers, the exact command for the user to run.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from core import executor, os_detector, package_managers
from core.config_manager import validate_config
from core.dependency_checker import DependencyChecker
from core.logger import utc_now
from core.models import (
    Finding,
    HealthComponent,
    HealthReport,
    HealthVerdict,
    InstallCandidate,
    SEVERITY_RANK,
    Severity,
    SystemInfo,
    ToolReport,
    ToolStatus,
)
from core.version_manager import parse_version

MAX_LIBRARY_ENTRIES = 400

SCORE_WEIGHTS = (
    ("required_availability", "Required tool availability", 35),
    ("version_compatibility", "Version compatibility", 25),
    ("dependency_integrity", "Dependency integrity", 20),
    ("executable_accessibility", "Executable accessibility", 10),
    ("configuration_validity", "Configuration validity", 10),
)

STATUS_CREDIT = {
    ToolStatus.HEALTHY: 1.0,
    ToolStatus.UPDATE_AVAILABLE: 0.6,
    ToolStatus.VERSION_UNKNOWN: 0.5,
    ToolStatus.INCOMPATIBLE: 0.0,
    ToolStatus.DETECTION_ERROR: 0.0,
    ToolStatus.NOT_INSTALLED: 0.0,
    ToolStatus.OPTIONAL_MISSING: 0.0,
}


class HealthDoctor:
    """Produces a severity-ranked list of environment findings."""

    def __init__(
        self,
        checker: Optional[DependencyChecker] = None,
        probe: Optional[Callable[..., executor.ProbeResult]] = None,
    ) -> None:
        self.checker = checker or DependencyChecker()
        self._probe = probe or executor.probe_argv

    # -- entry point ------------------------------------------------------- #
    def diagnose(
        self,
        config: Dict[str, Any],
        reports: Optional[List[ToolReport]] = None,
        system: Optional[SystemInfo] = None,
    ) -> HealthReport:
        tools = list(config.get("tools") or [])
        settings = dict(config.get("settings") or {})
        system = system or self.checker.system
        reports = reports if reports is not None else self.checker.check_all(tools)
        by_id = {report.tool_id: report for report in reports}

        findings: List[Finding] = []
        checks = (
            lambda: self._check_tool_presence(tools, by_id, system),
            lambda: self._check_broken_symlinks(reports),
            lambda: self._check_path_conflicts(reports, system),
            lambda: self._check_environment(config, settings),
            lambda: self._check_package_managers(system),
            lambda: self._check_permissions(reports),
            lambda: self._check_architecture(reports, system),
            lambda: self._check_libraries(system),
            lambda: self._check_maintenance(reports),
        )
        for check in checks:
            try:
                findings.extend(check())
            except Exception as exc:  # pragma: no cover - doctor must never 500
                findings.append(
                    Finding(
                        id="H0",
                        check="internal",
                        severity=Severity.WARNING,
                        title="A health check could not complete",
                        description="%s: %s" % (type(exc).__name__, exc),
                        likely_cause="Unexpected host state or an unreadable path.",
                        remediation="Re-run the health check; if it persists, inspect the audit log.",
                    )
                )

        findings = self._dedupe(findings)
        findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.id))

        components = self._components(tools, by_id, findings, config, system)
        score = int(round(sum(component.points for component in components)))

        counts = {severity.value: 0 for severity in Severity}
        for finding in findings:
            counts[finding.severity.value] += 1

        missing_required = sum(
            1
            for tool in tools
            if tool.get("required", True)
            and by_id.get(tool["id"]) is not None
            and by_id[tool["id"]].status is ToolStatus.NOT_INSTALLED
        )
        missing_optional = sum(
            1
            for tool in tools
            if not tool.get("required", True)
            and by_id.get(tool["id"]) is not None
            and by_id[tool["id"]].status is ToolStatus.OPTIONAL_MISSING
        )
        required_statuses = [
            by_id[tool["id"]].status
            for tool in tools
            if tool.get("required", True) and tool["id"] in by_id
        ]
        verdict, reason = self._verdict(
            findings, missing_required, missing_optional, required_statuses
        )

        return HealthReport(
            score=max(0, min(100, score)),
            components=components,
            counts=counts,
            findings=findings,
            checked_at=utc_now(),
            system_summary=system.summary(),
            checks_run=len(checks),
            verdict=verdict.value,
            verdict_label=verdict.label,
            verdict_reason=reason,
            missing_required=missing_required,
            missing_optional=missing_optional,
        )

    @staticmethod
    def _verdict(
        findings: List[Finding],
        missing_required: int,
        missing_optional: int,
        required_statuses: Optional[List[ToolStatus]] = None,
    ) -> Any:
        """Overall verdict. A high score must never hide a missing dependency."""

        critical_other = [
            finding
            for finding in findings
            if finding.severity is Severity.CRITICAL and finding.check != "required-missing"
        ]
        if critical_other:
            return (
                HealthVerdict.CRITICAL,
                "%d critical environment problem(s) need attention: %s"
                % (len(critical_other), ", ".join(f.title for f in critical_other[:2])),
            )
        if missing_required:
            # Counts are rendered once by the UI; the reason stays qualitative so
            # the dashboard never repeats the same numbers three times.
            return (
                HealthVerdict.SETUP_NEEDED,
                "Required dependencies are missing on this machine.",
            )
        actionable = [
            finding
            for finding in findings
            if finding.severity in (Severity.ERROR, Severity.WARNING)
        ]
        flagged_statuses = {
            ToolStatus.UPDATE_AVAILABLE,
            ToolStatus.INCOMPATIBLE,
            ToolStatus.VERSION_UNKNOWN,
            ToolStatus.DETECTION_ERROR,
        }
        if any(status in flagged_statuses for status in (required_statuses or [])):
            return (
                HealthVerdict.ATTENTION_REQUIRED,
                "Required tools are installed, but at least one needs an update, is incompatible "
                "or could not be inspected.",
            )
        if actionable:
            return (
                HealthVerdict.ATTENTION_REQUIRED,
                "All required tools are present, but %d finding(s) need review (compatibility, "
                "updates or environment issues)." % len(actionable),
            )
        return (
            HealthVerdict.HEALTHY,
            "All required tools are present and meet their configured version policy.",
        )

    # -- scoring ----------------------------------------------------------- #
    def _components(
        self,
        tools: List[Dict[str, Any]],
        by_id: Dict[str, ToolReport],
        findings: List[Finding],
        config: Dict[str, Any],
        system: SystemInfo,
    ) -> List[HealthComponent]:
        required = [tool for tool in tools if tool.get("required", True)]
        optional = [tool for tool in tools if not tool.get("required", True)]

        present = [tool for tool in required if tool["id"] in by_id and by_id[tool["id"]].status.is_present]
        availability_ratio = (len(present) / len(required)) if required else 1.0

        scored = [
            STATUS_CREDIT.get(by_id[tool["id"]].status, 0.0)
            for tool in required
            if tool["id"] in by_id and by_id[tool["id"]].status.is_present
        ]
        if scored:
            version_ratio = sum(scored) / len(scored)
        else:
            # Required tools exist but none is installed: nothing can be verified.
            version_ratio = 0.0 if required else 1.0

        integrity_ratio = self._integrity_ratio(findings)

        installed_reports = [report for report in by_id.values() if report.status.is_present]
        if installed_reports:
            accessible = sum(1 for report in installed_reports if report.path and os.access(report.path, os.X_OK))
            accessibility_ratio = accessible / len(installed_reports)
        else:
            accessibility_ratio = 1.0

        config_ratio, config_detail = self._configuration_ratio(config)

        details = {
            "required_availability": "%d of %d required tools installed%s"
            % (
                len(present),
                len(required),
                "" if not required else " (%d missing)" % (len(required) - len(present)),
            ),
            "version_compatibility": (
                "average credit across %d installed required tool(s);"
                " HEALTHY=1.0, update available=0.6, version unknown=0.5, incompatible=0"
                % len(scored)
                if scored
                else "no installed required tools to score"
            ),
            "dependency_integrity": self._integrity_detail(findings),
            "executable_accessibility": "%d of %d installed executables are runnable"
            % (
                sum(1 for report in installed_reports if report.path and os.access(report.path, os.X_OK)),
                len(installed_reports),
            ),
            "configuration_validity": config_detail,
        }
        ratios = {
            "required_availability": availability_ratio,
            "version_compatibility": version_ratio,
            "dependency_integrity": integrity_ratio,
            "executable_accessibility": accessibility_ratio,
            "configuration_validity": config_ratio,
        }
        if optional:
            details["required_availability"] += "; %d optional tool(s) excluded from scoring" % len(optional)

        return [
            HealthComponent(
                id=component_id,
                label=label,
                weight=weight,
                ratio=round(ratios[component_id], 3),
                points=round(weight * ratios[component_id], 1),
                detail=details.get(component_id, ""),
            )
            for component_id, label, weight in SCORE_WEIGHTS
        ]

    @staticmethod
    def _integrity_detail(findings: List[Finding]) -> str:
        conflicts = [finding for finding in findings if finding.id in ("H2", "H3", "H4")]
        if not conflicts:
            return "no broken links, PATH conflicts or duplicate installations"
        penalty = HealthDoctor._integrity_penalty(conflicts)
        return "integrity reduced by %.0f%% across %d conflict finding(s)" % (
            penalty * 100,
            len(conflicts),
        )

    @staticmethod
    def _integrity_penalty(findings: List[Finding]) -> float:
        penalty = 0.0
        for finding in findings:
            if finding.severity is Severity.INFO:
                continue
            if finding.id == "H2":
                penalty += 0.25
            elif finding.id == "H3":
                penalty += 0.10
            elif finding.id == "H4":
                penalty += 0.10
            elif finding.id == "H9":
                penalty += 0.05
        return penalty

    @staticmethod
    def _integrity_ratio(findings: List[Finding]) -> float:
        return max(0.0, 1.0 - HealthDoctor._integrity_penalty(findings))

    def _configuration_ratio(self, config: Dict[str, Any]) -> Any:
        notes: List[str] = []
        ratio = 1.0
        result = validate_config(config)
        if not result["valid"]:
            return 0.0, "configuration fails validation (%d error(s))" % len(result["errors"])

        environment = config.get("environment") or {}
        path_entries = [part for part in os.environ.get("PATH", "").split(os.pathsep) if part]
        for entry in environment.get("PATH_PREPEND") or []:
            if not isinstance(entry, str):
                continue
            expanded = os.path.expanduser(entry)
            if not os.path.isdir(expanded):
                ratio -= 0.5
                notes.append("PATH_PREPEND entry %r does not exist" % entry)
            elif expanded not in path_entries:
                ratio -= 0.1
                notes.append("PATH_PREPEND entry %r is not active in PATH" % entry)

        for name, spec in (environment.get("expected_env") or {}).items():
            if (spec or {}).get("required") and not os.environ.get(name):
                ratio -= 0.5
                notes.append("required environment variable %s is not set" % name)

        for variable in ("PYTHONPATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
            raw = os.environ.get(variable)
            if not raw:
                continue
            missing = [
                piece
                for piece in raw.split(os.pathsep)
                if piece and not os.path.exists(os.path.expanduser(piece))
            ]
            if missing:
                ratio -= 0.3
                notes.append("%s references %d missing path(s)" % (variable, len(missing)))

        ratio = max(0.0, ratio)
        detail = "configuration is valid"
        if notes:
            detail += " but: " + "; ".join(notes[:3])
        return ratio, detail

    # -- H1: presence ------------------------------------------------------ #
    def _check_tool_presence(
        self,
        tools: List[Dict[str, Any]],
        by_id: Dict[str, ToolReport],
        system: SystemInfo,
    ) -> List[Finding]:
        findings: List[Finding] = []
        required_missing: List[TupleLike] = []
        optional_missing: List[str] = []
        optional_roles: List[str] = []
        detection_errors: List[TupleLike] = []
        incompatible: List[TupleLike] = []

        for tool in tools:
            report = by_id.get(tool["id"])
            if report is None:
                continue
            is_required = bool(tool.get("required", True))
            label = "%s%s" % (tool["name"], "" if is_required else " (optional)")
            # Trust the configuration for severity: a missing optional tool is never
            # a required dependency, even if a stale report says NOT_INSTALLED.
            if report.status is ToolStatus.OPTIONAL_MISSING or (
                report.status is ToolStatus.NOT_INSTALLED and not is_required
            ):
                optional_missing.append(label)
                role = str(tool.get("notes") or "").strip()
                optional_roles.append("%s — %s" % (tool["name"], role) if role else label)
            elif report.status is ToolStatus.NOT_INSTALLED:
                required_missing.append((label, self._install_hint(tool, system), tool["id"]))
            elif report.status is ToolStatus.DETECTION_ERROR:
                detection_errors.append((label, report.error or report.reason, tool["id"]))
            elif report.status is ToolStatus.INCOMPATIBLE:
                incompatible.append(
                    (
                        label,
                        "installed %s, minimum %s" % (report.detected_version, report.min_version),
                        tool["id"],
                    )
                )

        if required_missing:
            findings.append(
                Finding(
                    id="H1",
                    check="required-missing",
                    severity=Severity.CRITICAL,
                    title="%d required tool%s not installed"
                    % (len(required_missing), "" if len(required_missing) == 1 else "s"),
                    description="These tools are required for the eSim workflow on %s."
                    % self._platform_label(system),
                    likely_cause="Not installed, or installed outside every searched prefix.",
                    remediation=self._remediation_for_missing(required_missing, system),
                    evidence=["%s — %s" % (label, hint or "install manually") for label, hint, _ in required_missing],
                    tool_ids=[tool_id for _, _, tool_id in required_missing],
                )
            )
        if optional_missing:
            findings.append(
                Finding(
                    id="H1",
                    check="optional-missing",
                    severity=Severity.INFO,
                    title="%d optional tool%s not installed"
                    % (len(optional_missing), "" if len(optional_missing) == 1 else "s"),
                    description="Optional tools only matter for the workflows that use them.",
                    likely_cause="Deliberately skipped, or not needed for this project.",
                    remediation="Install them only if you need those flows; nothing else is affected.",
                    evidence=optional_roles or optional_missing,
                    tool_ids=[tool["id"] for tool in tools if tool["id"] in self._optional_ids(tools)],
                )
            )
        if incompatible:
            findings.append(
                Finding(
                    id="H1",
                    check="incompatible",
                    severity=Severity.ERROR,
                    title="%d tool%s below the minimum supported version"
                    % (len(incompatible), "" if len(incompatible) == 1 else "s"),
                    description="The installed version cannot be used with the configured minimum.",
                    likely_cause="An older package from the distribution repositories.",
                    remediation="Update the tool from the dashboard, or install a newer release from upstream.",
                    evidence=["%s — %s" % (label, detail) for label, detail, _ in incompatible],
                    tool_ids=[tool_id for _, _, tool_id in incompatible],
                )
            )
        if detection_errors:
            findings.append(
                Finding(
                    id="H1",
                    check="detection-error",
                    severity=Severity.ERROR,
                    title="%d tool%s could not be inspected"
                    % (len(detection_errors), "" if len(detection_errors) == 1 else "s"),
                    description="Version detection failed; the tool may be partially installed.",
                    likely_cause="Probe timeout, permission problem or an unexpected binary.",
                    remediation="Run the version command manually to see the raw failure, then re-scan.",
                    evidence=["%s — %s" % (label, detail) for label, detail, _ in detection_errors],
                    tool_ids=[tool_id for _, _, tool_id in detection_errors],
                )
            )
        return findings

    @staticmethod
    def _optional_ids(tools: List[Dict[str, Any]]) -> List[str]:
        return [tool["id"] for tool in tools if not tool.get("required", True)]

    @staticmethod
    def _platform_label(system: SystemInfo) -> str:
        if system.os_family == "windows":
            return "Windows"
        return "%s %s" % (system.os_name, system.arch)

    def _remediation_for_missing(self, entries: List[Any], system: SystemInfo) -> str:
        manager = system.preferred
        if manager is None:
            return (
                "No supported package manager was detected. Install Homebrew, APT, DNF, winget or "
                "Chocolatey, or install these tools manually and re-scan."
            )
        adapter = package_managers.get_adapter(manager.id)
        suffix = ""
        if adapter is not None and adapter.requires_admin:
            suffix = (
                " These commands need administrator rights: run them yourself in an elevated shell; "
                "the manager never escalates."
            )
        return (
            "Install from the dashboard (dry-run first to inspect the command). "
            "Suggested commands use %s.%s" % (manager.display_name, suffix)
        )

    def _install_hint(self, tool_cfg: Dict[str, Any], system: SystemInfo) -> str:
        manager = system.preferred_manager
        adapter = package_managers.get_adapter(manager)
        if manager is None or adapter is None:
            return ""
        package = (tool_cfg.get("packages") or {}).get(manager)
        if not isinstance(package, dict):
            return "not packaged for %s" % (system.preferred.display_name if system.preferred else manager)
        argv = adapter.package_command(package, "install")
        if argv is None:
            return ""
        command = " ".join(argv)
        if adapter.requires_admin:
            return adapter.elevation_display(argv)
        return command

    # -- H6: package managers ---------------------------------------------- #
    def _check_package_managers(self, system: SystemInfo) -> List[Finding]:
        findings: List[Finding] = []
        available = system.available_managers()
        if not available:
            findings.append(
                Finding(
                    id="H6",
                    check="package-manager",
                    severity=Severity.ERROR,
                    title="No supported package manager found",
                    description="None of Homebrew, APT, DNF, winget or Chocolatey is on PATH.",
                    likely_cause="A minimal installation, or PATH does not include the manager's bin directory.",
                    remediation=(
                        "Install a package manager for %s, or install the eSim tools manually and "
                        "re-run the scan so they can be detected." % self._platform_label(system)
                    ),
                    evidence=[system.summary()],
                )
            )
            return findings

        if system.preferred_manager is None:
            findings.append(
                Finding(
                    id="H6",
                    check="package-manager",
                    severity=Severity.WARNING,
                    title="No native package manager for this distribution",
                    description="A package manager is present but none is native for %s." % system.os_name,
                    likely_cause="Uncommon distribution, or a manager installed outside its native OS.",
                    remediation="Verify that the configured package identifiers exist in the available manager.",
                    evidence=[manager.id for manager in available],
                )
            )

        unusable = [manager for manager in available if not manager.functional]
        if unusable:
            findings.append(
                Finding(
                    id="H6",
                    check="package-manager-health",
                    severity=Severity.WARNING,
                    title="Package manager installed but not functional",
                    description="The executable exists, but its version probe did not succeed.",
                    likely_cause="A partially installed manager or a broken shim on PATH.",
                    remediation="Repair the manager installation; the tool manager will not attempt installs through it.",
                    evidence=[
                        "%s: %s" % (manager.display_name, manager.functional_reason or "unknown reason")
                        for manager in unusable
                    ],
                )
            )
        return findings

    # -- H2 / H3 / H4: installations -------------------------------------- #
    def _check_broken_symlinks(self, reports: List[ToolReport]) -> List[Finding]:
        broken: List[InstallCandidate] = []
        tool_ids: List[str] = []
        for report in reports:
            for candidate in report.candidates:
                if candidate.broken_symlink:
                    broken.append(candidate)
                    tool_ids.append(report.tool_id)
        if not broken:
            return []
        return [
            Finding(
                id="H2",
                check="broken-symlink",
                severity=Severity.ERROR,
                title="%d broken symbolic link%s"
                % (len(broken), "" if len(broken) == 1 else "s"),
                description="A symlink exists but its target is missing.",
                likely_cause="The tool was removed or moved while its symlink remained, usually after an interrupted upgrade.",
                remediation=(
                    "Remove the stale symlink or reinstall the tool; the manager will not touch "
                    "system files on its own."
                ),
                evidence=[candidate.path for candidate in broken],
                tool_ids=sorted(set(tool_ids)),
            )
        ]

    def _check_path_conflicts(
        self, reports: List[ToolReport], system: Optional[SystemInfo] = None
    ) -> List[Finding]:
        findings: List[Finding] = []
        system = system or self.checker.system
        for report in reports:
            installs = self.checker.installs_for(report)
            if len(installs) < 2:
                continue

            # On macOS, /usr/bin/<tool> is normally an Apple Command Line Tools
            # shim. Two copies is expected, not a fault, so it is reported as
            # information and excluded from the integrity penalty.
            if system.os_family == "macos":
                shims = [candidate for candidate in installs if candidate.path.startswith("/usr/bin/")]
                if shims:
                    shim = shims[0]
                    others = [candidate for candidate in installs if candidate.path != shim.path]
                    findings.append(
                        Finding(
                            id="H4",
                            check="system-shim",
                            severity=Severity.INFO,
                            title="%s comes from Apple Command Line Tools and from %d other location%s"
                            % (report.name, len(others), "" if len(others) == 1 else "s"),
                            description=(
                                "macOS provides a system copy at %s (a Command Line Tools shim). "
                                "The other copy is separate, and PATH order decides which one runs."
                                % shim.path
                            ),
                            likely_cause=(
                                "A developer toolchain installed the same tool alongside the "
                                "system copy; this is normal on macOS."
                            ),
                            remediation=(
                                "No action is required. To pin a version deliberately, check "
                                "`which -a %s` and put the intended prefix first on PATH."
                                % (report.executable or report.tool_id)
                            ),
                            evidence=[
                                "%s (system shim) -> %s" % (shim.path, shim.version or "unknown")
                            ]
                            + [
                                "%s -> %s" % (candidate.path, candidate.version or "unknown")
                                for candidate in others[:4]
                            ],
                            tool_id=report.tool_id,
                            tool_ids=[report.tool_id],
                        )
                    )
                    continue

            versions = {candidate.version for candidate in installs if parse_version(candidate.version or "")}
            if len(versions) >= 2:
                findings.append(
                    Finding(
                        id="H4",
                        check="multiple-versions",
                        severity=Severity.WARNING,
                        title="Multiple versions of %s are installed" % report.name,
                        description="Different installations report different versions; PATH order decides which one runs.",
                        likely_cause="A second installation (another prefix, or a leftover from a previous install method).",
                        remediation=(
                            "Keep the installation provided by your package manager and remove or "
                            "de-prioritise the other one, then re-scan."
                        ),
                        evidence=["%s -> %s" % (c.path, c.version or "unknown") for c in installs[:5]],
                        tool_id=report.tool_id,
                        tool_ids=[report.tool_id],
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="H3",
                        check="path-conflict",
                        severity=Severity.WARNING,
                        title="PATH conflict for %s" % report.name,
                        description="The same executable is reachable through more than one directory.",
                        likely_cause="Duplicate copies of the tool, so behaviour depends on PATH order.",
                        remediation="Remove the duplicate, or make the intended prefix precede the other on PATH.",
                        evidence=[candidate.path for candidate in installs[:5]],
                        tool_id=report.tool_id,
                        tool_ids=[report.tool_id],
                    )
                )
        return findings

    # -- H5: environment --------------------------------------------------- #
    def _check_environment(self, config: Dict[str, Any], settings: Dict[str, Any]) -> List[Finding]:
        findings: List[Finding] = []
        environment = config.get("environment") or {}
        path_entries = [part for part in os.environ.get("PATH", "").split(os.pathsep) if part]

        missing_entries = [
            entry
            for entry in environment.get("PATH_PREPEND") or []
            if isinstance(entry, str) and not os.path.isdir(os.path.expanduser(entry))
        ]
        if missing_entries:
            findings.append(
                Finding(
                    id="H5",
                    check="environment",
                    severity=Severity.WARNING,
                    title="Configured PATH entries do not exist",
                    description="PATH_PREPEND lists directories that are missing on this machine.",
                    likely_cause="The directory was removed, or the configuration came from another machine.",
                    remediation="Fix or remove the entries in the Configuration editor.",
                    evidence=missing_entries[:5],
                )
            )

        inactive = [
            entry
            for entry in environment.get("PATH_PREPEND") or []
            if isinstance(entry, str)
            and os.path.isdir(os.path.expanduser(entry))
            and os.path.expanduser(entry) not in path_entries
        ]
        if inactive:
            findings.append(
                Finding(
                    id="H5",
                    check="environment",
                    severity=Severity.INFO,
                    title="Configured PATH entries are not active",
                    description="These directories exist but are not present in the current PATH.",
                    likely_cause="The dashboard process started before the entries were added.",
                    remediation="Add the directories to PATH in your shell profile and restart the manager.",
                    evidence=inactive[:5],
                )
            )

        missing_required = [
            name
            for name, spec in (environment.get("expected_env") or {}).items()
            if (spec or {}).get("required") and not os.environ.get(name)
        ]
        if missing_required:
            findings.append(
                Finding(
                    id="H5",
                    check="environment",
                    severity=Severity.WARNING,
                    title="Required environment variables are not set",
                    description="The configured workflow expects these variables in the environment.",
                    likely_cause="They are exported only in an interactive shell, not for this process.",
                    remediation="Export them in your shell profile and restart the manager.",
                    evidence=missing_required,
                )
            )

        broken_library_paths: List[str] = []
        for variable in ("PYTHONPATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"):
            raw = os.environ.get(variable)
            if not raw:
                continue
            for entry in raw.split(os.pathsep):
                if entry and not os.path.exists(os.path.expanduser(entry)):
                    broken_library_paths.append("%s: %s" % (variable, entry))
        if broken_library_paths:
            findings.append(
                Finding(
                    id="H5",
                    check="environment",
                    severity=Severity.WARNING,
                    title="Environment variables point at missing directories",
                    description="One or more entries in the runtime search paths do not exist.",
                    likely_cause="A stale export left over from a previous installation.",
                    remediation="Remove the stale entries from your shell profile and restart the manager.",
                    evidence=broken_library_paths[:5],
                )
            )
        return findings

    # -- H10: maintenance lifecycle ---------------------------------------- #
    def _check_maintenance(self, reports: List[ToolReport]) -> List[Finding]:
        findings: List[Finding] = []
        for report in reports:
            if not report.advisory:
                continue
            findings.append(
                Finding(
                    id="H10",
                    check="maintenance",
                    severity=Severity.WARNING,
                    title="%s %s is no longer maintained"
                    % (report.name, report.detected_version or ""),
                    description=report.advisory,
                    likely_cause="This release line has passed its upstream end-of-life date.",
                    remediation=(
                        "Install a supported version alongside it from your package manager, "
                        "then point the tool at the new executable. Do not replace the "
                        "Apple-managed system runtime."
                    ),
                    evidence=[
                        "%s at %s" % (report.detected_version or "unknown", report.path or "unknown path")
                    ],
                    tool_id=report.tool_id,
                    tool_ids=[report.tool_id],
                )
            )
        return findings

    # -- H7: permissions --------------------------------------------------- #
    def _check_permissions(self, reports: List[ToolReport]) -> List[Finding]:
        not_executable: List[str] = []
        unreadable_dirs: List[str] = []
        tool_ids: List[str] = []
        for report in reports:
            for candidate in report.candidates:
                if not candidate.exists:
                    continue
                if not os.access(candidate.path, os.X_OK):
                    not_executable.append(candidate.path)
                    tool_ids.append(report.tool_id)
                parent = os.path.dirname(candidate.path) or "."
                if not os.access(parent, os.R_OK | os.X_OK):
                    unreadable_dirs.append(parent)

        findings: List[Finding] = []
        if not_executable:
            findings.append(
                Finding(
                    id="H7",
                    check="permission",
                    severity=Severity.ERROR,
                    title="%d executable%s lack the execute permission"
                    % (len(not_executable), "" if len(not_executable) == 1 else "s"),
                    description="The file exists but cannot be executed by this user.",
                    likely_cause="A partial download, an extracted archive that lost permissions, or a restrictive umask.",
                    remediation="Reinstall through the package manager, or fix the permission deliberately.",
                    evidence=not_executable[:5],
                    tool_ids=sorted(set(tool_ids)),
                )
            )
        if unreadable_dirs:
            findings.append(
                Finding(
                    id="H7",
                    check="permission",
                    severity=Severity.WARNING,
                    title="Installation directories are not readable",
                    description="Some parent directories of installed executables cannot be listed.",
                    likely_cause="Directory permissions or ownership changed.",
                    remediation="Review ownership of the prefix; do not run the dashboard as root.",
                    evidence=sorted(set(unreadable_dirs))[:5],
                )
            )
        return findings

    # -- H8: architecture -------------------------------------------------- #
    def _check_architecture(self, reports: List[ToolReport], system: SystemInfo) -> List[Finding]:
        findings: List[Finding] = []
        if system.os_family == "windows":
            return findings
        file_tool = executor.is_available("file")
        if not file_tool:
            return findings
        for report in reports:
            path = report.real_path or report.path
            if not path or not os.path.exists(path):
                continue
            probe = self._probe(["file", "-b", path], timeout=8)
            text = (probe.stdout or "").lower()
            binary_arch: Optional[str] = None
            if "arm64" in text or "aarch64" in text:
                binary_arch = "arm64"
            elif "x86_64" in text or "x86-64" in text:
                binary_arch = "x86_64"
            if binary_arch is None:
                continue
            if system.arch == "arm64" and binary_arch == "x86_64":
                findings.append(
                    Finding(
                        id="H8",
                        check="architecture",
                        severity=Severity.WARNING,
                        title="%s is an x86_64 binary on an arm64 host" % report.name,
                        description="The executable runs through Rosetta 2 (or not at all if Rosetta is unavailable).",
                        likely_cause="An x86_64-only build was installed on Apple Silicon.",
                        remediation="Prefer a native arm64 build; reinstall from a package that publishes arm64 binaries.",
                        evidence=[path],
                        tool_id=report.tool_id,
                        tool_ids=[report.tool_id],
                    )
                )
            elif system.arch == "x86_64" and binary_arch == "arm64":
                findings.append(
                    Finding(
                        id="H8",
                        check="architecture",
                        severity=Severity.CRITICAL,
                        title="%s is an arm64 binary on an x86_64 host" % report.name,
                        description="The executable cannot run natively on this machine.",
                        likely_cause="The wrong package variant was installed.",
                        remediation="Remove it and install the x86_64 variant for this platform.",
                        evidence=[path],
                        tool_id=report.tool_id,
                        tool_ids=[report.tool_id],
                    )
                )
        return findings

    # -- H9: library conflicts --------------------------------------------- #
    def _check_libraries(self, system: SystemInfo) -> List[Finding]:
        if system.os_family == "windows":
            return []
        seen: Dict[str, List[str]] = {}
        count = 0
        for variable in ("DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"):
            for directory in (os.environ.get(variable) or "").split(os.pathsep):
                if not directory or count >= MAX_LIBRARY_ENTRIES:
                    continue
                path = Path(os.path.expanduser(directory))
                if not path.is_dir():
                    continue
                try:
                    entries = list(path.iterdir())
                except OSError:
                    continue
                for entry in entries:
                    if entry.suffix not in (".so", ".dylib") and ".so." not in entry.name:
                        continue
                    count += 1
                    seen.setdefault(entry.name, []).append(str(entry))
                    if count >= MAX_LIBRARY_ENTRIES:
                        break
        duplicates = {name: paths for name, paths in seen.items() if len(paths) > 1}
        if not duplicates:
            return []
        evidence: List[str] = []
        for name, paths in list(duplicates.items())[:5]:
            evidence.append("%s: %s" % (name, ", ".join(paths[:3])))
        return [
            Finding(
                id="H9",
                check="library-conflict",
                severity=Severity.INFO,
                title="%d shared librar%s appear in several directories"
                % (len(duplicates), "y" if len(duplicates) == 1 else "ies"),
                description="More than one copy of the same shared library is reachable.",
                likely_cause="Two toolchain prefixes export the same library name.",
                remediation="Ensure only one prefix contributes this library to the runtime search path.",
                evidence=evidence,
            )
        ]

    # -- helpers ----------------------------------------------------------- #
    @staticmethod
    def _dedupe(findings: List[Finding]) -> List[Finding]:
        """Merge findings that describe exactly the same problem."""

        merged: Dict[Any, Finding] = {}
        for finding in findings:
            key = (finding.id, finding.check, finding.title, finding.description, finding.severity.value)
            existing = merged.get(key)
            if existing is None:
                merged[key] = finding
                continue
            for path in finding.evidence:
                if path not in existing.evidence:
                    existing.evidence.append(path)
            for tool_id in finding.tool_ids:
                if tool_id not in existing.tool_ids:
                    existing.tool_ids.append(tool_id)
        return list(merged.values())


TupleLike = Any


def finding_for_tool(report: HealthReport, tool_id: str) -> List[Dict[str, Any]]:
    return [finding.to_dict() for finding in report.findings if finding.relates_to(tool_id)]


def summarize_counts(report: HealthReport) -> Dict[str, int]:
    counts = dict(report.counts)
    for severity in Severity:
        counts.setdefault(severity.value, 0)
    return counts


def scan_environment_variables() -> Dict[str, bool]:
    """Small helper used by the dashboard to show which eSim variables exist."""

    interesting = ("PATH", "PYTHONPATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "NGSPICE_INPUT_DIR")
    return {name: bool(os.environ.get(name)) for name in interesting}
