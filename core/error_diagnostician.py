"""Deterministic, rule-based analysis of installation and execution failures.

The engine never guesses with a language model: an ordered table of regular
expressions maps captured output onto a fixed category, then expands a
cause/resolution template with the tool and package manager in play.  The first
matching rule wins, which makes the output reproducible and testable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.models import Diagnosis, ErrorCategory, ExecutionResult, Severity


@dataclass(frozen=True)
class Rule:
    name: str
    category: ErrorCategory
    severity: Severity
    patterns: Tuple[str, ...]
    cause: str
    resolution: Tuple[str, ...]

    def compiled(self) -> Tuple[re.Pattern, ...]:
        return tuple(re.compile(pattern, re.IGNORECASE | re.MULTILINE) for pattern in self.patterns)


RULES: Tuple[Rule, ...] = (
    Rule(
        name="architecture",
        category=ErrorCategory.ARCHITECTURE_INCOMPATIBLE,
        severity=Severity.CRITICAL,
        patterns=(
            r"bad cpu type",
            r"incompatible architecture",
            r"wrong architecture",
            r"no matching distribution",
            r"unsupported architecture",
            r"exec format error",
            r"cannot execute binary file",
            r"built for (?:x86_64|arm64)",
        ),
        cause=(
            "The package or executable was built for a different CPU architecture than this host "
            "(for example an x86_64 build on Apple Silicon without Rosetta, or an arm64 build on x86_64)."
        ),
        resolution=(
            "Confirm the host architecture on the System panel before installing {tool}.",
            "Prefer a native build for this architecture; on macOS Apple Silicon avoid formulae or "
            "casks that only publish x86_64 binaries.",
            "If the package is genuinely unavailable for {exe}, install it from source or use an "
            "officially supported alternative rather than forcing the other architecture.",
        ),
    ),
    Rule(
        name="permission",
        category=ErrorCategory.PERMISSION_DENIED,
        severity=Severity.ERROR,
        patterns=(
            r"permission denied",
            r"operation not permitted",
            r"must be run as root",
            r"are you root",
            r"requires? (?:administrator|root|sudo)",
            r"elevated (?:shell|privileges)",
            r"access denied",
        ),
        cause=(
            "The command needed write access to a location the current user cannot modify; "
            "{manager} may require administrator privileges for this operation."
        ),
        resolution=(
            "The manager never escalates privileges itself. Copy the exact command from the plan "
            "and run it in a terminal where you can approve administrator access.",
            "Homebrew installs into a user-writable prefix and normally needs no elevation; if it "
            "does, check the ownership of the Homebrew prefix.",
            "Never run the whole dashboard as root: only the single package-manager command needs it.",
        ),
    ),
    Rule(
        name="network",
        category=ErrorCategory.NETWORK_FAILURE,
        severity=Severity.ERROR,
        patterns=(
            r"could not resolve host",
            r"could not resolve proxy",
            r"connection timed out",
            r"connection refused",
            r"network is unreachable",
            r"temporary failure in name resolution",
            r"failed to download",
            r"unable to download",
            r"ssl(?: certificate)? (?:problem|error)",
            r"curl: \(\d+\)",
            r"could not connect to",
            r"operation too slow",
        ),
        cause=(
            "The download step could not reach the package index or mirror, so no package data "
            "was retrieved. This is usually a connectivity, proxy or certificate issue."
        ),
        resolution=(
            "Check connectivity: `curl -I https://{manager_host}` or open a browser to the same host.",
            "If you are behind a proxy or VPN, make sure the proxy environment variables are set "
            "for the shell that runs the manager.",
            "Retry the operation; transient mirror failures are common. If it keeps failing, "
            "update the package index first (for example `brew update`).",
        ),
    ),
    Rule(
        name="repository",
        category=ErrorCategory.REPOSITORY_ERROR,
        severity=Severity.ERROR,
        patterns=(
            r"failed to fetch",
            r"repository .* (?:is )?not (?:found|available)",
            r"gpg error",
            r"public key is not available",
            r"some index files failed to download",
            r"unable to locate package",
            r"cask .* not found",
            r"no formulae? .* found",
            r"error: tap",
            r"404 not found",
            r"package index",
        ),
        cause=(
            "The package index used by {manager} is missing, stale or does not contain {tool}."
        ),
        resolution=(
            "Refresh the package index (for example `brew update`, `apt-get update` or `dnf makecache`).",
            "Verify that the package name configured for {manager} is correct for this distribution.",
            "If the package lives in a third-party tap or repository, add that repository manually "
            "after reviewing it — the tool manager will not add repositories on its own.",
        ),
    ),
    Rule(
        name="dependency-conflict",
        category=ErrorCategory.DEPENDENCY_CONFLICT,
        severity=Severity.ERROR,
        patterns=(
            r"conflicts with",
            r"unmet dependencies",
            r"held packages",
            r"breaks:",
            r"nothing provides",
            r"dependency resolution",
            r"is already installed and is a dependency",
            r"cannot install .* because",
        ),
        cause=(
            "Another installed package constrains this installation, so the resolver could not "
            "produce a consistent set of versions."
        ),
        resolution=(
            "Read the constraint printed above; it usually names the conflicting package.",
            "Resolve the conflict deliberately (upgrade the conflicting package or remove it) "
            "rather than forcing the install.",
            "Re-run the dry-run afterwards to confirm the plan before executing it.",
        ),
    ),
    Rule(
        name="package-unavailable",
        category=ErrorCategory.PACKAGE_UNAVAILABLE,
        severity=Severity.WARNING,
        patterns=(
            r"no available formula",
            r"no candidate",
            r"package .* not found",
            r"unknown package",
            r"no such package",
            r"not available for",
            r"cannot be found in the repository",
            r"invalid package",
        ),
        cause=(
            "{tool} is probably not packaged under that identifier for {manager}, or the identifier "
            "differs on this platform."
        ),
        resolution=(
            "Check the package identifier configured for {manager} in the Configuration editor.",
            "Package names are platform specific; the same tool often has a different identifier "
            "per manager.",
            "If no supported manager provides {tool}, install it manually from upstream and re-run "
            "the scan so the manager can detect it.",
        ),
    ),
    Rule(
        name="command-not-found",
        category=ErrorCategory.COMMAND_NOT_FOUND,
        severity=Severity.ERROR,
        patterns=(
            r"command not found",
            r"not recognized as an internal or external command",
            r"no such file or directory",
            r"executable file not found",
        ),
        cause=(
            "The executable could not be located. Either the tool is not installed, or the "
            "package manager binary itself is missing from PATH."
        ),
        resolution=(
            "Confirm {exe} exists and is on PATH (`which {exe}` / `where {exe}`).",
            "If the tool is installed in a non-standard prefix, set an explicit path override in "
            "the configuration for {tool}.",
            "If the package manager binary is missing, install it first; the manager will not do "
            "that for you.",
        ),
    ),
    Rule(
        name="version-mismatch",
        category=ErrorCategory.VERSION_MISMATCH,
        severity=Severity.WARNING,
        patterns=(
            r"requires? .*version",
            r"version .* is too old",
            r"unsatisfied version requirement",
            r"requires at least",
            r"minimum version",
            r"incompatible version",
        ),
        cause=(
            "The installed version does not satisfy the version required by another component "
            "or by the configured minimum."
        ),
        resolution=(
            "Compare the detected version with the minimum recorded for {tool} in the dashboard.",
            "Update the tool through the manager, or pin a compatible version deliberately.",
            "If the detected version is already sufficient, the requirement may come from a "
            "different installation found earlier on PATH.",
        ),
    ),
    Rule(
        name="disk-space",
        category=ErrorCategory.DISK_SPACE,
        severity=Severity.ERROR,
        patterns=(
            r"no space left",
            r"not enough (?:free )?space",
            r"disk quota exceeded",
            r"insufficient disk space",
        ),
        cause="The filesystem holding the package cache or install prefix is full.",
        resolution=(
            "Free space on the volume that holds the package cache and install prefix.",
            "Clear stale package-manager caches (for example `brew cleanup`) and retry.",
        ),
    ),
)

_COMPILED_RULES: Tuple[Tuple[Rule, Tuple[re.Pattern, ...]], ...] = tuple(
    (rule, rule.compiled()) for rule in RULES
)

CATEGORY_SUMMARY = {
    ErrorCategory.ARCHITECTURE_INCOMPATIBLE: "Architecture mismatch",
    ErrorCategory.PERMISSION_DENIED: "Permission denied",
    ErrorCategory.NETWORK_FAILURE: "Network failure",
    ErrorCategory.REPOSITORY_ERROR: "Repository or package index problem",
    ErrorCategory.DEPENDENCY_CONFLICT: "Dependency conflict",
    ErrorCategory.PACKAGE_UNAVAILABLE: "Package not available",
    ErrorCategory.COMMAND_NOT_FOUND: "Command not found",
    ErrorCategory.VERSION_MISMATCH: "Version mismatch",
    ErrorCategory.DISK_SPACE: "Not enough disk space",
    ErrorCategory.TIMEOUT: "Operation timed out",
    ErrorCategory.UNKNOWN: "Unrecognised failure",
}

MANAGER_HOSTS = {
    "homebrew": "formulae.brew.sh",
    "apt": "archive.ubuntu.com",
    "dnf": "download.fedoraproject.org",
    "winget": "cdn.winget.microsoft.com",
    "chocolatey": "community.chocolatey.org",
}


def _context(
    tool_id: Optional[str],
    tool_name: Optional[str],
    manager: Optional[str],
    command: Optional[List[str]],
) -> Dict[str, str]:
    executable = "the executable"
    if command:
        executable = str(command[0])
    manager_label = manager or "your package manager"
    return {
        "tool": tool_name or tool_id or "this tool",
        "manager": manager_label,
        "exe": executable,
        "manager_host": MANAGER_HOSTS.get(manager or "", "the package index"),
    }


def _format(template: str, context: Dict[str, str]) -> str:
    try:
        return template.format(**context)
    except (KeyError, IndexError, ValueError):
        return template


def _build(
    rule: Optional[Rule],
    text: str,
    exit_code: Optional[int],
    context: Dict[str, str],
    tool_id: Optional[str],
    tool_name: Optional[str],
    manager: Optional[str],
    command: Optional[List[str]],
    severity_override: Optional[Severity] = None,
    category: Optional[ErrorCategory] = None,
    summary: Optional[str] = None,
) -> Diagnosis:
    resolved_category = category or (rule.category if rule else ErrorCategory.UNKNOWN)
    resolved_severity = severity_override or (rule.severity if rule else Severity.ERROR)
    cause = _format(rule.cause, context) if rule else "No known rule matched this output."
    resolution = (
        [_format(item, context) for item in rule.resolution]
        if rule
        else [
            "Read the full output above; it is preserved verbatim in the audit log.",
            "Run the operation in dry-run mode to review the exact command that failed.",
            "Check the Health Doctor panel for related environment problems.",
        ]
    )
    return Diagnosis(
        category=resolved_category,
        severity=resolved_severity,
        summary=summary or CATEGORY_SUMMARY.get(resolved_category, resolved_category.value),
        original_message=(text or "").strip()[:4000],
        likely_cause=cause,
        suggested_resolution=resolution,
        matched_rule=(rule.name if rule else "none"),
        tool_id=tool_id,
        tool_name=tool_name,
        manager=manager,
        command=list(command or []),
        exit_code=exit_code,
    )


def diagnose(
    stderr: str = "",
    stdout: str = "",
    exit_code: Optional[int] = None,
    timed_out: bool = False,
    error: Optional[str] = None,
    tool_id: Optional[str] = None,
    tool_name: Optional[str] = None,
    manager: Optional[str] = None,
    command: Optional[List[str]] = None,
) -> Diagnosis:
    """Classify a failure using the ordered rule table."""

    context = _context(tool_id, tool_name, manager, command)
    text = "\n".join(part for part in (stderr, stdout, error or "") if part).strip()

    if timed_out:
        diagnosis = _build(
            None,
            text or "the command exceeded its timeout",
            exit_code,
            context,
            tool_id,
            tool_name,
            manager,
            command,
            severity_override=Severity.ERROR,
            category=ErrorCategory.TIMEOUT,
            summary="Operation timed out",
        )
        diagnosis.matched_rule = "timeout"
        diagnosis.likely_cause = (
            "The command did not finish within the configured timeout. Slow networks, a locked "
            "package database or an interactive prompt are the usual reasons."
        )
        diagnosis.suggested_resolution = [
            "Retry once; transient network slowness is common.",
            "Close any other package-manager process that could hold a lock.",
            "Increase operation_timeout_seconds in the configuration if this host is genuinely slow.",
        ]
        return diagnosis

    for rule, patterns in _COMPILED_RULES:
        for pattern in patterns:
            if pattern.search(text):
                return _build(rule, text, exit_code, context, tool_id, tool_name, manager, command)

    if exit_code == 0 and not error:
        diagnosis = _build(
            None,
            text,
            exit_code,
            context,
            tool_id,
            tool_name,
            manager,
            command,
            severity_override=Severity.INFO,
            summary="No failure detected",
        )
        diagnosis.likely_cause = "The command exited successfully, so no failure rule applies."
        diagnosis.suggested_resolution = ["No action required."]
        return diagnosis

    return _build(None, text, exit_code, context, tool_id, tool_name, manager, command)


def diagnose_result(
    result: ExecutionResult,
    tool_id: Optional[str] = None,
    tool_name: Optional[str] = None,
    manager: Optional[str] = None,
) -> Diagnosis:
    """Convenience wrapper around :func:`diagnose` for an execution result."""

    return diagnose(
        stderr=result.stderr,
        stdout=result.stdout,
        exit_code=result.exit_code,
        timed_out=result.timed_out,
        error=result.error,
        tool_id=tool_id,
        tool_name=tool_name,
        manager=manager,
        command=result.argv,
    )


def known_categories() -> List[Dict[str, Any]]:
    """Documentation helper: the rule table as JSON-serialisable data."""

    return [
        {
            "rule": rule.name,
            "category": rule.category.value,
            "severity": rule.severity.value,
            "patterns": list(rule.patterns),
        }
        for rule in RULES
    ]
