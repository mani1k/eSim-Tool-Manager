"""Typed domain model shared by every layer of the manager.

This module contains only data structures and enums: no I/O, no subprocess and
no Flask.  Every service speaks in these types, which keeps the API layer free
of ad-hoc dictionaries and makes the contracts testable.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #
class ToolStatus(str, Enum):
    """Static inspection result for a tool.

    ``OPTIONAL_MISSING`` exists so an optional tool that is absent is not
    reported with the same weight as a required one. ``UPDATE_AVAILABLE`` means
    "works, but below the recommended version" — it is not a failure.
    """

    HEALTHY = "HEALTHY"
    UPDATE_AVAILABLE = "UPDATE_AVAILABLE"
    INCOMPATIBLE = "INCOMPATIBLE"
    NOT_INSTALLED = "NOT_INSTALLED"
    OPTIONAL_MISSING = "OPTIONAL_MISSING"
    VERSION_UNKNOWN = "VERSION_UNKNOWN"
    DETECTION_ERROR = "DETECTION_ERROR"

    @property
    def is_installed(self) -> bool:
        return self not in (
            ToolStatus.NOT_INSTALLED,
            ToolStatus.OPTIONAL_MISSING,
            ToolStatus.DETECTION_ERROR,
        )

    @property
    def is_present(self) -> bool:
        """True when an executable was actually found (even with an unknown version)."""

        return self not in (
            ToolStatus.NOT_INSTALLED,
            ToolStatus.OPTIONAL_MISSING,
            ToolStatus.DETECTION_ERROR,
        )


class RuntimeStatus(str, Enum):
    """Transient state derived from the job engine, not from detection."""

    INSTALLING = "INSTALLING"
    UPDATING = "UPDATING"
    SIMULATED = "SIMULATED"
    FAILED = "FAILED"

    @property
    def is_transient(self) -> bool:
        return self in (RuntimeStatus.INSTALLING, RuntimeStatus.UPDATING)


class ExecutionMode(str, Enum):
    """Whether a plan is allowed to touch the host."""

    DRY_RUN = "dry_run"
    LIVE = "live"

    @classmethod
    def parse(cls, value: Any) -> "ExecutionMode":
        if isinstance(value, cls):
            return value
        key = str(value if value is not None else "").strip().lower().replace("-", "_")
        if key in ("dry_run", "dryrun", "dry", "simulate", "simulation"):
            return cls.DRY_RUN
        if key in ("live", "real", "execute"):
            return cls.LIVE
        raise ValueError(
            "unsupported execution mode %r (expected 'dry_run' or 'live')" % (value,)
        )

    @property
    def is_live(self) -> bool:
        return self is ExecutionMode.LIVE


class PrivilegePolicy(str, Enum):
    """How privileged package managers are treated.

    Automated elevation is never supported: ``MANUAL`` surfaces the exact
    command for the user to run and ``FORBID`` refuses the operation entirely.
    """

    MANUAL = "manual"
    FORBID = "forbid"

    @classmethod
    def parse(cls, value: Any) -> "PrivilegePolicy":
        if isinstance(value, cls):
            return value
        key = str(value if value is not None else "manual").strip().lower()
        if key in ("manual", "prompt", "user", "ask"):
            return cls.MANUAL
        if key in ("forbid", "forbidden", "disabled", "deny", "never"):
            return cls.FORBID
        raise ValueError("unsupported privilege policy %r" % (value,))


class VersionPolicy(str, Enum):
    """What counts as an acceptable installed version."""

    RECOMMENDED = "recommended"  # HEALTHY only when the recommended version is met
    MINIMUM = "minimum"  # HEALTHY as soon as the minimum is met

    @classmethod
    def parse(cls, value: Any) -> "VersionPolicy":
        if isinstance(value, cls):
            return value
        key = str(value if value is not None else "recommended").strip().lower()
        if key in ("recommended", "recommend", "target"):
            return cls.RECOMMENDED
        if key in ("minimum", "min", "required"):
            return cls.MINIMUM
        raise ValueError("unsupported version policy %r" % (value,))


class JobState(str, Enum):
    """Lifecycle of a background operation."""

    QUEUED = "queued"
    RUNNING = "running"
    SIMULATED = "simulated"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"
    NEEDS_ELEVATION = "needs_elevation"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in (
            JobState.SIMULATED,
            JobState.SUCCEEDED,
            JobState.FAILED,
            JobState.BLOCKED,
            JobState.NEEDS_ELEVATION,
            JobState.TIMEOUT,
            JobState.CANCELLED,
        )


class Severity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class HealthVerdict(str, Enum):
    """Overall environment verdict, independent of the numeric score.

    The score can look high while a required dependency is missing, so the
    verdict is what the dashboard colours and headlines.
    """

    HEALTHY = "healthy"
    SETUP_NEEDED = "setup_needed"
    ATTENTION_REQUIRED = "attention_required"
    CRITICAL = "critical"

    @property
    def label(self) -> str:
        return {
            HealthVerdict.HEALTHY: "Healthy",
            HealthVerdict.SETUP_NEEDED: "Setup needed",
            HealthVerdict.ATTENTION_REQUIRED: "Attention required",
            HealthVerdict.CRITICAL: "Critical",
        }[self]


SEVERITY_RANK = {
    Severity.INFO: 1,
    Severity.WARNING: 2,
    Severity.ERROR: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_WEIGHT = {
    Severity.CRITICAL: 30,
    Severity.ERROR: 15,
    Severity.WARNING: 5,
    Severity.INFO: 1,
}


class ErrorCategory(str, Enum):
    """Deterministic categories produced by the error diagnostician."""

    COMMAND_NOT_FOUND = "COMMAND_NOT_FOUND"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    PACKAGE_UNAVAILABLE = "PACKAGE_UNAVAILABLE"
    NETWORK_FAILURE = "NETWORK_FAILURE"
    DEPENDENCY_CONFLICT = "DEPENDENCY_CONFLICT"
    VERSION_MISMATCH = "VERSION_MISMATCH"
    REPOSITORY_ERROR = "REPOSITORY_ERROR"
    TIMEOUT = "TIMEOUT"
    ARCHITECTURE_INCOMPATIBLE = "ARCHITECTURE_INCOMPATIBLE"
    DISK_SPACE = "DISK_SPACE"
    UNKNOWN = "UNKNOWN"


# --------------------------------------------------------------------------- #
# Serialization helper
# --------------------------------------------------------------------------- #
def to_jsonable(value: Any) -> Any:
    """Recursively convert dataclasses and enums into JSON-safe primitives."""

    # Enums must be checked before primitives: str-mixin enums are ``str``
    # instances, and callers expect the plain value ("NOT_INSTALLED"), not the
    # member (``ToolStatus.NOT_INSTALLED``), in Python as well as in JSON.
    if isinstance(value, Enum):
        return value.value
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: to_jsonable(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [to_jsonable(v) for v in value]
    return str(value)


# --------------------------------------------------------------------------- #
# System description
# --------------------------------------------------------------------------- #
@dataclass
class PackageManagerInfo:
    id: str
    display_name: str
    executable: Optional[str] = None
    available: bool = False
    version: Optional[str] = None
    path: Optional[str] = None
    native_for_os: bool = False
    requires_admin: bool = False
    note: str = ""
    functional: bool = False
    functional_reason: str = ""
    index_update_hint: str = ""

    @property
    def label(self) -> str:
        return self.display_name


@dataclass
class SystemInfo:
    os_family: str
    os_name: str
    os_version: str
    os_build: str = ""
    kernel: str = ""
    arch: str = "unknown"
    arch_raw: str = "unknown"
    python_version: str = ""
    is_rosetta: bool = False
    is_wsl: bool = False
    distro_id: str = ""
    distro_like: str = ""
    managers: List[PackageManagerInfo] = field(default_factory=list)
    preferred_manager: Optional[str] = None
    detected_at: str = ""

    def manager(self, manager_id: Optional[str]) -> Optional[PackageManagerInfo]:
        if not manager_id:
            return None
        for manager in self.managers:
            if manager.id == manager_id:
                return manager
        return None

    def available_managers(self) -> List[PackageManagerInfo]:
        return [m for m in self.managers if m.available]

    @property
    def preferred(self) -> Optional[PackageManagerInfo]:
        return self.manager(self.preferred_manager)

    def summary(self) -> str:
        return "%s %s (%s)" % (self.os_name, self.os_version, self.arch)


# --------------------------------------------------------------------------- #
# Tool inspection
# --------------------------------------------------------------------------- #
@dataclass
class InstallCandidate:
    """A concrete file on disk that may provide a tool executable."""

    path: str
    real_path: str = ""
    exists: bool = False
    is_symlink: bool = False
    broken_symlink: bool = False
    version: Optional[str] = None
    executable: bool = True
    source: str = "PATH"


@dataclass
class ToolReport:
    tool_id: str
    name: str
    status: ToolStatus
    required: bool = True
    category: str = "core"
    detected_version: Optional[str] = None
    detected_version_raw: Optional[str] = None
    min_version: Optional[str] = None
    recommended_version: Optional[str] = None
    policy: str = VersionPolicy.RECOMMENDED.value
    executable: Optional[str] = None
    path: Optional[str] = None
    real_path: Optional[str] = None
    installs: List[InstallCandidate] = field(default_factory=list)
    candidates: List[InstallCandidate] = field(default_factory=list)
    probe_command: Optional[List[str]] = None
    probe_output: str = ""
    probe_duration_ms: int = 0
    checked_at: str = ""
    reason: str = ""
    notes: str = ""
    manager: Optional[str] = None
    package_available: Optional[bool] = None
    requires_admin: bool = False
    runtime_status: Optional[str] = None
    runtime_action: Optional[str] = None
    runtime_job_id: Optional[str] = None
    advisory: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = to_jsonable(self)
        # The card shows one status; detection wins unless a job is in flight.
        data["display_status"] = self.runtime_status or self.status.value
        return data


@dataclass
class PlannedCommand:
    step: int
    description: str
    argv: List[str]
    privileged: bool = False
    timeout_seconds: int = 900

    @property
    def display(self) -> str:
        return " ".join(self.argv)


@dataclass
class OperationPlan:
    tool_id: str
    tool_name: str
    action: str
    mode: str = ""
    manager: Optional[str] = None
    manager_display: Optional[str] = None
    commands: List[PlannedCommand] = field(default_factory=list)
    blocked: bool = False
    block_reason: str = ""
    block_code: str = ""
    needs_elevation: bool = False
    requires_admin: bool = False
    privilege_policy: str = PrivilegePolicy.MANUAL.value
    elevation_commands: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = to_jsonable(self)
        data["display_commands"] = [c.display for c in self.commands]
        return data


@dataclass
class ExecutionResult:
    step: int = 0
    argv: List[str] = field(default_factory=list)
    mode: str = ExecutionMode.DRY_RUN.value
    simulated: bool = False
    executed: bool = False
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: Optional[str] = None
    duration_ms: int = 0

    @property
    def ok(self) -> bool:
        return (
            self.executed
            and not self.timed_out
            and self.error is None
            and self.exit_code == 0
        )

    @property
    def combined_output(self) -> str:
        parts = [p for p in (self.stdout, self.stderr) if p]
        return "\n".join(parts).strip()

    def to_dict(self) -> Dict[str, Any]:
        data = to_jsonable(self)
        data["ok"] = self.ok
        return data


# --------------------------------------------------------------------------- #
# Diagnosis and health
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    id: str
    severity: Severity
    title: str
    description: str = ""
    likely_cause: str = ""
    remediation: str = ""
    evidence: List[str] = field(default_factory=list)
    tool_id: Optional[str] = None
    tool_ids: List[str] = field(default_factory=list)
    check: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return to_jsonable(self)

    def relates_to(self, tool_id: str) -> bool:
        return tool_id == self.tool_id or tool_id in self.tool_ids


@dataclass
class HealthComponent:
    """One weighted contributor to the health score."""

    id: str
    label: str
    weight: int
    ratio: float
    points: float
    detail: str = ""


@dataclass
class HealthReport:
    score: int = 100
    components: List[HealthComponent] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    checked_at: str = ""
    system_summary: str = ""
    checks_run: int = 0
    verdict: str = HealthVerdict.HEALTHY.value
    verdict_label: str = HealthVerdict.HEALTHY.label
    verdict_reason: str = ""
    missing_required: int = 0
    missing_optional: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return to_jsonable(self)


@dataclass
class Diagnosis:
    category: ErrorCategory
    severity: Severity = Severity.ERROR
    summary: str = ""
    original_message: str = ""
    likely_cause: str = ""
    suggested_resolution: List[str] = field(default_factory=list)
    matched_rule: str = ""
    tool_id: Optional[str] = None
    tool_name: Optional[str] = None
    manager: Optional[str] = None
    command: List[str] = field(default_factory=list)
    exit_code: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return to_jsonable(self)
