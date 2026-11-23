"""Installation and update orchestration.

``ToolManager`` owns the only end-to-end mutation workflow:

    configuration  ->  plan  ->  executor  ->  fresh rescan  ->  diagnosis

It never runs a command itself (the executor does), never decides concurrency
(the job manager does) and never invents a result: a live operation is only
reported as succeeded after a *fresh* dependency scan proves the tool is now
detectable.

Package-manager specifics come from :mod:`core.package_managers` adapters, so
adding a manager never requires editing this module.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from core import executor, os_detector, package_managers, privileges
from core.config_manager import ConfigManager
from core.dependency_checker import DependencyChecker
from core.error_diagnostician import diagnose_result
from core.logger import ManagerLogger, get_logger
from core.models import (
    Diagnosis,
    ErrorCategory,
    ExecutionMode,
    JobState,
    OperationPlan,
    PlannedCommand,
    PrivilegePolicy,
    Severity,
    SystemInfo,
    ToolReport,
    ToolStatus,
    to_jsonable,
)

SUPPORTED_ACTIONS = ("install", "update")


class ToolManager:
    """Builds and executes install/update plans."""

    def __init__(
        self,
        config: Optional[ConfigManager] = None,
        checker: Optional[DependencyChecker] = None,
        logger: Optional[ManagerLogger] = None,
        system_provider: Optional[Any] = None,
        elevation_check: Optional[Any] = None,
    ) -> None:
        self.config = config or ConfigManager()
        self.checker = checker or DependencyChecker()
        self.logger = logger or get_logger()
        self._system_provider = system_provider or os_detector.detect_system
        self._elevation_check = elevation_check or privileges.is_elevated

    # -- system ------------------------------------------------------------ #
    def is_already_elevated(self) -> bool:
        """Best-effort, fail-closed check of the *current* process only.

        This never requests or grants privileges; it only lets an approved
        privileged command run as-is when the operator already started the
        manager with administrator rights.
        """

        try:
            return bool(self._elevation_check())
        except Exception:  # pragma: no cover - defensive
            return False

    def system(self, refresh: bool = False) -> SystemInfo:
        if refresh:
            os_detector.reset_cache()
            self.checker.reset_system(None)
        return self._system_provider(refresh=refresh)

    # -- planning ---------------------------------------------------------- #
    def build_plan(
        self,
        tool_cfg: Dict[str, Any],
        action: str,
        system: Optional[SystemInfo] = None,
        settings: Optional[Dict[str, Any]] = None,
        before_report: Optional[ToolReport] = None,
    ) -> OperationPlan:
        """Turn configuration into a reviewable list of commands.

        Planning is pure: it reads state and returns an :class:`OperationPlan`.
        Nothing is executed here, which is what makes the dry-run preview and
        the confirmation dialog trustworthy.
        """

        if action not in SUPPORTED_ACTIONS:
            raise ValueError("unsupported action %r" % (action,))

        settings = settings or self.config.get_settings()
        system = system or self.system()
        tool_id = str(tool_cfg.get("id") or "unknown")
        tool_name = str(tool_cfg.get("name") or tool_id)
        plan = OperationPlan(tool_id=tool_id, tool_name=tool_name, action=action)

        manager = system.preferred_manager
        adapter = package_managers.get_adapter(manager)
        if adapter is None:
            plan.blocked = True
            plan.block_code = "NO_PACKAGE_MANAGER"
            plan.block_reason = (
                "No supported package manager was detected on this host. "
                "Install Homebrew, APT, DNF, winget or Chocolatey first, or install %s manually." % tool_name
            )
            return plan

        manager_info = system.manager(manager)
        plan.manager = manager
        plan.manager_display = manager_info.display_name if manager_info else adapter.display_name

        if manager_info is not None and not manager_info.functional:
            plan.blocked = True
            plan.block_code = "PACKAGE_MANAGER_UNUSABLE"
            plan.block_reason = "%s was found but is not usable: %s" % (
                manager_info.display_name,
                manager_info.functional_reason or "version probe failed",
            )
            return plan

        if action == "update" and before_report is not None and not before_report.status.is_present:
            plan.blocked = True
            plan.block_code = "NOT_INSTALLED"
            plan.block_reason = "%s is not installed, so there is nothing to update. Use Install instead." % tool_name
            return plan

        packages = tool_cfg.get("packages") or {}
        package = packages.get(manager)
        if not isinstance(package, dict):
            configured_for = [name for name, spec in packages.items() if isinstance(spec, dict)]
            plan.blocked = True
            plan.block_code = "PACKAGE_UNAVAILABLE"
            plan.block_reason = (
                "%s is not configured for %s. Configured for: %s."
                % (
                    tool_name,
                    plan.manager_display,
                    ", ".join(configured_for) if configured_for else "no package manager",
                )
            )
            plan.warnings.append(
                "Package identifiers are platform specific; add a %r entry to config/tools_config.json "
                "if the package exists under a different name." % manager
            )
            return plan

        argv = adapter.package_command(package, action)
        if action == "update" and argv is None:
            argv = adapter.package_command(package, "install")
            if argv is not None:
                plan.warnings.append(
                    "No dedicated update command is configured for %s; falling back to the install command."
                    % manager
                )
        if argv is None:
            plan.blocked = True
            plan.block_code = "PACKAGE_UNAVAILABLE"
            plan.block_reason = "No %s command is configured for %s in %s." % (
                "update" if action == "update" else "install",
                tool_name,
                manager,
            )
            return plan

        validation_errors = adapter.validate_command(argv, "plan.%s" % action)
        if validation_errors:
            plan.blocked = True
            plan.block_code = "COMMAND_REJECTED"
            plan.block_reason = "The configured command failed safety validation: %s" % "; ".join(
                error["message"] for error in validation_errors
            )
            return plan

        timeout = 900
        try:
            timeout = max(10, int(settings.get("operation_timeout_seconds") or 900))
        except (TypeError, ValueError):
            timeout = 900

        privileged = adapter.effective_privilege(package)
        plan.requires_admin = privileged
        try:
            policy = PrivilegePolicy.parse(settings.get("privilege_policy", PrivilegePolicy.MANUAL.value))
        except ValueError:
            policy = PrivilegePolicy.MANUAL
        plan.privilege_policy = policy.value

        plan.commands = [
            PlannedCommand(
                step=1,
                description="%s %s with %s" % (action.capitalize(), tool_name, plan.manager_display),
                argv=argv,
                privileged=privileged,
                timeout_seconds=timeout,
            )
        ]

        if privileged and policy is PrivilegePolicy.FORBID:
            plan.blocked = True
            plan.block_code = "PRIVILEGE_FORBIDDEN"
            plan.block_reason = (
                "%s requires administrator privileges (%s), and settings.privilege_policy is "
                '"forbid". Set it to "manual" to receive the command for your own approval, or '
                "install the tool another way." % (plan.manager_display, " ".join(argv))
            )
            return plan

        if privileged and self.is_already_elevated():
            # The process already holds administrator rights, so the approved
            # command can run as-is.  Live execution still requires the usual
            # configuration flag and explicit confirmation.
            plan.needs_elevation = False
            plan.elevation_commands = []
            plan.warnings.append(
                "%s requires administrator privileges; this manager is already running elevated, "
                "so the approved command runs as-is. Privileges are never requested or raised by "
                "the manager itself." % plan.manager_display
            )
        elif privileged:
            plan.needs_elevation = True
            plan.elevation_commands = [adapter.elevation_display(argv)]
            plan.warnings.append(
                "%s requires administrator privileges. The manager never escalates on its own: run "
                "this in a terminal where you can approve it yourself." % plan.manager_display
            )
        return plan

    # -- execution --------------------------------------------------------- #
    def execute(
        self,
        plan: OperationPlan,
        mode: ExecutionMode,
        tool_cfg: Optional[Dict[str, Any]] = None,
        before_report: Optional[ToolReport] = None,
        on_event: Optional[Any] = None,
        cancel_event: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Execute a plan (or simulate it) and verify the outcome."""

        emit = on_event or (lambda **_: None)
        plan.mode = mode.value

        emit(
            level="INFO",
            event="plan_ready",
            message="Plan ready: %s %s via %s (%d step%s, mode=%s)"
            % (
                plan.action,
                plan.tool_name,
                plan.manager_display or "no package manager",
                len(plan.commands),
                "" if len(plan.commands) == 1 else "s",
                mode.value,
            ),
            plan=plan.to_dict(),
        )
        for command in plan.commands:
            emit(
                level="INFO",
                event="planned_command",
                message="Step %d — %s" % (command.step, command.display),
                command=command.argv,
            )
        for warning in plan.warnings:
            emit(level="WARNING", event="plan_warning", message=warning)

        if plan.blocked:
            emit(level="ERROR", event="plan_blocked", message="Blocked: %s" % plan.block_reason)
            return {
                "outcome": JobState.BLOCKED,
                "plan": plan.to_dict(),
                "results": [],
                "verification": None,
                "diagnosis": None,
                "message": plan.block_reason,
            }

        if plan.needs_elevation:
            for command in plan.elevation_commands:
                emit(
                    level="RECOMMENDATION",
                    event="elevation_required",
                    message=(
                        "Administrator approval required. Nothing was executed. Run this command in "
                        "your own terminal and confirm it there: %s" % command
                    ),
                )
            return {
                "outcome": JobState.NEEDS_ELEVATION,
                "plan": plan.to_dict(),
                "results": [],
                "verification": None,
                "diagnosis": None,
                "message": "Administrator privileges are required; the command was not executed.",
            }

        results = executor.run_plan(
            plan.commands,
            mode,
            on_event=emit,
            cancel_event=cancel_event,
        )

        cancelled = bool(cancel_event is not None and getattr(cancel_event, "is_set", lambda: False)())
        if cancelled:
            emit(level="WARNING", event="cancelled", message="Operation cancelled; no further steps were run.")
            return {
                "outcome": JobState.CANCELLED,
                "plan": plan.to_dict(),
                "results": [result.to_dict() for result in results],
                "verification": None,
                "diagnosis": None,
                "message": "Cancelled by the user.",
            }

        if mode is ExecutionMode.DRY_RUN:
            emit(
                level="SIMULATED",
                event="dry_run_complete",
                message=(
                    "Dry-run complete: %d step(s) simulated, nothing was executed and no system "
                    "state was changed." % len(results)
                ),
            )
            return {
                "outcome": JobState.SIMULATED,
                "plan": plan.to_dict(),
                "results": [result.to_dict() for result in results],
                "verification": None,
                "diagnosis": None,
                "message": "Simulated only — this is not an installation.",
            }

        failures = [result for result in results if not result.ok]
        if failures:
            failure = failures[0]
            diagnosis = diagnose_result(
                failure,
                tool_id=plan.tool_id,
                tool_name=plan.tool_name,
                manager=plan.manager,
            )
            self._emit_diagnosis(emit, diagnosis)
            outcome = JobState.TIMEOUT if failure.timed_out else JobState.FAILED
            return {
                "outcome": outcome,
                "plan": plan.to_dict(),
                "results": [result.to_dict() for result in results],
                "verification": None,
                "diagnosis": diagnosis.to_dict(),
                "message": diagnosis.summary,
            }

        if tool_cfg is None:
            return {
                "outcome": JobState.SUCCEEDED,
                "plan": plan.to_dict(),
                "results": [result.to_dict() for result in results],
                "verification": None,
                "diagnosis": None,
                "message": "Command succeeded; verification was skipped because no tool configuration was supplied.",
            }

        verification, outcome, diagnosis = self._verify(plan, tool_cfg, before_report, emit)
        if diagnosis is not None:
            self._emit_diagnosis(emit, diagnosis)
        return {
            "outcome": outcome,
            "plan": plan.to_dict(),
            "results": [result.to_dict() for result in results],
            "verification": verification.to_dict() if verification else None,
            "diagnosis": diagnosis.to_dict() if diagnosis else None,
            "message": self._verification_message(plan, verification, outcome, before_report),
        }

    # -- verification ------------------------------------------------------ #
    def _verify(
        self,
        plan: OperationPlan,
        tool_cfg: Dict[str, Any],
        before_report: Optional[ToolReport],
        emit: Any,
    ) -> Any:
        os_detector.reset_cache()
        self.checker.reset_system(None)
        after = self.checker.check_tool(tool_cfg)

        before_version = before_report.detected_version if before_report else None
        emit(
            level="INFO",
            event="verification_scan",
            message="Fresh scan after %s: status=%s, version=%s (was %s)"
            % (plan.action, after.status.value, after.detected_version or "unknown", before_version or "unknown"),
            status=after.status.value,
            version=after.detected_version,
            before_version=before_version,
        )

        if not after.status.is_present:
            diagnosis = Diagnosis(
                category=ErrorCategory.PACKAGE_UNAVAILABLE,
                severity=Severity.ERROR,
                summary="Verification failed: %s is still not detectable" % plan.tool_name,
                original_message=after.reason or "no executable found after the operation",
                likely_cause=(
                    "The package manager exited successfully but the executable is not on PATH. "
                    "The package may install to a prefix that is not on PATH, or it may only provide "
                    "a GUI application without a CLI executable."
                ),
                suggested_resolution=[
                    "Check whether the package really provides one of: %s."
                    % ", ".join(tool_cfg.get("executables") or []),
                    "If it installs outside PATH, set path_override for this tool in the configuration.",
                    "Inspect the raw command output in the audit log for a partial installation.",
                ],
                matched_rule="verification",
                tool_id=plan.tool_id,
                tool_name=plan.tool_name,
                manager=plan.manager,
            )
            return after, JobState.FAILED, diagnosis

        return after, JobState.SUCCEEDED, None

    @staticmethod
    def _verification_message(
        plan: OperationPlan,
        verification: Optional[ToolReport],
        outcome: JobState,
        before_report: Optional[ToolReport],
    ) -> str:
        if verification is None:
            return "Command completed."
        before_version = before_report.detected_version if before_report else None
        after_version = verification.detected_version
        if outcome is JobState.SUCCEEDED:
            if plan.action == "update" and before_version and after_version and before_version == after_version:
                return "Update completed; %s is still %s (already current)." % (
                    plan.tool_name,
                    after_version,
                )
            return "Verified: %s is now detected as %s (status %s)." % (
                plan.tool_name,
                after_version or "version unknown",
                verification.status.value,
            )
        return "Verification reported %s." % verification.status.value

    @staticmethod
    def _emit_diagnosis(emit: Any, diagnosis: Diagnosis) -> None:
        emit(
            level="ERROR",
            event="diagnosis",
            message="%s — %s" % (diagnosis.summary, diagnosis.likely_cause),
            diagnosis=diagnosis.to_dict(),
            recommendation=" ".join(diagnosis.suggested_resolution[:2]),
        )
        for index, step in enumerate(diagnosis.suggested_resolution, start=1):
            emit(
                level="RECOMMENDATION",
                event="diagnosis_recommendation",
                message="%d. %s" % (index, step),
                category=diagnosis.category.value,
            )

    # -- helpers used by the API ------------------------------------------- #
    def configured_managers(self, tool_cfg: Dict[str, Any]) -> List[str]:
        packages = tool_cfg.get("packages") or {}
        return [name for name, spec in packages.items() if isinstance(spec, dict)]

    def diagnose_tool(
        self,
        tool_cfg: Dict[str, Any],
        system: Optional[SystemInfo] = None,
        settings: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        report = self.checker.check_tool(tool_cfg)
        plan = self.build_plan(tool_cfg, "install", system=system, settings=settings, before_report=report)
        return {
            "report": report.to_dict(),
            "install_plan": plan.to_dict(),
            "configured_managers": self.configured_managers(tool_cfg),
            "adapter": package_managers.get_adapter(report.manager).spec.__dict__
            if package_managers.get_adapter(report.manager)
            else None,
        }


def serialize_plan(plan: OperationPlan) -> Dict[str, Any]:
    return to_jsonable(plan)
