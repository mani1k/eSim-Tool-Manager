"""The only place in the codebase that spawns a process.

Two entry points exist:

``probe_argv``
    Read-only inspection (version banners, ``file``, ``sw_vers``).  Always runs.

``run_plan``
    Mutating operations (install/update).  ``DRY_RUN`` short-circuits before any
    subprocess call, so no caller can accidentally touch the host.

Both use argument lists with ``shell=False``, a hard timeout, a closed stdin and
a non-interactive environment, and neither ever raises for a missing command.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from core.models import ExecutionMode, ExecutionResult, PlannedCommand

EventSink = Callable[..., None]

# Forced into every child process: no interactive prompts, no auto-updates,
# no colour escapes, no package-manager chatter that needs a TTY.
NONINTERACTIVE_ENV: Dict[str, str] = {
    "LC_ALL": "C",
    "LANG": "C",
    "HOMEBREW_NO_AUTO_UPDATE": "1",
    "HOMEBREW_NO_INSTALL_CLEANUP": "1",
    "HOMEBREW_NO_ENV_HINTS": "1",
    "HOMEBREW_NO_ANALYTICS": "1",
    "NONINTERACTIVE": "1",
    "DEBIAN_FRONTEND": "noninteractive",
    "GIT_TERMINAL_PROMPT": "0",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    "CI": "1",
}

OUTPUT_LIMIT = 20000


@dataclass
class ProbeResult:
    """Outcome of a read-only command probe."""

    argv: List[str] = field(default_factory=list)
    ok: bool = False
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: Optional[str] = None
    duration_ms: int = 0

    @property
    def combined_output(self) -> str:
        return "\n".join(part for part in (self.stdout, self.stderr) if part).strip()


def build_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env = dict(os.environ)
    env.update(NONINTERACTIVE_ENV)
    if extra:
        env.update({str(key): str(value) for key, value in extra.items()})
    return env


def _truncate(text: Optional[str]) -> str:
    if not text:
        return ""
    text = text.replace("\r\n", "\n")
    if len(text) > OUTPUT_LIMIT:
        return text[:OUTPUT_LIMIT] + "\n...[output truncated]"
    return text


def is_available(executable: str) -> bool:
    """True when ``executable`` resolves on PATH (or is an existing path)."""

    if not executable:
        return False
    if os.path.sep in executable or (os.path.altsep and os.path.altsep in executable):
        return os.path.exists(executable) and os.access(executable, os.X_OK)
    return shutil.which(executable) is not None


def probe_argv(
    argv: List[str],
    timeout: float = 10,
    env_extra: Optional[Dict[str, str]] = None,
) -> ProbeResult:
    """Run a read-only command and capture its output.  Never raises."""

    argv_list = [str(part) for part in argv]
    started = time.time()
    if not argv_list or not argv_list[0]:
        return ProbeResult(argv=argv_list, error="empty command", duration_ms=0)

    try:
        completed = subprocess.run(
            argv_list,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=build_env(env_extra),
            start_new_session=True,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return ProbeResult(
            argv=argv_list,
            timed_out=True,
            error="timed out after %ss" % timeout,
            duration_ms=int((time.time() - started) * 1000),
        )
    except FileNotFoundError:
        return ProbeResult(
            argv=argv_list,
            error="command not found: %s" % argv_list[0],
            duration_ms=int((time.time() - started) * 1000),
        )
    except OSError as exc:
        return ProbeResult(
            argv=argv_list,
            error="failed to launch %s: %s" % (argv_list[0], exc),
            duration_ms=int((time.time() - started) * 1000),
        )

    return ProbeResult(
        argv=argv_list,
        ok=completed.returncode == 0,
        exit_code=completed.returncode,
        stdout=_truncate(completed.stdout),
        stderr=_truncate(completed.stderr),
        duration_ms=int((time.time() - started) * 1000),
    )


def run_plan(
    commands: List[PlannedCommand],
    mode: ExecutionMode,
    on_event: Optional[EventSink] = None,
    cancel_event: Optional[Any] = None,
) -> List[ExecutionResult]:
    """Execute (or simulate) a plan, stopping at the first failure.

    In ``DRY_RUN`` no subprocess is created at all: each step emits a
    ``SIMULATED`` event and returns an unexecuted ``ExecutionResult``.
    """

    emit: EventSink = on_event or (lambda **_: None)
    results: List[ExecutionResult] = []

    for command in commands:
        argv = [str(part) for part in command.argv]
        display = " ".join(argv)

        if cancel_event is not None and getattr(cancel_event, "is_set", lambda: False)():
            emit(level="WARNING", event="cancelled", message="Operation cancelled before step %d." % command.step)
            break

        if mode is ExecutionMode.DRY_RUN:
            emit(
                level="SIMULATED",
                event="command_simulated",
                message="SIMULATED: would execute `%s`" % display,
                command=argv,
                step=command.step,
                description=command.description,
            )
            if not is_available(argv[0] if argv else ""):
                emit(
                    level="WARNING",
                    event="simulation_warning",
                    message="`%s` is not available on PATH; this step would likely fail for real."
                    % (argv[0] if argv else "<empty>"),
                    command=argv,
                    step=command.step,
                )
            results.append(
                ExecutionResult(
                    step=command.step,
                    argv=argv,
                    mode=mode.value,
                    simulated=True,
                    executed=False,
                    exit_code=None,
                )
            )
            continue

        emit(
            level="INFO",
            event="command_start",
            message="Executing `%s`" % display,
            command=argv,
            step=command.step,
            description=command.description,
        )

        started = time.time()
        try:
            completed = subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=command.timeout_seconds,
                env=build_env(),
                start_new_session=True,
                check=False,
            )
            result = ExecutionResult(
                step=command.step,
                argv=argv,
                mode=mode.value,
                simulated=False,
                executed=True,
                exit_code=completed.returncode,
                stdout=_truncate(completed.stdout),
                stderr=_truncate(completed.stderr),
                duration_ms=int((time.time() - started) * 1000),
            )
        except subprocess.TimeoutExpired:
            result = ExecutionResult(
                step=command.step,
                argv=argv,
                mode=mode.value,
                executed=True,
                exit_code=None,
                timed_out=True,
                error="timed out after %ss" % command.timeout_seconds,
                duration_ms=int((time.time() - started) * 1000),
            )
        except FileNotFoundError:
            result = ExecutionResult(
                step=command.step,
                argv=argv,
                mode=mode.value,
                executed=False,
                error="command not found: %s" % argv[0],
                duration_ms=int((time.time() - started) * 1000),
            )
        except OSError as exc:
            result = ExecutionResult(
                step=command.step,
                argv=argv,
                mode=mode.value,
                executed=False,
                error="failed to launch %s: %s" % (argv[0], exc),
                duration_ms=int((time.time() - started) * 1000),
            )

        if result.stdout:
            emit(
                level="INFO",
                event="command_output",
                message=result.stdout.strip()[-4000:] or "(no output)",
                stream="stdout",
                step=command.step,
                command=argv,
            )
        if result.stderr:
            emit(
                level="ERROR" if not result.ok else "WARNING",
                event="command_output",
                message=result.stderr.strip()[-4000:] or "(no output)",
                stream="stderr",
                step=command.step,
                command=argv,
            )

        emit(
            level="INFO" if result.ok else "ERROR",
            event="command_end",
            message="Step %d %s (exit code %s)"
            % (command.step, "succeeded" if result.ok else "failed", result.exit_code),
            exit_code=result.exit_code,
            step=command.step,
            command=argv,
            duration_ms=result.duration_ms,
            timed_out=result.timed_out,
        )

        results.append(result)
        if not result.ok:
            break

    return results
