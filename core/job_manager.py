"""Background job registry with conflict prevention and event streaming.

Long-running package-manager operations must not block an HTTP request, must not
run concurrently against the same tool, and must be observable while they run.
This module provides exactly that: a bounded thread pool, one lock per tool plus
a single global mutation lock, and a per-job event history that the API can
replay over Server-Sent Events.

Cancellation is cooperative: a running package-manager process is allowed to
finish (the manager between steps respects the cancel flag).
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional
from collections import defaultdict
import queue

from concurrent.futures import ThreadPoolExecutor

from core.logger import ManagerLogger, get_logger, utc_now
from core.models import JobState, to_jsonable

TERMINAL_STATES = {state for state in JobState if state.is_terminal}
MAX_EVENTS_PER_JOB = 20000
END_SENTINEL = "__job_end__"


class OperationConflict(RuntimeError):
    """Raised when an operation would run concurrently with a conflicting one."""

    def __init__(self, message: str, busy_job_id: Optional[str] = None) -> None:
        super().__init__(message)
        self.busy_job_id = busy_job_id


@dataclass
class Job:
    id: str
    action: str
    mode: str
    tool_id: Optional[str] = None
    state: JobState = JobState.QUEUED
    created_at: str = ""
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    plan: Optional[Dict[str, Any]] = None
    results: List[Dict[str, Any]] = field(default_factory=list)
    verification: Optional[Dict[str, Any]] = None
    diagnosis: Optional[Dict[str, Any]] = None
    message: str = ""
    error: Optional[str] = None
    cancel_requested: bool = False
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)

    @property
    def is_terminal(self) -> bool:
        return self.state in TERMINAL_STATES

    def summary(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "action": self.action,
            "mode": self.mode,
            "tool_id": self.tool_id,
            "state": self.state.value,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "message": self.message,
            "has_diagnosis": self.diagnosis is not None,
            "event_count": len(self.events),
        }

    def to_dict(self, include_events: bool = True) -> Dict[str, Any]:
        data = self.summary()
        data.update(
            {
                "plan": self.plan,
                "results": to_jsonable(self.results),
                "verification": self.verification,
                "diagnosis": self.diagnosis,
                "error": self.error,
                "cancel_requested": self.cancel_requested,
            }
        )
        if include_events:
            data["events"] = list(self.events)
        return data


class JobManager:
    """Owns job lifecycle, locks and event fan-out."""

    def __init__(
        self,
        max_workers: int = 3,
        retention: int = 100,
        logger: Optional[ManagerLogger] = None,
    ) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="esim-job")
        self._jobs: "OrderedDict[str, Job]" = OrderedDict()
        self._lock = threading.RLock()
        self._busy_tools: Dict[str, str] = {}
        self._mutation_owner: Optional[str] = None
        self._retention = max(10, int(retention))
        self._logger = logger or get_logger()
        self._subscribers: Dict[str, List[queue.Queue]] = defaultdict(list)
        self._last_by_tool: Dict[str, str] = {}
        self._counter = 0

    # -- submission -------------------------------------------------------- #
    def submit(
        self,
        action: str,
        runner: Callable[[Job, Callable[..., Any]], Dict[str, Any]],
        tool_id: Optional[str] = None,
        mode: str = "dry_run",
        exclusive: bool = False,
    ) -> Job:
        """Queue a job, rejecting conflicting work immediately."""

        with self._lock:
            if tool_id and tool_id in self._busy_tools:
                busy_id = self._busy_tools[tool_id]
                raise OperationConflict(
                    "An operation for %r is already running (%s)." % (tool_id, busy_id),
                    busy_id,
                )
            if exclusive and self._mutation_owner is not None:
                raise OperationConflict(
                    "Another install or update is already running (%s). Wait for it to finish."
                    % self._mutation_owner,
                    self._mutation_owner,
                )
            self._counter += 1
            job = Job(
                id="job-%04d-%s" % (self._counter, uuid.uuid4().hex[:6]),
                action=action,
                mode=mode,
                tool_id=tool_id,
                created_at=utc_now(),
            )
            self._jobs[job.id] = job
            if tool_id:
                self._busy_tools[tool_id] = job.id
                self._last_by_tool[tool_id] = job.id
            if exclusive:
                self._mutation_owner = job.id
            self._trim_locked()

        emit = self._make_emitter(job)
        emit(
            level="INFO",
            event="job_created",
            message="Job %s created: %s%s (mode=%s)"
            % (job.id, action, " on %s" % tool_id if tool_id else "", mode),
            job_id=job.id,
            tool_id=tool_id,
            mode=mode,
            action=action,
        )
        self._pool.submit(self._run, job, runner, emit)
        return job

    # -- lifecycle --------------------------------------------------------- #
    def _run(self, job: Job, runner: Callable[..., Dict[str, Any]], emit: Callable[..., Any]) -> None:
        job.started_at = utc_now()
        self._set_state(job, JobState.RUNNING, emit)
        try:
            if job.cancel_event.is_set():
                self._set_state(job, JobState.CANCELLED, emit)
                return
            outcome = runner(job, emit) or {}
            self._apply_outcome(job, outcome, emit)
        except Exception as exc:  # pragma: no cover - defensive
            job.error = "%s: %s" % (type(exc).__name__, exc)
            emit(level="ERROR", event="job_exception", message="Unhandled job error: %s" % job.error)
            self._set_state(job, JobState.FAILED, emit)
        finally:
            job.ended_at = utc_now()
            with self._lock:
                self._release_locked(job)
            self._notify_end(job)

    def _apply_outcome(self, job: Job, outcome: Dict[str, Any], emit: Callable[..., Any]) -> None:
        if "plan" in outcome and outcome["plan"] is not None:
            job.plan = to_jsonable(outcome["plan"])
        if "results" in outcome:
            job.results = to_jsonable(outcome["results"])
        if "verification" in outcome and outcome["verification"] is not None:
            job.verification = to_jsonable(outcome["verification"])
        if "diagnosis" in outcome and outcome["diagnosis"] is not None:
            job.diagnosis = to_jsonable(outcome["diagnosis"])
        job.message = str(outcome.get("message") or job.message or "")

        state = outcome.get("outcome") or JobState.FAILED
        if isinstance(state, str):
            try:
                state = JobState(state)
            except ValueError:
                state = JobState.FAILED
        if state in (JobState.SIMULATED, JobState.SUCCEEDED, JobState.FAILED, JobState.BLOCKED, JobState.NEEDS_ELEVATION, JobState.TIMEOUT, JobState.CANCELLED):
            pass
        self._set_state(job, state, emit)

    def _set_state(self, job: Job, state: JobState, emit: Callable[..., Any]) -> None:
        job.state = state
        level = {
            JobState.SUCCEEDED: "INFO",
            JobState.SIMULATED: "SIMULATED",
            JobState.FAILED: "ERROR",
            JobState.TIMEOUT: "ERROR",
            JobState.BLOCKED: "ERROR",
            JobState.NEEDS_ELEVATION: "RECOMMENDATION",
            JobState.CANCELLED: "WARNING",
        }.get(state, "INFO")
        outcome = {
            JobState.SUCCEEDED: "success",
            JobState.SIMULATED: "simulated",
            JobState.FAILED: "failure",
            JobState.TIMEOUT: "failure",
            JobState.BLOCKED: "blocked",
            JobState.NEEDS_ELEVATION: "needs_elevation",
            JobState.CANCELLED: "cancelled",
            JobState.RUNNING: "running",
            JobState.QUEUED: "queued",
        }.get(state, "unknown")
        emit(
            level=level,
            event="job_state",
            message="Job %s is now %s" % (job.id, state.value),
            state=state.value,
            status=outcome,
        )

    # -- events ------------------------------------------------------------ #
    def _make_emitter(self, job: Job) -> Callable[..., Dict[str, Any]]:
        def emit(level: str = "INFO", event: str = "log", message: str = "", **fields: Any) -> Dict[str, Any]:
            # Job context is merged rather than passed positionally so callers may
            # enrich a record without ever triggering a duplicate-keyword error.
            context: Dict[str, Any] = {
                "job_id": job.id,
                "action": job.action,
                "tool_id": job.tool_id,
                "mode": job.mode,
            }
            context.update(fields)
            record = self._logger.log(level, event, message, **context)
            with self._lock:
                job.events.append(record)
                if len(job.events) > MAX_EVENTS_PER_JOB:
                    del job.events[: len(job.events) // 2]
                subscribers = list(self._subscribers.get(job.id, []))
            for subscriber in subscribers:
                try:
                    subscriber.put_nowait(record)
                except queue.Full:
                    pass
            return record

        return emit

    def subscribe(self, job_id: str) -> "queue.Queue[Dict[str, Any]]":
        subscriber: queue.Queue = queue.Queue(maxsize=1000)
        with self._lock:
            self._subscribers[job_id].append(subscriber)
        return subscriber

    def unsubscribe(self, job_id: str, subscriber: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            subscribers = self._subscribers.get(job_id)
            if subscribers and subscriber in subscribers:
                subscribers.remove(subscriber)
            if subscribers is not None and not subscribers:
                self._subscribers.pop(job_id, None)

    def _notify_end(self, job: Job) -> None:
        with self._lock:
            subscribers = list(self._subscribers.get(job.id, []))
        for subscriber in subscribers:
            try:
                subscriber.put_nowait({"event": END_SENTINEL, "state": job.state.value})
            except queue.Full:
                pass

    # -- queries ----------------------------------------------------------- #
    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def last_job_for(self, tool_id: Optional[str]) -> Optional[Job]:
        if not tool_id:
            return None
        with self._lock:
            job_id = self._last_by_tool.get(tool_id)
            return self._jobs.get(job_id) if job_id else None

    def status_overlay(self, tool_id: Optional[str]) -> Optional[Dict[str, Any]]:
        """The in-flight status of the most recent job, if one is running.

        Only queued/running work overlays the detected status: a finished
        dry-run or a failed attempt is *history*, not installation state, and
        must never replace ``NOT_INSTALLED`` on the card.
        """

        job = self.last_job_for(tool_id)
        if job is None or job.state not in (JobState.QUEUED, JobState.RUNNING):
            return None
        return {
            "status": "INSTALLING" if job.action == "install" else "UPDATING",
            "state": job.state.value,
            "action": job.action,
            "job_id": job.id,
            "mode": job.mode,
        }

    def last_operation(self, tool_id: Optional[str]) -> Optional[Dict[str, Any]]:
        """Describe the most recent finished operation for a tool (history)."""

        job = self.last_job_for(tool_id)
        if job is None or not job.is_terminal:
            return None
        noun = "installation" if job.action == "install" else "update"
        if job.state is JobState.SIMULATED:
            label = "Simulated %s" % noun
        elif job.state is JobState.SUCCEEDED:
            label = "%s completed and verified" % noun.capitalize()
        elif job.state is JobState.NEEDS_ELEVATION:
            label = "%s needs administrator approval" % noun.capitalize()
        elif job.state is JobState.BLOCKED:
            label = "%s blocked" % noun.capitalize()
        elif job.state is JobState.CANCELLED:
            label = "%s cancelled" % noun.capitalize()
        elif job.state is JobState.TIMEOUT:
            label = "%s timed out" % noun.capitalize()
        else:
            label = "%s failed" % noun.capitalize()
        return {
            "job_id": job.id,
            "action": job.action,
            "mode": job.mode,
            "state": job.state.value,
            "label": label,
            "created_at": job.created_at,
            "ended_at": job.ended_at,
            "message": job.message,
        }

    def list_jobs(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            jobs = list(self._jobs.values())
        return [job.summary() for job in reversed(jobs[-max(1, limit):])]

    def cancel(self, job_id: str) -> Dict[str, Any]:
        job = self.get(job_id)
        if job is None:
            raise KeyError(job_id)
        if job.is_terminal:
            return {"cancelled": False, "state": job.state.value, "reason": "job already finished"}
        job.cancel_requested = True
        job.cancel_event.set()
        emit = self._make_emitter(job)
        emit(
            level="WARNING",
            event="cancel_requested",
            message="Cancellation requested; a running package-manager step will be allowed to finish.",
        )
        return {"cancelled": True, "state": job.state.value, "reason": "cancel requested"}

    def wait(self, job_id: str, timeout: Optional[float] = None) -> Optional[Job]:
        """Block until the job reaches a terminal state (used by the CLI/tests)."""

        deadline = None if timeout is None else time.time() + timeout
        while True:
            job = self.get(job_id)
            if job is None:
                return None
            if job.is_terminal and job.ended_at is not None:
                return job
            if deadline is not None and time.time() > deadline:
                return job
            time.sleep(0.02)

    def busy_tools(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._busy_tools)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False)

    # -- internals --------------------------------------------------------- #
    def _release_locked(self, job: Job) -> None:
        if job.tool_id and self._busy_tools.get(job.tool_id) == job.id:
            self._busy_tools.pop(job.tool_id, None)
        if self._mutation_owner == job.id:
            self._mutation_owner = None

    def _trim_locked(self) -> None:
        while len(self._jobs) > self._retention:
            oldest_id = next(iter(self._jobs))
            oldest = self._jobs[oldest_id]
            if not oldest.is_terminal and oldest_id in self._busy_tools.values():
                break
            self._jobs.pop(oldest_id, None)
