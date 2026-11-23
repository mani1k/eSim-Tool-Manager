#!/usr/bin/env python3
"""eSim Tool Manager.

Two front doors, one service layer:

* ``python app.py`` starts the dashboard on http://127.0.0.1:5000
* ``python app.py <command>`` runs the same operations from the terminal

Every visible dashboard control maps onto a route defined in :func:`create_app`.
Long-running operations are queued as jobs and streamed over Server-Sent Events.
The HTTP surface is protected by Host/Origin/CSRF checks because it can change
the host; see :mod:`core.security`.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from flask import Flask, Response, jsonify, render_template, request, session, stream_with_context
from werkzeug.exceptions import HTTPException

from core import __version__, os_detector, package_managers, security
from core.config_manager import DEFAULT_SETTINGS, ConfigError, ConfigManager
from core.dependency_checker import DependencyChecker, summarize
from core.error_diagnostician import known_categories
from core.health_doctor import HealthDoctor, finding_for_tool
from core.job_manager import JobManager, OperationConflict
from core.logger import ManagerLogger, utc_now
from core.models import ExecutionMode, JobState, PrivilegePolicy, to_jsonable
from core.tool_manager import ToolManager

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
SPAWNED_AT = utc_now()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _sse(payload: Any, event: str = "log", event_id: Optional[int] = None) -> str:
    lines = []
    if event_id is not None:
        lines.append("id: %s" % event_id)
    lines.append("event: %s" % event)
    lines.append("data: %s" % json.dumps(to_jsonable(payload), ensure_ascii=False, default=str))
    return "\n".join(lines) + "\n\n"


def _sse_headers() -> Dict[str, str]:
    return {
        "Cache-Control": "no-cache, no-store, must-revalidate",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    }


def filter_events(
    events: List[Dict[str, Any]],
    level: Optional[str] = None,
    tool_id: Optional[str] = None,
    date: Optional[str] = None,
    event_prefix: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Server-side audit filtering: severity, tool, UTC date, event prefix."""

    selected = events
    if level:
        wanted = level.strip().upper()
        selected = [event for event in selected if str(event.get("level", "")).upper() == wanted]
    if tool_id:
        selected = [event for event in selected if event.get("tool_id") == tool_id]
    if date:
        selected = [event for event in selected if str(event.get("ts", "")).startswith(date)]
    if event_prefix:
        selected = [event for event in selected if str(event.get("event", "")).startswith(event_prefix)]
    return selected


class ScanLogGate:
    """Records automatic refreshes only when the scan result actually changed.

    A dashboard reload or a periodic refresh must not append an identical
    ``scan_completed`` row every few seconds: the gate keeps the signature of the
    last recorded scan and collapses repeats until something changes. Manual
    scans bypass the gate, so a deliberate scan is always auditable.
    """

    def __init__(self, window_seconds: float = 5.0) -> None:
        # ``window_seconds`` is kept for API compatibility; de-duplication is now
        # based on the result signature rather than elapsed time.
        self._lock = threading.Lock()
        self._last_key: Optional[tuple] = None
        self._last_at = 0.0
        self._suppressed = 0

    def should_log(self, counts: Dict[str, Any], force: bool = False) -> Tuple[bool, int]:
        """Decide whether a scan belongs in the audit log.

        Manual scans are always recorded (``force``). Automatic refreshes are
        recorded only when their result differs from the previous scan, which
        keeps the log meaningful instead of repeating identical rows.
        """

        key = tuple(sorted((str(k), int(v)) for k, v in counts.items() if isinstance(v, int)))
        now = time.time()
        with self._lock:
            if not force and self._last_key == key:
                self._suppressed += 1
                self._last_at = now
                return False, 0
            suppressed = self._suppressed
            self._suppressed = 0
            self._last_key = key
            self._last_at = now
            return True, suppressed


# --------------------------------------------------------------------------- #
# Application factory
# --------------------------------------------------------------------------- #
def create_app(
    config_path: Optional[Path] = None,
    log_dir: Optional[Path] = None,
    enforce_security: bool = True,
) -> Flask:
    """Application factory: builds services and registers every route."""

    config_manager = ConfigManager(config_path)
    try:
        settings = config_manager.get_settings()
    except ConfigError:
        # The dashboard must still start so the user can repair a broken config.
        settings = dict(DEFAULT_SETTINGS)

    logger = ManagerLogger(
        log_dir=log_dir or (BASE_DIR / "logs"),
        buffer_size=int(settings.get("log_buffer_size", 2000)),
    )
    checker = DependencyChecker(settings=settings)
    tool_manager = ToolManager(config=config_manager, checker=checker, logger=logger)
    job_manager = JobManager(
        max_workers=int(settings.get("max_concurrent_jobs", 3)),
        logger=logger,
    )
    doctor = HealthDoctor(checker=checker)
    scan_gate = ScanLogGate()
    health_gate: Dict[str, Any] = {"key": None}

    app = Flask(
        __name__,
        template_folder=str(BASE_DIR / "templates"),
        static_folder=str(BASE_DIR / "static"),
        static_url_path="/static",
    )
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
    app.config["JSON_SORT_KEYS"] = False
    app.config["ESIM_ENFORCE_SECURITY"] = enforce_security
    app.secret_key = os.environ.get("ESIM_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(
        SESSION_COOKIE_NAME="esim_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=False,  # loopback HTTP only
    )
    app.extensions["esim"] = {
        "config": config_manager,
        "logger": logger,
        "checker": checker,
        "tool_manager": tool_manager,
        "job_manager": job_manager,
        "doctor": doctor,
    }

    # -- response helpers -------------------------------------------------- #
    def display_path(value: Any) -> str:
        """Forward-slash path for JSON clients on every platform.

        Filesystem work keeps using the native ``pathlib`` paths; only the
        externally exposed representation is normalised so a client sees the
        same string on Windows, macOS and Linux.
        """

        return str(value).replace(os.sep, "/")

    def api_ok(data: Any = None, status: int = 200) -> Tuple[Response, int]:
        return jsonify({"ok": True, "data": data}), status

    def api_error(
        code: str,
        message: str,
        status: int = 400,
        details: Optional[Any] = None,
    ) -> Tuple[Response, int]:
        payload: Dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
        if details is not None:
            payload["error"]["details"] = details
        return jsonify(payload), status

    def load_document() -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[Response, int]]]:
        try:
            return config_manager.load(), None
        except ConfigError as exc:
            logger.error(
                "config_invalid",
                "Configuration rejected: %s" % exc,
                errors=exc.errors,
                reason={
                    "summary": str(exc),
                    "errors": len(exc.errors),
                },
            )
            return None, api_error("CONFIG_INVALID", str(exc), 500, {"errors": exc.errors})

    def report_payload(report: Any) -> Dict[str, Any]:
        """Serialise a report with installation state and job history separated.

        ``display_status`` is always the detected installation state. Only an
        in-flight job overlays ``INSTALLING``/``UPDATING``; a finished dry-run or
        a failure is reported as ``last_operation`` and never replaces the
        installation badge.
        """

        data = report.to_dict()
        data["display_status"] = report.status.value
        overlay = job_manager.status_overlay(report.tool_id)
        if overlay:
            data["runtime_status"] = overlay["status"]
            data["runtime_action"] = overlay["action"]
            data["runtime_job_id"] = overlay["job_id"]
            data["display_status"] = overlay["status"]
        operation = job_manager.last_operation(report.tool_id)
        if operation:
            data["last_operation"] = operation
        return data

    # -- request protection ----------------------------------------------- #
    @app.before_request
    def guard_requests() -> Optional[Any]:
        error = security.evaluate_request(
            method=request.method,
            host_header=request.host,
            origin=request.headers.get("Origin"),
            expected_origin=request.host_url.rstrip("/"),
            session=session,
            csrf_header=request.headers.get(security.CSRF_HEADER),
            sec_fetch_site=request.headers.get("Sec-Fetch-Site"),
            content_type=request.content_type,
            has_body=bool(request.content_length) and request.method.upper() not in security.SAFE_METHODS,
            enforce=bool(app.config["ESIM_ENFORCE_SECURITY"]),
        )
        if error is not None:
            logger.warning(
                "request_rejected",
                "Rejected %s %s: %s" % (request.method, request.path, error.message),
                code=error.code,
                path=request.path,
                scope="security",
            )
            return api_error(error.code, error.message, error.status)
        return None

    # -- session ----------------------------------------------------------- #
    @app.get("/api/session")
    def api_session() -> Tuple[Response, int]:
        token = security.issue_csrf_token(session)
        return api_ok(
            {
                "csrf_token": token,
                "header": security.CSRF_HEADER,
                "origin": request.host_url.rstrip("/"),
                "security": security.security_documentation(),
                "enforced": bool(app.config["ESIM_ENFORCE_SECURITY"]),
                "mode": "dry_run",
            }
        )

    # -- presentation ------------------------------------------------------ #
    @app.get("/")
    def index() -> str:
        return render_template("index.html", version=__version__)

    # -- system ------------------------------------------------------------ #
    @app.get("/api/system")
    def api_system() -> Tuple[Response, int]:
        system = os_detector.detect_system(refresh=request.args.get("refresh") == "1")
        config_error = None
        try:
            settings_view = config_manager.settings_view()
        except ConfigError as exc:
            settings_view = dict(DEFAULT_SETTINGS)
            config_error = {"message": str(exc), "errors": exc.errors}
        data = {
            "system": to_jsonable(system),
            "capabilities": os_detector.capabilities(system),
            "adapters": package_managers.describe_matrix(),
            "settings": settings_view,
            "server": {
                "pid": os.getpid(),
                "python": sys.version.split()[0],
                "started_at": SPAWNED_AT,
                "now": utc_now(),
                "version": __version__,
                "host": "127.0.0.1",
            },
            "config_error": config_error,
            "diagnostician_rules": len(known_categories()),
        }
        return api_ok(data)

    # -- tools ------------------------------------------------------------- #
    def _scan_and_log(
        tools: List[Dict[str, Any]], trigger: str = "manual"
    ) -> List[Any]:
        reports = checker.check_all(tools)
        counts = summarize(reports)
        should_log, suppressed = scan_gate.should_log(counts, force=(trigger == "manual"))
        if should_log:
            subject = (
                "Scanned %d tool(s)" % counts["total"]
                if trigger == "manual"
                else "Automatic refresh of %d tool(s)" % counts["total"]
            )
            message = "%s: %d healthy, %d update(s), %d missing, %d optional missing" % (
                subject,
                counts["healthy"],
                counts["update_available"],
                counts["missing"],
                counts["optional_missing"],
            )
            if suppressed:
                message += " (%d identical refresh(es) not logged)" % suppressed
            logger.info(
                "scan_completed",
                message,
                scope=trigger,
                trigger=trigger,
                counts=counts,
            )
        return reports

    @app.get("/api/tools")
    def api_tools() -> Tuple[Response, int]:
        document, error = load_document()
        if error:
            return error
        trigger = "manual" if request.args.get("trigger") == "manual" else "auto"
        reports = _scan_and_log(config_manager.get_tools(document), trigger)
        data = {
            "tools": [report_payload(report) for report in reports],
            "summary": summarize(reports),
            "system": to_jsonable(os_detector.detect_system()),
            "last_scan": utc_now(),
            "trigger": trigger,
        }
        return api_ok(data)

    @app.post("/api/tools/scan")
    def api_tools_scan() -> Tuple[Response, int]:
        document, error = load_document()
        if error:
            return error
        body = request.get_json(silent=True) or {}
        tool_id = body.get("tool_id")
        if tool_id is not None and not isinstance(tool_id, str):
            return api_error("INVALID_INPUT", "'tool_id' must be a string when provided.", 400)

        tools = config_manager.get_tools(document)
        if tool_id:
            tool_cfg = config_manager.get_tool(tool_id, document)
            if tool_cfg is None:
                return api_error("UNKNOWN_TOOL", "No tool with id %r." % tool_id, 404)
            selected = [tool_cfg]
        else:
            selected = tools

        trigger = "auto" if body.get("trigger") == "auto" else "manual"
        reports = _scan_and_log(selected, trigger)
        return api_ok(
            {
                "tools": [report_payload(report) for report in reports],
                "summary": summarize(reports),
                "last_scan": utc_now(),
                "trigger": trigger,
            }
        )

    @app.post("/api/tools/plan/<tool_id>")
    def api_tool_plan(tool_id: str) -> Tuple[Response, int]:
        document, error = load_document()
        if error:
            return error
        tool_cfg = config_manager.get_tool(tool_id, document)
        if tool_cfg is None:
            return api_error("UNKNOWN_TOOL", "No tool with id %r." % tool_id, 404)
        body = request.get_json(silent=True) or {}
        action = body.get("action", "install")
        if action not in ("install", "update"):
            return api_error("INVALID_INPUT", "'action' must be 'install' or 'update'.", 400)
        settings_view = config_manager.get_settings(document)
        before = checker.check_tool(tool_cfg)
        plan = tool_manager.build_plan(
            tool_cfg,
            action,
            settings=settings_view,
            before_report=before,
        )
        return api_ok({"plan": plan.to_dict(), "report": report_payload(before)})

    def _run_mutation(tool_id: str, action: str) -> Tuple[Response, int]:
        body = request.get_json(silent=True) or {}
        raw_mode = body.get("mode", ExecutionMode.DRY_RUN.value)
        try:
            mode = ExecutionMode.parse(raw_mode)
        except ValueError as exc:
            return api_error("INVALID_INPUT", str(exc), 400)

        document, error = load_document()
        if error:
            return error
        tool_cfg = config_manager.get_tool(tool_id, document)
        if tool_cfg is None:
            return api_error("UNKNOWN_TOOL", "No tool with id %r." % tool_id, 404)

        settings_view = config_manager.get_settings(document)
        if mode is ExecutionMode.LIVE:
            if not bool(settings_view.get("allow_live_execution", False)):
                return api_error(
                    "LIVE_DISABLED",
                    "Live execution is disabled in config/tools_config.json "
                    "(settings.allow_live_execution = false).",
                    423,
                )
            if body.get("confirm") is not True:
                return api_error(
                    "CONFIRMATION_REQUIRED",
                    "Live operations change your system and must be confirmed explicitly with "
                    '{"confirm": true}. Use mode "dry_run" to simulate instead.',
                    400,
                )

        before = checker.check_tool(tool_cfg)
        plan = tool_manager.build_plan(
            tool_cfg,
            action,
            settings=settings_view,
            before_report=before,
        )

        def runner(job: Any, emit: Any) -> Dict[str, Any]:
            return tool_manager.execute(
                plan,
                mode,
                tool_cfg=tool_cfg,
                before_report=before,
                on_event=emit,
                cancel_event=job.cancel_event,
            )

        try:
            job = job_manager.submit(
                action=action,
                runner=runner,
                tool_id=tool_id,
                mode=mode.value,
                exclusive=True,
            )
        except OperationConflict as exc:
            return api_error(
                "OPERATION_CONFLICT",
                str(exc),
                409,
                {"busy_job_id": exc.busy_job_id},
            )

        return api_ok(
            {
                "job_id": job.id,
                "state": job.state.value,
                "mode": mode.value,
                "action": action,
                "plan": plan.to_dict(),
                "report": report_payload(before),
            },
            202,
        )

    @app.post("/api/tools/install/<tool_id>")
    def api_tool_install(tool_id: str) -> Tuple[Response, int]:
        return _run_mutation(tool_id, "install")

    @app.post("/api/tools/update/<tool_id>")
    def api_tool_update(tool_id: str) -> Tuple[Response, int]:
        return _run_mutation(tool_id, "update")

    @app.post("/api/tools/diagnose/<tool_id>")
    def api_tool_diagnose(tool_id: str) -> Tuple[Response, int]:
        document, error = load_document()
        if error:
            return error
        tool_cfg = config_manager.get_tool(tool_id, document)
        if tool_cfg is None:
            return api_error("UNKNOWN_TOOL", "No tool with id %r." % tool_id, 404)

        payload = tool_manager.diagnose_tool(
            tool_cfg,
            system=checker.system,
            settings=config_manager.get_settings(document),
        )
        health = doctor.diagnose(document)
        findings = [finding.to_dict() for finding in health.findings if finding.relates_to(tool_id)]
        logger.info(
            "diagnose_completed",
            "Diagnosed %s: %s" % (tool_id, payload["report"]["status"]),
            scope="api",
            tool_id=tool_id,
            status=payload["report"]["status"],
        )
        return api_ok(
            {
                "report": payload["report"],
                "install_plan": payload["install_plan"],
                "configured_managers": payload["configured_managers"],
                "findings": findings,
                "health_score": health.score,
                "health_components": [component.__dict__ for component in health.components],
            }
        )

    # -- health ------------------------------------------------------------ #
    @app.get("/api/health")
    def api_health() -> Tuple[Response, int]:
        document, error = load_document()
        if error:
            return error
        reports = checker.check_all(config_manager.get_tools(document))
        health = doctor.diagnose(document, reports=reports)
        trigger = "auto" if request.args.get("trigger") == "auto" else "manual"
        key = (health.score, health.verdict, len(health.findings))
        if trigger == "manual" or health_gate["key"] != key:
            health_gate["key"] = key
            logger.info(
                "health_check",
                "Health %d/100 — %s: %s"
                % (health.score, health.verdict_label, health.verdict_reason),
                scope=trigger,
                trigger=trigger,
                score=health.score,
                verdict=health.verdict,
                counts=health.counts,
            )
        return api_ok(
            {
                "health": health.to_dict(),
                "tools_summary": summarize(reports),
                "system": to_jsonable(os_detector.detect_system()),
            }
        )

    # -- jobs -------------------------------------------------------------- #
    @app.get("/api/jobs")
    def api_jobs() -> Tuple[Response, int]:
        limit = request.args.get("limit", default=25, type=int) or 25
        return api_ok({"jobs": job_manager.list_jobs(limit=min(max(1, limit), 200))})

    @app.get("/api/jobs/<job_id>")
    def api_job(job_id: str) -> Tuple[Response, int]:
        job = job_manager.get(job_id)
        if job is None:
            return api_error("NOT_FOUND", "No job with id %r." % job_id, 404)
        return api_ok(job.to_dict())

    @app.get("/api/jobs/<job_id>/stream")
    def api_job_stream(job_id: str) -> Response:
        job = job_manager.get(job_id)
        if job is None:
            return api_error("NOT_FOUND", "No job with id %r." % job_id, 404)  # type: ignore[return-value]

        subscriber = job_manager.subscribe(job_id)

        def generate() -> Any:
            try:
                for event in list(job.events):
                    yield _sse(event, event="log")
                if job.state.is_terminal:
                    yield _sse({"id": job.id, "state": job.state.value}, event="end")
                    return
                while True:
                    try:
                        event = subscriber.get(timeout=15)
                    except queue.Empty:
                        if job.state.is_terminal:
                            yield _sse({"id": job.id, "state": job.state.value}, event="end")
                            return
                        yield ": keep-alive\n\n"
                        continue
                    if isinstance(event, dict) and event.get("event") == "__job_end__":
                        yield _sse({"id": job.id, "state": event.get("state")}, event="end")
                        return
                    yield _sse(event, event="log")
            finally:
                job_manager.unsubscribe(job_id, subscriber)

        return Response(
            stream_with_context(generate()),
            mimetype="text/event-stream",
            headers=_sse_headers(),
        )

    @app.post("/api/jobs/<job_id>/cancel")
    def api_job_cancel(job_id: str) -> Tuple[Response, int]:
        try:
            result = job_manager.cancel(job_id)
        except KeyError:
            return api_error("NOT_FOUND", "No job with id %r." % job_id, 404)
        if not result.get("cancelled"):
            return api_error("OPERATION_CONFLICT", "The job already finished.", 409, result)
        return api_ok(result)

    # -- logs -------------------------------------------------------------- #
    @app.get("/api/logs")
    def api_logs() -> Tuple[Response, int]:
        since_id = request.args.get("since_id", type=int)
        limit = request.args.get("limit", default=200, type=int) or 200
        level = request.args.get("level")
        tool_id = request.args.get("tool_id")
        date = request.args.get("date")
        event_prefix = request.args.get("event")
        events = filter_events(
            logger.get_events(since_id=since_id, limit=None),
            level=level,
            tool_id=tool_id,
            date=date,
            event_prefix=event_prefix,
        )
        events = events[-min(max(1, limit), 2000):]
        return api_ok(
            {
                "events": events,
                "next_id": logger.last_id,
                "filters": {
                    "level": level,
                    "tool_id": tool_id,
                    "date": date,
                    "event": event_prefix,
                },
            }
        )

    @app.get("/api/logs/stream")
    def api_logs_stream() -> Response:
        since_id = request.args.get("since_id", type=int)
        subscriber = logger.subscribe()

        def generate() -> Any:
            try:
                last = since_id or 0
                for event in logger.get_events(since_id=last, limit=200):
                    last = int(event["id"])
                    yield _sse(event, event="log", event_id=last)
                while True:
                    try:
                        event = subscriber.get(timeout=15)
                    except queue.Empty:
                        yield ": keep-alive\n\n"
                        continue
                    last = int(event["id"])
                    yield _sse(event, event="log", event_id=last)
            finally:
                logger.unsubscribe(subscriber)

        return Response(
            stream_with_context(generate()),
            mimetype="text/event-stream",
            headers=_sse_headers(),
        )

    @app.get("/api/logs/download")
    def api_logs_download() -> Response:
        text = logger.download_text()
        filename = "esim-manager-%s.log" % datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        logger.info("log_download", "Audit log downloaded", scope="api", bytes=len(text))
        response = Response(text, content_type="text/plain; charset=utf-8")
        response.headers["Content-Disposition"] = 'attachment; filename="%s"' % filename
        response.headers["Cache-Control"] = "no-store"
        return response

    # -- configuration ----------------------------------------------------- #
    @app.get("/api/config")
    def api_config() -> Tuple[Response, int]:
        try:
            raw = config_manager.read_raw()
        except ConfigError as exc:
            return api_error("CONFIG_INVALID", str(exc), 500)
        document: Optional[Dict[str, Any]] = None
        errors: List[Dict[str, str]] = []
        try:
            document = json.loads(raw)
            result = config_manager.validate(document)
            errors = result["errors"]
        except json.JSONDecodeError as exc:
            errors = [
                {
                    "path": "$",
                    "message": "JSON parse error at line %d column %d: %s" % (exc.lineno, exc.colno, exc.msg),
                }
            ]
        absolute = str(config_manager.path)
        try:
            relative = os.path.relpath(absolute, str(BASE_DIR))
        except ValueError:  # different drive on Windows
            relative = absolute
        if relative.startswith(".."):
            relative = absolute
        backups = [
            dict(backup, path=display_path(backup["path"]))
            for backup in config_manager.list_backups()
        ]
        return api_ok(
            {
                # The absolute path keeps the platform's native spelling
                # (backslashes on Windows); only the relative form is
                # normalised for cross-platform display and tests.
                "path": absolute,
                "relative_path": display_path(relative),
                "raw": raw,
                "config": document,
                "valid": not errors,
                "errors": errors,
                "backups": backups,
                "allowed_managers": package_managers.manager_ids(),
                "privilege_policies": [policy.value for policy in PrivilegePolicy],
            }
        )

    @app.post("/api/config/validate")
    def api_config_validate() -> Tuple[Response, int]:
        body = request.get_json(silent=True)
        if body is None:
            return api_error("INVALID_INPUT", "Request body must be JSON.", 400)
        result = config_manager.validate(body)
        return api_ok({"valid": result["valid"], "errors": result["errors"]})

    @app.put("/api/config")
    def api_config_save() -> Tuple[Response, int]:
        body = request.get_json(silent=True)
        if body is None:
            return api_error("INVALID_INPUT", "Request body must be a JSON configuration object.", 400)
        try:
            saved = config_manager.save(body)
        except ConfigError as exc:
            logger.warning(
                "config_rejected",
                "Configuration rejected (%d problem(s)): %s"
                % (len(exc.errors), "; ".join(item["path"] + " " + item["message"] for item in exc.errors[:3])),
                scope="api",
                errors=exc.errors,
                reason={"summary": str(exc), "errors": len(exc.errors)},
            )
            return api_error("VALIDATION_FAILED", str(exc), 400, {"errors": exc.errors})
        if saved.get("changed", True):
            backup_name = os.path.basename(saved["backup"]) if saved.get("backup") else None
            message = "Configuration saved (%d bytes); " % saved["bytes"]
            message += (
                "backup created: %s" % backup_name
                if backup_name
                else "no backup needed (new file)"
            )
            changes = saved.get("summary") or []
            if changes:
                message += "; " + "; ".join(changes[:3])
            logger.info(
                "config_saved",
                message,
                scope="api",
                backup=backup_name,
                backup_created=bool(backup_name),
                changes=changes,
            )
        else:
            logger.info(
                "config_save_skipped",
                "Save skipped: configuration identical (no backup created)",
                scope="api",
                backup_created=False,
            )
        # ``path`` stays native; ``backup`` is a display-oriented path that
        # keeps forward slashes on every platform so clients can split it into
        # a filename. Windows file APIs accept forward slashes, so callers can
        # still stat the returned backup path.
        response_payload = dict(saved)
        if saved.get("backup"):
            response_payload["backup"] = display_path(saved["backup"])
        return api_ok({"saved": True, **response_payload})

    # -- error handling ---------------------------------------------------- #
    @app.errorhandler(Exception)
    def handle_exception(exc: Exception) -> Tuple[Response, int]:
        if isinstance(exc, HTTPException):
            code = (exc.name or "HTTP_ERROR").upper().replace(" ", "_")
            return api_error(code, exc.description or "", exc.code or 500)
        logger.error("unhandled_exception", "%s: %s" % (type(exc).__name__, exc))
        return api_error("INTERNAL_ERROR", "%s: %s" % (type(exc).__name__, exc), 500)

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    logger.info(
        "server_started",
        "eSim Tool Manager %s started (python %s, csrf enforcement %s)"
        % (__version__, sys.version.split()[0], "on" if enforce_security else "off"),
        scope="server",
        os=os_detector.detect_system().summary(),
    )
    return app


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _services(config_path: Optional[Path] = None, log_dir: Optional[Path] = None) -> Dict[str, Any]:
    config_manager = ConfigManager(config_path)
    settings = config_manager.get_settings()
    logger = ManagerLogger(log_dir=log_dir or (BASE_DIR / "logs"), buffer_size=int(settings.get("log_buffer_size", 2000)))
    checker = DependencyChecker(settings=settings)
    return {
        "config": config_manager,
        "settings": settings,
        "logger": logger,
        "checker": checker,
        "tool_manager": ToolManager(config=config_manager, checker=checker, logger=logger),
        "doctor": HealthDoctor(checker=checker),
    }


def _print_system(system: Any) -> None:
    print("System")
    print("  %-18s %s" % ("OS", system.os_name))
    print("  %-18s %s" % ("Version", "%s (build %s)" % (system.os_version, system.os_build or "n/a")))
    print("  %-18s %s (raw: %s)" % ("Architecture", system.arch, system.arch_raw))
    print("  %-18s %s" % ("Python", system.python_version))
    print("  %-18s %s" % ("Rosetta", "yes" if system.is_rosetta else "no"))
    print("  %-18s %s" % ("Preferred manager", system.preferred_manager or "none detected"))
    print("Package managers")
    for manager in system.managers:
        status = "functional" if manager.functional else ("present, unusable" if manager.available else "not installed")
        native = "native" if manager.native_for_os else "foreign"
        print(
            "  %-34s %-18s %-8s version=%-10s path=%s"
            % (manager.display_name, status, native, manager.version or "unknown", manager.path or "-")
        )


def _print_reports(reports: List[Any]) -> None:
    print("%-12s %-18s %-14s %-14s %-10s %s" % ("TOOL", "STATUS", "DETECTED", "RECOMMENDED", "POLICY", "PATH"))
    for report in reports:
        print(
            "%-12s %-18s %-14s %-14s %-10s %s"
            % (
                report.tool_id,
                report.status.value,
                report.detected_version or "-",
                report.recommended_version or "-",
                report.policy,
                report.path or "-",
            )
        )


def _print_findings(health: Any) -> None:
    print("Health score: %d/100" % health.score)
    print("Score breakdown")
    for component in health.components:
        print(
            "  %-28s %3d%% weight × %.2f = %5.1f  (%s)"
            % (component.label, component.weight, component.ratio, component.points, component.detail)
        )
    print("Checks run: %d, findings: %d" % (health.checks_run, len(health.findings)))
    for finding in health.findings:
        print("\n[%s] %s %s" % (finding.severity.value, finding.id, finding.title))
        if finding.description:
            print("  problem  : %s" % finding.description)
        if finding.likely_cause:
            print("  cause    : %s" % finding.likely_cause)
        if finding.remediation:
            print("  remedy   : %s" % finding.remediation)
        for evidence in finding.evidence[:4]:
            if evidence:
                print("  evidence : %s" % evidence)


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="esim-tool-manager",
        description="eSim Tool Manager — cross-platform dependency manager for the eSim toolchain.",
    )
    parser.add_argument("--config", type=Path, default=None, help="path to tools_config.json")
    parser.add_argument("--log-dir", type=Path, default=None, help="directory for manager.log")
    subparsers = parser.add_subparsers(dest="command")

    serve = subparsers.add_parser("serve", help="run the dashboard (default)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=5000)
    serve.add_argument("--allow-remote", action="store_true", help="allow binding to a non-loopback address")

    subparsers.add_parser("info", help="show detected system and package managers")

    scan = subparsers.add_parser("scan", help="scan every configured tool")
    scan.add_argument("--json", action="store_true", help="emit JSON instead of a table")

    for action in ("install", "update"):
        command = subparsers.add_parser(action, help="%s a tool" % action)
        command.add_argument("tool_id")
        command.add_argument("--live", action="store_true", help="actually execute (default is dry-run)")
        command.add_argument("--yes", action="store_true", help="required together with --live")
        command.add_argument("--json", action="store_true", help="emit the plan as JSON and exit")

    doctor_parser = subparsers.add_parser("doctor", help="run the health doctor")
    doctor_parser.add_argument("--json", action="store_true")

    logs = subparsers.add_parser("logs", help="print recent audit log records")
    logs.add_argument("--tail", type=int, default=20)

    config_parser = subparsers.add_parser("config", help="inspect the configuration")
    config_parser.add_argument("action", nargs="?", default="show", choices=["show", "validate", "path", "backups"])

    args = parser.parse_args(argv)
    command = args.command or "serve"

    if command == "serve":
        if args.host not in LOOPBACK_HOSTS and not args.allow_remote:
            print(
                "Refusing to bind to %s: this server can modify the host, so it is loopback-only by "
                "default. Re-run with --allow-remote if you really need that." % args.host,
                file=sys.stderr,
            )
            return 2
        app = create_app(config_path=args.config, log_dir=args.log_dir)
        print("eSim Tool Manager %s — http://%s:%d" % (__version__, args.host, args.port))
        app.run(host=args.host, port=args.port, threaded=True, debug=False, use_reloader=False)
        return 0

    try:
        services = _services(config_path=args.config, log_dir=args.log_dir)
    except ConfigError as exc:
        print("Configuration error: %s" % exc, file=sys.stderr)
        for item in exc.errors:
            print("  %s: %s" % (item["path"], item["message"]), file=sys.stderr)
        return 2

    config_manager = services["config"]
    checker = services["checker"]
    tool_manager = services["tool_manager"]

    if command == "info":
        _print_system(os_detector.detect_system(refresh=True))
        return 0

    if command == "scan":
        document = config_manager.load()
        reports = checker.check_all(config_manager.get_tools(document))
        if args.json:
            print(json.dumps({"tools": [r.to_dict() for r in reports], "summary": summarize(reports)}, indent=2))
        else:
            _print_system(checker.system)
            print()
            _print_reports(reports)
            print()
            print(json.dumps(summarize(reports), indent=2))
        return 0

    if command in ("install", "update"):
        document = config_manager.load()
        tool_cfg = config_manager.get_tool(args.tool_id, document)
        if tool_cfg is None:
            configured = [tool.get("id", "?") for tool in config_manager.get_tools(document)]
            print(
                "Unknown tool %r. Configured tools: %s" % (args.tool_id, ", ".join(configured)),
                file=sys.stderr,
            )
            return 2

        mode = ExecutionMode.LIVE if args.live else ExecutionMode.DRY_RUN
        if mode is ExecutionMode.LIVE and not args.yes:
            print("Live execution requires --yes. Run without --live for a dry-run first.", file=sys.stderr)
            return 2
        if mode is ExecutionMode.LIVE and not services["settings"].get("allow_live_execution", False):
            print("Live execution is disabled in the configuration (settings.allow_live_execution).", file=sys.stderr)
            return 2

        before = checker.check_tool(tool_cfg)
        plan = tool_manager.build_plan(
            tool_cfg,
            command,
            settings=services["settings"],
            before_report=before,
        )
        if args.json:
            print(json.dumps(plan.to_dict(), indent=2))
            return 0 if not plan.blocked else 1

        logger = services["logger"]

        def emit(level: str = "INFO", event: str = "log", message: str = "", **fields: Any) -> None:
            logger.log(
                level,
                event,
                message,
                scope="cli",
                tool_id=args.tool_id,
                mode=mode.value,
                **fields
            )
            print("[%s] %s" % (level, message))

        print("Mode: %s" % mode.value.upper())
        result = tool_manager.execute(
            plan,
            mode,
            tool_cfg=tool_cfg,
            before_report=before,
            on_event=emit,
        )
        outcome = result.get("outcome")
        outcome_value = outcome.value if isinstance(outcome, JobState) else str(outcome)
        print()
        print("Outcome: %s" % outcome_value.upper())
        if result.get("message"):
            print("Detail : %s" % result["message"])
        return 0 if outcome in (JobState.SUCCEEDED, JobState.SIMULATED) else 1

    if command == "doctor":
        document = config_manager.load()
        health = services["doctor"].diagnose(document)
        if args.json:
            print(json.dumps(health.to_dict(), indent=2))
        else:
            _print_findings(health)
        return 0

    if command == "logs":
        events = services["logger"].tail(args.tail)
        for event in events:
            print(json.dumps(event, ensure_ascii=False))
        return 0

    if command == "config":
        if args.action == "path":
            print(config_manager.path)
        elif args.action == "validate":
            result = config_manager.validate(config_manager.load())
            print("valid" if result["valid"] else "invalid")
            for item in result["errors"]:
                print("  %s: %s" % (item["path"], item["message"]))
            return 0 if result["valid"] else 1
        elif args.action == "backups":
            backups = config_manager.list_backups()
            if not backups:
                print("no backups yet")
            for backup in backups:
                print("%s (%d bytes)" % (backup["name"], backup["bytes"]))
        else:
            print(config_manager.read_raw())
        return 0

    parser.print_help()
    return 2


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
# The app is built inside ``cli_main`` (or by a WSGI server through the factory:
# ``flask --app 'app:create_app()' run``). Creating it at import time would start a
# second service stack, with its own log sequence and its own system probes.
if __name__ == "__main__":
    sys.exit(cli_main())
