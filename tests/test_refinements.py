"""Regression tests for the final refinement pass.

Covers the reviewer-visible bugs: installation state vs execution history,
Python version classification, the health verdict, macOS system shims,
optional-tool explanations and audit-trigger separation.
"""

from __future__ import annotations

import json
import time

import pytest

from core import executor
from core.config_manager import DEFAULT_SETTINGS, ConfigManager
from core.dependency_checker import DependencyChecker
from core.health_doctor import HealthDoctor
from core.models import (
    HealthVerdict,
    InstallCandidate,
    Severity,
    ToolReport,
    ToolStatus,
)
from core.version_manager import classify, maintenance_advisory
from tests.conftest import make_config, make_tool

TERMINAL = {"simulated", "succeeded", "failed", "blocked", "needs_elevation", "timeout", "cancelled"}


def probe_result(stdout="", stderr="", code=0, error=None, timed_out=False):
    return executor.ProbeResult(
        argv=[],
        ok=code == 0 and not timed_out and error is None,
        exit_code=code,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        error=error,
        duration_ms=1,
    )


def checker_for(system, which_map, probe):
    return DependencyChecker(
        system=system,
        settings={"version_probe_timeout_seconds": 5},
        probe=probe,
        which=lambda name: which_map.get(name),
    )


def wait_for_job(client, job_id, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = client.get("/api/jobs/%s" % job_id).get_json()["data"]
        if data["state"] in TERMINAL:
            return data
        time.sleep(0.02)
    raise AssertionError("job %s did not finish" % job_id)


# --------------------------------------------------------------------------- #
# Installation state vs execution history
# --------------------------------------------------------------------------- #
def test_simulated_job_never_changes_installation_status(client):
    response = client.post("/api/tools/install/demo", json={"mode": "dry_run"})
    assert response.status_code == 202
    job_id = response.get_json()["data"]["job_id"]
    job = wait_for_job(client, job_id)
    assert job["state"] == "simulated"

    tool = client.get("/api/tools").get_json()["data"]["tools"][0]
    assert tool["status"] == "NOT_INSTALLED"
    assert tool["display_status"] == "NOT_INSTALLED", "a dry-run must not become the installation badge"
    assert tool["last_operation"]["state"] == "simulated"
    assert tool["last_operation"]["mode"] == "dry_run"
    assert tool["last_operation"]["label"] == "Simulated installation"
    assert tool["last_operation"]["job_id"] == job_id


def test_running_job_overlays_installing_but_finished_job_does_not():
    from core.job_manager import JobManager

    class Logger:
        def log(self, level, event, message, **fields):
            return {"level": level, "event": event, "message": message, **fields}

    manager = JobManager(max_workers=1, retention=5, logger=Logger())
    gate = __import__("threading").Event()

    def runner(job, emit):
        gate.wait(5)
        return {"outcome": "succeeded", "message": "done"}

    job = manager.submit("install", runner, tool_id="demo", mode="live", exclusive=False)
    try:
        overlay = manager.status_overlay("demo")
        assert overlay is not None and overlay["status"] == "INSTALLING"
    finally:
        gate.set()
        manager.wait(job.id, timeout=5)
        manager.shutdown()

    assert manager.status_overlay("demo") is None
    operation = manager.last_operation("demo")
    assert operation["label"] == "Installation completed and verified"


def test_unsupported_package_reports_manual_install(client, config_file, config_doc):
    document = json.loads(json.dumps(config_doc))
    del document["tools"][0]["packages"]["homebrew"]
    config_file.write_text(json.dumps(document), encoding="utf-8")

    tool = client.get("/api/tools").get_json()["data"]["tools"][0]
    assert tool["package_available"] is False
    plan = client.post("/api/tools/plan/demo", json={"action": "install"}).get_json()["data"]["plan"]
    assert plan["blocked"] is True
    assert plan["block_code"] == "PACKAGE_UNAVAILABLE"


# --------------------------------------------------------------------------- #
# Python version classification and lifecycle advisory
# --------------------------------------------------------------------------- #
def test_python_39_is_update_recommended_not_up_to_date(fake_system, tmp_path):
    exe = tmp_path / "python3"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    tool = make_tool(
        id="python3",
        name="Python 3",
        executables=["python3"],
        min_version="3.8.0",
        recommended_version="3.11.0",
        version_policy="recommended",
        version_command=["{exe}", "--version"],
        version_regex=r"Python\s+(\d+(?:\.\d+)*)",
    )
    checker = checker_for(
        fake_system,
        {"python3": str(exe)},
        lambda argv, timeout=10, env_extra=None: probe_result("Python 3.9.6\n"),
    )
    report = checker.check_tool(tool)

    assert report.status is ToolStatus.UPDATE_AVAILABLE
    assert "below the recommended" in report.reason
    assert report.advisory and "end of life on 2025-10-31" in report.advisory
    assert report.advisory and "system Python" in report.advisory


def test_supported_python_is_healthy_without_advisory(fake_system, tmp_path):
    exe = tmp_path / "python3"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    tool = make_tool(
        id="python3",
        name="Python 3",
        executables=["python3"],
        min_version="3.8.0",
        recommended_version="3.11.0",
        version_command=["{exe}", "--version"],
        version_regex=r"Python\s+(\d+(?:\.\d+)*)",
    )
    checker = checker_for(
        fake_system,
        {"python3": str(exe)},
        lambda argv, timeout=10, env_extra=None: probe_result("Python 3.12.4\n"),
    )
    report = checker.check_tool(tool)
    assert report.status is ToolStatus.HEALTHY
    assert report.advisory is None


def test_below_minimum_python_is_incompatible(fake_system, tmp_path):
    exe = tmp_path / "python3"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    tool = make_tool(
        id="python3",
        name="Python 3",
        executables=["python3"],
        min_version="3.8.0",
        recommended_version="3.11.0",
        version_command=["{exe}", "--version"],
        version_regex=r"Python\s+(\d+(?:\.\d+)*)",
    )
    checker = checker_for(
        fake_system,
        {"python3": str(exe)},
        lambda argv, timeout=10, env_extra=None: probe_result("Python 3.7.9\n"),
    )
    assert checker.check_tool(tool).status is ToolStatus.INCOMPATIBLE


def test_lifecycle_advisory_is_date_based():
    assert maintenance_advisory("python3", "3.9.6", today="2026-11-15").startswith("Python 3.9")
    assert maintenance_advisory("python3", "3.9.6", today="2025-10-01") is None
    assert maintenance_advisory("git", "2.50.1", today="2026-11-15") is None
    assert maintenance_advisory("python3", "garbage", today="2026-11-15") is None


# --------------------------------------------------------------------------- #
# Health verdict
# --------------------------------------------------------------------------- #
class StubChecker:
    def __init__(self, system, installs=None):
        self._system = system
        self._installs = installs or {}

    @property
    def system(self):
        return self._system

    def check_all(self, tools):
        return []

    def installs_for(self, report):
        return self._installs.get(report.tool_id, [])


def report(tool_id="demo", name="Demo", status=ToolStatus.NOT_INSTALLED, required=True, **kwargs):
    return ToolReport(
        tool_id=tool_id,
        name=name,
        status=status,
        required=required,
        category="test",
        checked_at="2026-01-01T00:00:00Z",
        **kwargs
    )


def diagnose(system, document, reports, installs=None):
    return HealthDoctor(checker=StubChecker(system, installs)).diagnose(
        document, reports=reports, system=system
    )


def test_verdict_is_setup_needed_when_required_tools_are_missing(fake_system):
    health = diagnose(fake_system, make_config(), [report()])
    assert health.verdict == HealthVerdict.SETUP_NEEDED.value
    assert health.verdict_label == "Setup needed"
    assert health.missing_required == 1
    assert "Required dependencies are missing" in health.verdict_reason
    # Counts are rendered once by the dashboard, never inside the reason.
    assert "1" not in health.verdict_reason
    # The score stays mathematically consistent with its components.
    assert health.score == round(sum(component.points for component in health.components))


def test_verdict_is_healthy_when_everything_is_present(fake_system):
    health = diagnose(
        fake_system,
        make_config(),
        [report(status=ToolStatus.HEALTHY, detected_version="3.4.1")],
    )
    assert health.verdict == HealthVerdict.HEALTHY.value
    assert health.missing_required == 0


def test_verdict_is_attention_required_for_updates(fake_system):
    health = diagnose(
        fake_system,
        make_config(),
        [report(status=ToolStatus.UPDATE_AVAILABLE, detected_version="2.5.0")],
    )
    assert health.verdict == HealthVerdict.ATTENTION_REQUIRED.value


def test_missing_optional_tools_are_counted_separately(fake_system):
    document = make_config(tools=[make_tool(required=True), make_tool(id="extra", name="Extra", required=False)])
    reports = [
        report(status=ToolStatus.NOT_INSTALLED),
        report(tool_id="extra", name="Extra", required=False, status=ToolStatus.OPTIONAL_MISSING),
    ]
    health = diagnose(fake_system, document, reports)
    assert health.missing_required == 1
    assert health.missing_optional == 1
    assert health.verdict == HealthVerdict.SETUP_NEEDED.value


def test_macos_system_git_shim_is_informational(fake_system):
    shim = InstallCandidate(path="/usr/bin/git", real_path="/usr/bin/git", exists=True, version="2.50.1")
    brew = InstallCandidate(
        path="/opt/homebrew/bin/git", real_path="/opt/homebrew/bin/git", exists=True, version="2.56.0"
    )
    health = diagnose(
        fake_system,
        make_config(tools=[make_tool(id="git", name="Git", executables=["git"])]),
        [report(tool_id="git", name="Git", status=ToolStatus.HEALTHY, detected_version="2.50.1")],
        installs={"git": [shim, brew]},
    )
    finding = next(item for item in health.findings if item.id == "H4")
    assert finding.severity is Severity.INFO
    assert "Command Line Tools" in finding.title
    integrity = next(item for item in health.components if item.id == "dependency_integrity")
    assert integrity.ratio == 1.0, "a normal macOS shim must not reduce integrity"


def test_real_conflict_still_reduces_integrity(fake_system):
    first = InstallCandidate(path="/opt/homebrew/bin/demo", real_path="/opt/homebrew/bin/demo", exists=True, version="1.0.0")
    second = InstallCandidate(path="/usr/local/bin/demo", real_path="/usr/local/bin/demo", exists=True, version="2.0.0")
    health = diagnose(
        fake_system,
        make_config(),
        [report(status=ToolStatus.HEALTHY, detected_version="1.0.0")],
        installs={"demo": [first, second]},
    )
    finding = next(item for item in health.findings if item.id == "H4")
    assert finding.severity is Severity.WARNING
    integrity = next(item for item in health.components if item.id == "dependency_integrity")
    assert integrity.ratio < 1.0


def test_optional_findings_explain_their_role(fake_system):
    document = make_config(
        tools=[
            make_tool(
                id="ghdl",
                name="GHDL",
                required=False,
                notes="Optional. GHDL compiles and simulates VHDL designs.",
            )
        ]
    )
    health = diagnose(fake_system, document, [report(tool_id="ghdl", name="GHDL", required=False, status=ToolStatus.OPTIONAL_MISSING)])
    finding = next(item for item in health.findings if item.id == "H1" and item.severity is Severity.INFO)
    assert any("VHDL" in entry for entry in finding.evidence)


def test_maintenance_finding_is_reported(fake_system):
    health = diagnose(
        fake_system,
        make_config(),
        [
            report(
                status=ToolStatus.UPDATE_AVAILABLE,
                detected_version="3.9.6",
                advisory="Python 3.9 reached end of life on 2025-10-31.",
            )
        ],
    )
    finding = next(item for item in health.findings if item.id == "H10")
    assert finding.severity is Severity.WARNING
    assert "no longer maintained" in finding.title


# --------------------------------------------------------------------------- #
# Configuration, audit triggers and live opt-in
# --------------------------------------------------------------------------- #
def test_live_execution_is_disabled_by_default():
    assert DEFAULT_SETTINGS["allow_live_execution"] is False
    shipped = ConfigManager().load()
    assert shipped["settings"]["allow_live_execution"] is False


def test_live_is_rejected_until_opted_in(client, config_file, config_doc):
    document = json.loads(json.dumps(config_doc))
    document["settings"]["allow_live_execution"] = False
    config_file.write_text(json.dumps(document), encoding="utf-8")

    response = client.post("/api/tools/install/demo", json={"mode": "live", "confirm": True})
    assert response.status_code == 423
    assert response.get_json()["error"]["code"] == "LIVE_DISABLED"


def test_config_save_creates_backup_and_refreshes_the_listing(client, config_doc):
    document = json.loads(json.dumps(config_doc))
    document["settings"]["operation_timeout_seconds"] = 600

    first = client.put("/api/config", json=document)
    assert first.status_code == 200
    saved = first.get_json()["data"]
    assert saved["changed"] is True
    assert saved["backup"], "a changed save must keep the previous file"
    assert "settings: operation_timeout_seconds" in " ".join(saved["summary"])

    listing = client.get("/api/config").get_json()["data"]["backups"]
    assert any(item["name"] == saved["backup"].split("/")[-1] for item in listing)

    events = client.get("/api/logs?limit=50").get_json()["data"]["events"]
    logged = next(event for event in events if event.get("event") == "config_saved")
    assert logged["backup_created"] is True
    assert "backup created" in logged["message"]

    # Saving the identical document again must not write or back up.
    second = client.put("/api/config", json=json.loads(json.dumps(document)))
    repeated = second.get_json()["data"]
    assert repeated["changed"] is False
    assert repeated["backup"] is None
    assert len(client.get("/api/config").get_json()["data"]["backups"]) == len(listing)

    events = client.get("/api/logs?limit=50").get_json()["data"]["events"]
    assert any(event.get("event") == "config_save_skipped" for event in events)


def test_config_endpoint_exposes_relative_path(tmp_path):
    from app import create_app

    application = create_app(
        config_path=__import__("pathlib").Path("config/tools_config.json"),
        log_dir=tmp_path / "logs",
    )
    client = application.test_client()
    data = client.get("/api/config").get_json()["data"]
    assert data["relative_path"] == "config/tools_config.json"
    # ``path`` is the native absolute path (backslashes on Windows), so compare
    # it in a platform-independent form instead of assuming POSIX separators.
    assert data["path"].replace("\\", "/").endswith("config/tools_config.json")


def test_automatic_refreshes_are_collapsed_but_manual_scans_are_logged(client):
    client.get("/api/tools")
    client.get("/api/tools")
    client.get("/api/tools")

    events = client.get("/api/logs?limit=200").get_json()["data"]["events"]
    auto = [event for event in events if event.get("event") == "scan_completed" and event.get("trigger") == "auto"]
    assert len(auto) == 1, "identical automatic refreshes must not repeat in the audit log"

    client.post("/api/tools/scan", json={"trigger": "manual"})
    events = client.get("/api/logs?limit=200").get_json()["data"]["events"]
    manual = [event for event in events if event.get("event") == "scan_completed" and event.get("trigger") == "manual"]
    assert manual, "a manual scan is always recorded"


def test_scan_gate_collapses_unchanged_automatic_refreshes_over_time():
    from app import ScanLogGate

    gate = ScanLogGate(window_seconds=0)
    counts = {"total": 6, "healthy": 2, "missing": 2, "optional_missing": 2}
    assert gate.should_log(counts, force=False) == (True, 0)
    # Even long after the previous refresh, an identical result is not re-logged.
    assert gate.should_log(counts, force=False) == (False, 0)
    assert gate.should_log(counts, force=False) == (False, 0)
    # A changed result is recorded and reports the suppressed repeats.
    changed = dict(counts, missing=1, healthy=3)
    assert gate.should_log(changed, force=False) == (True, 2)
    # A manual scan is always recorded.
    assert gate.should_log(changed, force=True)[0] is True


def test_verdict_reason_is_count_free_when_healthy(fake_system):
    health = diagnose(
        fake_system,
        make_config(),
        [report(status=ToolStatus.HEALTHY, detected_version="3.4.1")],
    )
    assert health.verdict_reason == (
        "All required tools are present and meet their configured version policy."
    )


def test_status_labels_are_human_readable():
    from pathlib import Path

    script = Path("static/script.js").read_text(encoding="utf-8")
    assert 'OPTIONAL_MISSING: "Not installed"' in script
    assert "badge-optional" in script, "the separate Optional chip must stay"
    assert 'INCOMPATIBLE: "Incompatible"' in script
    assert 'UPDATE_AVAILABLE: "Update recommended"' in script


def test_shipped_configuration_marks_git_optional_for_runtime():
    from pathlib import Path

    document = json.loads(Path("config/tools_config.json").read_text(encoding="utf-8"))
    git = next(tool for tool in document["tools"] if tool["id"] == "git")
    assert git["required"] is False
    assert "clone or update" in git["notes"]
    required = [tool["id"] for tool in document["tools"] if tool["required"]]
    assert required == ["kicad", "ngspice", "python3"]


def test_console_markup_uses_full_width_system_lines():
    from pathlib import Path

    template = Path("templates/index.html").read_text(encoding="utf-8")
    assert "console-line is-system" in template
    assert "level-muted" not in template

    script = Path("static/script.js").read_text(encoding="utf-8")
    assert 'replace("MUTED", "SYSTEM")' in script
    assert "utcStamp" in script
