"""Tests for the Flask API surface.

The dependency checker and system detection are replaced with deterministic
doubles so no real executable is probed and no operation can reach the host.
Every state-changing request goes through the same CSRF flow the dashboard uses.
"""

from __future__ import annotations

import copy
import json
import time

import pytest

from core.models import ToolStatus

TERMINAL = {"simulated", "succeeded", "failed", "blocked", "needs_elevation", "timeout", "cancelled"}


def payload(response):
    return response.get_json()


def wait_for_job(client, job_id, timeout=10.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        response = client.get("/api/jobs/%s" % job_id)
        data = payload(response)["data"]
        last = data
        if data["state"] in TERMINAL:
            return data
        time.sleep(0.02)
    raise AssertionError("job %s did not finish: %r" % (job_id, last))


def test_dashboard_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "eSim Tool Manager" in body
    assert "Live console" in body
    assert "Health doctor" in body
    assert "Configuration" in body
    assert "FOSSEE" not in body


def test_system_endpoint(client, fake_system):
    response = client.get("/api/system")
    assert response.status_code == 200
    data = payload(response)["data"]
    assert data["system"]["os_name"] == "macOS"
    assert data["system"]["arch"] == "arm64"
    assert data["settings"]["allow_live_execution"] is True
    assert data["settings"]["privilege_policy"] == "manual"
    assert data["capabilities"]["homebrew"]["available"] is True
    assert data["adapters"][0]["id"] == "homebrew"
    assert data["server"]["pid"] > 0


def test_tools_endpoint_returns_reports(client):
    response = client.get("/api/tools")
    assert response.status_code == 200
    data = payload(response)["data"]
    assert len(data["tools"]) == 1
    assert data["tools"][0]["tool_id"] == "demo"
    assert data["tools"][0]["display_status"] == "NOT_INSTALLED"
    assert data["summary"]["total"] == 1
    assert data["summary"]["missing"] == 1
    assert data["last_scan"]


def test_scan_endpoint_supports_single_tool(client):
    response = client.post("/api/tools/scan", json={"tool_id": "demo"})
    assert response.status_code == 200
    data = payload(response)["data"]
    assert len(data["tools"]) == 1

    missing = client.post("/api/tools/scan", json={"tool_id": "nope"})
    assert missing.status_code == 404
    assert payload(missing)["error"]["code"] == "UNKNOWN_TOOL"


def test_plan_endpoint_previews_commands(client):
    response = client.post("/api/tools/plan/demo", json={"action": "install"})
    assert response.status_code == 200
    plan = payload(response)["data"]["plan"]
    assert plan["display_commands"] == ["brew install demo"]
    assert plan["blocked"] is False
    assert plan["requires_admin"] is False


def test_dry_run_install_creates_a_simulated_job(client):
    response = client.post("/api/tools/install/demo", json={"mode": "dry_run"})
    assert response.status_code == 202
    data = payload(response)["data"]
    assert data["mode"] == "dry_run"
    assert data["plan"]["display_commands"]

    job = wait_for_job(client, data["job_id"])
    assert job["state"] == "simulated"
    assert any(event["level"] == "SIMULATED" for event in job["events"])
    assert job["verification"] is None


def test_live_install_requires_explicit_confirmation(client):
    response = client.post("/api/tools/install/demo", json={"mode": "live"})
    assert response.status_code == 400
    error = payload(response)["error"]
    assert error["code"] == "CONFIRMATION_REQUIRED"
    assert "confirm" in error["message"].lower()


def test_invalid_mode_is_rejected(client):
    response = client.post("/api/tools/install/demo", json={"mode": "turbo"})
    assert response.status_code == 400
    assert payload(response)["error"]["code"] == "INVALID_INPUT"


def test_unknown_tool_is_404(client):
    response = client.post("/api/tools/install/nope", json={"mode": "dry_run"})
    assert response.status_code == 404
    assert payload(response)["error"]["code"] == "UNKNOWN_TOOL"


def test_live_can_be_disabled_in_configuration(client, config_file):
    document = json.loads(config_file.read_text(encoding="utf-8"))
    document["settings"]["allow_live_execution"] = False
    config_file.write_text(json.dumps(document), encoding="utf-8")

    response = client.post("/api/tools/install/demo", json={"mode": "live", "confirm": True})
    assert response.status_code == 423
    assert payload(response)["error"]["code"] == "LIVE_DISABLED"


def test_diagnose_endpoint(client):
    response = client.post("/api/tools/diagnose/demo", json={})
    assert response.status_code == 200
    data = payload(response)["data"]
    assert data["report"]["status"] == "NOT_INSTALLED"
    assert data["install_plan"]["display_commands"] == ["brew install demo"]
    assert isinstance(data["health_score"], int)
    assert data["health_components"]


def test_health_endpoint(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    health = payload(response)["data"]["health"]
    assert 0 <= health["score"] <= 100
    assert health["checks_run"] >= 8
    assert len(health["components"]) == 5
    assert round(sum(component["weight"] for component in health["components"])) == 100
    assert isinstance(health["findings"], list)


def test_jobs_listing_and_unknown_job(client):
    assert client.get("/api/jobs").status_code == 200
    missing = client.get("/api/jobs/job-does-not-exist")
    assert missing.status_code == 404
    assert payload(missing)["error"]["code"] == "NOT_FOUND"


def test_job_cancel_rejects_unknown_job(client):
    response = client.post("/api/jobs/nope/cancel")
    assert response.status_code == 404


def test_config_get_validate_and_save(client, config_file, config_doc):
    current = client.get("/api/config")
    assert current.status_code == 200
    data = payload(current)["data"]
    assert data["valid"] is True
    assert data["raw"].strip().startswith("{")
    assert data["path"] == str(config_file)
    assert "homebrew" in data["allowed_managers"]

    broken = copy.deepcopy(config_doc)
    broken["tools"] = [broken["tools"][0], copy.deepcopy(broken["tools"][0])]
    validation = client.post("/api/config/validate", json=broken)
    assert validation.status_code == 200
    result = payload(validation)["data"]
    assert result["valid"] is False
    assert any("duplicate" in item["message"] for item in result["errors"])

    rejected = client.put("/api/config", json=broken)
    assert rejected.status_code == 400
    error = payload(rejected)["error"]
    assert error["code"] == "VALIDATION_FAILED"
    assert error["details"]["errors"]

    updated = copy.deepcopy(config_doc)
    updated["tools"][0]["recommended_version"] = "3.5.0"
    saved = client.put("/api/config", json=updated)
    assert saved.status_code == 200
    saved_data = payload(saved)["data"]
    assert saved_data["saved"] is True
    assert saved_data["backup"] is not None

    import os

    assert os.path.exists(saved_data["backup"])
    assert json.loads(config_file.read_text(encoding="utf-8"))["tools"][0]["recommended_version"] == "3.5.0"


def test_config_put_requires_json_body(client):
    response = client.put("/api/config", data="not json", content_type="text/plain")
    assert response.status_code == 415
    assert payload(response)["error"]["code"] == "CONTENT_TYPE_REJECTED"


def test_logs_endpoint_and_download(client):
    listing = client.get("/api/logs?limit=10")
    assert listing.status_code == 200
    data = payload(listing)["data"]
    assert isinstance(data["events"], list)
    assert "next_id" in data

    filtered = client.get("/api/logs?level=ERROR&tool_id=demo&date=2026-01-01")
    assert filtered.status_code == 200
    for event in payload(filtered)["data"]["events"]:
        assert event["level"] == "ERROR"
        assert event["tool_id"] == "demo"
        assert event["ts"].startswith("2026-01-01")

    download = client.get("/api/logs/download")
    assert download.status_code == 200
    assert download.headers["Content-Type"].startswith("text/plain")
    assert "attachment" in download.headers["Content-Disposition"]
    assert download.get_data(as_text=True).strip()


def test_security_headers_are_present(client):
    response = client.get("/api/system")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" in response.headers
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_unknown_route_returns_json_envelope(client):
    response = client.get("/api/does-not-exist")
    assert response.status_code == 404
    body = payload(response)
    assert body["ok"] is False
    assert "code" in body["error"]


def test_config_rejection_is_logged_with_reasons(client, config_doc):
    broken = copy.deepcopy(config_doc)
    broken["tools"][0]["packages"]["homebrew"]["install"] = ["curl", "http://evil.example/x"]
    response = client.put("/api/config", json=broken)
    assert response.status_code == 400

    events = payload(client.get("/api/logs?level=WARNING&limit=50"))["data"]["events"]
    assert any(event["event"] == "config_rejected" for event in events)
