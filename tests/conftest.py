"""Shared pytest fixtures.

Every fixture here is inert: no fixture touches the host, installs anything or
starts a server.  Tests that need subprocess behaviour mock it explicitly.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def make_tool(**overrides):
    tool = {
        "id": "demo",
        "name": "Demo Tool",
        "category": "test",
        "required": True,
        "executables": ["demo"],
        "version_command": ["{exe}", "--version"],
        "version_regex": r"demo (\d+(?:\.\d+)*)",
        "min_version": "2.0.0",
        "recommended_version": "3.0.0",
        "version_policy": "recommended",
        "packages": {
            "homebrew": {
                "install": ["brew", "install", "demo"],
                "update": ["brew", "upgrade", "demo"],
                "privileged": False,
            },
            "apt": {
                "install": ["apt-get", "install", "-y", "demo"],
                "update": ["apt-get", "install", "-y", "--only-upgrade", "demo"],
                "privileged": True,
            },
        },
        "notes": "",
    }
    tool.update(overrides)
    return tool


def make_config(tools=None, **settings_overrides):
    document = {
        "schema_version": 1,
        "settings": {
            "operation_timeout_seconds": 120,
            "version_probe_timeout_seconds": 5,
            "max_concurrent_jobs": 2,
            "log_buffer_size": 500,
            "allow_live_execution": True,
            "privilege_policy": "manual",
        },
        "environment": {"PATH_PREPEND": [], "expected_env": {}},
        "tools": tools if tools is not None else [make_tool()],
    }
    document["settings"].update(settings_overrides)
    return document


class SecureClient:
    """Test client that fetches and sends the session CSRF token."""

    def __init__(self, client):
        self._client = client
        self._token = None

    def _ensure_token(self):
        if self._token is None:
            response = self._client.get("/api/session")
            assert response.status_code == 200
            self._token = response.get_json()["data"]["csrf_token"]
        return self._token

    def _with_token(self, kwargs):
        headers = dict(kwargs.pop("headers", {}) or {})
        headers.setdefault("X-CSRF-Token", self._ensure_token())
        return headers

    def get(self, path, **kwargs):
        return self._client.get(path, **kwargs)

    def post(self, path, **kwargs):
        return self._client.post(path, headers=self._with_token(kwargs), **kwargs)

    def put(self, path, **kwargs):
        return self._client.put(path, headers=self._with_token(kwargs), **kwargs)

    def delete(self, path, **kwargs):
        return self._client.delete(path, headers=self._with_token(kwargs), **kwargs)

    def __getattr__(self, name):
        return getattr(self._client, name)


def _fake_check_tool(self, tool_cfg):
    from core.models import ToolReport, ToolStatus

    packages = tool_cfg.get("packages") or {}
    manager = self.system.preferred_manager
    package_available = isinstance(packages.get(manager), dict) if manager else False
    return ToolReport(
        tool_id=tool_cfg.get("id", "?"),
        name=tool_cfg.get("name", "?"),
        status=ToolStatus.NOT_INSTALLED,
        required=bool(tool_cfg.get("required", True)),
        category=tool_cfg.get("category", "core"),
        min_version=tool_cfg.get("min_version"),
        recommended_version=tool_cfg.get("recommended_version"),
        reason="No executable found (test double).",
        checked_at="2026-01-01T00:00:00Z",
        manager=manager,
        package_available=package_available,
    )


def _fake_check_all(self, tools):
    return [_fake_check_tool(self, tool) for tool in tools]


@pytest.fixture
def raw_client(monkeypatch, config_file, tmp_path, fake_system):
    """Flask test client with system detection and scans replaced by doubles."""

    monkeypatch.setattr("core.os_detector.detect_system", lambda refresh=False: fake_system)
    monkeypatch.setattr("core.dependency_checker.DependencyChecker.check_tool", _fake_check_tool)
    monkeypatch.setattr("core.dependency_checker.DependencyChecker.check_all", _fake_check_all)
    monkeypatch.setattr("core.health_doctor.executor.is_available", lambda name: False)

    from app import create_app

    application = create_app(config_path=config_file, log_dir=tmp_path / "logs")
    return application.test_client()


@pytest.fixture
def client(raw_client):
    return SecureClient(raw_client)


@pytest.fixture
def tool_config():
    return make_tool()


@pytest.fixture
def config_doc():
    return make_config()


@pytest.fixture
def config_file(tmp_path, config_doc):
    path = tmp_path / "config" / "tools_config.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config_doc, indent=2), encoding="utf-8")
    return path


@pytest.fixture
def config_manager(config_file):
    from core.config_manager import ConfigManager

    return ConfigManager(config_file)


@pytest.fixture
def fake_system():
    from core.models import PackageManagerInfo, SystemInfo

    return SystemInfo(
        os_family="macos",
        os_name="macOS",
        os_version="14.0",
        os_build="23A344",
        kernel="Darwin 23.0.0",
        arch="arm64",
        arch_raw="arm64",
        python_version="3.9.6",
        is_rosetta=False,
        distro_id="",
        managers=[
            PackageManagerInfo(
                id="homebrew",
                display_name="Homebrew",
                executable="brew",
                available=True,
                version="4.2.0",
                path="/opt/homebrew/bin/brew",
                native_for_os=True,
                requires_admin=False,
                functional=True,
                functional_reason="Version probe succeeded.",
            ),
            PackageManagerInfo(
                id="apt",
                display_name="APT (Debian/Ubuntu)",
                executable="apt-get",
                available=False,
                native_for_os=False,
                requires_admin=True,
            ),
        ],
        preferred_manager="homebrew",
        detected_at="2026-01-01T00:00:00Z",
    )


@pytest.fixture
def linux_system():
    from core.models import PackageManagerInfo, SystemInfo

    return SystemInfo(
        os_family="linux",
        os_name="Debian GNU/Linux 12",
        os_version="12",
        os_build="",
        kernel="6.1.0",
        arch="x86_64",
        arch_raw="x86_64",
        python_version="3.11.2",
        is_rosetta=False,
        distro_id="debian",
        managers=[
            PackageManagerInfo(
                id="apt",
                display_name="APT (Debian/Ubuntu)",
                executable="apt-get",
                available=True,
                version="2.6.1",
                path="/usr/bin/apt-get",
                native_for_os=True,
                requires_admin=True,
                functional=True,
                functional_reason="Version probe succeeded.",
            )
        ],
        preferred_manager="apt",
        detected_at="2026-01-01T00:00:00Z",
    )
