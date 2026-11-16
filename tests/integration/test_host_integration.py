"""Opt-in integration tests against the real host.

These are the only tests that touch this machine, and they are read-only: they
detect the OS, probe package managers and scan tools.  They never install,
remove or upgrade anything.

Run with::

    ESIM_RUN_INTEGRATION=1 pytest tests/integration -v

The unit suite (``pytest tests``) skips this directory through the ``-m``
expression in ``pytest.ini``; CI runs both unit and integration jobs, and the
integration job is what proves "tested on this OS".
"""

from __future__ import annotations

import os
import shutil

import pytest

from core import os_detector, package_managers
from core.config_manager import ConfigManager, validate_config
from core.dependency_checker import DependencyChecker
from core.health_doctor import HealthDoctor

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.environ.get("ESIM_RUN_INTEGRATION") != "1",
        reason="set ESIM_RUN_INTEGRATION=1 to run read-only host integration tests",
    ),
]

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_real_system_detection():
    system = os_detector.detect_system(refresh=True)
    assert system.os_family in {"macos", "linux", "windows"}
    assert system.arch
    assert system.os_name
    assert len(system.managers) == 5


def test_real_manager_detection_matches_shutil_which():
    system = os_detector.detect_system(refresh=True)
    for manager in system.managers:
        assert manager.available == (shutil.which(manager.executable) is not None)


def test_shipped_configuration_is_valid():
    document = ConfigManager(os.path.join(ROOT, "config", "tools_config.json")).load()
    result = validate_config(document)
    assert result["valid"] is True, result["errors"]


def test_real_scan_and_health_are_read_only():
    config = ConfigManager(os.path.join(ROOT, "config", "tools_config.json"))
    document = config.load()
    checker = DependencyChecker(settings=config.get_settings(document))
    reports = checker.check_all(config.get_tools(document))
    assert len(reports) == len(config.get_tools(document))
    for report in reports:
        assert report.status.value in {
            "HEALTHY",
            "UPDATE_AVAILABLE",
            "INCOMPATIBLE",
            "NOT_INSTALLED",
            "OPTIONAL_MISSING",
            "VERSION_UNKNOWN",
            "DETECTION_ERROR",
        }

    health = HealthDoctor(checker=checker).diagnose(document, reports=reports)
    assert 0 <= health.score <= 100
    assert sum(component.weight for component in health.components) == 100


def test_detected_commands_use_this_hosts_manager():
    system = os_detector.detect_system(refresh=True)
    if system.preferred_manager is None:
        pytest.skip("no supported package manager on this host")
    adapter = package_managers.get_adapter(system.preferred_manager)
    assert adapter is not None
    assert adapter.executable
