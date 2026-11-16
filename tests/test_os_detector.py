"""Tests for OS, architecture and package manager detection."""

from __future__ import annotations

import sys

import pytest

from core import executor, os_detector


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("arm64", "arm64"),
        ("aarch64", "arm64"),
        ("ARM64E", "arm64"),
        ("x86_64", "x86_64"),
        ("AMD64", "x86_64"),
        ("amd64", "x86_64"),
        ("i686", "x86"),
        ("i386", "x86"),
        ("armv7l", "armv7"),
        ("riscv64", "riscv64"),
        ("", "unknown"),
        (None, "unknown"),
    ],
)
def test_normalize_arch(raw, expected):
    assert os_detector.normalize_arch(raw) == expected


def test_detect_os_reports_host_facts():
    info = os_detector.detect_os()
    assert info["family"] in {"macos", "linux", "windows", "unknown"}
    assert info["arch"]
    assert info["python_version"].startswith("3.")
    assert isinstance(info["is_rosetta"], bool)


def test_detect_architecture_is_normalised():
    assert os_detector.detect_architecture() == os_detector.normalize_arch(os_detector.platform.machine())


def test_package_manager_discovery_never_assumes_availability(monkeypatch):
    """Only the executable that resolves on PATH is reported as available."""

    def fake_which(name):
        return "/opt/homebrew/bin/brew" if name == "brew" else None

    def fake_probe(argv, timeout=10, env_extra=None):
        return executor.ProbeResult(argv=list(argv), ok=True, exit_code=0, stdout="Homebrew 4.2.0\n")

    monkeypatch.setattr(os_detector.shutil, "which", fake_which)
    monkeypatch.setattr(os_detector.executor, "probe_argv", fake_probe)

    managers = os_detector.detect_package_managers("macos", "")
    by_id = {manager.id: manager for manager in managers}

    assert set(by_id) == {"homebrew", "apt", "dnf", "winget", "chocolatey"}
    assert by_id["homebrew"].available is True
    assert by_id["homebrew"].version == "4.2.0"
    assert by_id["homebrew"].native_for_os is True
    assert by_id["apt"].available is False
    assert by_id["apt"].native_for_os is False
    assert by_id["chocolatey"].requires_admin is True
    assert managers[0].id == "homebrew", "available native managers must sort first"


def test_detect_system_returns_all_known_managers():
    os_detector.reset_cache()
    system = os_detector.detect_system(refresh=True)
    assert len(system.managers) == 5
    assert system.preferred_manager in {manager.id for manager in system.managers} | {None}
    assert system.detected_at
    assert system.summary()


def test_capabilities_matrix_shape(fake_system):
    matrix = os_detector.capabilities(fake_system)
    assert set(matrix) == {"homebrew", "apt"}
    assert matrix["homebrew"]["available"] is True
    assert matrix["apt"]["native_for_os"] is False


def test_native_manager_order_for_linux_distros():
    assert os_detector._native_manager_order("linux", "debian")[0] == "apt"
    assert os_detector._native_manager_order("linux", "fedora")[0] == "dnf"
    assert os_detector._native_manager_order("macos", "") == ["homebrew"]
    assert os_detector._native_manager_order("windows", "") == ["winget", "chocolatey"]


def test_os_release_parser_handles_missing_file(tmp_path):
    assert os_detector._read_os_release(str(tmp_path / "nope")) == {}

    sample = tmp_path / "os-release"
    sample.write_text('NAME="Test Linux"\nID=testos\nVERSION_ID="1.2"\n', encoding="utf-8")
    parsed = os_detector._read_os_release(str(sample))
    assert parsed["ID"] == "testos"
    assert parsed["VERSION_ID"] == "1.2"


@pytest.mark.skipif(sys.platform != "darwin", reason="Rosetta detection is macOS specific")
def test_rosetta_detection_reads_sysctl(monkeypatch):
    monkeypatch.setattr(
        os_detector.executor,
        "probe_argv",
        lambda argv, timeout=3, env_extra=None: executor.ProbeResult(argv=list(argv), ok=True, stdout="1\n"),
    )
    assert os_detector.detect_rosetta() is True


def test_rosetta_is_never_reported_on_other_platforms(monkeypatch):
    monkeypatch.setattr(os_detector.sys, "platform", "linux")
    assert os_detector.detect_rosetta() is False
