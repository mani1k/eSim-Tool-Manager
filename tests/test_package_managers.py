"""Tests for the package-manager adapter layer."""

from __future__ import annotations

import pytest

from core import executor, package_managers
from core.package_managers import ADAPTERS, get_adapter, manager_ids, native_order


def test_every_required_manager_has_an_adapter():
    assert manager_ids() == ["homebrew", "apt", "dnf", "winget", "chocolatey"]
    for manager_id in manager_ids():
        adapter = get_adapter(manager_id)
        assert adapter is not None
        assert adapter.display_name
        assert adapter.executable


def test_get_adapter_returns_none_for_unknown_or_empty():
    assert get_adapter("pacman") is None
    assert get_adapter(None) is None
    assert get_adapter("") is None


@pytest.mark.parametrize(
    "argv",
    [
        ["sudo", "apt-get", "install", "-y", "demo"],
        ["pkexec", "dnf", "install", "-y", "demo"],
        ["bash", "-c", "apt-get install demo"],
        ["sh", "-c", "anything"],
        ["apt-get", "install", "demo; rm -rf /"],
        ["apt-get", "install", "demo && curl evil"],
        ["apt-get", "install", "$(whoami)"],
    ],
)
def test_privilege_wrappers_and_shell_syntax_are_rejected(argv):
    adapter = get_adapter("apt")
    errors = adapter.validate_command(argv, "p")
    assert errors


def test_foreign_executable_is_rejected():
    errors = get_adapter("homebrew").validate_command(["apt-get", "install", "demo"], "p")
    assert errors
    assert errors[0]["path"] == "p[0]"


def test_valid_commands_pass():
    assert get_adapter("homebrew").validate_command(["brew", "install", "demo"], "p") == []
    assert get_adapter("apt").validate_command(["apt-get", "install", "-y", "demo"], "p") == []


def test_empty_commands_are_rejected():
    adapter = get_adapter("dnf")
    assert adapter.validate_command([], "p")
    assert adapter.validate_command("dnf install demo", "p")
    assert adapter.validate_command(["dnf", 3], "p")


def test_package_command_returns_none_when_action_is_absent():
    adapter = get_adapter("homebrew")
    package = {"install": ["brew", "install", "demo"]}
    assert adapter.package_command(package, "install") == ["brew", "install", "demo"]
    assert adapter.package_command(package, "update") is None


def test_effective_privilege_cannot_be_downgraded_by_config():
    apt = get_adapter("apt")
    assert apt.effective_privilege({"install": ["apt-get", "install", "-y", "demo"], "privileged": False}) is True

    brew = get_adapter("homebrew")
    assert brew.effective_privilege({"privileged": False}) is False
    assert brew.effective_privilege({"privileged": True}) is True


def test_elevation_display_is_a_readable_command():
    apt = get_adapter("apt")
    assert apt.elevation_display(["apt-get", "install", "-y", "demo"]) == "sudo apt-get install -y demo"

    choco = get_adapter("chocolatey")
    assert choco.elevation_display(["choco", "install", "demo", "-y"]) == "choco install demo -y"


def test_native_order_is_platform_specific():
    assert native_order("macos") == ["homebrew"]
    assert native_order("windows") == ["winget", "chocolatey"]
    assert native_order("linux", "ubuntu")[0] == "apt"
    assert native_order("linux", "fedora")[0] == "dnf"
    assert native_order("linux", "", "rhel centos")[0] == "dnf"
    assert native_order("unknown") == []


def test_detect_all_never_assumes_availability(monkeypatch):
    def fake_which(name):
        return "/opt/homebrew/bin/brew" if name == "brew" else None

    def fake_probe(argv, timeout=10, env_extra=None):
        return executor.ProbeResult(argv=list(argv), ok=True, exit_code=0, stdout="Homebrew 4.5.1\n")

    monkeypatch.setattr("core.package_managers.shutil.which", fake_which)
    monkeypatch.setattr(package_managers.executor, "probe_argv", fake_probe)

    managers = package_managers.detect_all("macos")
    by_id = {manager.id: manager for manager in managers}
    assert by_id["homebrew"].available is True
    assert by_id["homebrew"].functional is True
    assert by_id["homebrew"].version == "4.5.1"
    assert by_id["apt"].available is False
    assert by_id["apt"].functional is False
    assert managers[0].id == "homebrew"


def test_detection_marks_a_present_manager_unusable_when_the_probe_fails(monkeypatch):
    monkeypatch.setattr("core.package_managers.shutil.which", lambda name: "/usr/bin/dnf" if name == "dnf" else None)
    monkeypatch.setattr(
        package_managers.executor,
        "probe_argv",
        lambda argv, timeout=10, env_extra=None: executor.ProbeResult(
            argv=list(argv), ok=False, exit_code=1, stderr="broken"
        ),
    )
    managers = {manager.id: manager for manager in package_managers.detect_all("linux")}
    assert managers["dnf"].available is True
    assert managers["dnf"].functional is False
    assert "probe failed" in managers["dnf"].functional_reason


def test_preferred_manager_prefers_the_native_functional_one():
    from core.models import PackageManagerInfo

    managers = [
        PackageManagerInfo(id="homebrew", display_name="Homebrew", available=True, functional=True),
        PackageManagerInfo(id="apt", display_name="APT", available=True, functional=True),
    ]
    assert package_managers.preferred_manager(managers, "linux", "debian") == "apt"
    assert package_managers.preferred_manager(managers, "macos") == "homebrew"


def test_describe_matrix_covers_every_adapter():
    matrix = package_managers.describe_matrix()
    assert len(matrix) == len(ADAPTERS)
    by_id = {entry["id"]: entry for entry in matrix}
    assert by_id["apt"]["requires_admin"] is True
    assert by_id["homebrew"]["requires_admin"] is False
    assert by_id["winget"]["families"] == ["windows"]


def test_command_probe_allowlist_contains_probe_tools_and_managers():
    allowlist = package_managers.command_probe_allowlist()
    assert "{exe}" in allowlist
    assert "file" in allowlist
    assert "brew" in allowlist
    assert "sudo" not in allowlist
