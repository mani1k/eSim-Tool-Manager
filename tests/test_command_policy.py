"""Negative and positive tests for configured package commands.

The adapter rules are the last line of defence for configuration edits: a
package command may only express the install/upgrade operations the manager
documents, with plain package identifiers and a small flag allow-list.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.config_manager import validate_config
from core.package_managers import get_adapter

ROOT = Path(__file__).resolve().parents[1]


def errors_for(manager_id, argv):
    return get_adapter(manager_id).validate_command(argv, "p")


@pytest.mark.parametrize(
    "manager_id, argv",
    [
        ("apt", ["apt-get", "purge", "demo"]),
        ("apt", ["apt-get", "remove", "-y", "demo"]),
        ("apt", ["apt-get", "autoremove", "-y"]),
        ("apt", ["apt", "dist-upgrade", "-y"]),
        ("homebrew", ["brew", "uninstall", "demo"]),
        ("homebrew", ["brew", "remove", "demo"]),
        ("dnf", ["dnf", "erase", "demo"]),
        ("winget", ["winget", "uninstall", "--id", "Demo.Package"]),
        ("chocolatey", ["choco", "uninstall", "demo", "-y"]),
    ],
)
def test_destructive_operations_are_rejected(manager_id, argv):
    errors = errors_for(manager_id, argv)
    assert errors, "%s should reject %s" % (manager_id, argv)
    assert any("operation" in item["message"] for item in errors)


@pytest.mark.parametrize(
    "manager_id, argv",
    [
        ("apt", ["apt-get", "install", "-y", "-o", "APT::Get::AllowUnauthenticated=true", "demo"]),
        ("apt", ["apt-get", "install", "--option", "Dir::Etc::sourcelist=/tmp/evil.list", "demo"]),
        ("apt", ["apt-get", "install", "-c", "/tmp/evil.conf", "demo"]),
        ("apt", ["apt-get", "install", "--only-upgrade", "demo", "-t", "experimental"]),
        ("homebrew", ["brew", "install", "--build-from-source", "demo"]),
        ("dnf", ["dnf", "install", "--setopt", "repo=evil", "demo"]),
    ],
)
def test_unsupported_flags_and_option_overrides_are_rejected(manager_id, argv):
    errors = errors_for(manager_id, argv)
    assert errors, "%s should reject %s" % (manager_id, argv)
    assert any("flag" in item["message"] for item in errors)


@pytest.mark.parametrize(
    "argv",
    [
        ["apt-get", "install", "-y", "https://example.invalid/evil.deb"],
        ["apt-get", "install", "-y", "/tmp/evil.deb"],
        ["apt-get", "install", "-y", "../evil.deb"],
        ["apt-get", "install", "-y", "C:\\temp\\evil.msi"],
        ["apt-get", "install", "-y", "demo=1.0"],
        ["brew", "install", "./Formula/evil.rb"],
        ["brew", "install", "https://example.invalid/evil.rb"],
    ],
)
def test_package_urls_and_paths_are_rejected(argv):
    errors = errors_for("apt" if argv[0].startswith("apt") else "homebrew", argv)
    assert errors, argv
    assert any(
        "plain package identifier" in item["message"] or "metacharacters" in item["message"]
        for item in errors
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["sh", "-c", "apt-get install demo"],
        ["bash", "install", "demo"],
        ["apt-get", "install", "-y", "demo", "&&", "curl", "evil"],
        ["apt-get", "install", "-y", "$(id)"],
        ["apt-get", "install", "-y", "demo|tee"],
        ["python", "install", "demo"],
        ["/usr/bin/apt-get", "install", "-y", "demo"],
    ],
)
def test_shells_wrappers_and_substituted_executables_are_rejected(argv):
    assert errors_for("apt", argv), argv


VALID_IDENTIFIERS = [
    "python3-pip",
    "ghdl-mcode",
    "libngspice0",
    "gcc-14",
    "KiCad.KiCad",
    "python@3.12",
]


@pytest.mark.parametrize("identifier", VALID_IDENTIFIERS)
@pytest.mark.parametrize(
    "manager_id, template",
    [
        ("homebrew", ["brew", "install", "{id}"]),
        ("apt", ["apt-get", "install", "-y", "{id}"]),
        ("dnf", ["dnf", "install", "-y", "{id}"]),
        ("winget", ["winget", "install", "-e", "--id", "{id}"]),
        ("chocolatey", ["choco", "install", "{id}", "-y"]),
    ],
)
def test_hyphenated_package_identifiers_are_accepted(manager_id, template, identifier):
    argv = [identifier if part == "{id}" else part for part in template]
    assert errors_for(manager_id, argv) == [], argv


@pytest.mark.parametrize(
    "identifier",
    ["-evil", "--id", "=", "..", "/tmp/evil", "https://example.invalid/x.deb"],
)
def test_option_like_and_path_values_are_never_package_identifiers(identifier):
    assert errors_for("apt", ["apt-get", "install", identifier])


@pytest.mark.parametrize(
    "argv",
    [
        # A value-taking flag with no value at all.
        ["winget", "install", "--id"],
        ["winget", "upgrade", "--scope"],
        ["winget", "install", "-e", "--id", "KiCad.KiCad", "--scope"],
        # Another option in value position must not satisfy the requirement.
        ["winget", "install", "--id", "--scope", "user"],
        ["winget", "install", "--scope", "--silent", "KiCad.KiCad"],
        ["winget", "upgrade", "--id", "-e"],
        # An empty value is not a value.
        ["winget", "install", "--id", ""],
    ],
)
def test_winget_flags_require_their_value(argv):
    errors = errors_for("winget", argv)
    assert errors, argv
    assert any("requires a value" in item["message"] for item in errors)


@pytest.mark.parametrize(
    "value",
    ["system", "allusers", "User", "", "user-2"],
)
def test_winget_scope_accepts_only_documented_values(value):
    errors = errors_for("winget", ["winget", "install", "-e", "--id", "KiCad.KiCad", "--scope", value])
    assert errors, value


@pytest.mark.parametrize(
    "value",
    ["https://example.invalid/evil.msi", "/tmp/evil.msi", "../evil.msi", "--scope", "uninstall"],
)
def test_winget_id_rejects_urls_paths_and_options(value):
    assert errors_for("winget", ["winget", "install", "--id", value])


@pytest.mark.parametrize(
    "argv",
    [
        ["winget", "install", "-e", "--id", "KiCad.KiCad", "--scope", "user"],
        ["winget", "upgrade", "--id", "Git.Git", "--scope", "machine", "--silent"],
    ],
)
def test_winget_flags_with_valid_values_pass(argv):
    assert errors_for("winget", argv) == []


@pytest.mark.parametrize(
    "manager_id, argv",
    [
        ("homebrew", ["brew", "install", "demo"]),
        ("homebrew", ["brew", "install", "--cask", "kicad"]),
        ("homebrew", ["brew", "upgrade", "--cask", "kicad"]),
        ("homebrew", ["brew", "install", "python@3.12"]),
        ("apt", ["apt-get", "install", "-y", "demo"]),
        ("apt", ["apt-get", "install", "-y", "--only-upgrade", "demo"]),
        ("dnf", ["dnf", "install", "-y", "demo"]),
        ("dnf", ["dnf", "upgrade", "-y", "demo"]),
        ("winget", ["winget", "install", "-e", "--id", "KiCad.KiCad"]),
        ("winget", ["winget", "upgrade", "-e", "--id", "Python.Python.3.12"]),
        ("chocolatey", ["choco", "install", "demo", "-y"]),
        ("chocolatey", ["choco", "upgrade", "demo", "-y"]),
    ],
)
def test_documented_install_and_upgrade_commands_still_pass(manager_id, argv):
    assert errors_for(manager_id, argv) == []


@pytest.mark.parametrize(
    "manager_id, argv",
    [
        # Flags only: nothing is named, so nothing may be installed.
        ("homebrew", ["brew", "install", "--cask"]),
        ("homebrew", ["brew", "install", "--formula", "--quiet"]),
        ("apt", ["apt-get", "install", "-y"]),
        ("apt", ["apt-get", "install", "-y", "--only-upgrade"]),
        ("dnf", ["dnf", "install", "-y"]),
        ("dnf", ["dnf", "install", "--refresh", "--best"]),
        ("winget", ["winget", "install", "--silent"]),
        # A value-taking flag's value is not a package identifier: ``user`` is
        # a scope, not something to install.
        ("winget", ["winget", "install", "-e", "--scope", "user"]),
        ("winget", ["winget", "install", "--scope", "machine", "--silent"]),
        ("chocolatey", ["choco", "install", "-y"]),
        ("chocolatey", ["choco", "install", "--no-progress", "--limit-output"]),
    ],
)
def test_install_requires_a_package_identifier(manager_id, argv):
    errors = errors_for(manager_id, argv)
    assert errors, "%s must reject %s" % (manager_id, argv)
    assert any("at least one package identifier" in item["message"] for item in errors), errors


@pytest.mark.parametrize(
    "manager_id, argv",
    [
        ("homebrew", ["brew", "install", "--cask", "kicad"]),
        ("homebrew", ["brew", "install", "kicad"]),
        ("apt", ["apt-get", "install", "-y", "kicad"]),
        ("apt", ["apt-get", "install", "-y", "--no-install-recommends", "kicad"]),
        ("dnf", ["dnf", "install", "-y", "kicad"]),
        ("dnf", ["dnf", "install", "-y", "--best", "kicad"]),
        ("winget", ["winget", "install", "-e", "--id", "KiCad.KiCad"]),
        ("winget", ["winget", "install", "-e", "--id", "KiCad.KiCad", "--scope", "user"]),
        ("chocolatey", ["choco", "install", "kicad", "-y"]),
        ("chocolatey", ["choco", "install", "kicad", "--no-progress"]),
    ],
)
def test_install_commands_that_name_a_package_still_pass(manager_id, argv):
    assert errors_for(manager_id, argv) == [], argv


@pytest.mark.parametrize(
    "manager_id, argv",
    [
        # Upgrading every installed package is a legitimate upgrade.
        ("homebrew", ["brew", "upgrade"]),
        ("homebrew", ["brew", "upgrade", "--cask"]),
        ("apt", ["apt-get", "upgrade", "-y"]),
        ("dnf", ["dnf", "upgrade", "-y"]),
        ("winget", ["winget", "upgrade", "--silent"]),
        ("chocolatey", ["choco", "upgrade", "-y"]),
    ],
)
def test_upgrade_does_not_require_a_package_identifier(manager_id, argv):
    assert errors_for(manager_id, argv) == [], argv


def test_the_shipped_configuration_is_valid():
    document = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
    result = validate_config(document)
    assert result["valid"] is True, result["errors"]


def test_configuration_rejects_a_purge_command():
    document = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
    document["tools"][0]["packages"]["apt"]["install"] = ["apt-get", "purge", "-y", "kicad"]
    result = validate_config(document)
    assert result["valid"] is False
    assert any("operation" in item["message"] for item in result["errors"])


def test_configuration_accepts_hyphenated_package_identifiers():
    document = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
    document["tools"][0]["packages"]["apt"]["install"] = ["apt-get", "install", "-y", "libngspice0"]
    document["tools"][0]["packages"]["homebrew"]["install"] = ["brew", "install", "python3-pip"]
    document["tools"][0]["packages"]["winget"]["install"] = ["winget", "install", "-e", "--id", "KiCad.KiCad"]
    result = validate_config(document)
    assert result["valid"] is True, result["errors"]


def test_configuration_rejects_a_winget_scope_without_a_value():
    document = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
    document["tools"][0]["packages"]["winget"]["install"] = [
        "winget",
        "install",
        "-e",
        "--id",
        "KiCad.KiCad",
        "--scope",
    ]
    result = validate_config(document)
    assert result["valid"] is False
    assert any("requires a value" in item["message"] for item in result["errors"])


def test_configuration_rejects_an_undocumented_winget_scope():
    document = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
    document["tools"][0]["packages"]["winget"]["install"] = [
        "winget",
        "install",
        "-e",
        "--id",
        "KiCad.KiCad",
        "--scope",
        "system",
    ]
    result = validate_config(document)
    assert result["valid"] is False
    assert any("must be one of" in item["message"] for item in result["errors"])


def test_configuration_rejects_an_apt_option_override():
    document = json.loads((ROOT / "config" / "tools_config.json").read_text(encoding="utf-8"))
    document["tools"][0]["packages"]["apt"]["install"] = [
        "apt-get",
        "install",
        "-y",
        "-o",
        "Dir::Etc::sourcelist=/tmp/evil.list",
        "kicad",
    ]
    result = validate_config(document)
    assert result["valid"] is False
    assert any("flag" in item["message"] for item in result["errors"])
