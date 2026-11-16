"""Tests for configuration validation and persistence."""

from __future__ import annotations

import copy
import json

import pytest

from core.config_manager import ConfigError, ConfigManager, validate_config
from tests.conftest import make_config, make_tool


def error_paths(result):
    return {entry["path"] for entry in result["errors"]}


def test_default_configuration_is_valid(config_doc):
    result = validate_config(config_doc)
    assert result["valid"] is True, result["errors"]
    assert result["errors"] == []


def test_unknown_top_level_key_is_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["extra"] = True
    result = validate_config(document)
    assert result["valid"] is False
    assert "$.extra" in error_paths(result)


def test_schema_version_must_match(config_doc):
    document = copy.deepcopy(config_doc)
    document["schema_version"] = 99
    assert validate_config(document)["valid"] is False


def test_duplicate_and_malformed_tool_ids_are_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"] = [make_tool(id="demo"), make_tool(id="demo")]
    result = validate_config(document)
    assert any("duplicate" in entry["message"] for entry in result["errors"])

    document["tools"] = [make_tool(id="Not A Valid Id")]
    result = validate_config(document)
    assert "$.tools[0].id" in error_paths(result)


def test_unknown_tool_key_is_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["instal_command"] = ["brew", "install", "demo"]
    result = validate_config(document)
    assert "$.tools[0].instal_command" in error_paths(result)


def test_privileged_and_shell_commands_are_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["packages"]["homebrew"]["install"] = ["sudo", "brew", "install", "demo"]
    result = validate_config(document)
    assert any("forbidden" in entry["message"] for entry in result["errors"])

    document = copy.deepcopy(config_doc)
    document["tools"][0]["packages"]["homebrew"]["install"] = ["brew", "install", "demo; rm -rf /"]
    result = validate_config(document)
    assert any("shell metacharacters" in entry["message"] for entry in result["errors"])

    document = copy.deepcopy(config_doc)
    document["tools"][0]["version_command"] = ["sh", "-c", "demo --version"]
    result = validate_config(document)
    assert error_paths(result) & {"$.tools[0].version_command[0]"}


def test_wrong_manager_for_command_is_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["packages"]["homebrew"]["install"] = ["apt-get", "install", "demo"]
    result = validate_config(document)
    assert any("is not allowed for" in entry["message"] for entry in result["errors"])


def test_privileged_flag_must_match_the_adapter(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["packages"]["apt"]["privileged"] = False
    result = validate_config(document)
    assert any("always requires administrator privileges" in entry["message"] for entry in result["errors"])


def test_privilege_and_version_policies_are_validated(config_doc):
    document = copy.deepcopy(config_doc)
    document["settings"]["privilege_policy"] = "automatic"
    document["tools"][0]["version_policy"] = "whatever"
    result = validate_config(document)
    paths = error_paths(result)
    assert "$.settings.privilege_policy" in paths
    assert "$.tools[0].version_policy" in paths


def test_legacy_privileged_key_conflicts_with_policy(config_doc):
    document = copy.deepcopy(config_doc)
    document["settings"]["allow_privileged_execution"] = False
    result = validate_config(document)
    assert any("deprecated" in entry["message"] for entry in result["errors"])


def test_unsupported_manager_is_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["packages"]["pacman"] = {"install": ["pacman", "-S", "demo"]}
    result = validate_config(document)
    assert any("unsupported package manager" in entry["message"] for entry in result["errors"])


def test_legacy_privileged_setting_maps_to_manual_policy(tmp_path):
    path = tmp_path / "config" / "legacy.json"
    path.parent.mkdir(parents=True)
    document = make_config()
    document["settings"].pop("privilege_policy")
    document["settings"]["allow_privileged_execution"] = False
    path.write_text(json.dumps(document), encoding="utf-8")
    settings = ConfigManager(path).get_settings()
    assert settings["privilege_policy"] == "manual"


def test_invalid_regex_is_rejected(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["version_regex"] = "([unclosed"
    result = validate_config(document)
    assert any("invalid regular expression" in entry["message"] for entry in result["errors"])


def test_min_version_must_not_exceed_recommended(config_doc):
    document = copy.deepcopy(config_doc)
    document["tools"][0]["min_version"] = "9.0.0"
    result = validate_config(document)
    assert any("must not be greater" in entry["message"] for entry in result["errors"])


def test_settings_are_range_checked(config_doc):
    document = copy.deepcopy(config_doc)
    document["settings"]["max_concurrent_jobs"] = 99
    document["settings"]["allow_live_execution"] = "yes"
    result = validate_config(document)
    paths = error_paths(result)
    assert "$.settings.max_concurrent_jobs" in paths
    assert "$.settings.allow_live_execution" in paths


def test_non_object_document_is_rejected():
    result = validate_config(["not", "an", "object"])
    assert result["valid"] is False
    assert result["errors"][0]["path"] == "$"


def test_load_and_save_round_trip(config_manager, config_doc):
    loaded = config_manager.load()
    assert loaded["tools"][0]["id"] == "demo"

    updated = copy.deepcopy(loaded)
    updated["tools"][0]["recommended_version"] = "3.2.0"
    saved = config_manager.save(updated)

    assert saved["saved"] if "saved" in saved else True
    assert saved["backup"] is not None
    from pathlib import Path

    assert Path(saved["backup"]).exists()
    assert config_manager.load()["tools"][0]["recommended_version"] == "3.2.0"


def test_invalid_document_is_never_written(config_manager):
    before = config_manager.read_raw()
    document = json.loads(before)
    document["tools"][0]["id"] = "Bad Id"
    document["tools"][0]["packages"]["homebrew"]["install"] = ["sudo", "brew", "install", "demo"]

    with pytest.raises(ConfigError) as excinfo:
        config_manager.save(document)

    assert excinfo.value.errors
    assert config_manager.read_raw() == before


def test_missing_file_raises_config_error(tmp_path):
    manager = ConfigManager(tmp_path / "config" / "absent.json")
    with pytest.raises(ConfigError):
        manager.load()


def test_broken_json_raises_config_error(tmp_path):
    path = tmp_path / "config" / "broken.json"
    path.parent.mkdir(parents=True)
    path.write_text("{ not json", encoding="utf-8")
    with pytest.raises(ConfigError) as excinfo:
        ConfigManager(path).load()
    assert excinfo.value.errors[0]["path"] == "$"


def test_saving_an_identical_document_creates_no_backup(config_manager, config_doc):
    config_manager.save(config_doc)
    before = len(config_manager.list_backups())

    result = config_manager.save(config_doc)

    assert result["changed"] is False
    assert result["backup"] is None
    assert len(config_manager.list_backups()) == before, "a no-op save must not add a backup"


def test_first_save_of_a_new_file_has_no_previous_configuration(tmp_path, config_doc):
    manager = ConfigManager(tmp_path / "config" / "tools_config.json")

    result = manager.save(config_doc)

    assert result["changed"] is True
    assert result["backup"] is None, "there is nothing to back up on first write"
    assert result["summary"] == ["initial configuration"]
    assert manager.list_backups() == []


def test_change_summary_reports_names_only(config_manager, config_doc):
    modified = json.loads(json.dumps(config_doc))
    modified["settings"]["operation_timeout_seconds"] = 600
    modified["tools"][0]["recommended_version"] = "3.2.0"

    result = config_manager.save(modified)

    summary = " ".join(result["summary"])
    assert "settings: operation_timeout_seconds" in summary
    assert "tools changed: demo" in summary
    assert "600" not in summary, "values must never appear in the audit summary"
    assert "3.2.0" not in summary


def test_failed_atomic_replace_preserves_the_previous_file(config_manager, config_doc, monkeypatch):
    config_manager.save(config_doc)
    before = config_manager.read_raw()
    modified = json.loads(before)
    modified["settings"]["operation_timeout_seconds"] = 700

    def fail_replace(src, dst):
        raise OSError("simulated disk failure")

    monkeypatch.setattr("core.config_manager.os.replace", fail_replace)
    with pytest.raises(ConfigError):
        config_manager.save(modified)

    assert config_manager.read_raw() == before, "the valid configuration must survive a failed write"


def test_invalid_json_never_creates_a_backup(config_manager):
    before = len(config_manager.list_backups())
    with pytest.raises(ConfigError):
        config_manager.save({"schema_version": 99})
    assert len(config_manager.list_backups()) == before


def test_saving_a_modified_document_creates_one_backup(config_manager, config_doc):
    config_manager.save(config_doc)
    before = len(config_manager.list_backups())

    modified = json.loads(json.dumps(config_doc))
    modified["settings"]["operation_timeout_seconds"] = 600
    result = config_manager.save(modified)

    assert result["changed"] is True
    assert result["backup"] is not None
    assert len(config_manager.list_backups()) == before + 1
    assert config_manager.get_settings()["operation_timeout_seconds"] == 600


def test_helpers_and_backup_listing(config_manager, config_doc):
    assert config_manager.get_tool("demo")["name"] == "Demo Tool"
    assert config_manager.get_tool("nope") is None

    settings = config_manager.get_settings()
    assert settings["max_concurrent_jobs"] == 2
    assert settings["privilege_policy"] == "manual"
    assert "allow_privileged_execution" not in settings

    config_manager.save(config_doc)
    config_manager.save(config_doc)
    backups = config_manager.list_backups()
    assert len(backups) >= 1
    assert all(backup["name"].startswith("tools_config.json.bak.") for backup in backups)

    view = config_manager.settings_view()
    assert view["dry_run_default"] is True
    assert "homebrew" in view["supported_package_managers"]
