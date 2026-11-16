"""Configuration loading, validation, backup and safe persistence.

``config/tools_config.json`` is user-editable, therefore untrusted.  Everything
that reaches it goes through :func:`validate_config`, which enforces types,
adapter-provided command allow-lists and the complete absence of shell
metacharacters.  Writes are atomic and always preceded by a timestamped backup.

Two policy fields deserve attention:

``settings.privilege_policy``
    ``manual`` (default) surfaces the exact command for the user to run;
    ``forbid`` refuses privileged operations entirely.  Automated elevation is
    not a supported value, because the manager never escalates.

``tools[].version_policy``
    ``recommended`` (default) requires the recommended version for HEALTHY;
    ``minimum`` treats the recommended version as advisory.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core import package_managers
from core.models import PrivilegePolicy, VersionPolicy
from core.version_manager import compare, parse_version

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config" / "tools_config.json"

SCHEMA_VERSION = 1

ALLOWED_TOP_LEVEL = {"schema_version", "settings", "environment", "tools"}
ALLOWED_TOOL_KEYS = {
    "id",
    "name",
    "category",
    "required",
    "executables",
    "path_override",
    "version_command",
    "version_regex",
    "min_version",
    "recommended_version",
    "version_policy",
    "packages",
    "notes",
}
ALLOWED_SETTINGS_KEYS = {
    "operation_timeout_seconds",
    "version_probe_timeout_seconds",
    "max_concurrent_jobs",
    "log_buffer_size",
    "allow_live_execution",
    "privilege_policy",
    # Legacy key, accepted for compatibility only. It never enables escalation.
    "allow_privileged_execution",
}
ALLOWED_ENVIRONMENT_KEYS = {"PATH_PREPEND", "expected_env"}

ALLOWED_MANAGERS = tuple(package_managers.manager_ids())

ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
EXECUTABLE_PATTERN = re.compile(r"^[A-Za-z0-9._+-]{1,64}$")

DEFAULT_SETTINGS: Dict[str, Any] = {
    "operation_timeout_seconds": 900,
    "version_probe_timeout_seconds": 10,
    "max_concurrent_jobs": 3,
    "log_buffer_size": 2000,
    # Live execution is opt-in. A new installation starts in dry-run only, so a
    # machine cannot be changed until the operator explicitly enables this.
    "allow_live_execution": False,
    "privilege_policy": PrivilegePolicy.MANUAL.value,
}

# Kept as module-level aliases so existing imports keep working.
SHELL_METACHARS = package_managers.SHELL_METACHARS
FORBIDDEN_EXECUTABLES = package_managers.FORBIDDEN_EXECUTABLES
PROBE_EXECUTABLES = package_managers.command_probe_allowlist()


class ConfigError(Exception):
    """Raised when the configuration cannot be read or fails validation."""

    def __init__(self, message: str, errors: Optional[List[Dict[str, str]]] = None) -> None:
        super().__init__(message)
        self.errors = errors or []


def _err(errors: List[Dict[str, str]], path: str, message: str) -> None:
    errors.append({"path": path, "message": message})


def _check_probe_command(errors: List[Dict[str, str]], path: str, value: Any) -> None:
    """Validate a version probe command (read-only executable allow-list)."""

    if not isinstance(value, list) or not value:
        _err(errors, path, "must be a non-empty list of strings")
        return
    for index, part in enumerate(value):
        part_path = "%s[%d]" % (path, index)
        if not isinstance(part, str):
            _err(errors, part_path, "must be a string")
            continue
        if not part.strip():
            _err(errors, part_path, "must not be empty")
        elif any(token in part for token in package_managers.SHELL_METACHARS):
            _err(errors, part_path, "must not contain shell metacharacters")
    if not isinstance(value[0], str):
        return
    first = value[0].strip()
    if first.lower() in package_managers.FORBIDDEN_EXECUTABLES:
        _err(errors, path + "[0]", "%r is forbidden in a probe command" % first)
        return
    if first not in package_managers.command_probe_allowlist():
        _err(
            errors,
            path + "[0]",
            "executable %r is not allowed in a probe; use {exe} or one of %s"
            % (first, ", ".join(sorted(package_managers.PROBE_EXECUTABLES))),
        )
    if "{exe}" not in value:
        _err(errors, path, "must reference {exe}")


def validate_config(doc: Any) -> Dict[str, Any]:
    """Validate a configuration document.

    Returns ``{"valid": bool, "errors": [{"path", "message"}]}``.  Validation is
    strict: unknown keys are reported instead of silently ignored, and package
    commands are checked against the adapter for their manager.
    """

    errors: List[Dict[str, str]] = []

    if not isinstance(doc, dict):
        return {"valid": False, "errors": [{"path": "$", "message": "configuration must be a JSON object"}]}

    for key in doc.keys():
        if key not in ALLOWED_TOP_LEVEL:
            _err(errors, "$.%s" % key, "unknown top-level key")

    if doc.get("schema_version") != SCHEMA_VERSION:
        _err(errors, "$.schema_version", "must equal %d" % SCHEMA_VERSION)

    # -- settings ---------------------------------------------------------- #
    settings = doc.get("settings")
    if not isinstance(settings, dict):
        _err(errors, "$.settings", "must be an object")
    else:
        for key in settings.keys():
            if key not in ALLOWED_SETTINGS_KEYS:
                _err(errors, "$.settings.%s" % key, "unknown setting")
        numeric_ranges = {
            "operation_timeout_seconds": (10, 7200),
            "version_probe_timeout_seconds": (1, 120),
            "max_concurrent_jobs": (1, 8),
            "log_buffer_size": (100, 50000),
        }
        for key, (low, high) in numeric_ranges.items():
            if key not in settings:
                continue
            value = settings[key]
            if isinstance(value, bool) or not isinstance(value, int):
                _err(errors, "$.settings.%s" % key, "must be an integer")
                continue
            if not low <= value <= high:
                _err(errors, "$.settings.%s" % key, "must be between %d and %d" % (low, high))

        if "allow_live_execution" in settings and not isinstance(settings["allow_live_execution"], bool):
            _err(errors, "$.settings.allow_live_execution", "must be a boolean")

        if "privilege_policy" in settings:
            try:
                PrivilegePolicy.parse(settings["privilege_policy"])
            except ValueError as exc:
                _err(errors, "$.settings.privilege_policy", str(exc))

        if "allow_privileged_execution" in settings:
            if not isinstance(settings["allow_privileged_execution"], bool):
                _err(errors, "$.settings.allow_privileged_execution", "must be a boolean")
            elif "privilege_policy" in settings:
                _err(
                    errors,
                    "$.settings.allow_privileged_execution",
                    "deprecated: use privilege_policy instead of combining both keys",
                )

    # -- environment ------------------------------------------------------- #
    environment = doc.get("environment", {})
    if not isinstance(environment, dict):
        _err(errors, "$.environment", "must be an object")
    else:
        for key in environment.keys():
            if key not in ALLOWED_ENVIRONMENT_KEYS:
                _err(errors, "$.environment.%s" % key, "unknown environment key")
        prepend = environment.get("PATH_PREPEND")
        if prepend is not None:
            if not isinstance(prepend, list) or any(not isinstance(item, str) for item in prepend):
                _err(errors, "$.environment.PATH_PREPEND", "must be a list of strings")
        expected = environment.get("expected_env")
        if expected is not None:
            if not isinstance(expected, dict):
                _err(errors, "$.environment.expected_env", "must be an object")
            else:
                for name, spec in expected.items():
                    if not isinstance(spec, dict):
                        _err(errors, "$.environment.expected_env.%s" % name, "must be an object")
                        continue
                    if "required" in spec and not isinstance(spec["required"], bool):
                        _err(errors, "$.environment.expected_env.%s.required" % name, "must be a boolean")

    # -- tools ------------------------------------------------------------- #
    tools = doc.get("tools")
    if not isinstance(tools, list) or not tools:
        _err(errors, "$.tools", "must be a non-empty list")
        return {"valid": False, "errors": errors}

    seen_ids: Dict[str, int] = {}
    for index, tool in enumerate(tools):
        base = "$.tools[%d]" % index
        if not isinstance(tool, dict):
            _err(errors, base, "must be an object")
            continue

        for key in tool.keys():
            if key not in ALLOWED_TOOL_KEYS:
                _err(errors, "%s.%s" % (base, key), "unknown tool key")

        tool_id = tool.get("id")
        if not isinstance(tool_id, str) or not ID_PATTERN.match(tool_id or ""):
            _err(errors, base + ".id", "must match %s" % ID_PATTERN.pattern)
        else:
            if tool_id in seen_ids:
                _err(errors, base + ".id", "duplicate tool id %r" % tool_id)
            seen_ids[tool_id] = index

        if not isinstance(tool.get("name"), str) or not tool.get("name", "").strip():
            _err(errors, base + ".name", "must be a non-empty string")

        if "category" in tool and not isinstance(tool["category"], str):
            _err(errors, base + ".category", "must be a string")

        if "required" in tool and not isinstance(tool["required"], bool):
            _err(errors, base + ".required", "must be a boolean")

        executables = tool.get("executables")
        if not isinstance(executables, list) or not executables:
            _err(errors, base + ".executables", "must be a non-empty list")
        else:
            for position, name in enumerate(executables):
                if not isinstance(name, str) or not EXECUTABLE_PATTERN.match(name or ""):
                    _err(
                        errors,
                        "%s.executables[%d]" % (base, position),
                        "must be a bare executable name (no path separators)",
                    )

        override = tool.get("path_override")
        if override is not None:
            if not isinstance(override, str) or not override.strip():
                _err(errors, base + ".path_override", "must be null or a non-empty string")
            elif any(token in override for token in package_managers.SHELL_METACHARS):
                _err(errors, base + ".path_override", "must not contain shell metacharacters")

        version_command = tool.get("version_command")
        if version_command is not None:
            _check_probe_command(errors, base + ".version_command", version_command)

        pattern = tool.get("version_regex")
        if pattern is not None:
            if not isinstance(pattern, str) or not pattern:
                _err(errors, base + ".version_regex", "must be a non-empty string")
            else:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    _err(errors, base + ".version_regex", "invalid regular expression: %s" % exc)

        minimum = tool.get("min_version")
        recommended = tool.get("recommended_version")
        for key, value in (("min_version", minimum), ("recommended_version", recommended)):
            if value is None:
                continue
            if not isinstance(value, str) or parse_version(value) is None:
                _err(errors, "%s.%s" % (base, key), "must be a version string such as 7.0.0")
        if isinstance(minimum, str) and isinstance(recommended, str):
            result = compare(minimum, recommended)
            if result is None:
                _err(errors, base + ".min_version", "cannot compare with recommended_version")
            elif result > 0:
                _err(errors, base + ".min_version", "must not be greater than recommended_version")

        if "version_policy" in tool:
            try:
                VersionPolicy.parse(tool["version_policy"])
            except ValueError as exc:
                _err(errors, base + ".version_policy", str(exc))

        if "notes" in tool and not isinstance(tool["notes"], str):
            _err(errors, base + ".notes", "must be a string")

        packages = tool.get("packages")
        if not isinstance(packages, dict) or not packages:
            _err(errors, base + ".packages", "must be a non-empty object keyed by package manager")
            continue
        for manager, spec in packages.items():
            package_path = "%s.packages.%s" % (base, manager)
            adapter = package_managers.get_adapter(manager)
            if adapter is None:
                _err(
                    errors,
                    package_path,
                    "unsupported package manager (allowed: %s)" % ", ".join(ALLOWED_MANAGERS),
                )
                continue
            if not isinstance(spec, dict):
                _err(errors, package_path, "must be an object")
                continue
            for key in spec.keys():
                if key not in {"install", "update", "privileged", "note", "available"}:
                    _err(errors, "%s.%s" % (package_path, key), "unknown package key")

            if "privileged" in spec:
                if not isinstance(spec["privileged"], bool):
                    _err(errors, package_path + ".privileged", "must be a boolean")
                elif adapter.requires_admin and spec["privileged"] is False:
                    _err(
                        errors,
                        package_path + ".privileged",
                        "must be true: %s always requires administrator privileges" % adapter.display_name,
                    )

            if "install" not in spec:
                _err(errors, package_path + ".install", "is required")
            else:
                errors.extend(adapter.validate_command(spec["install"], package_path + ".install"))
            if "update" in spec:
                errors.extend(adapter.validate_command(spec["update"], package_path + ".update"))

    return {"valid": not errors, "errors": errors}


class ConfigManager:
    """Loads, validates and atomically persists the tool configuration."""

    def __init__(self, config_path: Optional[Path] = None) -> None:
        self.path = Path(config_path) if config_path else DEFAULT_CONFIG_PATH
        self._save_lock = threading.Lock()

    # -- read -------------------------------------------------------------- #
    def read_raw(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise ConfigError("configuration file not found: %s" % self.path)
        except OSError as exc:
            raise ConfigError("cannot read configuration file %s: %s" % (self.path, exc))

    def load(self) -> Dict[str, Any]:
        raw = self.read_raw()
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(
                "configuration is not valid JSON: %s" % exc,
                [{"path": "$", "message": "JSON parse error at line %d column %d: %s" % (exc.lineno, exc.colno, exc.msg)}],
            )
        result = validate_config(doc)
        if not result["valid"]:
            raise ConfigError("configuration failed validation", result["errors"])
        return doc

    def validate(self, doc: Any) -> Dict[str, Any]:
        return validate_config(doc)

    def get_tools(self, doc: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        document = doc if doc is not None else self.load()
        return list(document.get("tools") or [])

    def get_tool(self, tool_id: str, doc: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        for tool in self.get_tools(doc):
            if tool.get("id") == tool_id:
                return tool
        return None

    def get_settings(self, doc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        document = doc if doc is not None else self.load()
        merged = dict(DEFAULT_SETTINGS)
        merged.update(document.get("settings") or {})
        # Legacy key: it can never grant escalation, so it always maps to manual.
        merged.pop("allow_privileged_execution", None)
        try:
            merged["privilege_policy"] = PrivilegePolicy.parse(merged.get("privilege_policy")).value
        except ValueError:
            merged["privilege_policy"] = PrivilegePolicy.MANUAL.value
        return merged

    # -- write ------------------------------------------------------------- #
    @staticmethod
    def _change_summary(
        previous: Optional[Dict[str, Any]], current: Dict[str, Any]
    ) -> List[str]:
        """Describe what changed without echoing any configuration value.

        Only section names and tool ids are reported, so the audit log can say
        what kind of edit happened without ever leaking a value.
        """

        if not isinstance(previous, dict):
            return ["initial configuration"]

        summary: List[str] = []
        old_settings = previous.get("settings") or {}
        new_settings = current.get("settings") or {}
        changed_settings = sorted(
            key
            for key in set(old_settings) | set(new_settings)
            if old_settings.get(key) != new_settings.get(key)
        )
        if changed_settings:
            summary.append("settings: " + ", ".join(changed_settings[:6]))

        old_tools = {tool.get("id"): tool for tool in (previous.get("tools") or []) if isinstance(tool, dict)}
        new_tools = {tool.get("id"): tool for tool in (current.get("tools") or []) if isinstance(tool, dict)}
        added = sorted(set(new_tools) - set(old_tools))
        removed = sorted(set(old_tools) - set(new_tools))
        changed = sorted(
            tool_id
            for tool_id in set(old_tools) & set(new_tools)
            if old_tools[tool_id] != new_tools[tool_id]
        )
        if added:
            summary.append("tools added: " + ", ".join(added[:6]))
        if removed:
            summary.append("tools removed: " + ", ".join(removed[:6]))
        if changed:
            summary.append("tools changed: " + ", ".join(changed[:6]))
        if previous.get("environment") != current.get("environment"):
            summary.append("environment updated")
        if previous.get("schema_version") != current.get("schema_version"):
            summary.append("schema_version updated")
        return summary

    def save(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        result = validate_config(doc)
        if not result["valid"]:
            raise ConfigError("refusing to save an invalid configuration", result["errors"])

        payload = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"

        with self._save_lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            previous_doc: Optional[Dict[str, Any]] = None
            if self.path.exists():
                try:
                    previous_raw = self.path.read_text(encoding="utf-8")
                    previous_doc = json.loads(previous_raw)
                except (OSError, ValueError):
                    previous_raw = None
                    previous_doc = None
                # A save that changes nothing must not manufacture a backup file.
                if previous_raw == payload:
                    return {
                        "path": str(self.path),
                        "backup": None,
                        "bytes": len(payload.encode("utf-8")),
                        "changed": False,
                        "summary": [],
                    }
            changes = self._change_summary(previous_doc, doc)
            backup_path = self._backup()
            tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
            try:
                with tmp_path.open("w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(str(tmp_path), str(self.path))
            except OSError as exc:
                try:
                    if tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass
                raise ConfigError("cannot write configuration file %s: %s" % (self.path, exc))

            # Re-read from disk: the file on disk is the source of truth.
            self.load()
            return {
                "path": str(self.path),
                "backup": str(backup_path) if backup_path else None,
                "bytes": len(payload.encode("utf-8")),
                "changed": True,
                "summary": changes,
            }

    def _backup(self) -> Optional[Path]:
        if not self.path.exists():
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        candidate = self.path.with_name("%s.bak.%s" % (self.path.name, stamp))
        counter = 1
        while candidate.exists():
            candidate = self.path.with_name("%s.bak.%s-%d" % (self.path.name, stamp, counter))
            counter += 1
        try:
            shutil.copy2(str(self.path), str(candidate))
            return candidate
        except OSError:
            return None

    def list_backups(self) -> List[Dict[str, Any]]:
        backups: List[Dict[str, Any]] = []
        if not self.path.parent.exists():
            return backups
        prefix = self.path.name + ".bak."
        for entry in sorted(self.path.parent.iterdir(), reverse=True):
            if entry.name.startswith(prefix) and entry.is_file():
                try:
                    stat = entry.stat()
                except OSError:
                    continue
                backups.append({"name": entry.name, "path": str(entry), "bytes": stat.st_size})
        return backups

    def settings_view(self) -> Dict[str, Any]:
        settings = self.get_settings()
        settings.update(
            {
                "config_path": str(self.path),
                "dry_run_default": True,
                "supported_package_managers": list(ALLOWED_MANAGERS),
                "version_policies": [policy.value for policy in VersionPolicy],
                "privilege_policies": [policy.value for policy in PrivilegePolicy],
            }
        )
        return settings


def load_config(config_path: Optional[Path] = None) -> Dict[str, Any]:
    return ConfigManager(config_path).load()


def save_config(doc: Dict[str, Any], config_path: Optional[Path] = None) -> Dict[str, Any]:
    return ConfigManager(config_path).save(doc)
