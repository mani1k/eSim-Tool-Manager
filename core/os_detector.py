"""Cross-platform operating system, architecture and package manager detection.

The detector separates three ideas that are easy to confuse:

* what the operating system *is* (family, version, kernel, distribution),
* what architecture the process runs on (including Apple Silicon vs Rosetta),
* which package managers are *available and functional* on this host.

Package-manager specifics live in :mod:`core.package_managers`; this module only
orchestrates OS context around them.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
import time
from typing import Any, Dict, List, Optional

from core import executor, package_managers
from core.logger import utc_now
from core.models import PackageManagerInfo, SystemInfo

_ARCH_ALIASES = {
    "arm64": "arm64",
    "aarch64": "arm64",
    "arm64e": "arm64",
    "armv8": "arm64",
    "armv8l": "arm64",
    "x86_64": "x86_64",
    "x86-64": "x86_64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "i386": "x86",
    "i486": "x86",
    "i586": "x86",
    "i686": "x86",
    "x86": "x86",
    "armv7": "armv7",
    "armv7l": "armv7",
    "ppc64le": "ppc64le",
    "s390x": "s390x",
}

_CACHE: Dict[str, Any] = {"stamp": 0.0, "system": None}
CACHE_TTL_SECONDS = 3.0


def normalize_arch(raw: Optional[str]) -> str:
    """Normalise architecture spellings into a small canonical vocabulary."""

    if not raw:
        return "unknown"
    key = str(raw).strip().lower()
    return _ARCH_ALIASES.get(key, key or "unknown")


def detect_architecture() -> str:
    return normalize_arch(platform.machine())


def detect_rosetta() -> bool:
    """True when this process is translated by Rosetta 2 on Apple Silicon."""

    if sys.platform != "darwin":
        return False
    result = executor.probe_argv(["sysctl", "-in", "sysctl.proc_translated"], timeout=3)
    return result.stdout.strip() == "1"


def _read_os_release(path: str = "/etc/os-release") -> Dict[str, str]:
    data: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                data[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return data


def _macos_build() -> str:
    result = executor.probe_argv(["sw_vers", "-buildVersion"], timeout=5)
    return result.stdout.strip() if result.ok else ""


def detect_os() -> Dict[str, Any]:
    """Describe the host operating system (no package manager probing)."""

    arch_raw = platform.machine() or "unknown"
    info: Dict[str, Any] = {
        "family": "unknown",
        "name": platform.system() or "Unknown",
        "version": platform.release() or "",
        "build": "",
        "kernel": platform.version() or "",
        "arch": normalize_arch(arch_raw),
        "arch_raw": arch_raw,
        "is_rosetta": False,
        "is_wsl": False,
        "distro_id": "",
        "distro_like": "",
        "python_version": platform.python_version(),
    }

    if sys.platform == "darwin":
        release = platform.mac_ver()[0] or platform.release()
        info.update(
            {
                "family": "macos",
                "name": "macOS",
                "version": release or "unknown",
                "build": _macos_build(),
                "kernel": "Darwin %s" % platform.release(),
                "is_rosetta": detect_rosetta(),
            }
        )
        return info

    if sys.platform.startswith("linux"):
        release_info = _read_os_release()
        distro_id = (release_info.get("ID") or "").strip().lower()
        distro_like = (release_info.get("ID_LIKE") or "").strip().lower()
        name = release_info.get("PRETTY_NAME") or release_info.get("NAME") or "Linux"
        version = release_info.get("VERSION_ID") or release_info.get("VERSION") or ""
        kernel = release_info.get("BUILD_ID") or platform.release()
        is_wsl = "microsoft" in (platform.release() or "").lower() or bool(os.environ.get("WSL_DISTRO_NAME"))
        info.update(
            {
                "family": "linux",
                "name": name,
                "version": version or "unknown",
                "kernel": kernel,
                "distro_id": distro_id,
                "distro_like": distro_like,
                "is_wsl": is_wsl,
            }
        )
        return info

    if sys.platform.startswith("win"):
        info.update(
            {
                "family": "windows",
                "name": "Windows",
                "version": platform.release() or "unknown",
                "build": platform.version() or "",
                "kernel": platform.platform(),
            }
        )
        return info

    return info


# --------------------------------------------------------------------------- #
# Package manager detection (delegated to the adapters)
# --------------------------------------------------------------------------- #
def _native_manager_order(family: str, distro_id: str, distro_like: str = "") -> List[str]:
    return package_managers.native_order(family, distro_id, distro_like)


def detect_package_managers(
    os_family: Optional[str] = None,
    distro_id: str = "",
    distro_like: str = "",
) -> List[PackageManagerInfo]:
    """Probe every known package manager through its adapter."""

    family = os_family or detect_os()["family"]
    return package_managers.detect_all(family, distro_id, distro_like)


def detect_system(refresh: bool = False) -> SystemInfo:
    """Full system description, cached briefly to keep the dashboard snappy."""

    now = time.time()
    cached = _CACHE.get("system")
    if cached is not None and not refresh and (now - float(_CACHE.get("stamp") or 0)) < CACHE_TTL_SECONDS:
        return cached  # type: ignore[return-value]

    os_info = detect_os()
    managers = detect_package_managers(
        os_info["family"],
        os_info.get("distro_id", ""),
        os_info.get("distro_like", ""),
    )
    preferred = package_managers.preferred_manager(
        managers, os_info["family"], os_info.get("distro_id", "")
    )

    system = SystemInfo(
        os_family=os_info["family"],
        os_name=os_info["name"],
        os_version=os_info["version"],
        os_build=os_info["build"],
        kernel=os_info["kernel"],
        arch=os_info["arch"],
        arch_raw=os_info["arch_raw"],
        python_version=os_info["python_version"],
        is_rosetta=os_info["is_rosetta"],
        is_wsl=os_info["is_wsl"],
        distro_id=os_info.get("distro_id", ""),
        distro_like=os_info.get("distro_like", ""),
        managers=managers,
        preferred_manager=preferred,
        detected_at=utc_now(),
    )
    _CACHE["stamp"] = now
    _CACHE["system"] = system
    return system


def capabilities(system: Optional[SystemInfo] = None) -> Dict[str, Dict[str, Any]]:
    """Per-manager capability matrix (availability vs native support)."""

    system = system or detect_system()
    return {
        manager.id: {
            "available": manager.available,
            "functional": manager.functional,
            "functional_reason": manager.functional_reason,
            "native_for_os": manager.native_for_os,
            "version": manager.version,
            "path": manager.path,
            "requires_admin": manager.requires_admin,
            "display_name": manager.display_name,
            "index_update_hint": manager.index_update_hint,
        }
        for manager in system.managers
    }


def search_prefixes(family: str) -> List[str]:
    """Well-known install prefixes scanned in addition to ``PATH``."""

    if family == "macos":
        return [
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/usr/local/bin",
            "/opt/local/bin",
            "/usr/bin",
            "/bin",
        ]
    if family == "linux":
        return ["/usr/local/bin", "/usr/bin", "/bin", "/snap/bin", "/usr/local/sbin"]
    return []


def executable_names(family: str, name: str) -> List[str]:
    """Platform-specific executable spellings (``.exe`` on Windows)."""

    if family == "windows":
        lowered = name.lower()
        if lowered.endswith((".exe", ".cmd", ".bat")):
            return [name]
        return [name + ".exe", name + ".cmd", name + ".bat", name]
    return [name]


def reset_cache() -> None:
    """Drop the cached system description (used by tests and after installs)."""

    _CACHE["stamp"] = 0.0
    _CACHE["system"] = None


def which_any(family: str, name: str) -> Optional[str]:
    """Resolve an executable using platform-specific candidate names."""

    for candidate in executable_names(family, name):
        found = shutil.which(candidate)
        if found:
            return found
    return None
