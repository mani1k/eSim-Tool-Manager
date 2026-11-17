"""Modular package-manager adapters.

Each supported package manager is represented by one adapter that owns four
things:

* how to find and version-probe the manager (``detect``),
* whether it is native for an OS family and whether it needs administrator
  privileges,
* the executable allow-list for commands that target it,
* how to express install/update/elevation for a declared package.

Configuration still holds the *package identifiers*, because those are data that
changes per distribution; the adapter holds the *rules*, because those are
security relevant and must not be editable into something unsafe.

A package that a manager does not provide is reported as unavailable — the
adapter never invents a command for it.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core import executor
from core.models import PackageManagerInfo
from core.version_manager import extract_version, parse_version

# --------------------------------------------------------------------------- #
# Command safety rules (shared with configuration validation)
# --------------------------------------------------------------------------- #
SHELL_METACHARS: Tuple[str, ...] = (";", "|", "&", "`", ">", "<", "$(", "${", "\n", "\r")

FORBIDDEN_EXECUTABLES: Set[str] = {
    "sudo",
    "doas",
    "pkexec",
    "su",
    "sh",
    "bash",
    "zsh",
    "fish",
    "csh",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "osascript",
    "eval",
    "exec",
    "xargs",
}

# Executables that may appear as the first element of a *read-only* probe.
PROBE_EXECUTABLES: Set[str] = {
    "{exe}",
    "file",
    "lipo",
    "sysctl",
    "uname",
    "sw_vers",
    "ldd",
    "otool",
}

DEBIAN_FAMILY = {
    "debian",
    "ubuntu",
    "linuxmint",
    "pop",
    "elementary",
    "kali",
    "raspbian",
    "devuan",
    "zorin",
    "mx",
}
RHEL_FAMILY = {
    "fedora",
    "rhel",
    "centos",
    "rocky",
    "almalinux",
    "ol",
    "amzn",
    "opensuse",
    "opensuse-leap",
    "suse",
    "sles",
    "bazzite",
}


@dataclass(frozen=True)
class ManagerSpec:
    id: str
    display_name: str
    executable: str
    families: Tuple[str, ...]
    requires_admin: bool
    version_argv: Tuple[str, ...]
    allowed_executables: Tuple[str, ...]
    note: str = ""
    index_update_hint: str = ""
    elevation_prefix: str = "sudo"
    docs_url: str = ""


SPECS: Tuple[ManagerSpec, ...] = (
    ManagerSpec(
        id="homebrew",
        display_name="Homebrew",
        executable="brew",
        families=("macos", "linux"),
        requires_admin=False,
        version_argv=("brew", "--version"),
        allowed_executables=("brew",),
        note="Installs into a user-writable prefix; no sudo required.",
        index_update_hint="brew update",
        docs_url="https://docs.brew.sh/",
    ),
    ManagerSpec(
        id="apt",
        display_name="APT (Debian/Ubuntu)",
        executable="apt-get",
        families=("linux",),
        requires_admin=True,
        version_argv=("apt-get", "--version"),
        allowed_executables=("apt-get", "apt"),
        note="Requires administrator privileges to install or upgrade.",
        index_update_hint="sudo apt-get update",
        docs_url="https://wiki.debian.org/Apt",
    ),
    ManagerSpec(
        id="dnf",
        display_name="DNF (Fedora/RHEL)",
        executable="dnf",
        families=("linux",),
        requires_admin=True,
        version_argv=("dnf", "--version"),
        allowed_executables=("dnf",),
        note="Requires administrator privileges to install or upgrade.",
        index_update_hint="sudo dnf makecache",
        docs_url="https://dnf.readthedocs.io/",
    ),
    ManagerSpec(
        id="winget",
        display_name="Windows Package Manager (winget)",
        executable="winget",
        families=("windows",),
        requires_admin=False,
        version_argv=("winget", "--version"),
        allowed_executables=("winget",),
        note="Machine-scope packages may trigger an elevation prompt.",
        index_update_hint="winget source update",
        elevation_prefix="",
        docs_url="https://learn.microsoft.com/windows/package-manager/",
    ),
    ManagerSpec(
        id="chocolatey",
        display_name="Chocolatey",
        executable="choco",
        families=("windows",),
        requires_admin=True,
        version_argv=("choco", "--version"),
        allowed_executables=("choco",),
        note="Requires an elevated shell to install packages.",
        index_update_hint="choco upgrade chocolatey -y",
        elevation_prefix="",
        docs_url="https://docs.chocolatey.org/",
    ),
)


class PackageManagerAdapter:
    """Common interface implemented by every package manager."""

    def __init__(self, spec: ManagerSpec) -> None:
        self.spec = spec

    # -- identity ---------------------------------------------------------- #
    @property
    def id(self) -> str:
        return self.spec.id

    @property
    def display_name(self) -> str:
        return self.spec.display_name

    @property
    def executable(self) -> str:
        return self.spec.executable

    @property
    def families(self) -> Tuple[str, ...]:
        return self.spec.families

    @property
    def requires_admin(self) -> bool:
        return self.spec.requires_admin

    @property
    def elevation_prefix(self) -> str:
        return self.spec.elevation_prefix

    @property
    def allowed_executables(self) -> Set[str]:
        return set(self.spec.allowed_executables)

    def supports_family(self, family: str) -> bool:
        return family in self.spec.families

    # -- detection --------------------------------------------------------- #
    def is_available(self) -> bool:
        return shutil.which(self.spec.executable) is not None

    def detect(self, family: Optional[str] = None) -> PackageManagerInfo:
        path = shutil.which(self.spec.executable)
        info = PackageManagerInfo(
            id=self.id,
            display_name=self.display_name,
            executable=self.executable,
            available=path is not None,
            path=path,
            native_for_os=self.supports_family(family) if family else False,
            requires_admin=self.requires_admin,
            note=self.spec.note,
        )
        if path is None:
            info.functional = False
            info.functional_reason = "%s is not on PATH." % self.executable
            return info

        probe = executor.probe_argv(list(self.spec.version_argv), timeout=8)
        info.version = extract_version(probe.combined_output) if probe.combined_output else None
        if not probe.ok:
            info.functional = False
            info.functional_reason = (
                "The manager is on PATH but its version probe failed: %s"
                % (probe.error or "exit code %s" % probe.exit_code)
            )
        elif parse_version(info.version) is None:
            info.functional = False
            info.functional_reason = "The manager answered but its version could not be parsed."
        else:
            info.functional = True
            info.functional_reason = "Version probe succeeded."
        return info

    # -- command construction --------------------------------------------- #
    def package_command(self, package: Dict[str, object], action: str) -> Optional[List[str]]:
        """Return the configured argv for ``action`` or ``None`` if absent."""

        key = "update" if action == "update" else "install"
        argv = package.get(key)
        if action == "update" and not isinstance(argv, list):
            return None
        if not isinstance(argv, list) or not argv:
            return None
        return [str(part) for part in argv]

    def effective_privilege(self, package: Dict[str, object]) -> bool:
        """Privilege is required if the adapter needs it, regardless of config.

        A configuration entry may add a requirement, but it can never remove one
        that the package manager itself imposes.
        """

        return bool(self.requires_admin or package.get("privileged") is True)

    def elevation_display(self, argv: Sequence[str]) -> str:
        """The command a user must run themselves; never executed by us."""

        parts = [str(part) for part in argv]
        if self.spec.elevation_prefix:
            parts.insert(0, self.spec.elevation_prefix)
        return " ".join(parts)

    # -- validation -------------------------------------------------------- #
    def validate_command(self, argv: object, path: str) -> List[Dict[str, str]]:
        """Validate one configured command array against this adapter's rules."""

        errors: List[Dict[str, str]] = []
        if not isinstance(argv, list) or not argv:
            return [{"path": path, "message": "must be a non-empty list of strings"}]

        for index, part in enumerate(argv):
            part_path = "%s[%d]" % (path, index)
            if not isinstance(part, str):
                errors.append({"path": part_path, "message": "must be a string"})
                continue
            if not part.strip():
                errors.append({"path": part_path, "message": "must not be empty"})
            elif any(token in part for token in SHELL_METACHARS):
                errors.append(
                    {
                        "path": part_path,
                        "message": "must not contain shell metacharacters (%s)" % ", ".join(SHELL_METACHARS),
                    }
                )

        first = argv[0].strip() if isinstance(argv[0], str) else ""
        if first.lower() in FORBIDDEN_EXECUTABLES:
            errors.append(
                {
                    "path": path + "[0]",
                    "message": "%r is forbidden: the manager never uses shells or privilege wrappers"
                    % first,
                }
            )
            return errors
        if first not in self.allowed_executables:
            errors.append(
                {
                    "path": path + "[0]",
                    "message": "executable %r is not allowed for %s; expected one of %s"
                    % (first, self.display_name, ", ".join(sorted(self.allowed_executables))),
                }
            )
        return errors


ADAPTERS: Dict[str, PackageManagerAdapter] = {spec.id: PackageManagerAdapter(spec) for spec in SPECS}


def adapters() -> List[PackageManagerAdapter]:
    return list(ADAPTERS.values())


def get_adapter(manager_id: Optional[str]) -> Optional[PackageManagerAdapter]:
    if not manager_id:
        return None
    return ADAPTERS.get(manager_id)


def manager_ids() -> List[str]:
    return [spec.id for spec in SPECS]


def native_order(family: str, distro_id: str = "", distro_like: str = "") -> List[str]:
    """Which managers are native for this OS family, in preference order."""

    if family == "macos":
        return ["homebrew"]
    if family == "windows":
        return ["winget", "chocolatey"]
    if family == "linux":
        ids = {distro_id} | {token.strip() for token in distro_like.split() if token.strip()}
        if ids & DEBIAN_FAMILY:
            return ["apt", "dnf", "homebrew"]
        if ids & RHEL_FAMILY:
            return ["dnf", "apt", "homebrew"]
        return ["apt", "dnf", "homebrew"]
    return []


def detect_all(family: str, distro_id: str = "", distro_like: str = "") -> List[PackageManagerInfo]:
    """Probe every known adapter; unavailable managers are never assumed."""

    order = native_order(family, distro_id, distro_like)
    rank = {manager_id: index for index, manager_id in enumerate(order)}
    managers = [adapter.detect(family) for adapter in adapters()]
    managers.sort(key=lambda m: (rank.get(m.id, len(rank) + 1), not m.available, m.id))
    return managers



def preferred_manager(managers: Iterable[PackageManagerInfo], family: str, distro_id: str = "") -> Optional[str]:
    """Pick the first functional native manager, else any functional manager."""

    by_id = {manager.id: manager for manager in managers}
    for manager_id in native_order(family, distro_id):
        manager = by_id.get(manager_id)
        if manager is not None and manager.functional:
            return manager.id
    for manager in managers:
        if manager.functional:
            return manager.id
    return None


def command_probe_allowlist() -> Set[str]:
    """Executables allowed as the first element of a configured probe command."""

    allowed = set(PROBE_EXECUTABLES)
    for spec in SPECS:
        allowed.update(spec.allowed_executables)
    return allowed


def describe_matrix() -> List[Dict[str, object]]:
    """Static adapter metadata, used by the system endpoint and documentation."""

    return [
        {
            "id": spec.id,
            "display_name": spec.display_name,
            "executable": spec.executable,
            "families": list(spec.families),
            "requires_admin": spec.requires_admin,
            "index_update_hint": spec.index_update_hint,
            "docs_url": spec.docs_url,
        }
        for spec in SPECS
    ]
