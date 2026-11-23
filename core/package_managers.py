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

import re
import shutil
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from core import executor
from core.models import PackageManagerInfo
from core.version_manager import extract_version, parse_version

# --------------------------------------------------------------------------- #
# Command safety rules (shared with configuration validation)
# --------------------------------------------------------------------------- #
SHELL_METACHARS: Tuple[str, ...] = (
    ";",
    "|",
    "&",
    "`",
    ">",
    "<",
    "$(",
    "${",
    "$",
    "\\",
    "\x00",
    "\n",
    "\r",
)

# A package token is a plain identifier: ``python@3.12``, ``KiCad.KiCad``,
# ``python3-pip`` or ``gcc-14``.  It must start with an alphanumeric character
# and may then use letters, digits, ``.``, ``_``, ``+``, ``@`` and ``-``.
# URLs, absolute/relative paths and option-like values never match.
PACKAGE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+@-]*$")

# Only these operations may be configured.  Anything else (remove, purge,
# autoremove, uninstall, tap, ...) is refused, so a configuration edit cannot
# turn an approved install/upgrade into a destructive action.
PACKAGE_VERBS: Dict[str, Tuple[str, ...]] = {
    "homebrew": ("install", "upgrade"),
    "apt": ("install", "upgrade"),
    "dnf": ("install", "upgrade"),
    "winget": ("install", "upgrade"),
    "chocolatey": ("install", "upgrade"),
}

# Destructive operations that must not be smuggled through as a package name
# or as the value of a flag.
DESTRUCTIVE_VERBS: frozenset = frozenset(
    {
        "remove",
        "purge",
        "autoremove",
        "autoclean",
        "uninstall",
        "erase",
        "clean",
        "dist-upgrade",
        "reinstall",
    }
)


@dataclass(frozen=True)
class FlagRule:
    """How one allow-listed flag may appear on a command line.

    ``takes_value`` flags must be followed by exactly one non-option token.
    The value is then checked against ``choices`` when that set is non-empty
    (winget ``--scope``), otherwise it must be a plain package identifier
    (winget ``--id``).  A missing value, or another flag in value position, is
    an error: a required value can never be silently dropped or borrowed from
    an unrelated option.

    ``identifies_package`` marks a flag whose value *is* the package the
    operation targets (winget ``--id``).  Such a value satisfies the
    "an install must name a package" requirement, while ordinary flag values
    (``--scope user``) never do.
    """

    takes_value: bool = False
    choices: frozenset = frozenset()
    identifies_package: bool = False

    def value_problem(self, value: str) -> Optional[str]:
        """Return why ``value`` is unacceptable, or ``None`` when it is fine."""

        if not self.takes_value:
            return None
        if self.choices:
            if value in self.choices:
                return None
            return "must be one of: %s" % ", ".join(sorted(self.choices))
        if value.lower() in DESTRUCTIVE_VERBS:
            return "must not be a destructive operation"
        if not PACKAGE_TOKEN_RE.match(value):
            return "must be a plain package identifier; URLs, filesystem paths and options are not supported"
        return None


# Exact flags each manager may receive.  A flag that is absent here is refused,
# which blocks apt's -o/--option overrides, -c/--config-file injection and any
# unknown option that could change what the command does.
PACKAGE_FLAGS: Dict[str, Dict[str, FlagRule]] = {
    "homebrew": {
        "--cask": FlagRule(),
        "--formula": FlagRule(),
        "--quiet": FlagRule(),
    },
    "apt": {
        "-y": FlagRule(),
        "--yes": FlagRule(),
        "--only-upgrade": FlagRule(),
        "-q": FlagRule(),
        "-qq": FlagRule(),
        "--no-install-recommends": FlagRule(),
    },
    "dnf": {
        "-y": FlagRule(),
        "--assumeyes": FlagRule(),
        "-q": FlagRule(),
        "--quiet": FlagRule(),
        "--refresh": FlagRule(),
        "--best": FlagRule(),
    },
    "winget": {
        "-e": FlagRule(),
        "--exact": FlagRule(),
        "--silent": FlagRule(),
        "--accept-package-agreements": FlagRule(),
        "--accept-source-agreements": FlagRule(),
        "--disable-interactivity": FlagRule(),
        "--id": FlagRule(takes_value=True, identifies_package=True),
        "--scope": FlagRule(takes_value=True, choices=frozenset({"user", "machine"})),
    },
    "chocolatey": {
        "-y": FlagRule(),
        "--yes": FlagRule(),
        "--no-progress": FlagRule(),
        "--limit-output": FlagRule(),
    },
}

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

        # -- operation and arguments ------------------------------------- #
        allowed_verbs = PACKAGE_VERBS.get(self.id, ())
        verb = argv[1].strip() if len(argv) > 1 and isinstance(argv[1], str) else ""
        if verb not in allowed_verbs:
            errors.append(
                {
                    "path": "%s[1]" % path,
                    "message": "unsupported %s operation %r; only %s are allowed"
                    % (self.display_name, verb, ", ".join(allowed_verbs)),
                }
            )
            return errors

        allowed_flags = PACKAGE_FLAGS.get(self.id, {})
        # An install must name what to install.  Only positional package tokens
        # and the value of a package-identifying flag (winget ``--id``) count;
        # flags and ordinary flag values (``--scope user``) never do.
        named_packages = 0
        index = 2
        while index < len(argv):
            part = argv[index]
            if not isinstance(part, str):
                index += 1
                continue  # already reported above
            token = part.strip()
            if not token or any(marker in token for marker in SHELL_METACHARS):
                index += 1
                continue  # already reported above
            token_path = "%s[%d]" % (path, index)

            if token.startswith("-"):
                rule = allowed_flags.get(token)
                if rule is None:
                    errors.append(
                        {
                            "path": token_path,
                            "message": "flag %r is not allowed for %s; permitted flags: %s"
                            % (token, self.display_name, ", ".join(sorted(allowed_flags)) or "none"),
                        }
                    )
                    index += 1
                    continue
                if not rule.takes_value:
                    index += 1
                    continue
                # A value-taking flag must be followed by its value.  An option
                # in value position would mean the required value was omitted.
                if index + 1 >= len(argv):
                    errors.append(
                        {"path": token_path, "message": "flag %r requires a value" % token}
                    )
                    index += 1
                    continue
                value_raw = argv[index + 1]
                if not isinstance(value_raw, str):
                    index += 2
                    continue  # already reported above
                value = value_raw.strip()
                value_path = "%s[%d]" % (path, index + 1)
                if not value:
                    errors.append(
                        {"path": value_path, "message": "flag %r requires a value" % token}
                    )
                elif any(marker in value for marker in SHELL_METACHARS):
                    pass  # already reported by the per-token loop
                elif value.startswith("-"):
                    errors.append(
                        {
                            "path": value_path,
                            "message": "flag %r requires a value, not another flag (%r)"
                            % (token, value),
                        }
                    )
                else:
                    problem = rule.value_problem(value)
                    if problem:
                        errors.append(
                            {
                                "path": value_path,
                                "message": "value %r for flag %r %s" % (value, token, problem),
                            }
                        )
                    elif rule.identifies_package:
                        named_packages += 1
                index += 2
                continue

            if token.lower() in DESTRUCTIVE_VERBS:
                errors.append(
                    {
                        "path": token_path,
                        "message": "%r is a destructive operation and cannot be used as an argument" % token,
                    }
                )
                index += 1
                continue
            if not PACKAGE_TOKEN_RE.match(token):
                errors.append(
                    {
                        "path": token_path,
                        "message": "%r must be a plain package identifier; package URLs and "
                        "filesystem paths are not supported" % token,
                    }
                )
            else:
                named_packages += 1
            index += 1

        # ``upgrade`` may legitimately target every installed package, so the
        # requirement applies to ``install`` only.
        if verb == "install" and named_packages == 0:
            errors.append(
                {
                    "path": path,
                    "message": "%s install requires at least one package identifier"
                    % self.display_name,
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
