"""Version parsing, comparison and requirement classification.

Tool outputs are wildly inconsistent (``Python 3.9.6``, ``ngspice-42``,
``Verilator 5.020``, ``8.0.0_1``, ``1:6.2``).  This module normalises what it
can, refuses to guess what it cannot, and provides a single comparison routine
used by the dependency checker.

Deliberately no subprocess access: this module is pure and fully unit-testable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, List, Optional, Tuple

from core.models import ToolStatus, VersionPolicy

# First numeric version-like run: "3", "3.9", "8.0.0", "5.020", "4.200".
CORE_PATTERN = r"(\d+(?:\.\d+)*)"
_CORE_RE = re.compile(CORE_PATTERN)
_EPOCH_RE = re.compile(r"^\s*\d+:")
_PRERELEASE_RE = re.compile(r"[-_.]?(alpha|beta|rc|pre|preview|dev|snapshot)\.?(\d*)", re.IGNORECASE)
_TRAILING_SUFFIX_RE = re.compile(r"[-_+]([A-Za-z][A-Za-z0-9.]*)$")


@dataclass(frozen=True)
class Version:
    """A parsed version: numeric components plus an optional pre-release tag."""

    parts: Tuple[int, ...]
    prerelease: Optional[str] = None
    raw: str = ""

    def __str__(self) -> str:
        base = ".".join(str(part) for part in self.parts)
        return base + ("-" + self.prerelease if self.prerelease else "")

    @property
    def major(self) -> int:
        return self.parts[0] if self.parts else 0

    @property
    def numeric(self) -> str:
        return ".".join(str(part) for part in self.parts)


def parse_version(raw: Any) -> Optional[Version]:
    """Parse a version string, returning ``None`` when nothing usable is found."""

    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    # Debian epochs ("1:6.2") are not part of the comparable version.
    text = _EPOCH_RE.sub("", text)
    match = _CORE_RE.search(text)
    if not match:
        return None
    parts = tuple(int(piece) for piece in match.group(1).split("."))
    prerelease: Optional[str] = None
    tail = text[match.end():]
    pre_match = _PRERELEASE_RE.search(tail)
    if pre_match:
        prerelease = (pre_match.group(1) or "").lower() + (pre_match.group(2) or "")
    return Version(parts=parts, prerelease=prerelease, raw=str(raw).strip())


def _padded(left: Tuple[int, ...], right: Tuple[int, ...]) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    width = max(len(left), len(right))
    return (
        left + (0,) * (width - len(left)),
        right + (0,) * (width - len(right)),
    )


def compare(left: Any, right: Any) -> Optional[int]:
    """Return -1/0/1, or ``None`` when either side is unparseable.

    Comparison is component-wise numeric, so ``4.200`` is greater than
    ``4.100`` and less than ``5.0`` — exactly how Verilator and GHDL version
    their releases.
    """

    left_version = left if isinstance(left, Version) else parse_version(left)
    right_version = right if isinstance(right, Version) else parse_version(right)
    if left_version is None or right_version is None:
        return None

    left_parts, right_parts = _padded(left_version.parts, right_version.parts)
    if left_parts != right_parts:
        return -1 if left_parts < right_parts else 1

    # Same numeric core: a pre-release sorts before the final release.
    if left_version.prerelease == right_version.prerelease:
        return 0
    if left_version.prerelease and not right_version.prerelease:
        return -1
    if right_version.prerelease and not left_version.prerelease:
        return 1
    left_tag = left_version.prerelease or ""
    right_tag = right_version.prerelease or ""
    if left_tag == right_tag:
        return 0
    return -1 if left_tag < right_tag else 1


def is_at_least(detected: Any, minimum: Any) -> Optional[bool]:
    result = compare(detected, minimum)
    if result is None:
        return None
    return result >= 0


def extract_version(text: Optional[str], pattern: Optional[str] = None) -> Optional[str]:
    """Extract the version token from command output.

    When ``pattern`` is supplied it wins (group 1 if present, else group 0).
    Otherwise the first numeric version-like run is returned.
    """

    if not text:
        return None
    if pattern:
        try:
            match = re.search(pattern, text, re.MULTILINE)
        except re.error:
            match = None
        if match:
            value = match.group(1) if match.groups() else match.group(0)
            return value.strip() or None
        return None
    match = _CORE_RE.search(text)
    return match.group(1) if match else None


def classify(
    detected: Any,
    minimum: Any = None,
    recommended: Any = None,
    policy: Any = VersionPolicy.RECOMMENDED,
) -> ToolStatus:
    """Map a detected version against the configured requirements.

    * below ``minimum``          → ``INCOMPATIBLE``
    * meets ``minimum`` only     → ``UPDATE_AVAILABLE`` (works, could be newer)
    * meets the policy target    → ``HEALTHY``

    With ``policy="minimum"`` the recommended version becomes advisory only, so
    a tool that meets the minimum is ``HEALTHY``.  A tool is never called broken
    merely for being older than the recommended release.
    """

    try:
        resolved_policy = policy if isinstance(policy, VersionPolicy) else VersionPolicy.parse(policy)
    except ValueError:
        resolved_policy = VersionPolicy.RECOMMENDED

    detected_version = detected if isinstance(detected, Version) else parse_version(detected)
    if detected_version is None:
        return ToolStatus.VERSION_UNKNOWN

    if minimum is not None and parse_version(minimum) is not None:
        if compare(detected_version, minimum) == -1:  # type: ignore[arg-type]
            return ToolStatus.INCOMPATIBLE

    if resolved_policy is VersionPolicy.MINIMUM:
        return ToolStatus.HEALTHY

    if recommended is not None and parse_version(recommended) is not None:
        if compare(detected_version, recommended) == -1:  # type: ignore[arg-type]
            return ToolStatus.UPDATE_AVAILABLE

    return ToolStatus.HEALTHY


def satisfies(version: Any, requirement: Any) -> bool:
    """True when ``version`` is greater than or equal to ``requirement``."""

    return is_at_least(version, requirement) is True


def describe_requirement(minimum: Optional[str], recommended: Optional[str]) -> str:
    parts: List[str] = []
    if minimum:
        parts.append("min %s" % minimum)
    if recommended:
        parts.append("recommended %s" % recommended)
    return ", ".join(parts)


def explain(
    status: ToolStatus,
    detected: Optional[str],
    minimum: Optional[str],
    recommended: Optional[str],
    policy: Any = VersionPolicy.RECOMMENDED,
) -> str:
    """Human readable reason for a status, used verbatim in the dashboard."""

    resolved_policy = policy.value if isinstance(policy, VersionPolicy) else str(policy)

    if status is ToolStatus.HEALTHY:
        if resolved_policy == "minimum" and minimum:
            suffix = (
                " (recommended %s is advisory for this tool)." % recommended
                if recommended
                else "."
            )
            return "Version %s satisfies the minimum %s%s" % (detected, minimum, suffix)
        target = "recommended %s" % recommended if recommended else "configured policy"
        return "Version %s satisfies the %s." % (detected, target)
    if status is ToolStatus.UPDATE_AVAILABLE:
        return (
            "Version %s meets the minimum %s but is below the recommended %s; "
            "an update is available." % (detected, minimum, recommended)
        )
    if status is ToolStatus.INCOMPATIBLE:
        return "Version %s is below the minimum supported version %s." % (detected, minimum)
    if status is ToolStatus.VERSION_UNKNOWN:
        return "The executable was found but its version could not be parsed."
    if status is ToolStatus.NOT_INSTALLED:
        return "No executable was found on PATH or in the well-known install locations."
    if status is ToolStatus.OPTIONAL_MISSING:
        return "This optional tool is not installed; the required toolchain is unaffected."
    if status is ToolStatus.DETECTION_ERROR:
        return "Version detection failed; see the error field."
    if resolved_policy == "minimum":
        return "Version policy is minimum-only for this tool."
    return "Unknown status."


def normalise_suffix(version: str) -> str:
    """Strip vendor suffixes such as Homebrew's ``_1`` for display purposes."""

    return _TRAILING_SUFFIX_RE.sub("", version.strip())


# --------------------------------------------------------------------------- #
# Maintenance lifecycle
# --------------------------------------------------------------------------- #
# Official CPython end-of-life dates (https://devguide.python.org/versions/).
# Only used to warn that a *detected* interpreter is unmaintained; never to
# attempt an upgrade, especially not of the Apple-managed system Python.
PYTHON_EOL = {
    (3, 6): "2021-12-23",
    (3, 7): "2023-06-27",
    (3, 8): "2024-10-07",
    (3, 9): "2025-10-31",
    (3, 10): "2026-10-01",
    (3, 11): "2027-10-31",
    (3, 12): "2028-10-31",
    (3, 13): "2029-10-31",
}

_LIFECYCLE_EXECUTABLES = {"python", "python3", "python3.9", "python3.10", "python3.11", "python3.12"}


def maintenance_advisory(executable: Optional[str], version: Any, today: Optional[str] = None) -> Optional[str]:
    """Return an advisory when a detected runtime is past its support window.

    ``executable`` is the resolved executable name (``python3``, ``node``…),
    ``version`` is the detected version string, and ``today`` is an ISO date
    (defaults to the current UTC date). Only Python is covered today.
    """

    name = (executable or "").lower()
    if name not in _LIFECYCLE_EXECUTABLES and not name.startswith("python"):
        return None
    parsed = version if isinstance(version, Version) else parse_version(version)
    if parsed is None or len(parsed.parts) < 2:
        return None
    key = (parsed.parts[0], parsed.parts[1])
    eol = PYTHON_EOL.get(key)
    if eol is None:
        return None
    current = today or datetime.now(timezone.utc).date().isoformat()
    if current <= eol:
        return None
    return (
        "Python %d.%d reached end of life on %s and no longer receives security fixes. "
        "Install a supported interpreter (for example Python 3.12) alongside it; do not "
        "replace the Apple-managed system Python." % (key[0], key[1], eol)
    )
