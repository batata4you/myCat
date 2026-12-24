"""Startup version banner + a best-effort check of the signed update feed.

The check runs on a background daemon thread, never blocks startup, and stays
silent on any network/parse error — it only *logs*, nothing is downloaded or
installed. Skipped for source/dev builds (version "0.0.0").
"""

from __future__ import annotations

import logging
import threading

from . import paths, update_feed

logger = logging.getLogger(__name__)

RELEASES_PAGE = "https://github.com/batata4you/myCat/releases/latest"


def current_version() -> str:
    """Version of the code actually running.

    Prefer the repo's ``pyproject.toml`` when run from a source checkout (that is
    the code in front of you, not whatever — possibly stale — version pip has
    installed). Fall back to the installed package metadata (pip / exe), then
    ``"0.0.0"``.
    """
    import re
    from pathlib import Path

    try:
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        if pyproject.is_file():
            match = re.search(
                r'(?m)^version\s*=\s*"([^"]+)"', pyproject.read_text(encoding="utf-8")
            )
            if match:
                return match.group(1)
    except Exception:
        pass
    try:
        from importlib.metadata import version

        return version("mycat")
    except Exception:
        return "0.0.0"


def parse_version(text: str) -> tuple:
    """Turn "0.1.10" / "v0.1.10" into (0, 1, 10) for comparison; junk parts -> 0."""
    parts = []
    for chunk in text.strip().lstrip("vV").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def latest_release(**kwargs) -> dict | None:
    """The newest release a signed feed names (see update_feed), or None when no
    address gave a valid one. Never raises."""
    try:
        return update_feed.newest_feed(paths.config_dir(), **kwargs)
    except Exception as exc:  # noqa: BLE001 - a failed check is never fatal
        logger.debug("Update check failed: %s", exc)
        return None


def newer_release(current: str, **kwargs) -> str | None:
    """The latest version if it is newer than `current`, else None. Skips dev builds."""
    if parse_version(current) == (0, 0, 0):
        return None
    release = latest_release(**kwargs)
    if release and parse_version(release["version"]) > parse_version(current):
        return release["version"]
    return None


def check_in_background(current: str) -> None:
    """Fire the release check on a daemon thread; log if an update is available."""

    def run() -> None:
        latest = newer_release(current)
        if latest:
            logger.info(
                "Update available: mycat %s (you have %s) — %s",
                latest,
                current,
                RELEASES_PAGE,
            )
        else:
            logger.debug("mycat is up to date (%s)", current)

    threading.Thread(target=run, name="mycat-update-check", daemon=True).start()


__all__ = [
    "current_version",
    "parse_version",
    "latest_release",
    "newer_release",
    "check_in_background",
]
