"""Smoke tests for package metadata and the module entry point."""

import subprocess
import sys
from importlib.metadata import entry_points, version

from sentinelops import __version__
from sentinelops.__main__ import main


def test_package_version_matches_distribution_metadata() -> None:
    assert __version__ == version("sentinelops")


def test_console_script_points_to_cli() -> None:
    (entry_point,) = entry_points(group="console_scripts", name="sentinelops")
    assert entry_point.load() is main


def test_module_cli_shows_help_by_default() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "sentinelops"],
        capture_output=True,
        check=True,
        text=True,
        timeout=10,
    )
    assert "usage: sentinelops" in result.stdout
    assert "--version" in result.stdout
    assert result.stderr == ""


def test_module_cli_reports_installed_version() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "sentinelops", "--version"],
        capture_output=True,
        check=True,
        text=True,
        timeout=10,
    )
    assert result.stdout.strip() == f"sentinelops {__version__}"
    assert result.stderr == ""
