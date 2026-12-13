"""Report the local Python, Java, Docker, and project-drive environment.

This is a Stage 0 diagnostic only. It does not install software, change
settings, start containers, or access project data.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

MINIMUM_PYTHON = (3, 11)
MINIMUM_JAVA_MAJOR = 17
PROJECT_ROOT = Path(__file__).resolve().parents[1]


def run_command(arguments: list[str], timeout_seconds: int = 10) -> tuple[bool, str]:
    """Run a command safely and return whether it succeeded plus its output."""
    try:
        result = subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except FileNotFoundError:
        return False, f"Command not found: {arguments[0]}"
    except subprocess.TimeoutExpired:
        return False, f"Command timed out after {timeout_seconds} seconds"

    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    return result.returncode == 0, output or f"Exit code: {result.returncode}"


def java_status() -> tuple[bool, str]:
    """Check that Java is available and meets the minimum major version."""
    command_ok, output = run_command(["java", "-version"])
    if not command_ok:
        return False, output

    match = re.search(r"(?:openjdk|java)\s+version\s+\"?(\d+)", output, re.IGNORECASE)
    if not match:
        first_line = output.splitlines()[0] if output.splitlines() else "No version output"
        return False, f"Could not parse Java version: {first_line}"

    major_version = int(match.group(1))
    first_line = output.splitlines()[0]
    if major_version < MINIMUM_JAVA_MAJOR:
        return False, f"Found {first_line}; Java {MINIMUM_JAVA_MAJOR}+ is required"
    return True, first_line


def docker_status() -> tuple[bool, str]:
    """Check that the Docker CLI can query a running Docker server."""
    command_ok, output = run_command(
        ["docker", "info", "--format", "{{.ServerVersion}}"]
    )
    if not command_ok:
        return False, output
    return True, f"Docker Engine {output.splitlines()[0]}"


def main() -> int:
    """Print a diagnostic summary and fail only on Python or Java mismatch."""
    python_ok = sys.version_info[:2] >= MINIMUM_PYTHON
    python_version = ".".join(str(part) for part in sys.version_info[:3])
    python_message = f"Python {python_version} at {sys.executable}"
    print(f"{'PASS' if python_ok else 'FAIL'}  Python 3.11+: {python_message}")

    java_ok, java_message = java_status()
    print(f"{'PASS' if java_ok else 'FAIL'}  Java 17+: {java_message}")

    docker_ok, docker_message = docker_status()
    print(f"{'READY' if docker_ok else 'NOT READY'}  Docker: {docker_message}")

    disk = shutil.disk_usage(PROJECT_ROOT)
    free_gib = disk.free / (1024**3)
    print(f"INFO  Project root: {PROJECT_ROOT}")
    print(f"INFO  Free space on project drive: {free_gib:.1f} GiB")

    return 0 if python_ok and java_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
