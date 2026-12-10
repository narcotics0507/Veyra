#!/usr/bin/env python3
"""Embed the official signed ProxyBridge app without altering its signature."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile


RELEASE = "https://github.com/InterceptSuite/ProxyBridge/releases/download/v4.3.0_Macos/ProxyBridge-v4.3.0-Universal-Installer.pkg"
SHA256 = "acc5c06c8a06ebe8d7ef99d3472bc0dbc2e15e7651c7a1191de81af668e457d2"
REQUIREMENT = '=identifier "com.interceptsuite.ProxyBridge" and anchor apple generic and certificate leaf[subject.OU] = "L4HJT32Z59"'


def run(*args: str) -> None:
    subprocess.run(args, check=True)


def main() -> None:
    if len(sys.argv) != 2:
        raise ValueError("Usage: Scripts/embed-proxybridge.py Veyra.app")
    destination = Path(sys.argv[1]) / "Contents/Helpers/ProxyBridge.app"
    if destination.exists() or destination.is_symlink() or not destination.parent.is_dir():
        raise ValueError("Expected an existing Veyra bundle without ProxyBridge")

    with tempfile.TemporaryDirectory(prefix="veyra-proxybridge-") as directory:
        workspace = Path(directory)
        local_package = os.environ.get("VEYRA_PROXYBRIDGE_PACKAGE")
        if local_package:
            package = Path(local_package)
        else:
            package = workspace / "ProxyBridge.pkg"
            run("/usr/bin/curl", "--fail", "--location", "--silent", "--show-error",
                "--proto", "=https", "--max-time", "90", "--output", str(package), RELEASE)
        if hashlib.sha256(package.read_bytes()).hexdigest() != SHA256:
            raise ValueError("ProxyBridge package does not match the pinned official release")

        expanded = workspace / "expanded"
        run("/usr/sbin/pkgutil", "--expand-full", str(package), str(expanded))
        matches = list(expanded.glob("*.pkg/Payload/ProxyBridge.app"))
        if len(matches) != 1:
            raise ValueError("Unexpected ProxyBridge payload layout")
        source = matches[0]
        run("/usr/bin/codesign", "--verify", "--strict", "-R", REQUIREMENT, str(source))
        run("/usr/bin/codesign", "--verify", "--deep", "--strict", str(source))
        run("/usr/bin/ditto", "--norsrc", "--noextattr", "--noacl", str(source), str(destination))
        run("/usr/bin/codesign", "--verify", "--deep", "--strict", str(destination))

    license_path = Path(__file__).resolve().parent.parent / "LicenseTexts/ProxyBridge"
    notice = destination.parent.parent / "Resources/ProxyBridge-LICENSE.txt"
    notice.write_bytes(license_path.read_bytes())
    print("Embedded the official signed ProxyBridge 4.3.0 component.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Could not embed ProxyBridge: {exc}")
