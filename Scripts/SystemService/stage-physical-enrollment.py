#!/usr/bin/env python3
"""Prepare and verify unprivileged one-time installer inputs, never install or activate."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


APP_ID = "org.networkclient.preview"
MIHOMO = "a55a9073f9b7b1fa596a82c034d2dae3407ec34732102b6e42c5513ce3033f34"
DNS = "a0fa9d32dcfa43e1ef38ef1f8f121149fb1ebad8e2cacd2ab9949e4c2a792ff3"


def execute(*args):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, text=True, timeout=30)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(256 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def regular(path, maximum=128 * 1024 * 1024):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, f"Invalid artifact: {path.name}")
    return path


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")


def sign(path, identifier=None):
    args = ["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime"]
    if identifier:
        args += ["--identifier", identifier]
    execute(*args, path)


def verify(path, deep=False):
    args = ["/usr/bin/codesign", "--verify", "--strict"]
    if deep:
        args.append("--deep")
    execute(*args, path)


def code_hash(path):
    details = execute("/usr/bin/codesign", "-d", "--verbose=4", path).stderr
    matches = re.findall(r"^CDHash=([0-9a-f]{40}|[0-9a-f]{64})$", details, flags=re.MULTILINE)
    require(len(matches) == 1, f"Cannot determine exact native code hash: {path.name}")
    return base64.b64encode(bytes.fromhex(matches[0])).decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, required=True)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--system-dns", type=Path, required=True)
    parser.add_argument("--products-dir", type=Path, help="Swift build products under the lab Build directory")
    parser.add_argument("--app-template", type=Path, help="Existing signed Veyra app bundle")
    parser.add_argument("--mihomo", type=Path, help="Existing Mihomo binary with the pinned digest")
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[2]
    lab = args.lab.resolve(strict=True)
    require(os.geteuid() != 0 and (lab / ".veyra-isolated-lab").is_file(), "Use an existing unprivileged development lab")
    build = (lab / "Build").resolve(strict=True)
    adapter = args.adapter.resolve(strict=True)
    dns = args.system_dns.resolve(strict=True)
    require(adapter.is_relative_to(build) and dns.is_relative_to(build), "Inputs must be within this lab's build output")
    launcher = regular(adapter / "veyra-engine-launcher")
    launcher_sources = [
        "EngineAdapters/SystemTun/SystemTun.c",
        "EngineAdapters/SystemTun/include/VeyraSystemTun.h",
        "EngineAdapters/SystemTun/tools/SystemTunCoreLauncher.c",
        "Sources/CPhysicalHostAuthority/PhysicalHostAuthority.c",
        "Sources/CPhysicalHostAuthority/include/CPhysicalHostAuthority.h",
    ]
    expected_launcher_build = "".join(f"{digest(project / source)}  {source}\n" for source in launcher_sources)
    expected_launcher_build += f"{digest(launcher)}  veyra-engine-launcher\n"
    build_receipt = regular(adapter / "launcher-build.sha256", 4096)
    require(build_receipt.read_text(encoding="ascii") == expected_launcher_build,
            "Rebuild the engine launcher from the currently checked-out adapter sources")
    products = (args.products_dir or build / "MainSwift/arm64-apple-macosx/debug").resolve(strict=True)
    require(products.is_dir() and products.is_relative_to(build), "Swift products must be within the lab build output")
    app_base = args.app_template or project / ".build/Veyra.app"
    require(app_base.is_dir() and not app_base.is_symlink(), "Expected the preserved signed local app template")
    verify(app_base, deep=True)
    raw_mihomo = regular(args.mihomo or project / ".build/engines/darwin-arm64/mihomo")
    raw_dns = regular(dns / "coredns-system")
    require(digest(raw_mihomo) == MIHOMO and digest(raw_dns) == DNS, "Pinned engine digest mismatch")
    provenance = regular(dns / "system-dns-provenance.json", 4096)
    require(json.loads(provenance.read_text(encoding="utf-8"))["systemBinarySHA256"] == DNS, "DNS provenance mismatch")
    files = {
        "VeyraSystemService": regular(products / "VeyraSystemService"),
        "VeyraPFBackend": regular(products / "VeyraPFBackend"),
        "veyra-engine-launcher": launcher,
        "mihomo": raw_mihomo,
        "coredns": raw_dns,
    }
    app_binary = regular(products / "Veyra")
    stage = Path(tempfile.mkdtemp(prefix="physical-enrollment-review.", dir=build))
    for name, source in files.items():
        target = stage / name
        shutil.copyfile(source, target)
        target.chmod(0o755)
        if name not in ("mihomo", "coredns"):
            sign(target)
        verify(target)
    digests = {name: digest(stage / name) for name in files}
    require(digests["mihomo"] == MIHOMO and digests["coredns"] == DNS, "A pinned engine was changed during staging")
    shutil.copyfile(provenance, stage / provenance.name)
    (stage / provenance.name).chmod(0o600)
    manifest = stage / "installed-manifest.json"
    write_json(manifest, {"schemaVersion": 1, "labID": lab.name, "sha256": digests})
    manifest.chmod(0o600)
    app = stage / "Veyra.app"
    execute("/usr/bin/ditto", app_base, app)
    main_executable = app / "Contents/MacOS/Veyra"
    require(regular(main_executable).resolve() == main_executable, "Staged bundle executable is not a canonical regular file")
    shutil.copyfile(app_binary, main_executable)
    main_executable.chmod(0o755)
    client_manifest = app / "Contents/Resources/SystemServiceManifest.json"
    daemon_hash = code_hash(stage / "VeyraSystemService")
    pins = {"schemaVersion": 1, "helperCodeHashes": [daemon_hash], "engineDigests": digests}
    write_json(client_manifest, pins)
    client_manifest.chmod(0o644)
    sign(app, APP_ID)
    verify(app, deep=True)
    require(json.loads(client_manifest.read_text(encoding="utf-8")) == pins, "The signed app no longer contains the expected daemon pins")
    require({name: digest(stage / name) for name in files} == digests, "Installer artifacts changed during validation")
    print(json.dumps({"stagingVerified": True, "stage": str(stage), "pinnedArtifacts": len(digests),
                      "signedAppPinned": bool(code_hash(app)), "installed": False, "networkChanged": False}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Physical enrollment staging failed: {error}")
        raise SystemExit(1)
