#!/usr/bin/env python3
"""Package an already-built local preview; never fetch, sign, install or start engines."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

BUNDLE_ID = "org.networkclient.preview"
YAMS_VERSION = "6.3.0"
YAMS_REVISION = "a2bfbce1e81b25c497111762e8082d1062c9cee0"
YAMS_REPOSITORY = "https://github.com/jpsim/Yams.git"
MIB = 1024 * 1024
MAX_FILE = 512 * MIB
MAX_TREE = 1024 * MIB
SOURCE_ALLOWLIST = (
    "Package.swift", "Package.resolved", "Sources", "Tests", "Scripts", "Resources", "README.md",
    "LICENSE", "LicenseTexts", "EngineAdapters", ".github", ".gitignore",
)
EXCLUDE = {".build", "Dist", ".git", ".DS_Store", "__pycache__"}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(args, *, timeout=120, check=True, env=None):
    print("+ " + " ".join(str(arg) for arg in args), flush=True)
    result = subprocess.run([str(arg) for arg in args], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, check=False, env=env)
    if result.stderr:
        print(result.stderr.decode("utf-8", "replace"), end="", file=sys.stderr)
    if check and result.returncode:
        if result.stdout:
            print(result.stdout.decode("utf-8", "replace"), end="")
        raise RuntimeError(f"Command failed ({result.returncode}): {args[0]}")
    return result


def regular(path, limit=MAX_FILE, *, allow_empty=False):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), f"Not a regular, non-symlink file: {path}")
    minimum = 0 if allow_empty else 1
    require(minimum <= info.st_size <= limit, f"File outside size bounds ({minimum}..{limit}): {path}")
    return info.st_size


def directory(path):
    require(path.is_dir() and not path.is_symlink(), f"Not a non-symlink directory: {path}")


def safe_relative(root, relative):
    relative = Path(relative)
    require(not relative.is_absolute() and ".." not in relative.parts,
            f"Unsafe relative path: {relative}")
    current = root
    for part in relative.parts:
        current = current / part
        require(not current.is_symlink(), f"Refusing symlink input: {current}")
    return current


def digest(path):
    regular(path, allow_empty=True)
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(MIB), b""):
            h.update(block)
    return h.hexdigest()


def tree_files(root):
    directory(root)
    total = 0
    result = {}
    for parent, dirs, files in os.walk(root, followlinks=False):
        for name in dirs:
            directory(Path(parent) / name)
        for name in files:
            path = Path(parent) / name
            total += regular(path)
            require(total <= MAX_TREE, f"Tree exceeds {MAX_TREE} bytes: {root}")
            result[path.relative_to(root).as_posix()] = digest(path)
    require(result, f"Empty tree: {root}")
    return result, total


def inspect_existing(path):
    if os.path.lexists(path):
        info = path.lstat()
        detail = f"mode={oct(info.st_mode)}, bytes={info.st_size}"
        if stat.S_ISREG(info.st_mode) and info.st_size <= MAX_FILE:
            detail += f", sha256={digest(path)}"
        raise RuntimeError(f"Refusing existing output; preserve or relocate it explicitly: {path} ({detail})")


def release_info(root):
    path = safe_relative(root, "Resources/Info.plist")
    regular(path, MIB)
    with path.open("rb") as handle:
        info = plistlib.load(handle)
    for key, expected in (("CFBundleIdentifier", BUNDLE_ID), ("CFBundleExecutable", "Veyra"),
                          ("CFBundleName", "Veyra"), ("CFBundleDisplayName", "Veyra")):
        require(info.get(key) == expected, f"Source Info.plist has unexpected {key}")
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", info.get("CFBundleShortVersionString", "")),
            "Source version must be a numeric three-component version")
    require(re.fullmatch(r"[0-9]+", info.get("CFBundleVersion", "")), "Source build number must be numeric")
    return info


def dependency_files(root):
    """Read bounded tracked files only; never execute/import checkout contents."""
    lock = safe_relative(root, "Package.resolved")
    regular(lock, MIB)
    pins = json.loads(lock.read_text(encoding="utf-8")).get("pins", [])
    require(len(pins) == 1, "Review source/license packaging before adding SwiftPM dependencies")
    pin = pins[0]
    require(pin.get("identity") == "yams" and pin.get("kind") == "remoteSourceControl"
            and pin.get("location") == YAMS_REPOSITORY
            and pin.get("state", {}).get("version") == YAMS_VERSION
            and pin.get("state", {}).get("revision") == YAMS_REVISION,
            "Package.resolved does not match the reviewed exact Yams pin")
    checkout = safe_relative(root, ".build/checkouts/Yams")
    directory(checkout)
    git_env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0"}
    git = ["/usr/bin/git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-c",
           "core.hooksPath=/dev/null", "-C", checkout]
    head = run(git + ["rev-parse", "--verify", "HEAD"], env=git_env).stdout.decode().strip()
    require(head == YAMS_REVISION, "Yams checkout HEAD does not match the exact pin")
    tag = run(git + ["rev-parse", "--verify", f"refs/tags/{YAMS_VERSION}^{{commit}}"], env=git_env).stdout.decode().strip()
    require(tag == YAMS_REVISION, "Yams version tag does not resolve to the pinned revision")
    clean = run(git + ["status", "--porcelain", "--untracked-files=all"], env=git_env).stdout
    require(not clean, "Yams checkout has changes or untracked files; refusing an ambiguous source archive")
    entries = run(git + ["ls-tree", "-rz", "--full-tree", "HEAD"], env=git_env).stdout.split(b"\0")
    require(1 <= len(entries) <= 4097, "Yams tracked-file count outside bounds")
    total, files = 0, []
    for entry in entries:
        if not entry:
            continue
        header, raw_name = entry.split(b"\t", 1)
        mode, kind, blob = header.decode("ascii").split()
        require(kind == "blob" and mode in {"100644", "100755"}, "Yams symlink/submodule/special file rejected")
        relative = raw_name.decode("utf-8")
        require(not any(part in EXCLUDE or part in {".cache", "cache"} for part in Path(relative).parts),
                "Yams tracked source unexpectedly contains excluded data")
        path = safe_relative(checkout, relative)
        size = regular(path, 32 * MIB, allow_empty=True)
        total += size
        require(total <= 128 * MIB, "Yams tracked checkout exceeds 128 MiB")
        data = path.read_bytes()
        observed_blob = hashlib.sha1(f"blob {size}\0".encode("ascii") + data).hexdigest()
        require(observed_blob == blob, f"Yams checkout bytes differ from pinned Git tree: {relative}")
        files.append({"path": relative, "gitMode": mode, "gitBlob": blob,
                      "bytes": size, "sha256": hashlib.sha256(data).hexdigest()})
    require(any(item["path"] == "Sources/CYaml/src/parser.c" for item in files), "Vendored CYaml sources missing")
    require(digest(checkout / "LICENSE") == digest(root / "LicenseTexts/Yams"), "Yams license differs from pinned checkout")
    provenance_path = safe_relative(root, "LicenseTexts/Yams-Provenance.json")
    regular(provenance_path, MIB)
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    require(provenance["package"]["revision"] == YAMS_REVISION, "Yams provenance pin mismatch")
    for component in (provenance["package"], provenance["vendoredComponent"]):
        require(digest(safe_relative(root, component["licensePath"])) == component["licenseSHA256"],
                "Dependency license bytes no longer match reviewed provenance")
    record = {"schemaVersion": 1, "identity": "yams", "repository": YAMS_REPOSITORY,
              "version": YAMS_VERSION, "revision": YAMS_REVISION, "license": "MIT",
              "pinSource": "Package.resolved", "packageResolvedSHA256": digest(lock),
              "provenancePath": "LicenseTexts/Yams-Provenance.json",
              "provenanceSHA256": digest(provenance_path), "trackedBytes": total, "files": files,
              "scope": "Exact tracked working-tree bytes checked against the pinned Git blob identities; no .git, caches or untracked data. Hashes are local observations, not independent authenticity, reproducibility or legal guarantees."}
    return checkout, record


def verify_dependency_resources(root, app, record):
    resources = app / "Contents/Resources"
    require(digest(resources / "Package.resolved") == record["packageResolvedSHA256"], "Bundled Package.resolved mismatch")
    for name in ("Yams", "libyaml", "Yams-Provenance.json"):
        require(digest(resources / "LicenseTexts" / name) == digest(root / "LicenseTexts" / name),
                f"Bundled dependency license/provenance mismatch: {name}")
    bundled = resources / "SwiftPackageDependencies.json"
    regular(bundled, 4 * MIB)
    require(json.loads(bundled.read_text(encoding="utf-8")) == record, "Bundled dependency source record mismatch")


def prepare_dependency_resources(root, app):
    require(not (app / "Contents/_CodeSignature").exists(), "Never modify a signed app bundle")
    directory(app / "Contents/Resources")
    _, record = dependency_files(root)
    copy_file(root / "Package.resolved", app / "Contents/Resources/Package.resolved")
    write_json(app / "Contents/Resources/SwiftPackageDependencies.json", record)
    # fetch_engines.py already copies every LicenseTexts file before signing.
    verify_dependency_resources(root, app, record)
    print("PASS pinned Yams/CYaml license resources prepared before signing")


def copy_dependency_source(root, app, material):
    checkout, record = dependency_files(root)
    verify_dependency_resources(root, app, record)
    folder = material / f"Yams-{YAMS_VERSION}"
    folder.mkdir()
    target = folder / f"Yams-{YAMS_VERSION}-{YAMS_REVISION}-source.zip"
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for item in record["files"]:
            path = safe_relative(checkout, item["path"])
            require(digest(path) == item["sha256"], "Yams checkout changed while archiving")
            entry = zipfile.ZipInfo(f"Yams-{YAMS_VERSION}/{item['path']}", (1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | int(item["gitMode"][-3:], 8)) << 16
            archive.writestr(entry, path.read_bytes())
    regular(target, 128 * MIB)
    # The archive is generated from validated local source, not downloaded input.
    with zipfile.ZipFile(target) as archive:
        require(len(archive.infolist()) == len(record["files"]), "Yams archive entry-count mismatch")
        for item in record["files"]:
            data = archive.read(f"Yams-{YAMS_VERSION}/{item['path']}")
            require(hashlib.sha256(data).hexdigest() == item["sha256"], "Yams archived source hash mismatch")
    record["archivePath"] = target.name
    record["archiveSHA256"] = digest(target)
    record["archiveBytes"] = target.stat().st_size
    write_json(folder / "SourceRecord.json", record)
    copy_file(root / "Package.resolved", folder / "Package.resolved")
    with (folder / (target.name + ".sha256")).open("x", encoding="ascii") as handle:
        handle.write(f"{record['archiveSHA256']}  {target.name}\n")
    return record


def verify_app(app, expected_info):
    directory(app)
    require(app.name == "Veyra.app", f"Unexpected bundle name: {app.name}")
    info_path = app / "Contents/Info.plist"
    regular(info_path, MIB)
    with info_path.open("rb") as handle:
        info = plistlib.load(handle)
    require(info == expected_info, "Built app Info.plist does not exactly match Resources/Info.plist; rebuild explicitly")
    for relative in ("Contents/MacOS/Veyra", "Contents/Helpers/NetworkEngineHost",
                     "Contents/Helpers/mihomo", "Contents/Helpers/coredns"):
        executable = app / relative
        regular(executable)
        require(os.access(executable, os.X_OK), f"Not executable: {executable}")
        arch = run(["/usr/bin/lipo", "-archs", executable]).stdout.decode().strip()
        require(arch == "arm64", f"Expected arm64-only executable, found {arch}: {executable}")
        run(["/usr/bin/codesign", "--verify", "--strict", "--verbose=2", executable])
    run(["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", app])
    return tree_files(app)


def copy_file(source, target):
    regular(source)
    inspect_existing(target)
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst, MIB)
    require(digest(source) == digest(target), f"Copy digest mismatch: {target}")


def write_json(path, value):
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def source_zip(root, target, version):
    total = 0
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in SOURCE_ALLOWLIST:
            path = safe_relative(root, name)
            require(path.exists(), f"Required source allowlist item missing: {path}")
            candidates = [path] if path.is_file() else sorted(path.rglob("*"))
            for candidate in candidates:
                relative = candidate.relative_to(root)
                if any(part in EXCLUDE for part in relative.parts) or candidate.suffix == ".pyc":
                    continue
                require(not candidate.is_symlink(), f"Symlink not allowed in project source: {candidate}")
                if candidate.is_dir():
                    continue
                total += regular(candidate, 32 * MIB, allow_empty=True)
                require(total <= 128 * MIB, "Allowlisted project source exceeds 128 MiB")
                archive.write(candidate, f"Veyra-{version}-source/{relative.as_posix()}")
    regular(target, 128 * MIB)


def copy_sources(root, app, material, release_version):
    material.mkdir()
    copy_file(root / "LICENSE", material / "LICENSE")
    tree_files(root / "LicenseTexts")
    run(["/usr/bin/ditto", root / "LicenseTexts", material / "LicenseTexts"])
    require(tree_files(root / "LicenseTexts")[0] == tree_files(material / "LicenseTexts")[0],
            "LicenseTexts copy mismatch")
    records_path = safe_relative(root, ".build/engine-sources/SourceRecords.json")
    regular(records_path, MIB)
    records = json.loads(records_path.read_text(encoding="utf-8"))
    sources = records.get("sources", [])
    require(records.get("schemaVersion") == 1 and len(sources) == 2,
            "Expected source records for the two pinned engines")
    manifest_path = app / "Contents/Resources/EngineManifest.json"
    regular(manifest_path, MIB)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    engines = {entry["id"]: entry for entry in manifest.get("engines", [])}
    require(set(engines) == {"mihomo", "coredns"}, "Unexpected bundled engine manifest")
    packaged = []
    seen = set()
    for record in sources:
        engine_id, version = record["id"], record["version"]
        require(engine_id in engines and engine_id not in seen, "Unexpected or duplicate engine source record")
        seen.add(engine_id)
        require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Unsafe source version")
        engine = engines[engine_id]
        expected_hash = record["sha256"]
        require(re.fullmatch(r"[0-9a-f]{64}", expected_hash), "Invalid observed SHA-256")
        require(version == engine["version"] and record["tag"] == engine["source"]["tag"]
                and expected_hash == engine["source"]["observedSHA256"]
                and record["license"] == engine["license"], "Source record does not match bundled engine")
        relative = Path(record["archiveRelativePath"])
        require(relative.parts[:2] == (".build", "engine-sources"), "Source archive outside engine-sources")
        source = safe_relative(root, relative)
        regular(source, 128 * MIB)
        require(digest(source) == expected_hash, f"Observed source archive SHA-256 mismatch: {source}")
        notices = record.get("licenseAndNoticeFiles", [])
        require(notices, f"No license record for {engine_id}")
        for notice in notices:
            require(Path(notice["localPath"]).parts[0] == "LicenseTexts", "Notice outside LicenseTexts")
            notice_path = safe_relative(root, notice["localPath"])
            require(digest(notice_path) == notice["sha256"], f"License hash mismatch: {notice_path}")
        # Each opaque downloaded archive has its own newly-created directory.
        # Never extract, execute or import from any downloaded archive.
        folder = material / f"{engine_id}-{version}"
        folder.mkdir()
        target = folder / "source.tar.gz"
        copy_file(source, target)
        require(digest(target) == expected_hash, f"Packaged archive mismatch: {engine_id}")
        packaged.append({"id": engine_id, "version": version, "tag": record["tag"],
                         "license": record["license"], "url": record["url"],
                         "archivePath": target.relative_to(material).as_posix(), "sha256": expected_hash,
                         "hashTrust": record["hashTrust"], "sourceScope": record["sourceScope"]})
    copy_file(records_path, material / "SourceRecords.json")
    write_json(material / "PackagedSourceRecords.json", {
        "schemaVersion": 1,
        "note": "Hashes are exact locally observed archive hashes, not independent upstream authenticity or reproducible-build guarantees. Original SourceRecords.json paths describe the build machine; archivePath below is relative to this folder. This local preview is not a public compliance certification.",
        "sources": packaged,
    })
    copy_dependency_source(root, app, material)
    source_zip(root, material / f"Veyra-{release_version}-source.zip", release_version)


def owned_devices(image, mountpoint):
    """Recover only this invocation's fresh image, including a failed partial attach."""
    result = run(["/usr/bin/hdiutil", "info", "-plist"])
    info = plistlib.loads(result.stdout)
    devices = []
    for entry in info.get("images", []):
        if entry.get("image-path") != str(image):
            continue
        entities = entry.get("system-entities", [])
        mounts = {entity["mount-point"] for entity in entities if entity.get("mount-point")}
        require(mounts <= {str(mountpoint)}, "Own image mounted at an unexpected location; refusing detach")
        image_devices = set()
        for entity in entities:
            match = re.fullmatch(r"(/dev/disk[0-9]+)(?:s[0-9]+)*", entity.get("dev-entry", ""))
            require(match is not None, "Cannot identify own attached disk safely")
            image_devices.add(match.group(1))
        require(len(image_devices) == 1, "Cannot uniquely identify own attached disk")
        devices.extend(image_devices)
    return sorted(set(devices))


def package(root):
    require(platform.system() == "Darwin" and platform.machine() == "arm64", "Only native macOS arm64 is supported")
    directory(root)
    # System components remain internal until guest enforcement and license review are complete.
    require(not (root / "Sources" / "VeyraSystemService").exists(),
            "System-access development branch is not release-approved: isolated guest acceptance and "
            "mixed-license component review remain pending. Existing installers are preserved; no release was created.")
    build = root / ".build"
    directory(build)
    expected_info = release_info(root)
    version = expected_info["CFBundleShortVersionString"]
    basename = f"Veyra-{version}-arm64.dmg"
    _, dependency_record = dependency_files(root)
    dist = root / "Dist"
    if os.path.lexists(dist):
        directory(dist)
    else:
        dist.mkdir(mode=0o755)
    output, checksum = dist / basename, dist / (basename + ".sha256")
    inspect_existing(output)
    inspect_existing(checksum)
    app = build / "Veyra.app"
    require(app.is_dir(), f"Build Veyra.app explicitly first: {app}; no build or download was attempted")
    original_hashes, app_bytes = verify_app(app, expected_info)
    verify_dependency_resources(root, app, dependency_record)
    quickstart = safe_relative(root, "Resources/QuickStart.zh-CN.txt")
    regular(quickstart, MIB)
    quickstart_hash = digest(quickstart)
    require(digest(app / "Contents/Resources/QuickStart.zh-CN.txt") == quickstart_hash,
            "Bundled offline guide differs from the current Resources guide")
    stage = Path(tempfile.mkdtemp(prefix="dmg-package.", dir=build))
    print(f"Private stage (preserved for inspection): {stage}", flush=True)
    payload = stage / "payload"
    payload.mkdir()
    copied_app = payload / "Veyra.app"
    run(["/usr/bin/ditto", app, copied_app])
    require(verify_app(copied_app, expected_info)[0] == original_hashes, "ditto altered signed app bytes")
    os.symlink("/Applications", payload / "Applications")
    copy_file(quickstart, payload / "先读我-安全体验.txt")
    copy_sources(root, copied_app, payload / "开源材料", version)
    # Bound the actual payload without following its one intentional symlink.
    payload_bytes = 0
    for parent, dirs, files in os.walk(payload, followlinks=False):
        for name in dirs:
            path = Path(parent) / name
            if path.is_symlink():
                require(path == payload / "Applications" and os.readlink(path) == "/Applications", "Unexpected payload symlink")
        for name in files:
            payload_bytes += regular(Path(parent) / name)
    require(10 * MIB <= payload_bytes <= MAX_TREE, f"Payload outside 10..1024 MiB: {payload_bytes}")
    image = stage / basename
    run(["/usr/bin/hdiutil", "create", "-srcfolder", payload, "-volname", f"Veyra {version}",
         "-fs", "HFS+", "-format", "UDZO", "-imagekey", "zlib-level=9", "-nospotlight", image], timeout=600)
    image_bytes = regular(image)
    require(MIB <= image_bytes <= MAX_FILE, f"DMG outside 1..512 MiB: {image_bytes}")
    run(["/usr/bin/hdiutil", "verify", image], timeout=300)
    image_info = run(["/usr/bin/hdiutil", "imageinfo", "-plist", image])
    (stage / "imageinfo.plist").write_bytes(image_info.stdout)
    require(plistlib.loads(image_info.stdout).get("Format") == "UDZO", "Image is not compressed read-only UDZO")
    mountpoint = Path(tempfile.mkdtemp(prefix="mount.", dir=stage))
    mount_attempted = False
    cleanup_ok = False
    try:
        mount_attempted = True
        attached = run(["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                        "-mountpoint", mountpoint, "-plist", image], timeout=180)
        (stage / "attach.plist").write_bytes(attached.stdout)
        entities = plistlib.loads(attached.stdout).get("system-entities", [])
        require(any(entry.get("mount-point") == str(mountpoint) for entry in entities), "Image mounted somewhere unexpected")
        require(bool(os.statvfs(mountpoint).f_flag & os.ST_RDONLY), "Verification volume is not read-only")
        require(len(owned_devices(image, mountpoint)) == 1, "Expected exactly one explicitly owned verification disk")
        mounted_app = mountpoint / "Veyra.app"
        require(verify_app(mounted_app, expected_info)[0] == original_hashes, "Mounted signed bundle differs from original")
        verify_dependency_resources(root, mounted_app, dependency_record)
        require((mountpoint / "Applications").is_symlink()
                and os.readlink(mountpoint / "Applications") == "/Applications", "Applications link mismatch")
        require(digest(mountpoint / "先读我-安全体验.txt") == quickstart_hash, "QuickStart copy mismatch")
        require(tree_files(mountpoint / "开源材料")[0] == tree_files(payload / "开源材料")[0], "Mounted source material mismatch")
        # Directly execute only the copied main binary's fixture-only self-check.
        # Never use open/LaunchServices, run engines, or touch system network settings.
        self_check = run([mounted_app / "Contents/MacOS/Veyra", "--self-check"], timeout=60,
                         env={**os.environ, "NETWORKCLIENT_DEMO": "1"})
        text = self_check.stdout.decode("utf-8", "replace")
        print(text, end="")
        (stage / "self-check.txt").write_bytes(self_check.stdout)
        require("PASS application fixtures and editing state; no engine or system network operations" in text,
                "Copied app self-check did not confirm safe fixture-only completion")
    finally:
        if mount_attempted:
            devices = owned_devices(image, mountpoint)
            for device in devices:
                run(["/usr/bin/hdiutil", "detach", device], timeout=120)
            require(not owned_devices(image, mountpoint) and not os.path.ismount(mountpoint),
                    f"Verification volume still mounted; inspect only owned mountpoint: {mountpoint}")
            mountpoint.rmdir()
            cleanup_ok = True
            print("Verification volume cleanup: detached; owned mountpoint removed", flush=True)
    require(cleanup_ok, "Mount cleanup not verified")
    require(tree_files(app)[0] == original_hashes, "Source app changed during packaging; refusing output")
    require(release_info(root) == expected_info and digest(quickstart) == quickstart_hash,
            "Source Info.plist or offline guide changed during packaging")
    image_hash = digest(image)
    checksum_stage = stage / checksum.name
    with checksum_stage.open("x", encoding="ascii") as handle:
        handle.write(f"{image_hash}  {basename}\n")
    # Hard links publish complete, verified files atomically without overwriting
    # an existing output, even if another invocation won the packaging race.
    inspect_existing(output)
    inspect_existing(checksum)
    os.link(image, output)
    os.link(checksum_stage, checksum)
    summary = {"version": version, "buildNumber": expected_info["CFBundleVersion"],
               "app": str(app), "dmg": str(output), "sha256File": str(checksum),
               "dmgBytes": image_bytes, "appBytes": app_bytes, "payloadBytes": payload_bytes,
               "sha256": image_hash, "stage": str(stage), "mountCleanup": "detached; mountpoint removed",
               "verification": "UDZO, hdiutil verify/imageinfo, read-only mount, arm64, strict nested signatures, copied --self-check",
               "distribution": "Local ad-hoc-signed preview only; not Developer ID signed or notarized; no install or normal launch performed"}
    write_json(stage / "result.json", summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-dependencies-only", action="store_true")
    mode.add_argument("--prepare-dependency-resources", type=Path)
    mode.add_argument("--prepare-release-sources", type=Path, metavar="OUTPUT_DIR")
    args = parser.parse_args()
    try:
        require(args.root.is_absolute(), "Project root must be absolute")
        root = args.root.resolve(strict=True)
        if args.verify_dependencies_only:
            _, record = dependency_files(root)
            print(f"PASS Yams {record['version']} {record['revision']}: {len(record['files'])} tracked files; licenses verified; no build, archive, download or launch")
        elif args.prepare_dependency_resources:
            app = args.prepare_dependency_resources
            require(app.is_absolute() and app.name == "Veyra.app", "Expected an absolute fresh Veyra.app staging path")
            require(app.parent.parent == root / ".build" and app.parent.name.startswith("app-package."),
                    "Dependency resource preparation is restricted to fresh app-package staging")
            safe_relative(root, app.relative_to(root))
            prepare_dependency_resources(root, app)
        elif args.prepare_release_sources:
            target = args.prepare_release_sources
            require(target.is_absolute() and not target.exists() and not target.is_symlink(),
                    "Expected a fresh absolute release sources directory")
            app = safe_relative(root, ".build/Veyra.app")
            directory(app)
            copy_sources(root, app, target, release_info(root)["CFBundleShortVersionString"])
        else:
            package(root)
    except (Exception, KeyboardInterrupt) as error:
        print(f"Packaging FAILED: {error}. Any created staging is preserved; no existing output was overwritten.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
