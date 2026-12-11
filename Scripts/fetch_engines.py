#!/usr/bin/env python3
"""Explicit pinned local supply and packaging records. Invoke with python3 -I."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

ARCHIVE_CAP = 128 * 1024 * 1024
EXPANDED_CAP = 512 * 1024 * 1024
BINARY_CAP = 256 * 1024 * 1024
NOTICE_CAP = 4 * 1024 * 1024
PLATFORM = "darwin-arm64"


def fail(message):
    raise RuntimeError(message)


def regular(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"Expected regular non-symlink file: {path}")
    return path


def directory(path):
    path = Path(path)
    # Reject existing symlink components, including .build and bundle subdirectories.
    for part in [path, *path.parents]:
        if part.is_symlink():
            fail(f"Refusing symlink path component: {part}")
    path.mkdir(parents=True, exist_ok=True)
    if not path.is_dir():
        fail(f"Expected directory: {path}")
    return path


def digest(path):
    h = hashlib.sha256()
    with regular(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def shasum(path):
    actual = digest(path)
    external = subprocess.check_output(["/usr/bin/shasum", "-a", "256", str(path)], text=True).split()[0]
    if actual != external:
        fail(f"Independent SHA256 disagreement: {path}")
    return actual


def write_json(path, value):
    directory(path.parent)
    if path.exists():
        regular(path)
    temporary = path.parent / (path.name + "." + os.urandom(6).hex() + ".tmp")
    with temporary.open("x", encoding="utf-8") as target:
        json.dump(value, target, indent=2)
        target.write("\n")
    os.replace(temporary, path)


def read_json(path):
    with regular(path).open(encoding="utf-8") as source:
        return json.load(source)


def isolated(parent, name):
    return Path(tempfile.mkdtemp(prefix=name + ".", dir=directory(parent)))


def download(url, parent, name, cap=ARCHIVE_CAP, *, github_token=None):
    target = isolated(parent, name) / ("release.json" if name.endswith("metadata") else "archive")
    print(f"Downloading official URL: {url}", flush=True)
    command = ["/usr/bin/curl", "--disable", "--fail", "--location", "--silent", "--show-error",
               "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20",
               "--max-time", "300", "--max-filesize", str(cap), "--output", str(target)]
    headers = None
    if github_token:
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != "api.github.com" or not parsed.path.startswith("/repos/"):
            fail("GitHub API authentication requires an official repository API URL")
        # curl keeps Authorization on the original host when following a source archive redirect.
        command.extend(["--header", "@-"])
        headers = f"Authorization: Bearer {github_token}\n"
    subprocess.run([*command, url], input=headers, text=True, check=True)
    if regular(target).stat().st_size > cap:
        fail(f"Download exceeds size cap: {target}")
    return target


def copy_limited(source, target, limit):
    count = 0
    with target.open("xb") as output:
        while True:
            block = source.read(min(1024 * 1024, limit - count + 1))
            if not block:
                return count
            count += len(block)
            if count > limit:
                fail(f"Expanded data exceeds {limit} byte cap")
            output.write(block)


def inspected_tar(archive, extraction, source_archive=False):
    expanded = extraction / "inspected.tar"
    with gzip.open(regular(archive), "rb") as source:
        copy_limited(source, expanded, EXPANDED_CAP)
    tar = tarfile.open(expanded, mode="r:")
    seen = set()
    size = 0
    try:
        for entry in tar:
            path = PurePosixPath(entry.name)
            if (not entry.name or path.is_absolute() or ".." in path.parts or
                    "\\" in entry.name or "\x00" in entry.name or
                    any(ord(c) < 32 for c in entry.name)):
                fail(f"Unsafe tar path: {entry.name!r}")
            normalized = str(path)
            if normalized in seen:
                fail(f"Duplicate tar entry: {entry.name}")
            seen.add(normalized)
            if not (entry.isfile() or entry.isdir()) or entry.issym() or entry.islnk():
                # Official source tarballs may contain documentation symlinks.
                # Reject them from extraction; never materialize or follow a link.
                # Binary archives remain strictly link-free, even for other entries.
                if not (source_archive and (entry.issym() or entry.islnk())):
                    fail(f"Non-regular or linked tar entry rejected: {entry.name}")
            size += entry.size
            if entry.size < 0 or size > EXPANDED_CAP or len(seen) > 100000:
                fail("Tar contents exceed safety limits")
        return tar
    except BaseException:
        tar.close()
        raise


def extract_binary(archive, spec, engine, parent):
    extraction = isolated(parent, engine + "-extract")
    binary = extraction / engine
    if spec["archiveFormat"] == "gzip":
        with gzip.open(regular(archive), "rb") as source:
            copy_limited(source, binary, BINARY_CAP)
    elif spec["archiveFormat"] == "tar.gz":
        with inspected_tar(archive, extraction) as tar:
            matches = [m for m in tar.getmembers() if str(PurePosixPath(m.name)) == spec["archiveEntry"]]
            if len(matches) != 1 or not matches[0].isfile() or matches[0].size > BINARY_CAP:
                fail("Expected exactly one regular CoreDNS executable at archive root")
            with tar.extractfile(matches[0]) as source:
                copy_limited(source, binary, BINARY_CAP)
    else:
        fail("Unsupported archive format")
    with binary.open("rb") as source:
        header = source.read(8)
    if header[:4] != b"\xcf\xfa\xed\xfe" or int.from_bytes(header[4:8], "little") != 0x0100000C:
        fail(f"Expected thin ARM64 Mach-O executable: {binary}")
    binary.chmod(0o755)
    return binary


def record_sources(root, engine, archive):
    name = engine["id"]
    extraction = isolated(root / ".build/engine-source-extractions", name)
    license_dir = directory(root / "LicenseTexts" / (name + "-" + engine["releaseTag"]))
    notices = []
    with inspected_tar(archive, extraction, source_archive=True) as tar:
        members = tar.getmembers()
        rejected_links = [m.name for m in members if m.issym() or m.islnk()]
        roots = {PurePosixPath(m.name).parts[0] for m in members if PurePosixPath(m.name).parts}
        if len(roots) != 1:
            fail("Source archive must have one upstream root")
        upstream_root = next(iter(roots))
        for member in members:
            parts = PurePosixPath(member.name).parts
            basename = parts[-1].upper()
            top_license = len(parts) == 2 and basename in {"LICENSE", "LICENSE.TXT", "LICENSE.MD", "COPYING", "COPYING.TXT"}
            notice = basename in {"NOTICE", "NOTICE.TXT", "NOTICE.MD"}
            if not member.isfile() or not (top_license or notice):
                continue
            if member.size > NOTICE_CAP:
                fail("License/notice exceeds safety limit")
            relative = Path(*parts[1:])
            extracted = extraction / relative
            directory(extracted.parent)
            with tar.extractfile(member) as source:
                copy_limited(source, extracted, NOTICE_CAP)
            destination = license_dir / relative
            directory(destination.parent)
            if destination.exists():
                regular(destination)
            shutil.copyfile(extracted, destination)
            notices.append({"upstreamPath": member.name, "localPath": str(destination.relative_to(root)), "sha256": digest(destination)})
    if not any(Path(n["upstreamPath"]).name.upper().startswith(("LICENSE", "COPYING")) for n in notices):
        fail(f"Missing exact upstream license for {name}")
    return {
        "id": name, "version": engine["version"], "license": engine["license"],
        "url": engine["source"]["url"], "tag": engine["releaseTag"], "upstreamRoot": upstream_root,
        "archiveRelativePath": str(archive.relative_to(root)),
        "sha256": shasum(archive), "hashTrust": "locally-computed-observation-not-pretrusted-upstream-checksum",
        "symlinkEntriesRejectedFromExtraction": rejected_links,
        "licenseAndNoticeFiles": notices, "upstreamNoticePresent": any(Path(n["upstreamPath"]).name.upper().startswith("NOTICE") for n in notices),
        "sourceScope": "Unmodified upstream tagged source archive, including upstream dependency manifests; not a claim of independently reconstructed reproducible binaries or complete transitive dependency compliance."
    }


def verify_local(root, manifest):
    checks = read_json(root / ".build/engines" / PLATFORM / "Checksums.json")
    sources = read_json(root / ".build/engine-sources/SourceRecords.json")
    for engine in manifest["engines"]:
        name = engine["id"]
        spec = engine["platforms"][PLATFORM]
        record = checks["engines"][name]
        if record["archiveSHA256"] != spec["archiveSHA256"] or shasum(root / record["archiveRelativePath"]) != spec["archiveSHA256"]:
            fail(f"Pinned archive verification failed for {name}")
        if (record["preSigningBinarySHA256"] != spec["preSigningBinarySHA256"] or
                digest(root / ".build/engines" / PLATFORM / name) != spec["preSigningBinarySHA256"]):
            fail(f"Local binary checksum mismatch for {name}; explicitly refetch before building")
        if digest(root / record["metadataRelativePath"]) != record["metadataSHA256"]:
            fail(f"Saved official metadata checksum mismatch for {name}")
        source = next(s for s in sources["sources"] if s["id"] == name)
        if (source["tag"] != engine["releaseTag"] or source["sha256"] != engine["source"]["observedSHA256"] or
                digest(root / source["archiveRelativePath"]) != source["sha256"]):
            fail(f"Source material verification failed for {name}")
        for notice in source["licenseAndNoticeFiles"]:
            if digest(root / notice["localPath"]) != notice["sha256"]:
                fail(f"License/notice checksum mismatch: {notice['localPath']}")
    for name, checksum in manifest["geoData"]["files"].items():
        if digest(root / ".build/geo-data" / name) != checksum:
            fail(f"Pinned geo database checksum mismatch: {name}")
    return checks, sources


def bundle_prepare(root, app, manifest):
    checks, sources = verify_local(root, manifest)
    resources = directory(app / "Contents/Resources")
    directory(app / "Contents/Helpers")
    for name in manifest["geoData"]["files"]:
        shutil.copyfile(root / ".build/geo-data" / name, directory(resources / "GeoData") / name)
    for engine in manifest["engines"]:
        name = engine["id"]
        destination = app / "Contents/Helpers" / name
        if destination.exists():
            regular(destination)
        shutil.copyfile(root / ".build/engines" / PLATFORM / name, destination)
        destination.chmod(0o755)
    # Copy license material without following any source or destination symlinks.
    for source in (root / "LicenseTexts").rglob("*"):
        if source.is_symlink():
            fail(f"License symlink rejected: {source}")
        if source.is_file():
            target = resources / "LicenseTexts" / source.relative_to(root / "LicenseTexts")
            directory(target.parent)
            if target.exists():
                regular(target)
            shutil.copyfile(source, target)
    for engine in manifest["engines"]:
        source = next(s for s in sources["sources"] if s["id"] == engine["id"])
        engine["source"]["archiveRelativePath"] = source["archiveRelativePath"]
    write_json(resources / "EngineManifest.json", manifest)
    write_json(resources / "SourceRecords.json", sources)
    write_json(resources / "EngineSupplyChecksums.json", checks)
    write_json(resources / "ThirdPartyNotices.json", {
        "schemaVersion": 1, "engines": sources["sources"],
        "localSourceRoot": ".build/engine-sources",
        "distributionScope": manifest["sourceDistribution"],
        "modifications": "Engine executable code is unmodified; local ad-hoc Mach-O signing changes executable bytes. Archive and pre-signing digests are distinct from bundled post-signing digests."
    })


def bundle_digests(root, app, phase):
    path = app / "Contents/Resources/EngineChecksums.json"
    data = read_json(path) if phase == "postSigning" else {"schemaVersion": 1, "algorithm": "SHA256", "scope": "Executable bytes only. Bundled postSigning covers nested helpers; the main executable changes during outer app signing. Its final digest is in external .build/AppSigningChecksums.json to avoid a self-referential resource seal.", "preSigning": {}, "postSigning": {}}
    entries = ["Contents/Helpers/NetworkEngineHost", "Contents/Helpers/mihomo", "Contents/Helpers/coredns"]
    if phase == "preSigning":
        entries.insert(0, "Contents/MacOS/Veyra")
    data[phase] = {p: shasum(app / p) for p in entries}
    write_json(path, data)


def bundle_final_record(root, app):
    data = read_json(app / "Contents/Resources/EngineChecksums.json")
    for relative, expected in data["postSigning"].items():
        if shasum(app / relative) != expected:
            fail(f"Nested helper changed during outer app signing: {relative}")
    entries = ["Contents/MacOS/Veyra", "Contents/Helpers/NetworkEngineHost", "Contents/Helpers/mihomo", "Contents/Helpers/coredns", "Contents/_CodeSignature/CodeResources", "Contents/Resources/EngineManifest.json"]
    write_json(root / ".build/AppSigningChecksums.json", {
        "schemaVersion": 1, "algorithm": "SHA256", "appRelativePath": ".build/Veyra.app",
        "scope": "Final post-outer-signing bytes; external record avoids a self-referential app resource seal.",
        "postOuterSigning": {p: shasum(app / p) for p in entries}
    })


def fetch(root, manifest, args):
    github_token = os.environ.pop("VEYRA_ENGINE_GITHUB_TOKEN", None)
    checks = {"schemaVersion": 1, "platform": PLATFORM, "generatedAt": datetime.now(timezone.utc).isoformat(), "engines": {}}
    sources = {"schemaVersion": 1, "sources": []}
    for engine in manifest["engines"]:
        name = engine["id"]
        spec = engine["platforms"][PLATFORM]
        metadata_path = download(engine["releaseMetadataURL"], root / ".build/engine-downloads",
                                 name + "-metadata", 8 * 1024 * 1024, github_token=github_token)
        metadata = read_json(metadata_path)
        if metadata["tag_name"] != engine["releaseTag"] or metadata["draft"] or metadata["prerelease"]:
            fail(f"Not the expected official stable release: {name}")
        asset = next((a for a in metadata["assets"] if a["browser_download_url"] == spec["url"]), None)
        if not asset or asset.get("digest") != "sha256:" + spec["archiveSHA256"]:
            fail(f"Official metadata does not match pinned archive: {name}")
        supplied = getattr(args, name + "_archive")
        archive = Path(supplied).resolve() if supplied else download(spec["url"], root / ".build/engine-downloads", name + "-archive")
        if archive.stat().st_size > ARCHIVE_CAP or shasum(archive) != spec["archiveSHA256"]:
            fail(f"STOP: pinned archive SHA256 mismatch for {name}; no mirror/version fallback allowed")
        binary = extract_binary(archive, spec, name, root / ".build/engine-extractions")
        if shasum(binary) != spec["preSigningBinarySHA256"]:
            fail(f"Extracted binary differs from observed pinned binary for {name}")
        destination = directory(root / ".build/engines" / PLATFORM) / name
        if destination.exists():
            regular(destination)
        shutil.copyfile(binary, destination)
        destination.chmod(0o755)
        checks["engines"][name] = {
            "version": engine["version"], "url": spec["url"], "archiveSHA256": spec["archiveSHA256"],
            "archiveRelativePath": str(archive.relative_to(root)), "metadataRelativePath": str(metadata_path.relative_to(root)),
            "metadataSHA256": digest(metadata_path), "preSigningBinarySHA256": shasum(destination),
            "verification": "Official stable release metadata plus independent direct-download SHA256 checks with hashlib and shasum; binary not launched."
        }
        # Check the source URL against official release metadata; never execute archive code.
        if metadata["tarball_url"] != engine["source"]["url"]:
            fail(f"Unexpected source URL in official metadata: {name}")
        source_supplied = getattr(args, name + "_source")
        source_archive = Path(source_supplied).resolve() if source_supplied else download(
            engine["source"]["url"], root / ".build/engine-sources", name + "-download", github_token=github_token)
        if shasum(source_archive) != engine["source"]["observedSHA256"]:
            fail(f"Source archive differs from locally observed source hash for {name}; stop for review (this is not an upstream authentication checksum)")
        sources["sources"].append(record_sources(root, engine, source_archive))
        print(f"Ready: {destination}\n  pre-sign SHA256 {checks['engines'][name]['preSigningBinarySHA256']}", flush=True)
    geodata = manifest["geoData"]
    geo_dir = directory(root / ".build/geo-data")
    for name, checksum in geodata["files"].items():
        destination = geo_dir / name
        if destination.exists() and digest(destination) == checksum:
            continue
        base = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/" + geodata["revision"]
        asset = download(f"{base}/{name}", root / ".build/engine-downloads", name, 32 * 1024 * 1024)
        if shasum(asset) != checksum:
            fail(f"Pinned geo database checksum mismatch: {name}")
        os.replace(asset, destination)
    write_json(root / ".build/engines" / PLATFORM / "Checksums.json", checks)
    write_json(root / ".build/engine-sources/SourceRecords.json", sources)
    write_json(root / "LicenseTexts/EngineSourceNotices.json", sources)
    verify_local(root, manifest)
    print("Verified engine outputs and local source/license records are ready. No engines launched.", flush=True)


def main():
    if not sys.flags.isolated:
        fail("Run this script with python3 -I and an absolute script path")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--bundle-prepare")
    parser.add_argument("--bundle-digests", choices=["preSigning", "postSigning"])
    parser.add_argument("--app")
    parser.add_argument("--bundle-final-record", action="store_true")
    for name in ("mihomo", "coredns"):
        parser.add_argument("--" + name + "-archive", help="Existing official archive under project root; pinned hash still mandatory")
        parser.add_argument("--" + name + "-source", help="Existing official source archive under project root; hash is observed, not pretrusted")
    args = parser.parse_args()
    root = Path(args.root).resolve()
    os.chdir("/")  # Never use a download, extraction or project directory as Python's cwd.
    manifest = read_json(root / "Resources/EngineManifest.json")
    if args.bundle_prepare:
        bundle_prepare(root, Path(args.bundle_prepare).absolute(), manifest)
    elif args.bundle_final_record:
        if not args.app:
            fail("--app required")
        bundle_final_record(root, Path(args.app).absolute())
    elif args.bundle_digests:
        if not args.app:
            fail("--app required")
        bundle_digests(root, Path(args.app).absolute(), args.bundle_digests)
    elif args.verify_only:
        verify_local(root, manifest)
        print("Local pinned engines, archives, sources and notices verified (no network).")
    else:
        fetch(root, manifest, args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, StopIteration, subprocess.CalledProcessError, tarfile.TarError) as error:
        print(f"Engine supply failed: {error}", file=sys.stderr)
        sys.exit(1)
