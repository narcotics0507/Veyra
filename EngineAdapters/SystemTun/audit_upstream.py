#!/usr/bin/env python3
"""Read-only exact-pin audit. Run with python3 -I; never execute archive code.

Example:
  python3 -I audit_upstream.py --mihomo-source /path/source.tar.gz \
    --sing-tun-source /fresh-download/source.zip --core /path/original/mihomo

No extraction, imports from archives, network, build, engine launch, TUN,
routes, PF or privileged service. JSON evidence goes to stdout only.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile
import zipfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular_bytes(path, maximum):
    path = Path(path)
    require(not path.is_symlink(), f"Symlink input rejected: {path}")
    require(path.is_file() and 0 < path.stat().st_size <= maximum,
            f"Invalid/oversized input: {path}")
    return path.read_bytes()


def checked_name(name, root):
    parts = PurePosixPath(name).parts
    require(not name.startswith("/") and ".." not in parts and name.startswith(root + "/"),
            f"Invalid archive member: {name}")


def verify_files(files, expected):
    for path, sha in expected.items():
        require(path in files and digest(files[path]) == sha, f"Audited source differs: {path}")


def evidence(files, path, needles):
    text = files[path].decode("utf-8")
    lines = text.splitlines()
    hits = []
    for needle in needles:
        found = [(i + 1, line.strip()) for i, line in enumerate(lines) if needle in line]
        require(found, f"Missing audited behavior {path}: {needle}")
        hits.extend({"line": number, "text": line} for number, line in found)
    return {"path": path, "sha256": digest(files[path]), "matches": hits}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mihomo-source", required=True)
    parser.add_argument("--sing-tun-source", required=True)
    parser.add_argument("--core", required=True, help="Unchanged original PRE-signing darwin-arm64 release binary")
    args = parser.parse_args()
    pins = json.loads((Path(__file__).resolve().parent / "UpstreamPin.json").read_text())
    m, s = pins["mihomo"], pins["singTun"]
    require(digest(regular_bytes(args.mihomo_source, 64 * 1024 * 1024)) == m["sourceSHA256"],
            "Mihomo source archive differs from exact observed pin")
    mihomo = {}
    with tarfile.open(args.mihomo_source, mode="r:gz") as archive:
        entries = archive.getmembers()
        require(len(entries) <= 20000, "Oversized tar directory")
        seen = set()
        for entry in entries:
            if entry.name == m["sourceRoot"] and entry.isdir():
                continue
            checked_name(entry.name, m["sourceRoot"])
            require(entry.name not in seen, "Duplicate tar member")
            seen.add(entry.name)
            path = entry.name[len(m["sourceRoot"]) + 1:]
            if path in m["auditedFilesSHA256"]:
                require(entry.isfile() and entry.size <= 2 * 1024 * 1024, "Invalid audited tar member")
                mihomo[path] = archive.extractfile(entry).read()
    verify_files(mihomo, m["auditedFilesSHA256"])

    zip_bytes = regular_bytes(args.sing_tun_source, 5 * 1024 * 1024)
    require(digest(zip_bytes) == s["moduleZipObservedSHA256"], "sing-tun zip differs from observed pin")
    module_root = s["module"] + "@" + s["version"]
    sing = {}
    module_lines = []
    with zipfile.ZipFile(args.sing_tun_source) as archive:
        entries = archive.infolist()
        require(len(entries) <= 10000, "Oversized module directory")
        require(sum(entry.file_size for entry in entries) <= 64 * 1024 * 1024, "Oversized module contents")
        seen = set()
        for entry in sorted(entries, key=lambda entry: entry.filename):
            checked_name(entry.filename, module_root)
            require(entry.filename not in seen, "Duplicate module member")
            seen.add(entry.filename)
            require(not stat.S_ISLNK(entry.external_attr >> 16), "Module symlink rejected")
            if entry.is_dir():
                continue
            data = archive.read(entry)
            module_lines.append(digest(data) + "  " + entry.filename + "\n")
            path = entry.filename[len(module_root) + 1:]
            if path in s["auditedFilesSHA256"]:
                sing[path] = data
    module_sum = "h1:" + base64.b64encode(hashlib.sha256("".join(module_lines).encode()).digest()).decode()
    require(module_sum == s["goSum"], "Module directory hash mismatches Mihomo go.sum")
    verify_files(sing, s["auditedFilesSHA256"])
    mod_line = digest(sing["go.mod"]) + "  go.mod\n"
    mod_sum = "h1:" + base64.b64encode(hashlib.sha256(mod_line.encode()).digest()).decode()
    require(mod_sum == s["goModSum"], "go.mod directory hash differs from exact pin")
    go_sum_line = f"{s['module']} {s['version']} {s['goSum']}"
    require(go_sum_line in mihomo["go.sum"].decode().splitlines(), "Dependency not exactly pinned")
    require((s["module"] + " " + s["version"]) in mihomo["go.mod"].decode(), "Dependency version mismatch")

    binary = regular_bytes(args.core, 256 * 1024 * 1024)
    require(digest(binary) == m["binaryDarwinArm64PreSigningSHA256"], "Original unsigned engine bytes differ")
    build_marker = ("dep\t" + s["module"] + "\t" + s["version"] + "\t" + s["goSum"]).encode()
    require(build_marker in binary, "Binary Go buildinfo does not contain pinned sing-tun dependency")
    require(b"-tags=with_gvisor" in binary, "Binary buildinfo lacks gvisor support")
    require(("vcs.revision=" + m["revision"]).encode() in binary, "Binary revision mismatch")
    require(b"vcs.modified=true" in binary, "Observed release build provenance changed; review required")
    result = {
        "schemaVersion": 1,
        "readOnlyAuditPassed": True,
        "upstreamPatchRequired": False,
        "engineRebuilt": False,
        "coreExecuted": False,
        "sourceToBinaryReproducibilityProven": False,
        "guestTrafficValidated": False,
        "binarySHA256": digest(binary),
        "mihomoSourceSHA256": m["sourceSHA256"],
        "singTunModuleGoSumVerified": module_sum,
        "provenanceLimit": pins["provenanceLimit"],
        "sourceEvidence": [
            evidence(mihomo, "config/config.go", ['`yaml:"file-descriptor"', "FileDescriptor:                        rawTun.FileDescriptor"]),
            evidence(mihomo, "listener/sing_tun/server.go", ["options.FileDescriptor > 0", "getTunnelName(int32(options.FileDescriptor))", "FileDescriptor:                        options.FileDescriptor", "tunNew(tunOptions)"]),
            evidence(mihomo, "listener/sing_tun/dns.go", ["addrPort.Addr().IsUnspecified() && targetAddr.Port() == 53", '"[DNS] hijack tcp:%s"']),
            evidence(mihomo, "listener/sing_tun/server_notwindows.go", ["return tun.New(options)"]),
            evidence(mihomo, "listener/sing_tun/tun_name_darwin.go", ["unix.GetsockoptString", "UTUN_OPT_IFNAME"]),
            evidence(sing, "tun_darwin.go", ["if options.FileDescriptor == 0", "tunFd = options.FileDescriptor", "unix.SetNonblock(tunFd, true)", "if options.AutoRoute", "t.options.FileDescriptor != 0", "const PacketOffset = 4"]),
            evidence(sing, "tun_darwin_gvisor.go", ["FDs:                  []int{t.tunFd}"]),
        ],
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise SystemExit(f"Audit failed (nothing executed or changed): {error}")
