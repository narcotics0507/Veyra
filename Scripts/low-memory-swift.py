#!/usr/bin/env python3
"""Serial development checks with one shared cache and sampled resource guards."""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab", type=Path, required=True)
    parser.add_argument("--product", required=True)
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    lab = args.lab
    if os.geteuid() == 0 or not lab.is_absolute() or not (lab / ".veyra-isolated-lab").is_file():
        parser.error("Use an existing unprivileged lab; root execution is not allowed")
    headless = args.product == "HeadlessProductChecks"
    if args.run and not (headless or (args.product.startswith("Network") and args.product.endswith("Checks"))):
        parser.error("Only standalone check products may be run; apps/services are build-only")
    if not (args.product.isascii() and args.product.isalnum() and len(args.product) <= 64):
        parser.error("Product must be a bounded Swift package product name")
    project = Path(__file__).resolve().parents[1]
    (lab / "Cache/Temporary").mkdir(parents=True, exist_ok=True)
    evidence = lab / "Evidence"
    fd, log = tempfile.mkstemp(prefix="serial-" + args.product + "-", suffix=".log", dir=evidence)
    command = ["/usr/bin/xcrun", "--sdk", "macosx", "swift", "run" if args.run else "build",
               "--package-path", str(project), "--scratch-path", str(lab / "Build/MainSwift"),
               "--cache-path", str(lab / "Cache/SwiftPM"), "--jobs", "1", "--disable-index-store",
               "--disable-automatic-resolution", "-Xswiftc", "-j1"]
    command += [args.product] if args.run else ["--product", args.product]
    binary = lab / "Build/MainSwift/arm64-apple-macosx/debug/HeadlessProductChecks"
    if headless:
        debug = binary.parent
        names = ["AppStore", "WorkspaceActions", "ImportActions", "ClashMigrationActions", "RuntimeActions",
                 "ConnectionStatus", "ConnectionVerificationActions", "SampleConfiguration", "NetworkFactsMonitor",
                 "NodeProbeService", "AppScenePresentation", "AppScenePresentationChecks", "TrafficHistory",
                 "TrafficHistoryChecks", "ProductAppChecks", "SystemCaptureAppChecks", "AppSection"]
        sources = [str(project / "Sources/NetworkClientApp" / (name + ".swift")) for name in names]
        objects = []
        for module in ["NetworkPolicy", "NetworkRuntime", "NetworkStorage", "NetworkImport", "NetworkSystemAccess", "Yams", "CYaml"]:
            objects += [str(path) for path in sorted((debug / (module + ".build")).rglob("*.o"))]
        command = ["/usr/bin/xcrun", "--sdk", "macosx", "swiftc", "-j", "1", "-parse-as-library", "-swift-version", "6",
                   "-target", "arm64-apple-macosx14.0", "-I", str(debug / "Modules"),
                   "-I", str(lab / "Build/MainSwift/checkouts/Yams/Sources/CYaml/include"),
                   "-I", str(lab / "Build/MainSwift/checkouts/yams/Sources/CYaml/include"),
                   "-module-cache-path", str(debug / "ModuleCache"), "-lbsm"]
        command += sources + [str(project / "Scripts/HeadlessProductChecksMain.swift")] + objects + ["-o", str(binary)]
    environment = dict(os.environ, TMPDIR=str(lab / "Cache/Temporary") + "/")
    start, peak, stopped = time.monotonic(), 0, None
    with os.fdopen(fd, "wb") as output:
        process = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                   env=environment, start_new_session=True)
        while process.poll() is None:
            rows = []
            for line in subprocess.check_output(["/bin/ps", "-axo", "pid=,ppid=,rss="], text=True).splitlines():
                values = line.split()
                if len(values) == 3:
                    rows.append(tuple(map(int, values)))
            family = {process.pid}
            for _ in range(8):
                family.update(pid for pid, parent, _ in rows if parent in family)
            rss = sum(size for pid, _, size in rows if pid in family) * 1024
            peak = max(peak, rss)
            if rss > 1280 * 1024 ** 2 or os.stat(log).st_size > 4 * 1024 ** 2 or time.monotonic() - start > 110:
                stopped = "sampled resource/deadline guard"
                os.killpg(process.pid, signal.SIGTERM)
                break
            time.sleep(0.5)
        try:
            code = process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            code = process.wait(timeout=5)
    lines = Path(log).read_text(errors="replace").splitlines()
    print(json.dumps({"product": args.product, "exitCode": code,
                      "peakProcessTreeRSSMiB": round(peak / 1024 ** 2, 1),
                      "seconds": round(time.monotonic() - start, 1), "stopped": stopped, "log": log}))
    errors = list(dict.fromkeys(line for line in lines if "error:" in line))
    print("\n".join(errors[:10] if errors else lines[-5:]))
    if code == 0 and headless and args.run:
        with tempfile.TemporaryDirectory(prefix="VeyraHeadlessChecks-", dir="/private/tmp") as private:
            test_environment = dict(environment, TMPDIR=private + "/")
            result = subprocess.run([str(binary)], env=test_environment, capture_output=True, text=True, timeout=75)
            result_text = result.stdout + result.stderr
            with open(log, "a") as record:
                record.write(result_text[:4 * 1024 ** 2])
            print("\n".join(result_text.splitlines()[-6:]))
            return result.returncode
    return code if code >= 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
