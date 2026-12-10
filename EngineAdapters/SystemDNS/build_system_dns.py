#!/usr/bin/env python3
# Copyright 2026 Veyra contributors. Licensed under Apache-2.0.
"""Prepare, test, and reproduce the pinned system-only CoreDNS variant; no install."""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tarfile
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
PROJECT = HERE.parent.parent
LAB = pathlib.Path(os.environ.get('VEYRA_DNS_LAB_DIR', str(PROJECT / '.build/SystemDNS-lab'))).resolve()
CACHE = LAB / 'Cache/SystemDNS'
TOOLS_LIMIT = 8 * 1024**3
OWN_LIMIT = 2 * 1024**3


def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def usage(path):
    if not path.exists():
        return 0
    value = subprocess.check_output(['/usr/bin/du', '-sk', str(path)], text=True)
    return int(value.split()[0]) * 1024


def budget():
    # Apple restore-image staging is a separately coordinated pool, not lab tools.
    measured = {name: usage(LAB / name) for name in ('Build', 'Cache', 'Tools', 'Scripts', 'Evidence')}
    downloads = LAB / 'Downloads'
    measured['nonRestoreDownloads'] = sum(usage(p) for p in downloads.iterdir() if not p.name.startswith('AppleRestore')) if downloads.is_dir() else 0
    own = usage(CACHE) + sum(usage(p) for p in (LAB / 'Build').glob('SystemDNS*'))
    total = sum(measured.values())
    print(json.dumps({'toolBytes': total, 'systemDNSBytes': own, 'measured': measured}), flush=True)
    if total >= TOOLS_LIMIT or own >= OWN_LIMIT:
        raise RuntimeError('lab tool or SystemDNS storage budget exceeded')
    if shutil.disk_usage(LAB).free < 3 * 1024**3:
        raise RuntimeError('insufficient lab free-space headroom')
    return measured


def prepare(pin, work):
    archive = PROJECT / pin['archiveRelativePath']
    if digest(archive) != pin['archiveSHA256']:
        raise RuntimeError('pinned upstream archive checksum mismatch')
    records_path = PROJECT / pin['sourceRecordsRelativePath']
    records = json.loads(records_path.read_text())
    record = next(r for r in records['sources'] if r['id'] == 'coredns')
    if (record['version'], record['sha256'], record['upstreamRoot'], record['license']) != (pin['version'], pin['archiveSHA256'], pin['upstreamRoot'], pin['upstreamLicense']):
        raise RuntimeError('archive pin does not match existing SourceRecords')
    source = work / 'source'
    source.mkdir(mode=0o700)
    allowed_links = {pin['upstreamRoot'] + '/' + p for p in ('CODE_OF_CONDUCT.md', 'CONTRIBUTING.md', 'SECURITY.md')}
    skipped = []
    extracted_bytes = 0
    with tarfile.open(archive, 'r:gz') as tar:
        for member in tar:
            path = pathlib.PurePosixPath(member.name)
            if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != pin['upstreamRoot']:
                raise RuntimeError('unsafe archive member')
            if member.issym() and member.name in allowed_links:
                skipped.append(member.name)
                continue
            relative = pathlib.Path(*path.parts[1:])
            target = source / relative
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
            elif member.isfile():
                extracted_bytes += member.size
                if extracted_bytes > 100 * 1024**2:
                    raise RuntimeError('unexpectedly large source archive')
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                with tar.extractfile(member) as src, open(target, 'xb') as dst:
                    shutil.copyfileobj(src, dst)
                target.chmod(0o600)
            else:
                raise RuntimeError('archive links/devices/special files are prohibited')
    for name, expected in [('go.mod', 'goModSHA256'), ('go.sum', 'goSumSHA256'), ('LICENSE', 'licenseSHA256')]:
        if digest(source / name) != pin[expected]:
            raise RuntimeError('upstream manifest/license checksum mismatch: ' + name)
    patch = HERE / pin['patch']
    result = subprocess.run(['/usr/bin/patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', str(patch)], cwd=source, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
    (work / 'patch.log').write_text(result.stdout)
    if 'offset' in result.stdout or 'fuzz' in result.stdout:
        raise RuntimeError('patch did not apply at exact pinned locations')
    return source, record, skipped


def build(args):
    if os.uname().sysname != 'Darwin' or os.uname().machine != 'arm64':
        raise RuntimeError('this product build is pinned to Darwin arm64')
    pin = json.loads((HERE / 'UpstreamPin.json').read_text())
    protected = [HERE / 'UpstreamPin.json', HERE / pin['patch'], pathlib.Path(__file__), PROJECT / pin['sourceRecordsRelativePath']]
    input_hashes = {str(p): digest(p) for p in protected}
    LAB.joinpath('Build').mkdir(parents=True, exist_ok=True)
    CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
    budget_before = budget()
    work = pathlib.Path(tempfile.mkdtemp(prefix='SystemDNS-', dir=LAB / 'Build'))
    print('SystemDNS work directory: ' + str(work), flush=True)
    source, record, skipped = prepare(pin, work)
    if args.prepare_only:
        print(str(source), flush=True)
        return
    goroot = pathlib.Path(args.goroot).resolve()
    go = goroot / 'bin/go'
    env = {key: value for key, value in os.environ.items() if key in ('PATH', 'HOME', 'USER', 'LOGNAME', 'SHELL')}
    env.update({
        'GOROOT': str(goroot), 'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off',
        'GOOS': 'darwin', 'GOARCH': 'arm64', 'CGO_ENABLED': '0', 'GOMAXPROCS': '2',
        'GOMODCACHE': str(CACHE / 'modules'), 'GOCACHE': str(CACHE / 'build'),
        'GOPATH': str(CACHE / 'gopath'), 'GOTMPDIR': str(work / 'tmp'), 'TMPDIR': str(work / 'tmp'),
        'GOPROXY': 'https://proxy.golang.org', 'GOSUMDB': 'sum.golang.org',
        'GONOSUMDB': '', 'GOPRIVATE': '', 'GONOPROXY': '', 'GOINSECURE': '',
        'GOFLAGS': '-mod=readonly', 'GOTELEMETRY': 'off',
    })
    (work / 'tmp').mkdir(mode=0o700)
    version = subprocess.check_output([str(go), 'version'], env=env, cwd=work, text=True).strip()
    if version != 'go version ' + pin['toolchain'] + ' darwin/arm64':
        raise RuntimeError('unexpected toolchain: ' + version)

    def run(label, arguments, seconds=900):
        budget()
        command = [str(go), '-C', str(source)] + arguments
        print(label + ': ' + ' '.join(command), flush=True)
        with open(work / (label + '.log'), 'w') as log:
            result = subprocess.run(command, env=env, cwd=work, stdout=log, stderr=subprocess.STDOUT, timeout=seconds)
        if result.returncode:
            print((work / (label + '.log')).read_text(), flush=True)
            raise RuntimeError(label + ' failed')
        budget()

    run('tests', ['test', '-p=1', '-count=1', '-timeout=120s', '-tags=veyra_egress_fixture', '-run=^TestVeyra', '-v', './plugin/pkg/veyraegress', './plugin/pkg/proxy', './plugin/forward', '.'])
    # The fixture tag is deliberately absent from both product builds.
    output = work / pin['outputBasename']
    flags = ['-p=1', '-trimpath', '-buildvcs=false', '-ldflags=-buildid=']
    run('build', ['build'] + flags + ['-o', str(output), '.'])
    second = work / 'coredns-system.reproduced'
    run('reproduce', ['build'] + flags + ['-o', str(second), '.'])
    if digest(output) != digest(second):
        raise RuntimeError('two independent product invocations produced different bytes')
    # go mod verify checks downloaded modules; readonly mode + exact manifest hashes
    # additionally ensure the dependency graph/checksums were never rewritten.
    run('module-verify', ['mod', 'verify'])
    for name, expected in [('go.mod', 'goModSHA256'), ('go.sum', 'goSumSHA256'), ('LICENSE', 'licenseSHA256')]:
        if digest(source / name) != pin[expected]:
            raise RuntimeError('pinned manifest/license was modified: ' + name)
    with open(work / 'build-info.txt', 'w') as report:
        subprocess.run([str(go), 'version', '-m', str(output)], env=env, cwd=work, stdout=report, check=True)
    if 'FixtureSelectLoopback' in subprocess.check_output([str(go), 'tool', 'nm', str(output)], env=env, cwd=work, text=True):
        raise RuntimeError('test-only loopback selector leaked into product')
    probe = subprocess.run([str(output), '--veyra-system-capabilities'], cwd=work, env={}, capture_output=True, text=True, timeout=5, check=True)
    capabilities = json.loads(probe.stdout)
    if len(probe.stdout) > 1024 or capabilities.get('adapter') != 'veyra-system-dns' or probe.stderr:
        raise RuntimeError('invalid static product capability probe')
    # This process stays the current ordinary host user. It MUST exit before
    # CoreDNS config/listener startup; never run a root or production instance.
    denied = subprocess.run([str(output)], cwd=work, env={}, capture_output=True, text=True, timeout=5)
    if denied.returncode == 0 or 'dedicated service identity' not in denied.stderr:
        raise RuntimeError('ordinary-user production startup did not fail closed')
    (work / 'startup-denied.txt').write_text(denied.stderr)
    for path, checksum in input_hashes.items():
        if digest(path) != checksum:
            raise RuntimeError('build input changed during run: ' + path)
    # Preserve the upstream license beside the separate artifact as well as in source.
    shutil.copyfile(source / 'LICENSE', work / 'LICENSE-CoreDNS')
    manifest = {
        'schemaVersion': 1, 'adapter': pin['variant'], 'artifact': str(output),
        'inputHashes': input_hashes,
        'binarySHA256': digest(output), 'reproducedBinarySHA256': digest(second),
        'binaryBytes': output.stat().st_size, 'toolchain': version,
        'goExecutableSHA256': digest(go), 'sourceArchiveSHA256': pin['archiveSHA256'],
        'sourceRecord': record, 'patchSHA256': digest(HERE / pin['patch']),
        'pinSHA256': digest(HERE / 'UpstreamPin.json'), 'builderSHA256': digest(pathlib.Path(__file__)),
        'goModSHA256': pin['goModSHA256'], 'goSumSHA256': pin['goSumSHA256'],
        'upstreamLicense': pin['upstreamLicense'], 'fixtureTagInProduct': False,
        'flags': flags, 'environment': env, 'capabilities': capabilities,
        'skippedDocumentationSymlinks': skipped, 'budgetBefore': budget_before,
        'budgetAfter': budget(), 'rootGuestPhysicalInterfaceProof': 'pending',
        'hostProductionStartupAttempted': False,
        'scope': 'No install, root launch, system DNS, routes, TUN, PF, or existing engine mutation.',
    }
    (work / 'provenance.json').write_text(json.dumps(manifest, indent=2) + '\n')
    # Frozen root-installer schema; development-only details stay in provenance.json.
    staged = {
        'schemaVersion': 1,
        'upstreamVersion': pin['version'],
        'upstreamSourceSHA256': pin['archiveSHA256'],
        'adapterPatchSHA256': input_hashes[str(HERE / pin['patch'])],
        'systemBinarySHA256': digest(output),
        'goToolchain': pin['toolchain'],
        'socketBinding': 'darwin-bound-if',
    }
    (work / 'system-dns-provenance.json').write_text(json.dumps(staged, indent=2) + '\n')
    print(json.dumps({'artifact': str(output), 'sha256': digest(output), 'provenance': str(work / 'provenance.json'), 'stagedProvenance': str(work / 'system-dns-provenance.json')}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--goroot', default='/opt/homebrew/Cellar/go/1.26.5/libexec')
    parser.add_argument('--prepare-only', action='store_true')
    build(parser.parse_args())
