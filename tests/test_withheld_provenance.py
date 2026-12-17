"""Black-box negatives for the withheld-shape release verification.

Every case builds the smallest fake GitHub world that would otherwise pass and
mutates exactly one fact; each mutation must fail the verifier. The positive
fixture mirrors the real published v1249 release that the live check verifies.
"""
import hashlib
import json
import subprocess

import pytest

import haos_pull_provenance as provenance

SHA = 'ff000bdab08d8da83999079ec702da7b0a3329e1'
VERSION = '1249'
PRODUCT_RUN = 50098707023
PRODUCT_ATTEMPT = 2
PUBLISHER_RUN = 50107478391
PUBLISHER_ATTEMPT = 1
NODE_PAIRS = ('linux-amd64', 'linux-arm64', 'darwin-amd64', 'darwin-arm64')
BUNDLES = tuple(
    f"gptadmin-{platform}-{arch}-{edition}.{extension}"
    for platform, extension in (("windows", "zip"), ("macos", "tar.gz"),
                                ("ubuntu", "tar.gz"), ("android", "tar.gz"))
    for arch in ("x64", "arm64") for edition in ("full", "client")
)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run(run_id, attempt, workflow_id, path, event, commit_message):
    return {
        'id': run_id, 'run_attempt': attempt, 'workflow_id': workflow_id,
        'event': event, 'path': path, 'head_branch': 'main', 'head_sha': SHA,
        'status': 'completed', 'conclusion': 'success', 'name': 'Public Product CI',
        'head_commit': {'id': SHA, 'message': commit_message},
        'repository': {'id': 1235588595, 'full_name': 'megamen32/gptadmin_opensource'},
        'head_repository': {'id': 1235588595, 'full_name': 'megamen32/gptadmin_opensource'},
    }


def _asset(name, digest=None, size=None):
    return {'name': name, 'id': abs(hash(name)) % (10 ** 9) + 1, 'state': 'uploaded',
            'digest': 'sha256:' + (digest or _digest(name.encode())),
            'size': size or 64}


def build_world(*, node_tag=False, checksums=None, sidecar=None, manifest=None,
                assets=None, publisher_jobs=None, keep_native=('windows', 'macos'),
                publisher=None):
    commit = ('ci: publish sanitized source\n\nSource-Commit: '
              '330cd53beac1f19700b2dedd73ea0b844c39e08b\n')
    product = _run(PRODUCT_RUN, PRODUCT_ATTEMPT, 381556670,
                   '.github/workflows/public-ci.yml', 'push', commit)
    resolved_publisher = publisher or _run(PUBLISHER_RUN, PUBLISHER_ATTEMPT, 407620373,
                                           '.github/workflows/publish-full-release.yml',
                                           'workflow_dispatch', commit)
    exe_digest, exe_bytes = _digest(b'exe'), 3
    exe_sidecar = exe_digest + '  gptadmin-setup.exe'
    dmg_digest, dmg_bytes = _digest(b'dmg'), 3
    dmg_sidecar = dmg_digest + '  GPTAdmin-macOS-candidate.dmg'
    windows_files = [
        {'file': 'gptadmin-setup.exe', 'sha256': exe_digest, 'bytes': exe_bytes},
        {'file': 'gptadmin-setup.exe.sha256', 'sha256': _digest(exe_sidecar.encode()),
         'bytes': len(exe_sidecar)},
        {'file': 'gptadmin-setup.exe.build.json', 'sha256': _digest(b'{}'), 'bytes': 2}]
    macos_files = [
        {'file': 'GPTAdmin-macOS-candidate.dmg', 'sha256': dmg_digest, 'bytes': dmg_bytes},
        {'file': 'GPTAdmin-macOS-candidate.dmg.sha256', 'sha256': _digest(dmg_sidecar.encode()),
         'bytes': len(dmg_sidecar)},
        {'file': 'build-result.json', 'sha256': _digest(b'result'), 'bytes': 6}]
    manifest_bytes = (manifest or json.dumps({
        'schema': 'gptadmin.desktop-installers/v1', 'source_commit': SHA,
        'build_version': int(VERSION), 'ci_attempt': PRODUCT_ATTEMPT,
        'installers': {'windows': {'status': 'ready', 'version': f'1.0.{VERSION}.0',
                                   'ci_artifact': f'native-windows-{SHA}-attempt-{PRODUCT_ATTEMPT}',
                                   'artifact': 'gptadmin-setup.exe', 'files': windows_files,
                                   'build': {'source_commit': SHA, 'build_version': int(VERSION),
                                             'format': 'gptadmin.native-installer/v1',
                                             'platform': 'windows', 'version': f'1.0.{VERSION}.0',
                                             'sha256': exe_digest, 'bytes': exe_bytes}},
                        'macos': {'status': 'pending', 'version': f'1.0.{VERSION}',
                                  'ci_artifact': f'native-macos-{SHA}-attempt-{PRODUCT_ATTEMPT}',
                                  'reason': 'apple-signing-pending', 'files': macos_files,
                                  'build': {'schema': 'gptadmin.macos-installer/v1',
                                            'version': f'1.0.{VERSION}',
                                            'architectures': ['arm64', 'x86_64'],
                                            'release_ready': False, 'signing': 'ad-hoc-candidate',
                                            'artifact': 'GPTAdmin-macOS-candidate.dmg',
                                            'source_commit': SHA, 'build_version': int(VERSION),
                                            'sha256': dmg_digest, 'bytes': dmg_bytes}}}}).encode())
    checksum_bytes = (checksums or '\n'.join(
        f'{_digest(name.encode())}  build/{name}' for name in BUNDLES)).encode()
    resolved_assets = assets if assets is not None else (
        [_asset(name) for name in BUNDLES]
        + [_asset('gptadmin-checksums.txt', _digest(checksum_bytes), len(checksum_bytes)),
           _asset('gptadmin-release-matrix.json'), _asset('desktop-installers.json',
                                                          _digest(manifest_bytes), len(manifest_bytes))]
        + [_asset(f'gptadmin-node-{pair}.tar.gz') for pair in NODE_PAIRS]
        + [_asset(f'gptadmin-node-{pair}.tar.gz.sha256') for pair in NODE_PAIRS]
        + [_asset('gptadmin-setup.exe', _digest(b'exe'), 3),
           _asset('gptadmin-setup.exe.sha256', _digest(exe_sidecar.encode()), len(exe_sidecar)),
           _asset('gptadmin-setup.exe.build.json', _digest(b'{}'), 2)])
    release = {
        'tag_name': 'v' + VERSION, 'target_commitish': SHA, 'draft': False,
        'prerelease': False, 'published_at': '2026-12-17T19:58:00Z',
        'body': (f'Public source: {SHA}\nSource-Commit: 330cd53beac1f19700b2dedd73ea0b844c39e08b\n'
                 f'Public CI run: {PRODUCT_RUN}\nNode packages ship inside this full release; '
                 f'there is no node-v{VERSION} release for it.\n'),
        'assets': sorted(resolved_assets, key=lambda a: a['name']),
    }
    resolved_artifacts = [
        {'name': f'gptadmin-node-{pair}-{SHA}-1', 'id': 10 + i, 'expired': False,
         'size_in_bytes': 10, 'digest': 'sha256:' + _digest(pair.encode()),
         'workflow_run': {'id': PRODUCT_RUN, 'repository_id': 1235588595,
                          'head_repository_id': 1235588595, 'head_branch': 'main', 'head_sha': SHA}}
        for i, pair in enumerate(NODE_PAIRS)
    ] + [
        {'name': f'native-{platform}-{SHA}-attempt-{PRODUCT_ATTEMPT}', 'id': 30 + i,
         'expired': False, 'size_in_bytes': 10, 'digest': 'sha256:' + _digest(platform.encode()),
         'workflow_run': {'id': PRODUCT_RUN, 'repository_id': 1235588595,
                          'head_repository_id': 1235588595, 'head_branch': 'main', 'head_sha': SHA}}
        for i, platform in enumerate(('windows', 'macos')) if platform in keep_native
    ]
    jobs_product = [{'name': 'Public product CI gate', 'run_id': PRODUCT_RUN,
                     'run_attempt': PRODUCT_ATTEMPT, 'head_sha': SHA,
                     'conclusion': 'success', 'status': 'completed'}]
    jobs_publisher = publisher_jobs or [{'name': 'Verify and publish the complete release',
                                         'run_id': PUBLISHER_RUN, 'run_attempt': PUBLISHER_ATTEMPT,
                                         'head_sha': SHA, 'conclusion': 'success', 'status': 'completed'}]

    def read(path, timeout=30):
        if path.endswith('git/ref/heads/main'):
            return {'ref': 'refs/heads/main', 'object': {'type': 'commit', 'sha': SHA}}
        if path.startswith('actions/runs?head_sha='):
            return {'total_count': 2, 'workflow_runs': [product, resolved_publisher]}
        if path == f'actions/runs/{PRODUCT_RUN}/attempts/{PRODUCT_ATTEMPT}/jobs?per_page=100':
            return {'total_count': 1, 'jobs': jobs_product}
        if path == f'actions/runs/{PUBLISHER_RUN}/attempts/{PUBLISHER_ATTEMPT}/jobs?per_page=100':
            return {'total_count': 1, 'jobs': jobs_publisher}
        if path == f'actions/runs/{PRODUCT_RUN}/artifacts?per_page=100':
            return {'total_count': len(resolved_artifacts), 'artifacts': resolved_artifacts}
        if path == 'actions/workflows/350593334':
            return {'id': 350593334, 'state': 'disabled_manually'}
        if path == 'actions/workflows/407620373':
            return {'id': 407620373, 'state': 'active'}
        for status in ('queued', 'in_progress', 'requested', 'waiting', 'pending'):
            if path == f'actions/workflows/350593334/runs?status={status}':
                return {'total_count': 0, 'workflow_runs': []}
        if path == 'releases/tags/v' + VERSION:
            return release
        if path == 'git/ref/tags/v' + VERSION:
            return {'ref': 'refs/tags/v' + VERSION, 'object': {'type': 'commit', 'sha': SHA}}
        if path == f'git/ref/tags/node-v{VERSION}-{SHA[:12]}' and not node_tag:
            raise subprocess.CalledProcessError(1, 'gh api')
        if path == f'git/ref/tags/node-v{VERSION}-{SHA[:12]}':
            return {'ref': f'refs/tags/node-v{VERSION}-{SHA[:12]}',
                    'object': {'type': 'commit', 'sha': SHA}}
        raise AssertionError('unexpected read: ' + path)

    asset_by_id = {a['id']: a['name'] for a in release['assets']}

    def fetch_asset(path, timeout=30):
        aid = int(path.rsplit('/', 1)[1])
        name = asset_by_id[aid]
        if name == 'desktop-installers.json':
            return manifest_bytes
        if name == 'gptadmin-checksums.txt':
            return checksum_bytes
        if name.endswith('.tar.gz.sha256'):
            pair = name[len('gptadmin-node-'):-len('.tar.gz.sha256')]
            digest = (sidecar or {}).get(pair) or _digest(f'gptadmin-node-{pair}.tar.gz'.encode())
            return (digest + '  ' + f'gptadmin-node-{pair}.tar.gz').encode()
        raise AssertionError('unexpected asset fetch: ' + name)

    return read, fetch_asset


def test_positive_fixture_verifies():
    read, fetch_asset = build_world()
    assert provenance.verify(SHA, VERSION, read, fetch_asset) == [
        PRODUCT_RUN, PRODUCT_ATTEMPT, PUBLISHER_RUN, PUBLISHER_ATTEMPT]


def test_node_tag_present_while_withheld_fails():
    read, fetch_asset = build_world(node_tag=True)
    with pytest.raises(ValueError, match='withheld release must not have a node-v tag'):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_checksum_mismatch_fails():
    first = sorted(BUNDLES)[0]
    lines = [f'{_digest(b"wrong")}  build/{name}' if name == first
             else f'{_digest(name.encode())}  build/{name}' for name in sorted(BUNDLES)]
    read, fetch_asset = build_world(checksums='\n'.join(lines))
    with pytest.raises(ValueError, match='released bundle differs from its checksum entry'):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_node_sidecar_mismatch_fails():
    read, fetch_asset = build_world(sidecar={'linux-amd64': _digest(b'tampered')})
    with pytest.raises(ValueError, match='node package differs from its released sidecar'):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_publisher_job_failure_fails():
    jobs = [{'name': 'Verify and publish the complete release', 'run_id': PUBLISHER_RUN,
             'run_attempt': PUBLISHER_ATTEMPT, 'head_sha': SHA,
             'conclusion': 'failure', 'status': 'completed'}]
    read, fetch_asset = build_world(publisher_jobs=jobs)
    with pytest.raises(ValueError, match='incomplete jobs'):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_missing_native_artifact_fails():
    read, fetch_asset = build_world(keep_native=('windows',))
    with pytest.raises(ValueError, match='missing or duplicated native CI artifact'):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_foreign_publisher_fails():
    world = build_world()
    read, fetch_asset = world
    original = read

    def patched(path, timeout=30):
        data = original(path, timeout)
        if path.startswith('actions/runs?head_sha='):
            data['workflow_runs'][1]['path'] = '.github/workflows/foreign.yml'
        return data

    with pytest.raises(ValueError, match='foreign publisher'):
        provenance.verify(SHA, VERSION, patched, fetch_asset)
