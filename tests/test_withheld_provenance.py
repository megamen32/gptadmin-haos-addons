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
        'repository': {'id': 1235588595, 'full_name': 'megamen32/bezhands'},
        'head_repository': {'id': 1235588595, 'full_name': 'megamen32/bezhands'},
    }


def test_validate_run_accepts_product_repository_by_default():
    run = _run(PRODUCT_RUN, PRODUCT_ATTEMPT, 381556670,
               '.github/workflows/public-ci.yml', 'push', 'Source-Commit: ' + SHA)
    run['repository'] = {'id': 1235588595, 'full_name': 'megamen32/bezhands'}
    run['head_repository'] = {'id': 1235588595, 'full_name': 'megamen32/bezhands'}
    identity = provenance.ci.Identity(provenance.ci.PUBLIC_REPOSITORY,
                                      1235588595, SHA, PRODUCT_RUN, PRODUCT_ATTEMPT)

    provenance.ci.validate_run(run, identity)


def test_validate_run_rejects_unexpected_source_repository():
    run = _run(PRODUCT_RUN, PRODUCT_ATTEMPT, 381556670,
               '.github/workflows/public-ci.yml', 'push', 'Source-Commit: ' + SHA)
    run['head_repository'] = {'id': 42, 'full_name': 'someone/else'}
    identity = provenance.ci.Identity(provenance.ci.PUBLIC_REPOSITORY,
                                      1235588595, SHA, PRODUCT_RUN, PRODUCT_ATTEMPT)

    with pytest.raises(ValueError, match='repository identity'):
        provenance.ci.validate_run(run, identity)


def test_validate_run_keeps_same_repository_default():
    run = _run(PRODUCT_RUN, PRODUCT_ATTEMPT, 381556670,
               '.github/workflows/public-ci.yml', 'push', 'Source-Commit: ' + SHA)
    run['repository'] = {'id': 1235588595, 'full_name': provenance.ci.PUBLIC_REPOSITORY}
    run['head_repository'] = {'id': 1235588595, 'full_name': provenance.ci.PUBLIC_REPOSITORY}
    identity = provenance.ci.Identity(provenance.ci.PUBLIC_REPOSITORY,
                                      1235588595, SHA, PRODUCT_RUN, PRODUCT_ATTEMPT)

    provenance.ci.validate_run(run, identity)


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
    product['repository'] = {'id': 1235588595, 'full_name': 'megamen32/bezhands'}
    product['head_repository'] = {'id': 1235588595, 'full_name': 'megamen32/bezhands'}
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
        if path == 'git/commits/' + SHA:
            return {'sha': SHA, 'tree': {'sha': 'c' * 40}}
        if path == 'git/trees/' + 'c' * 40:
            return {'sha': 'c' * 40, 'truncated': False, 'tree': [
                {'path': 'tools', 'type': 'tree', 'mode': '040000', 'sha': 'd' * 40}]}
        if path == 'git/trees/' + 'd' * 40:
            return {'sha': 'd' * 40, 'truncated': False, 'tree': []}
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


MANUAL_BRANCH = 'release/' + VERSION
DIAGNOSTIC_JOB = 'Desktop installers / Windows standalone Scheduler update and rollback'
MANUAL_ARCHIVES = tuple(
    f'gptadmin-full-{platform}_{arch}-{SHA}-{PRODUCT_ATTEMPT}'
    for platform in ('linux', 'darwin', 'windows', 'android')
    for arch in ('amd64', 'arm64')
) + tuple(
    f'native-{platform}-evidence-{SHA}-attempt-{PRODUCT_ATTEMPT}'
    for platform in ('windows', 'macos')
)


def manual_world(fault=None):
    original_read, fetch_asset = build_world()
    def read(path, timeout=30):
        result = original_read(path, timeout)
        if path.startswith('actions/runs?head_sha='):
            product = result['workflow_runs'][0]
            product.update(event='workflow_dispatch', head_branch=MANUAL_BRANCH)
            if fault == 'foreign owner':
                product['head_repository'] = {'id': 42, 'full_name': 'another/fork'}
            if fault == 'wrong source':
                product['head_sha'] = '0' * 40
            if fault == 'wrong version branch':
                product['head_branch'] = 'release/9999'
            if fault == 'untrusted event':
                product['event'] = 'pull_request'
            if fault == 'wrong workflow':
                product['workflow_id'] += 1
            if fault == 'no publisher':
                result['workflow_runs'].pop()
                result['total_count'] -= 1
            if fault == 'duplicate CI id':
                result['workflow_runs'].append(dict(product))
                result['total_count'] += 1
        if path.startswith(f'actions/runs/{PRODUCT_RUN}/attempts/'):
            skipped = 'Required release build' if fault == 'required skip' else DIAGNOSTIC_JOB
            base_job = result['jobs'][0]
            result['jobs'].append(dict(base_job, name=skipped, conclusion='skipped'))
            for pair in provenance.MANUAL_RELEASE_PAIRS:
                job = dict(base_job, name=f'Release bundles ({pair})')
                if pair == 'linux_amd64':
                    job['steps'] = [dict(name=provenance.MANUAL_RELEASE_LIFECYCLE,
                                         status='completed', conclusion='success')]
                result['jobs'].append(job)
            result['jobs'] += [dict(base_job, name=name) for name in provenance.MANUAL_DESKTOP_JOBS]
            result['total_count'] = len(result['jobs'])
        if path.startswith(f'actions/runs/{PRODUCT_RUN}/artifacts'):
            for artifact in result['artifacts']:
                artifact['workflow_run']['head_branch'] = MANUAL_BRANCH
                if artifact['name'].startswith('gptadmin-node-'):
                    artifact['name'] = artifact['name'].rsplit('-', 1)[0] + f'-{PRODUCT_ATTEMPT}'
            base = result['artifacts'][0]
            result['artifacts'] += [dict(base, name=name, id=100 + i)
                                    for i, name in enumerate(MANUAL_ARCHIVES)]
            if fault == 'wrong artifact branch':
                first = result['artifacts'][0]
                first['workflow_run'] = dict(first['workflow_run'], head_branch='main')
            if fault == 'wrong artifact attempt':
                result['artifacts'][-1]['name'] = result['artifacts'][-1]['name'].rsplit('-', 1)[0] + '-99'
            result['total_count'] = len(result['artifacts'])
        if path == 'releases/tags/v' + VERSION:
            if fault == 'unbound release run':
                result['body'] = result['body'].replace(f'Public CI run: {PRODUCT_RUN}', 'Public CI run: 999')
            if fault == 'duplicate release run':
                result['body'] += f'Public CI run: {PRODUCT_RUN}\n'
            if fault == 'wrong release target':
                result['target_commitish'] = '0' * 40
        return result
    return read, fetch_asset


def test_released_full_dispatch_and_only_known_optional_skip_verifies():
    read, fetch_asset = manual_world()
    assert provenance.verify(SHA, VERSION, read, fetch_asset) == [
        PRODUCT_RUN, PRODUCT_ATTEMPT, PUBLISHER_RUN, PUBLISHER_ATTEMPT,
    ]


@pytest.mark.parametrize('fault', [
    'foreign owner', 'wrong source', 'wrong version branch', 'untrusted event', 'wrong workflow',
    'no publisher', 'duplicate CI id', 'required skip', 'wrong artifact branch', 'wrong artifact attempt',
    'unbound release run', 'duplicate release run', 'wrong release target',
])
def test_released_dispatch_rejects_mismatched_evidence(fault):
    read, fetch_asset = manual_world(fault)
    with pytest.raises(ValueError):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_positive_fixture_verifies():
    read, fetch_asset = build_world()
    assert provenance.verify(SHA, VERSION, read, fetch_asset) == [
        PRODUCT_RUN, PRODUCT_ATTEMPT, PUBLISHER_RUN, PUBLISHER_ATTEMPT]


def test_missing_node_ci_artifacts_fail_even_when_release_has_checksums():
    read, fetch_asset = build_world()
    original = read

    def patched(path, timeout=30):
        data = original(path, timeout)
        if path == f'actions/runs/{PRODUCT_RUN}/artifacts?per_page=100':
            data['artifacts'] = [a for a in data['artifacts']
                                 if not a['name'].startswith('gptadmin-node-')]
            data['total_count'] = len(data['artifacts'])
        return data

    with pytest.raises(ValueError, match='missing or duplicated node CI artifact'):
        provenance.verify(SHA, VERSION, patched, fetch_asset)


def test_node_tag_present_while_withheld_fails():
    read, fetch_asset = build_world(node_tag=True)
    with pytest.raises(ValueError, match='withheld release must not have a node-v tag'):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_bezhands_node_tag_present_while_withheld_fails_before_asset_checks():
    identity = provenance.ci.Identity('megamen32/bezhands', 1235588595, SHA,
                                      PRODUCT_RUN, PRODUCT_ATTEMPT)

    def fetch(path, timeout=30):
        if path == f'repos/{identity.repository}/releases/tags/v{VERSION}':
            return {'tag_name': f'v{VERSION}', 'target_commitish': SHA, 'draft': False,
                    'prerelease': False, 'published_at': '2026-12-17T19:58:00Z',
                    'body': f'Public source: {SHA}', 'assets': []}
        if path == f'repos/{identity.repository}/git/ref/tags/node-v{VERSION}-{SHA[:12]}':
            return {'ref': f'refs/tags/node-v{VERSION}-{SHA[:12]}'}
        raise AssertionError('unexpected read: ' + path)

    with pytest.raises(ValueError, match='withheld release must not have a node-v tag'):
        provenance.verify_bezhands_withheld_release(identity, int(VERSION), fetch, fetch)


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


def test_main_push_allows_only_skipped_dev_channel_job():
    read, fetch_asset = build_world()
    original = read

    def patched(path, timeout=30):
        data = original(path, timeout)
        if path == f'actions/runs/{PRODUCT_RUN}/attempts/{PRODUCT_ATTEMPT}/jobs?per_page=100':
            data['jobs'].append({
                'name': 'Publish the tested build to the dev channel',
                'run_id': PRODUCT_RUN, 'run_attempt': PRODUCT_ATTEMPT, 'head_sha': SHA,
                'conclusion': 'skipped', 'status': 'completed',
            })
            data['total_count'] = len(data['jobs'])
        return data

    assert provenance.verify(SHA, VERSION, patched, fetch_asset) == [
        PRODUCT_RUN, PRODUCT_ATTEMPT, PUBLISHER_RUN, PUBLISHER_ATTEMPT]


def test_manual_release_rejects_skipped_dev_channel_job():
    read, fetch_asset = manual_world()
    original = read

    def patched(path, timeout=30):
        data = original(path, timeout)
        if path == f'actions/runs/{PRODUCT_RUN}/attempts/{PRODUCT_ATTEMPT}/jobs?per_page=100':
            data['jobs'].append({
                'name': 'Publish the tested build to the dev channel',
                'run_id': PRODUCT_RUN, 'run_attempt': PRODUCT_ATTEMPT, 'head_sha': SHA,
                'conclusion': 'skipped', 'status': 'completed',
            })
            data['total_count'] = len(data['jobs'])
        return data

    with pytest.raises(ValueError, match='incomplete jobs'):
        provenance.verify(SHA, VERSION, patched, fetch_asset)


def test_renamed_pending_macos_files_are_not_public():
    def file(name, data):
        return {'file': name, 'sha256': _digest(data), 'bytes': len(data)}

    windows = b'windows'
    macos = b'macos'
    manifest = {
        'schema': 'gptadmin.desktop-installers/v1', 'source_commit': SHA,
        'build_version': int(VERSION), 'ci_attempt': PRODUCT_ATTEMPT,
        'installers': {
            'windows': {
                'status': 'ready', 'version': f'1.0.{VERSION}.0',
                'ci_artifact': f'native-windows-{SHA}-attempt-{PRODUCT_ATTEMPT}',
                'artifact': 'bezhands-setup.exe',
                'files': [file('bezhands-setup.exe', windows),
                          file('bezhands-setup.exe.sha256', b'checksum'),
                          file('bezhands-setup.exe.build.json', b'{}')],
                'build': {'source_commit': SHA, 'build_version': int(VERSION),
                          'format': 'gptadmin.native-installer/v1', 'platform': 'windows',
                          'version': f'1.0.{VERSION}.0', 'sha256': _digest(windows),
                          'bytes': len(windows)},
            },
            'macos': {
                'status': 'ad-hoc', 'version': f'1.0.{VERSION}',
                'ci_artifact': f'native-macos-{SHA}-attempt-{PRODUCT_ATTEMPT}',
                'artifact': 'bezhands-macos.dmg',
                'files': [file('bezhands-macos.dmg', macos),
                          file('bezhands-macos.dmg.sha256', b'checksum'),
                          file('build-result.json', b'{}')],
                'build': {'schema': 'gptadmin.macos-installer/v1', 'version': f'1.0.{VERSION}',
                          'architectures': ['arm64', 'x86_64'], 'release_ready': False,
                          'signing': 'ad-hoc-candidate', 'artifact': 'bezhands-macos.dmg',
                          'source_commit': SHA, 'build_version': int(VERSION),
                          'sha256': _digest(macos), 'bytes': len(macos)},
            },
        },
    }

    public = provenance.ci.desktop.validate_manifest(manifest, SHA, int(VERSION),
                                                     product_name='bezhands')

    assert {item['file'] for item in public} == {
        'bezhands-setup.exe', 'bezhands-setup.exe.sha256', 'bezhands-setup.exe.build.json',
    }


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
