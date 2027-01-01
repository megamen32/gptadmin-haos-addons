"""Destination-owned HAOS release verification and digest reconciliation."""

import re
import hashlib
import subprocess
import json
import os
from pathlib import Path
import shutil
import sys
import time

if __package__:
    from . import wait_ci_release as ci
    from . import attested_receipt
else:
    import wait_ci_release as ci
    import attested_receipt

REPO = 'repos/' + ci.PUBLIC_REPOSITORY + '/'
IMAGE = 'ghcr.io/megamen32/gptadmin-haos-addons'
LEGACY = 'actions/workflows/350593334'
PUBLISHER = 'actions/workflows/407620373'
SOURCE = Path('gptadmin-source')
MAIN_ANCHOR = 'refs/haos/public-main'
# The public main can acquire the dev-release workflow after a stable tag.
# No other changed path is eligible for this exception.
DEV_PUBLICATION_WORKFLOW = b'.github/workflows/publish-dev-release.yml'
APP = 'gptadmin_hub_standby'
PAYLOAD = (APP, 'README.md', 'repository.yaml', 'SOURCE.json')

PRODUCT_WORKFLOW_ID = 381556670
OPTIONAL_WINDOWS_DIAGNOSTIC = 'Desktop installers / Windows standalone Scheduler update and rollback'
OPTIONAL_MAIN_DEV_RELEASE = 'Publish the tested build to the dev channel'
MANUAL_RELEASE_PAIRS = tuple(f'{platform}_{arch}' for platform in ('linux', 'darwin', 'windows', 'android')
                             for arch in ('amd64', 'arm64'))
MANUAL_RELEASE_LIFECYCLE = 'Check the exact release Ubuntu package through its lifecycle'
MANUAL_DESKTOP_JOBS = ('Desktop installers / Windows native installer',
                       'Desktop installers / macOS native installer')

# Release-bundle asset names of the withheld shape, derived from the CI pairs.
FULL_BUNDLES = tuple(
    f"gptadmin-{platform}-{arch}-{edition}.{extension}"
    for platform, extension in (("windows", "zip"), ("macos", "tar.gz"),
                                ("ubuntu", "tar.gz"), ("android", "tar.gz"))
    for arch in ("x64", "arm64") for edition in ("full", "client"))


def get(path):
    for attempt in range(3):
        try:
            return ci.github_get(REPO + path, 30)
        except subprocess.CalledProcessError as error:
            if attempt == 2 or 'TLS handshake timeout' not in (error.stderr or ''):
                raise
            time.sleep(2 ** attempt)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fence(read):
    workflow = read(LEGACY)
    require(workflow['id'] == 350593334 and workflow['state'] == 'disabled_manually',
            'legacy writer must be disabled and its write access fenced first')
    for status in ('queued', 'in_progress', 'requested', 'waiting', 'pending'):
        result = read(LEGACY + '/runs?status=' + status)
        require(result['total_count'] == 0 and result['workflow_runs'] == [], 'legacy run outstanding')
    publisher = read(PUBLISHER)
    require(publisher['id'] == 407620373 and publisher['state'] == 'active',
            'full release publisher must stay active')


def page(result, key):
    require(result['total_count'] == len(result[key]), 'incomplete GitHub page')
    return result[key]


def verify_run_jobs(read, run, gate, *, product=False, manual=False):
    jobs = page(read(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"), 'jobs')
    require(sum(j['name'] == gate and j['conclusion'] == 'success' for j in jobs) == 1
            and all(j['run_id'] == run['id'] and j['run_attempt'] == run['run_attempt']
                    and j['head_sha'] == run['head_sha'] and j['status'] == 'completed'
                    and (j['conclusion'] == 'success' or (product and j['conclusion'] == 'skipped'
                         and (j['name'] == OPTIONAL_WINDOWS_DIAGNOSTIC
                              or (j['name'] == OPTIONAL_MAIN_DEV_RELEASE
                                  and not manual and run.get('event') == 'push'
                                  and run.get('head_branch') == 'main'))))
                    for j in jobs), 'incomplete jobs')
    require(sum(j['name'] == OPTIONAL_WINDOWS_DIAGNOSTIC for j in jobs) <= 1,
            'duplicate optional Windows diagnostic')
    if manual:
        required_jobs = tuple(f'Release bundles ({pair})' for pair in MANUAL_RELEASE_PAIRS)
        for name in (*required_jobs, *MANUAL_DESKTOP_JOBS):
            require(sum(j['name'] == name and j['conclusion'] == 'success' for j in jobs) == 1,
                    f'missing exact release job: {name}')
        ubuntu = next(j for j in jobs if j['name'] == 'Release bundles (linux_amd64)')
        lifecycle = [s for s in ubuntu.get('steps', []) if s.get('name') == MANUAL_RELEASE_LIFECYCLE]
        require(len(lifecycle) == 1 and lifecycle[0].get('status') == 'completed'
                and lifecycle[0].get('conclusion') == 'success', 'missing exact Ubuntu lifecycle')
    return jobs


def verify_exact_run(read, run, sha):
    require(run['head_sha'] == sha and run['status'] == 'completed' and run['conclusion'] == 'success',
            'source run not successful')


def verify_ci_run_artifacts(artifacts, identity, *, branch="main", manual=False):
    """The CI attempt owns only node and native artifacts; the release matrix
    builds full bundles itself. Node legs may come from different attempts of
    the same run after a failed-job rerun, so every artifact is matched by its
    exact name and owned by the exact run, never by an assumed single attempt."""
    def owned(artifact):
        owner = artifact.get('workflow_run') or {}
        require(any(owner.get(key) != value for key, value in
                (('id', identity.run_id), ('repository_id', identity.repository_id),
                 ('head_repository_id', identity.repository_id),
                 ('head_branch', branch), ('head_sha', identity.source))) is False,
                'artifact belongs to a different run, repository or source')
        require(artifact.get('expired') is False and type(artifact.get('size_in_bytes')) is int
                and artifact['size_in_bytes'] > 0, 'release artifact is expired or empty')
        require(re.fullmatch(r'sha256:[a-f0-9]{64}', artifact.get('digest', '')), 'artifact has no valid digest')
    if manual:
        source, attempt = identity.source, identity.attempt
        expected = (
            *(f'gptadmin-node-{pair}-{source}-{attempt}' for pair in ci.NODE_PAIRS),
            *(f'gptadmin-full-{pair}-{source}-{attempt}' for pair in MANUAL_RELEASE_PAIRS),
            *(f'native-{platform}-{source}-attempt-{attempt}' for platform in ('windows', 'macos')),
            *(f'native-{platform}-evidence-{source}-attempt-{attempt}' for platform in ('windows', 'macos')),
        )
        seen_ids = set()
        for name in expected:
            found = [a for a in artifacts if a.get('name') == name]
            require(len(found) == 1, f'missing or duplicated exact release CI artifact: {name}')
            owned(found[0])
            aid = found[0].get('id')
            require(type(aid) is int and aid > 0 and aid not in seen_ids, 'invalid release artifact ID')
            seen_ids.add(aid)
        return
    for pair in ci.NODE_PAIRS:
        prefix = f'gptadmin-node-{pair}-{identity.source}-'
        found = [a for a in artifacts if isinstance(a.get('name'), str) and a['name'].startswith(prefix)]
        require(len(found) == 1, f'missing or duplicated node CI artifact for {pair}')
        owned(found[0])
    native = {}
    for platform in ('windows', 'macos'):
        prefix = f'native-{platform}-{identity.source}-attempt-'
        found = [a for a in artifacts if isinstance(a.get('name'), str) and a['name'].startswith(prefix)]
        require(len(found) == 1, f'missing or duplicated native CI artifact for {platform}')
        owned(found[0])
        native[platform] = int(found[0]['name'][len(prefix):])
    require(len(set(native.values())) == 1, 'native desktop artifacts span several attempts')


def verify_withheld_release(identity, version, fetch, fetch_asset):
    """Reconcile the withheld shape: one full release carries the node packages."""
    tag = f"v{version}"
    release = fetch(f"repos/{identity.repository}/releases/tags/{tag}", 30)
    require(release.get("tag_name") == tag and release.get("target_commitish") == identity.source
            and release.get("draft") is False and release.get("prerelease") is False
            and isinstance(release.get("published_at"), str) and release["published_at"],
            "existing release is not published for this exact source")
    withheld = f"Node packages ship inside this full release; there is no node-v{version} release for it."
    require(withheld in release.get("body", "").splitlines(),
            "release body does not declare the withheld node shape")
    try:
        fetch(f"repos/{identity.repository}/git/ref/tags/node-v{version}-{identity.source[:12]}", 30)
    except subprocess.CalledProcessError:
        pass
    else:
        raise ValueError("withheld release must not have a node-v tag")
    assets = release.get("assets")
    require(isinstance(assets, list) and len({a.get("name") for a in assets}) == len(assets)
            and all(a.get("state") == "uploaded" and re.fullmatch(r"sha256:[0-9a-f]{64}", a.get("digest") or "")
                    and type(a.get("size")) is int and a["size"] > 0 for a in assets),
            "withheld release asset metadata is incomplete or duplicated")
    remote = {a["name"]: a for a in assets}
    expected = set(FULL_BUNDLES) | {"gptadmin-checksums.txt", "gptadmin-release-matrix.json",
                                    "desktop-installers.json"}
    expected |= {f"gptadmin-node-{pair}.tar.gz{suffix}" for pair in ci.NODE_PAIRS
                 for suffix in ("", ".sha256")}
    manifest_asset = remote.get("desktop-installers.json")
    require(manifest_asset is not None and manifest_asset["size"] <= ci.desktop.MAX_MANIFEST_BYTES,
            "existing release is missing its bounded desktop manifest")
    data = fetch_asset(f"repos/{identity.repository}/releases/assets/{manifest_asset['id']}", 30)
    require(isinstance(data, bytes) and len(data) == manifest_asset["size"]
            and "sha256:" + hashlib.sha256(data).hexdigest() == manifest_asset["digest"],
            "downloaded desktop manifest digest or size differs from GitHub")
    manifest = ci.desktop.parse_json(data)
    public_files = ci.desktop.validate_manifest(manifest, identity.source, version)
    expected |= {item["file"] for item in public_files}
    for item in public_files:
        asset = remote.get(item["file"])
        require(asset is not None and asset["size"] == item["bytes"]
                and asset["digest"] == "sha256:" + item["sha256"],
                "published desktop asset differs from its verified manifest")
    checksums_asset = remote.get("gptadmin-checksums.txt")
    data = fetch_asset(f"repos/{identity.repository}/releases/assets/{checksums_asset['id']}", 30)
    entries = {}
    for line in data.decode("ascii").splitlines():
        parts = line.split("  ")
        require(len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0])
                and parts[1].startswith("build/"), "released checksum list has an unexpected line")
        entries[parts[1].split("/", 1)[1]] = parts[0]
    require(set(entries) == set(FULL_BUNDLES), "released checksum list differs from the bundle set")
    for name, digest in entries.items():
        require(remote[name]["digest"] == "sha256:" + digest,
                "released bundle differs from its checksum entry")
    for pair in ci.NODE_PAIRS:
        package = f"gptadmin-node-{pair}.tar.gz"
        sidecar = remote[f"{package}.sha256"]
        data = fetch_asset(f"repos/{identity.repository}/releases/assets/{sidecar['id']}", 30)
        parts = data.decode("ascii").strip().split("  ")
        require(len(parts) == 2 and parts[1] == package and re.fullmatch(r"[0-9a-f]{64}", parts[0]),
                "node sidecar has an unexpected line")
        require(remote[package]["digest"] == "sha256:" + parts[0],
                "node package differs from its released sidecar")
    require(set(remote) == expected, "existing release asset set is incomplete or duplicated")


def verify_bezhands_withheld_release(identity, version, fetch, fetch_asset):
    """Verify the renamed product's exact release assets and checksum-backed node bundles."""
    tag = f"v{version}"
    release = fetch(f"repos/{identity.repository}/releases/tags/{tag}", 30)
    require(release.get("tag_name") == tag and release.get("target_commitish") == identity.source
            and release.get("draft") is False and release.get("prerelease") is False
            and isinstance(release.get("published_at"), str) and release["published_at"],
            "existing release is not published for this exact source")
    lines = release.get("body", "").splitlines()
    require(f"Public source: {identity.source}" in lines, "release does not bind the exact public source")
    try:
        fetch(f"repos/{identity.repository}/git/ref/tags/node-v{version}-{identity.source[:12]}", 30)
    except subprocess.CalledProcessError:
        pass
    else:
        raise ValueError("withheld release must not have a node-v tag")
    verify_bezhands_release_assets(identity, version, release, fetch_asset)


def verify_bezhands_release_assets(identity, version, release, fetch_asset, *, verified_receipt=False):
    # The receipt path already verifies its exact Node route; historical
    # callers use the withheld wrapper with its unchanged tag gate.
    names = {
        *(f"bezhands-{platform}-{arch}-{edition}.{extension}"
          for platform, extension in (("windows", "zip"), ("macos", "tar.gz"),
                                      ("ubuntu", "tar.gz"), ("android", "tar.gz"))
          for arch in ("x64", "arm64") for edition in ("full", "client")),
        *(f"bezhands-full-{platform}-{arch}.tar.gz{suffix}"
          for platform in ("linux", "darwin") for arch in ("amd64", "arm64")
          for suffix in ("", ".sha256")),
        "bezhands-checksums.txt", "bezhands-release-matrix.json", "bezhands-desktop-installers.json",
    }
    assets = release.get("assets")
    require(isinstance(assets, list) and all(isinstance(a, dict) for a in assets)
            and len({a.get("name") for a in assets}) == len(assets),
            "existing release asset set is incomplete or duplicated")
    remote = {a["name"]: a for a in assets}
    require(names <= set(remote), "existing release is missing required assets")
    require(all(type(a.get("id")) is int and a["id"] > 0 for a in assets)
            and len({a["id"] for a in assets}) == len(assets),
            "existing release asset IDs are incomplete or duplicated")
    for name in names:
        asset = remote[name]
        require(asset.get("state") == "uploaded" and type(asset.get("size")) is int
                and asset["size"] > 0 and re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest", "")),
                "existing release asset metadata is incomplete")
    checksum_asset = remote["bezhands-checksums.txt"]
    checksums = fetch_asset(f"repos/{identity.repository}/releases/assets/{checksum_asset['id']}", 30)
    require(isinstance(checksums, bytes) and len(checksums) == checksum_asset["size"]
            and "sha256:" + hashlib.sha256(checksums).hexdigest() == checksum_asset["digest"],
            "downloaded release checksums differ from GitHub")
    entries = {}
    for line in checksums.decode("ascii").splitlines():
        parts = line.split("  ")
        require(len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0])
                and parts[1].startswith("build/"), "released checksum list has an unexpected line")
        entries[parts[1].split("/", 1)[1]] = parts[0]
    require(len(entries) == len(checksums.decode("ascii").splitlines()),
            "released checksum list contains duplicate names")
    core_bundles = {name for name in names if name.startswith("bezhands-")
                    and name.endswith((".tar.gz", ".zip"))
                    and not name.startswith("bezhands-full-")}
    require(set(entries) == core_bundles, "released checksum list differs from the bundle set")
    for name, checksum in entries.items():
        require(remote[name]["digest"] == "sha256:" + checksum,
                "released bundle differs from its checksum entry")
    manifest_asset = remote["bezhands-desktop-installers.json"]
    require(manifest_asset["size"] <= ci.desktop.MAX_MANIFEST_BYTES,
            "existing release is missing its bounded desktop manifest")
    manifest_data = fetch_asset(f"repos/{identity.repository}/releases/assets/{manifest_asset['id']}", 30)
    require(isinstance(manifest_data, bytes) and len(manifest_data) == manifest_asset["size"]
            and "sha256:" + hashlib.sha256(manifest_data).hexdigest() == manifest_asset["digest"],
            "downloaded desktop manifest digest or size differs from GitHub")
    manifest = ci.desktop.parse_json(manifest_data)
    public_files = ci.desktop.validate_manifest(
        manifest, identity.source, version, product_name="bezhands",
        attempt=identity.attempt if verified_receipt else None,
        attested_ad_hoc=verified_receipt)
    names |= {item["file"] for item in public_files}
    require(set(remote) == names, "existing release asset set is incomplete or duplicated")
    for item in public_files:
        asset = remote.get(item["file"])
        require(asset is not None and asset["size"] == item["bytes"]
                and asset["digest"] == "sha256:" + item["sha256"],
                "published desktop asset differs from its verified manifest")
    for platform in ("linux", "darwin"):
        for arch in ("amd64", "arm64"):
            name = f"bezhands-full-{platform}-{arch}.tar.gz"
            checksum_asset = remote[name + ".sha256"]
            sidecar_data = fetch_asset(f"repos/{identity.repository}/releases/assets/{checksum_asset['id']}", 30)
            require(isinstance(sidecar_data, bytes) and len(sidecar_data) == checksum_asset["size"]
                    and "sha256:" + hashlib.sha256(sidecar_data).hexdigest() == checksum_asset["digest"],
                    "downloaded node bundle sidecar digest or size differs from GitHub")
            parts = sidecar_data.decode("ascii").strip().split("  ")
            require(len(parts) == 2 and parts[1] == name and re.fullmatch(r"[0-9a-f]{64}", parts[0])
                    and remote[name]["digest"] == "sha256:" + parts[0],
                    "released node bundle differs from its sidecar")


def published_ci_run(release, sha, version):
    require(release.get('tag_name') == 'v' + version and release.get('target_commitish') == sha
            and release.get('draft') is False and release.get('prerelease') is False
            and bool(release.get('published_at')), 'release does not bind the exact stable source')
    lines = [line for line in release.get('body', '').splitlines() if line.startswith('Public CI run:')]
    require(len(lines) == 1, 'release must name exactly one approved Public CI run')
    match = re.fullmatch(r'Public CI run: ([1-9][0-9]*)', lines[0])
    require(match is not None, 'release has no valid approved Public CI run')
    return int(match[1])


def stable_source(main, version, read=get):
    """Resolve the version's exact stable commit against a pinned main observation."""
    require(re.fullmatch(r'[1-9][0-9]*', version) and re.fullmatch(r'[0-9a-f]{40}', main),
            'invalid release identity')
    main_ref = read('git/ref/heads/main')
    main_obj = main_ref.get('object') or {}
    require(main_ref.get('ref') == 'refs/heads/main' and main_obj.get('type') == 'commit'
            and main_obj.get('sha') == main,
            'stale public main')
    tag = 'v' + version
    ref = read('git/ref/tags/' + tag)
    obj = ref.get('object') or {}
    sha = obj.get('sha', '')
    require(ref.get('ref') == 'refs/tags/' + tag and obj.get('type') == 'commit'
            and isinstance(sha, str) and re.fullmatch(r'[0-9a-f]{40}', sha),
            'stable tag is not an exact commit')
    if sha != main:
        comparison = read(f'compare/{sha}...{main}')
        require(comparison.get('status') == 'ahead'
                and (comparison.get('base_commit') or {}).get('sha') == sha
                and (comparison.get('merge_base_commit') or {}).get('sha') == sha,
                'stable tag is not an ancestor of pinned public main')
    return sha


def verify(sha, version, read=get, fetch_asset=None, *, main_sha=None):
    fetch_asset = fetch_asset or ci.github_asset_bytes
    require(re.fullmatch(r'[1-9][0-9]*', version) and re.fullmatch(r'[0-9a-f]{40}', sha),
            'invalid release identity')
    require(stable_source(sha if main_sha is None else main_sha, version, read) == sha,
            'stable tag moved or disagrees with source')
    release = read('releases/tags/v' + version)
    run_id = published_ci_run(release, sha, version)
    receipt = None
    if attested_receipt.source_requires_receipt(sha, read):
        receipt, product, publisher = attested_receipt.consume(read, fetch_asset, release, sha, version, run_id)
    else:
        runs = page(read(f'actions/runs?head_sha={sha}&per_page=100'), 'workflow_runs')
        products = [r for r in runs if r['id'] == run_id]
        require(len(products) == 1, 'approved Public CI run is absent or ambiguous')
        product = products[0]
        publisher_rows = [r for r in runs if r['workflow_id'] == 407620373 and r['conclusion'] == 'success']
        require(len(publisher_rows) == 1, 'successful official publisher is absent or ambiguous')
        publisher = publisher_rows[0]
    identity = ci.Identity(ci.PUBLIC_REPOSITORY, 1235588595, sha, run_id, product['run_attempt'])
    require(product.get('workflow_id') == PRODUCT_WORKFLOW_ID and type(identity.attempt) is int and identity.attempt > 0,
            'approved run is not an exact Public Product CI attempt')
    branch = product['head_branch']
    manual = product['event'] == 'workflow_dispatch' and (receipt is None or branch != 'main')
    if receipt is None:
        if manual:
            require(branch == 'release/' + version and product['path'] == ci.WORKFLOW_PATH
                    and product['name'] == 'Public Product CI'
                    and all(product[k]['id'] == identity.repository_id and
                            product[k]['full_name'] == identity.repository
                            for k in ('repository', 'head_repository')),
                    'foreign manual Public Product CI run')
        else:
            ci.validate_run(product, identity)
    require(re.fullmatch(r'.*\nSource-Commit: [a-f0-9]{40}\s*', product['head_commit']['message'], re.S)
            and product['head_commit']['id'] == sha, 'missing snapshot provenance')
    require(publisher['path'] == '.github/workflows/publish-full-release.yml'
            and publisher['event'] == 'workflow_dispatch' and publisher['head_branch'] == 'main'
            and all(publisher[k]['id'] == identity.repository_id and
                    publisher[k]['full_name'] == identity.repository for k in ('repository', 'head_repository')),
            'foreign publisher')
    verify_exact_run(read, product, sha)
    verify_exact_run(read, publisher, sha)
    product_jobs = verify_run_jobs(read, product, 'Public product CI gate', product=True, manual=manual)
    publisher_jobs = verify_run_jobs(read, publisher, 'Verify and publish the complete release')
    if receipt is None:
        artifacts = page(read(f'actions/runs/{identity.run_id}/artifacts?per_page=100'), 'artifacts')
        verify_ci_run_artifacts(artifacts, identity, branch=branch, manual=manual)
    else:
        attested_receipt.verify_required_jobs(product_jobs, publisher_jobs, receipt['node_route']['kind'])
    private = product['head_commit']['message'].split('Source-Commit: ')[-1].strip()
    def evidence(path, timeout):
        result = release if path == REPO + 'releases/tags/v' + version else read(path.removeprefix(REPO))
        if path == REPO + 'releases/tags/v' + version:
            lines = result['body'].splitlines()
            for key, value in [('Public source', sha), ('Source-Commit', private), ('Public CI run', identity.run_id)]:
                require([line for line in lines if line.startswith(key + ':')] == [f'{key}: {value}'],
                        'release provenance mismatch')
        return result
    release_assets = evidence(REPO + 'releases/tags/v' + version, 30).get('assets', [])
    verify_asset_names = {asset.get('name') for asset in release_assets if isinstance(asset, dict)}
    if receipt is not None:
        require('bezhands-checksums.txt' in verify_asset_names, 'attested source requires the BezHands asset format')
        verify_bezhands_release_assets(identity, int(version), release, fetch_asset, verified_receipt=True)
    elif 'bezhands-checksums.txt' in verify_asset_names:
        verify_bezhands_withheld_release(identity, int(version), evidence, fetch_asset)
    else:
        verify_withheld_release(identity, int(version), evidence, fetch_asset)
    return [identity.run_id, identity.attempt, publisher['id'], publisher['run_attempt']]

RELEVANT = ("VERSION", "deploy/server01/gptadmin_hub_standby/", "go-hub/",
            "go-shellmcp/", "scripts/export_haos_app_repository.sh",
            "scripts/gptadmin_failover_watchdog.py", "scripts/gptadmin_failover_proxy.py",
            "scripts/gptadmin_frpc_processes.py")


def relevant_tree(repo, source):
    require(re.fullmatch('[a-f0-9]{40}', source), 'invalid revision')
    raw = subprocess.check_output(["git", "-C", str(repo), "ls-tree", "-r", "-z",
                                   source, "--", *RELEVANT], timeout=30)
    if not raw:
        raise ValueError("empty relevant source")
    return hashlib.sha1(raw).hexdigest()


def git(*args, cwd='.'):
    return subprocess.check_output(['git', *args], cwd=cwd, timeout=120, text=True).strip()


def current(repo, label, expected=None):
    sha, ref = git('ls-remote', 'origin', 'refs/heads/main', cwd=repo).split()
    if expected is None:
        expected = git('rev-parse', 'HEAD', cwd=repo)
    require(ref == 'refs/heads/main' and sha == expected, label + ' main moved')


def require_source_tree(stable, main):
    if stable == main:
        return
    names = subprocess.check_output(
        ['git', '-C', str(SOURCE), 'diff', '--name-only', '--no-renames',
         '-z', stable, main, '--'], timeout=30)
    require(set(names.rstrip(b'\0').split(b'\0')) == {DEV_PUBLICATION_WORKFLOW},
            'public main contains changes beyond the dev publication workflow')


def pin_source():
    current(SOURCE, 'public')
    main = git('rev-parse', 'HEAD', cwd=SOURCE)
    version = (SOURCE / 'VERSION').read_text().strip()
    stable = stable_source(main, version)
    if stable != main:
        git('fetch', '--no-tags', '--depth=1', 'origin', stable, cwd=SOURCE)
    require_source_tree(stable, main)
    git('update-ref', MAIN_ANCHOR, main, cwd=SOURCE)
    git('checkout', '--detach', stable, cwd=SOURCE)
    require(git('rev-parse', 'HEAD', cwd=SOURCE) == stable
            and (SOURCE / 'VERSION').read_text().strip() == version,
            'stable checkout identity mismatch')
    return main, stable, version


def digest(value):
    require(re.fullmatch('sha256:[a-f0-9]{64}', value), 'invalid image digest')
    return value


def inspect(ref):
    p = subprocess.run(['docker', 'buildx', 'imagetools', 'inspect', IMAGE + ref,
                        '--format', '{{json .Manifest.Digest}}'], text=True, capture_output=True, timeout=60)
    if p.returncode and ('manifest unknown' in p.stderr.lower() or
                         (IMAGE + ref + ': not found') in p.stderr):
        return None
    p.check_returncode()
    return digest(json.loads(p.stdout))


def reconcile(version, expected, lookup, tag, guard):
    expected = digest(expected)
    require(lookup('@' + expected) == expected, 'unverified registry digest')
    for name in (version, 'latest'):
        guard()
        found = lookup(':' + name)
        if found == expected:
            continue
        require(name == 'latest' or found is None, 'immutable image collision')
        tag(name, expected)
        require(lookup(':' + name) == expected, 'registry readback mismatch')


def promote(name, expected):
    subprocess.run(['docker', 'buildx', 'imagetools', 'create', '--tag', IMAGE + ':' + name,
                    IMAGE + '@' + expected], check=True, timeout=120)


def guard():
    fence(get)
    current('.', 'destination')
    main = git('rev-parse', MAIN_ANCHOR, cwd=SOURCE)
    current(SOURCE, 'public', main)
    sha = git('rev-parse', 'HEAD', cwd=SOURCE)
    require(not git('status', '--porcelain', '--untracked-files=all', cwd=SOURCE),
            'stable checkout is not clean')
    version = (SOURCE / 'VERSION').read_text().strip()
    require(stable_source(main, version) == sha, 'stable tag moved or disagrees with checkout')
    require_source_tree(sha, main)


def payload(root):
    files = {}
    for name in PAYLOAD:
        path = root / name
        require(path.exists(), 'incomplete app export')
        for item in [path, *path.rglob('*')]:
            require(not item.is_symlink(), 'unexpected link')
            if item.is_file() and item.name != 'SOURCE.json':
                files[str(item.relative_to(root))] = (item.read_bytes(), item.stat().st_mode & 0o111)
    return files


def prepare(tmp):
    fence(get)
    current('.', 'destination')
    main, sha, version = pin_source()
    guard()
    previous = json.loads(Path('SOURCE.json').read_text())
    old = previous['source_ref']
    require(re.fullmatch('[a-f0-9]{40}', old), 'invalid installed source')
    if old != sha:
        git('fetch', '--no-tags', '--depth=1', 'origin', old, cwd=SOURCE)
    before, after = (relevant_tree(SOURCE, rev) for rev in (old, sha))
    receipt = Path('IMAGE.json')
    if receipt.exists():
        saved = json.loads(receipt.read_text())
        require(saved['source'] == previous, 'receipt source mismatch')
        expected = digest(saved['digest'])
        complete = inspect(':' + previous['app_version']) == expected and inspect(':latest') == expected
        if not complete and old != sha:
            raise ValueError('incomplete previous release: recover before advancing source')
        if before == after and complete:
            require(previous['node_version'] == version, 'installed version mismatch')
            return 'unchanged'
    elif before == after and old != sha:
        require(previous['node_version'] == version and inspect(':' + previous['app_version']), 'missing legacy image')
        return 'unchanged'
    ids = verify(sha, version, main_sha=main)
    out = tmp / 'gptadmin-haos-addons'
    subprocess.run(['bash', 'scripts/export_haos_app_repository.sh', '--output', str(out),
                    '--source-ref', sha], cwd=SOURCE, check=True, timeout=60, env={'PATH': os.environ['PATH']})
    meta = json.loads((out / 'SOURCE.json').read_text())
    require(meta == dict(source_ref=sha, app_version='1.0.' + version, node_version=version,
                         architecture='aarch64', image=IMAGE), 'export identity mismatch')
    same = payload(out) == payload(Path('.'))
    require(int(version) >= int(previous['node_version']), 'version regression')
    if int(version) == int(previous['node_version']):
        require(before == after and same and previous == {**meta, 'source_ref': old}, 'version collision')
        if receipt.exists():
            require(saved['runs'] == ids, 'receipt CI attempt changed')
            reconcile(previous['app_version'], saved['digest'], inspect, promote, guard)
        else:
            require(inspect(':' + previous['app_version']), 'missing legacy image receipt')
        return 'unchanged'
    (tmp / 'runs.json').write_text(json.dumps(ids))
    for name in PAYLOAD:
        if name == APP:
            shutil.rmtree(name)
            shutil.copytree(out / name, name)
        else:
            shutil.copyfile(out / name, name)
    return 'publish'


def record(tmp):
    meta = json.loads(Path('SOURCE.json').read_text())
    expected = digest(json.loads((tmp / 'haos-image-metadata.json').read_text())['containerimage.digest'])
    require(inspect('@' + expected) == expected and inspect(':' + meta['app_version']) is None,
            'missing digest or immutable version collision')
    ids = verify(meta['source_ref'], meta['node_version'],
                 main_sha=git('rev-parse', MAIN_ANCHOR, cwd=SOURCE))
    require(ids == json.loads((tmp / 'runs.json').read_text()), 'CI attempt changed')
    Path('IMAGE.json').write_text(json.dumps(dict(source=meta, digest=expected, runs=ids), indent=2) + '\n')
    git('add', '--', *PAYLOAD, 'IMAGE.json')
    guard()
    git('-c', 'user.name=github-actions[bot]', '-c', 'user.email=41898282+github-actions[bot]@users.noreply.github.com',
        'commit', '-m', 'Sync HAOS ' + meta['app_version'])
    git('push', 'origin', 'HEAD:refs/heads/main')
    reconcile(meta['app_version'], expected, inspect, promote, guard)


if __name__ == '__main__':
    tmp = Path(os.environ['RUNNER_TEMP'])
    if sys.argv[1:] == ['prepare']:
        result = prepare(tmp)
        with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
            print('result=' + result, file=output)
    elif sys.argv[1:] == ['promote']:
        record(tmp)
    elif sys.argv[1:] == ['guard']:
        guard()
    else:
        raise SystemExit('expected prepare, guard or promote')
