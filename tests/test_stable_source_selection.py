"""End-to-end source selection using local Git and a synthetic release API."""
import json
import subprocess

import pytest

import haos_pull_provenance as provenance
import test_withheld_provenance as evidence


def git(repo, *args):
    return subprocess.check_output(
        ['git', '-C', str(repo), *args], text=True, stderr=subprocess.DEVNULL,
    ).strip()


def repository(path):
    path.mkdir()
    git(path, 'init', '-b', 'main')
    git(path, 'config', 'user.name', 'test')
    git(path, 'config', 'user.email', 'test@example.invalid')
    remote = path.with_name(path.name + '.git')
    remote.mkdir()
    git(remote, 'init', '--bare', '-b', 'main')
    git(path, 'remote', 'add', 'origin', remote.as_uri())


def write(repo, name, data):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)


def commit(repo, message):
    git(repo, 'add', '.')
    git(repo, 'commit', '-m', message)
    return git(repo, 'rev-parse', 'HEAD')


EXPORT = '''#!/bin/sh
set -eu
test "$1" = --output
test "$3" = --source-ref
test "$(git rev-parse HEAD)" = "$4"
mkdir -p "$2/gptadmin_hub_standby"
printf 'app' > "$2/gptadmin_hub_standby/config.yaml"
printf 'readme' > "$2/README.md"
printf 'repository' > "$2/repository.yaml"
python3 - "$2" "$4" "$(cat VERSION)" <<'PYTHON'
import json, sys
from pathlib import Path
dest, sha, version = sys.argv[1:]
Path(dest, 'SOURCE.json').write_text(json.dumps(dict(
    source_ref=sha, app_version='1.0.' + version, node_version=version,
    architecture='aarch64', image='ghcr.io/megamen32/gptadmin-haos-addons')))
PYTHON
'''


def world(tmp_path, monkeypatch, changed_path='.github/workflows/publish-dev-release.yml'):
    destination = tmp_path / 'destination'
    repository(destination)
    source = destination / 'gptadmin-source'
    repository(source)
    version = evidence.VERSION
    write(source, 'VERSION', str(int(version) - 1))
    write(source, 'scripts/export_haos_app_repository.sh', EXPORT)
    old = commit(source, 'old published source')
    write(source, 'VERSION', version)
    stable = commit(source, 'stable release')
    if changed_path:
        write(source, changed_path, 'new content after stable release')
        main = commit(source, 'public main administratively advanced')
    else:
        main = stable
    git(source, 'push', 'origin', 'main')
    write(destination, 'SOURCE.json', json.dumps(dict(
        source_ref=old, app_version='1.0.' + str(int(version) - 1),
        node_version=str(int(version) - 1), architecture='aarch64',
        image=provenance.IMAGE)))
    write(destination, 'README.md', 'previous')
    write(destination, 'repository.yaml', 'previous')
    write(destination, 'gptadmin_hub_standby/config.yaml', 'previous')
    git(destination, 'add', 'SOURCE.json', 'README.md', 'repository.yaml',
        'gptadmin_hub_standby/config.yaml')
    git(destination, 'commit', '-m', 'old app')
    git(destination, 'push', 'origin', 'main')

    monkeypatch.setattr(evidence, 'SHA', stable)
    original, fetch_asset = evidence.build_world()
    state = {'main': main, 'tag': stable, 'comparison': 'ahead'}

    def read(path, timeout=30):
        path = path.removeprefix(provenance.REPO)
        if path == 'git/ref/heads/main':
            return {'ref': 'refs/heads/main', 'object': {'type': 'commit', 'sha': state['main']}}
        if path == 'git/ref/tags/v' + version:
            return {'ref': 'refs/tags/v' + version, 'object': {'type': 'commit', 'sha': state['tag']}}
        if path.startswith('compare/'):
            assert path == f'compare/{state["tag"]}...{state["main"]}'
            return {'status': state['comparison'], 'base_commit': {'sha': state['tag']},
                    'merge_base_commit': {'sha': state['tag']}}
        return original(path, timeout)

    monkeypatch.setattr(provenance.ci, 'github_get', read)
    monkeypatch.setattr(provenance.ci, 'github_asset_bytes', fetch_asset)
    monkeypatch.chdir(destination)
    stage = tmp_path / 'stage'
    stage.mkdir()
    return source, stage, stable, main, state


@pytest.mark.parametrize('changed_path', [None, '.github/workflows/publish-dev-release.yml'])
def test_prepare_exports_the_exact_stable_source(tmp_path, monkeypatch, changed_path):
    source, stage, stable, main, _ = world(tmp_path, monkeypatch, changed_path)
    assert provenance.prepare(stage) == 'publish'
    assert git(source, 'rev-parse', 'HEAD') == stable
    assert json.loads((stage / 'gptadmin-haos-addons/SOURCE.json').read_text())['source_ref'] == stable
    assert json.loads((stage / 'runs.json').read_text()) == [
        evidence.PRODUCT_RUN, evidence.PRODUCT_ATTEMPT,
        evidence.PUBLISHER_RUN, evidence.PUBLISHER_ATTEMPT]
    provenance.guard()


@pytest.mark.parametrize('changed_path', ['README.md', '.github/workflows/other.yml', 'go-hub/main.go'])
def test_prepare_refuses_unrelated_main_changes(tmp_path, monkeypatch, changed_path):
    _, stage, _, _, _ = world(tmp_path, monkeypatch, changed_path)
    with pytest.raises(ValueError):
        provenance.prepare(stage)
    assert not (stage / 'runs.json').exists()


def test_prepare_refuses_a_tag_not_ancestral_to_main(tmp_path, monkeypatch):
    _, stage, _, _, state = world(tmp_path, monkeypatch)
    state['comparison'] = 'diverged'
    with pytest.raises(ValueError):
        provenance.prepare(stage)
    assert not (stage / 'runs.json').exists()


@pytest.mark.parametrize('changed', ['main', 'tag'])
def test_guard_refuses_a_changed_pinned_source(tmp_path, monkeypatch, changed):
    _, stage, _, _, state = world(tmp_path, monkeypatch)
    assert provenance.prepare(stage) == 'publish'
    state[changed] = 'a' * 40
    with pytest.raises(ValueError):
        provenance.guard()


def test_guard_refuses_a_dirty_stable_checkout(tmp_path, monkeypatch):
    source, stage, _, _, _ = world(tmp_path, monkeypatch)
    assert provenance.prepare(stage) == 'publish'
    write(source, 'scripts/export_haos_app_repository.sh', 'unverified content')
    with pytest.raises(ValueError):
        provenance.guard()
