"""Synthetic GitHub API and verifier response fixtures; no actual attestation."""
import copy
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

import haos_pull_provenance as provenance

SHA = "a" * 40
PRIVATE = "b" * 40
VERSION = "1281"
REPO = "megamen32/bezhands"
REPO_ID = 1235588595
CI, CI_ATTEMPT, PUBLISHER, PUB_ATTEMPT = 11, 2, 22, 3
WORKFLOW = ".github/workflows/publish-full-release.yml"
PREDICATE = f"https://github.com/{REPO}/attestations/release-provenance/v1"
MATRIX = "bezhands-release-matrix.json"
ROOT_TREE, TOOLS_TREE = "c" * 40, "d" * 40
FULL_PAIRS = tuple(f"{platform}_{arch}" for platform in ("linux", "darwin", "windows", "android")
                   for arch in ("amd64", "arm64"))
NODE_PAIRS = tuple(f"{platform}-{arch}" for platform in ("linux", "darwin")
                   for arch in ("amd64", "arm64"))
BUNDLES = tuple(
    f"bezhands-{platform}-{arch}-{edition}.{extension}"
    for platform, extension in (("windows", "zip"), ("macos", "tar.gz"),
                                ("ubuntu", "tar.gz"), ("android", "tar.gz"))
    for arch in ("x64", "arm64") for edition in ("full", "client"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exact_run(run_id, attempt, workflow_id, path, event, name):
    return {"id": run_id, "run_attempt": attempt, "workflow_id": workflow_id,
            "path": path, "event": event, "name": name, "head_branch": "main",
            "head_sha": SHA, "status": "completed", "conclusion": "success",
            "head_commit": {"id": SHA, "message": f"Release {VERSION}\n\nSource-Commit: {PRIVATE}"},
            **{part: {"id": REPO_ID, "full_name": REPO} for part in ("repository", "head_repository")}}


def jobs(run, names):
    return [{"name": name, "run_id": run["id"], "run_attempt": run["run_attempt"],
             "head_sha": SHA, "status": "completed", "conclusion": "success", "steps": [
                 {"name": step, "status": "completed", "conclusion": outcome}
                 for step, outcome in steps]}
            for name, steps in names]


def world(monkeypatch, route="withheld"):
    data = {}
    assets = []

    def add(name, payload):
        aid = 1000 + len(assets)
        data[aid] = payload
        row = {"id": aid, "name": name, "size": len(payload),
               "digest": "sha256:" + digest(payload), "state": "uploaded"}
        assets.append(row)
        return row

    matrix_entries = []
    for name in BUNDLES:
        payload = name.encode()
        row = add(name, payload)
        parts = name.split("-")
        edition = parts[-1].split(".")[0]
        matrix_entries.append({"file": name, "platform": parts[1], "arch": parts[2], "edition": edition,
                               "sha256": digest(payload), "size": len(payload)})
    add("bezhands-checksums.txt", "".join(
        f"{row['sha256']}  build/{row['file']}\n" for row in matrix_entries).encode())
    node_entries, node_assets = [], []
    for pair in NODE_PAIRS:
        name = f"bezhands-full-{pair}.tar.gz"
        payload = name.encode()
        node_assets.append(add(name, payload))
        node_assets.append(add(name + ".sha256", f"{digest(payload)}  {name}\n".encode()))
        platform, arch = pair.split("-")
        node_entries.append({"file": name, "platform": platform, "arch": arch,
                             "sha256": digest(payload)})
    matrix_data = json.dumps({"schema": "gptadmin.release-matrix/v2", "build_version": int(VERSION),
                              "git_commit": SHA, "artifacts": matrix_entries,
                              "node_artifacts": node_entries}).encode()
    add(MATRIX, matrix_data)

    def file(name, payload):
        return {"file": name, "sha256": digest(payload), "bytes": len(payload)}

    windows = b"windows"
    macos = b"macos"
    windows_files = [file("bezhands-setup.exe", windows),
                     file("bezhands-setup.exe.sha256", b"checksum"),
                     file("bezhands-setup.exe.build.json", b"{}")]
    for item, payload in zip(windows_files, (windows, b"checksum", b"{}")):
        add(item["file"], payload)
    # The exact upstream future producer publishes the ad-hoc DMG and its
    # checksum, but does not publish its build-result metadata.
    add("bezhands-macos.dmg", macos)
    add("bezhands-macos.dmg.sha256", b"checksum")
    manifest = {"schema": "gptadmin.desktop-installers/v1", "source_commit": SHA, "build_version": int(VERSION),
        "ci_attempt": CI_ATTEMPT, "installers": {
            "windows": {"status": "ready", "version": f"1.0.{VERSION}.0",
                        "ci_artifact": f"native-windows-{SHA}-attempt-{CI_ATTEMPT}",
                        "artifact": "bezhands-setup.exe", "files": windows_files,
                        "build": {"source_commit": SHA, "build_version": int(VERSION),
                                  "format": "gptadmin.native-installer/v1", "platform": "windows",
                                  "version": f"1.0.{VERSION}.0", "sha256": digest(windows),
                                  "bytes": len(windows)}},
            "macos": {"status": "ad-hoc", "version": f"1.0.{VERSION}",
                      "ci_artifact": f"native-macos-{SHA}-attempt-{CI_ATTEMPT}",
                      "artifact": "bezhands-macos.dmg",
                      "files": [file("bezhands-macos.dmg", macos), file("bezhands-macos.dmg.sha256", b"checksum"),
                                file("build-result.json", b"{}")],
                      "build": {"schema": "gptadmin.macos-installer/v1", "version": f"1.0.{VERSION}",
                                "architectures": ["arm64", "x86_64"], "release_ready": False,
                                "signing": "ad-hoc-candidate", "artifact": "bezhands-macos.dmg",
                                "source_commit": SHA, "build_version": int(VERSION),
                                "sha256": digest(macos), "bytes": len(macos)}}}}
    add("bezhands-desktop-installers.json", json.dumps(manifest).encode())
    release = {"id": 31, "tag_name": "v" + VERSION, "target_commitish": SHA,
               "draft": False, "prerelease": False, "published_at": "2027-01-01T00:00:00Z",
               "body": f"Public source: {SHA}\nSource-Commit: {PRIVATE}\nPublic CI run: {CI}\n",
               "assets": assets}
    node_tag = f"node-v{VERSION}-{SHA[:12]}"
    node_release = {"id": 32, "tag_name": node_tag, "target_commitish": SHA,
                    "draft": False, "prerelease": False, "published_at": "2027-01-01T00:00:00Z",
                    "assets": [{**row, "id": row["id"] + 100} for row in node_assets]}
    records = [{"name": row["name"], "digest": row["digest"], "size": row["size"]} for row in assets]
    route_record = {"kind": "withheld"} if route == "withheld" else {
        "kind": "published", "tag": node_tag, "commit": SHA, "release_id": 32,
        "assets": [{"name": row["name"], "digest": row["digest"], "size": row["size"], "id": row["id"]}
                   for row in node_release["assets"]]}
    inputs = []
    names = [(f"gptadmin-full-{pair}-{SHA}-{CI_ATTEMPT}", "full") for pair in FULL_PAIRS]
    names += [(f"native-{platform}-{SHA}-attempt-{CI_ATTEMPT}", "desktop") for platform in ("windows", "macos")]
    if route == "withheld":
        names += [(f"gptadmin-node-{pair}-{SHA}-{CI_ATTEMPT}", "node") for pair in NODE_PAIRS]
    for i, (name, role) in enumerate(names, 1):
        inputs.append({"id": i, "name": name, "role": role, "attempt": CI_ATTEMPT,
                       "digest": "sha256:" + digest(name.encode()), "size": 20})
    receipt = {"schema": "bezhands.release-provenance/v1", "repository": {"name": REPO, "id": REPO_ID},
        "release": {"tag": "v" + VERSION, "commit": SHA, "version": int(VERSION)},
        "ci": {"workflow": ".github/workflows/public-ci.yml", "workflow_id": 381556670,
               "run_id": CI, "attempt": CI_ATTEMPT, "event": "push", "branch": "main"},
        "publisher": {"workflow": WORKFLOW, "workflow_id": 407620373, "ref": "refs/heads/main",
                      "commit": SHA, "run_id": PUBLISHER, "attempt": PUB_ATTEMPT},
        "node_route": route_record, "ci_artifacts": inputs, "assets": records,
        "verified_manifest": {"name": "manifest.json", "size": 20, "digest": "sha256:" + "d" * 64}}
    product = exact_run(CI, CI_ATTEMPT, 381556670, ".github/workflows/public-ci.yml", "push", "Public Product CI")
    publisher = exact_run(PUBLISHER, PUB_ATTEMPT, 407620373, WORKFLOW, "workflow_dispatch", "Publish verified full release")
    runtime_steps = [(s, "success") for s in ("Verify the exact Node package before runtime acceptance",
                     "Verify the accepted Node package is unchanged", "Retain exact runtime acceptance receipt")]
    product_jobs = jobs(product, [
        ("Public product CI gate", [("Verify all Linux Node gates exercised the exact immutable archive", "success")]),
        ("Verify both macOS ShellMCP release packages", []),
        *[(f"Release bundles ({pair})", [("Check the exact release Ubuntu package through its lifecycle", "success")]
           if pair == "linux_amd64" else []) for pair in FULL_PAIRS],
        ("Desktop installers / Windows native installer", []), ("Desktop installers / macOS native installer", []),
        *[(f"Linux Node runtime acceptance ({suite})", runtime_steps) for suite in ("general", "ordered", "restart-upgrade")]])
    publisher_jobs = jobs(publisher, [
        ("Select exact successful Public Product CI artifacts",
         [("Verify CI identity and select all immutable artifact IDs", "success")]),
        ("Verify and publish the complete release", [
         ("Download exact Node packages from CI when the Node release is withheld",
          "success" if route == "withheld" else "skipped"),
         *[(name, "success") for name in ("Download complete release shards from the exact CI attempt",
         "Download native desktop artifacts from the exact CI attempt", "Verify public source, CI, Source-Commit and matching Node release",
         "Assemble and verify all 16 exact-source release bundles", "Prepare exact release provenance receipt",
         "Attest exact release provenance receipt", "Publish verified assets without changing latest")]])])
    cert = {"issuer": "https://token.actions.githubusercontent.com",
            "sourceRepositoryURI": f"https://github.com/{REPO}", "sourceRepositoryIdentifier": str(REPO_ID),
            "sourceRepositoryDigest": SHA, "sourceRepositoryRef": "refs/heads/main",
            "sourceRepositoryVisibilityAtSigning": "public",
            "buildSignerURI": f"https://github.com/{REPO}/{WORKFLOW}@refs/heads/main",
            "buildSignerDigest": SHA,
            "runInvocationURI": f"https://github.com/{REPO}/actions/runs/{PUBLISHER}/attempts/{PUB_ATTEMPT}",
            "runnerEnvironment": "github-hosted", "buildTrigger": "workflow_dispatch"}
    verified = [{"verificationResult": {"signature": {"certificate": cert},
        "verifiedTimestamps": [{"type": "Tlog"}],
        "statement": {"predicateType": PREDICATE, "predicate": receipt,
                      "subject": [{"name": MATRIX, "digest": {"sha256": digest(matrix_data)}}]}}}]
    state = {"receipt": receipt, "cert": cert, "verified": verified, "release": release,
             "product": product, "publisher": publisher, "publisher_jobs": publisher_jobs,
             "metadata": {}, "calls": [], "verifier_absent": False, "matrix_data": matrix_data,
             "node_release": node_release, "data": data}

    def missing():
        raise subprocess.CalledProcessError(1, ["gh", "api"], stderr="gh: Not Found (HTTP 404)")

    def read(path, timeout=30):
        state["calls"].append(path)
        if path == "git/ref/heads/main":
            return {"ref": "refs/heads/main", "object": {"type": "commit", "sha": SHA}}
        if path == "git/ref/tags/v" + VERSION:
            return {"ref": "refs/tags/v" + VERSION, "object": {"type": "commit", "sha": SHA}}
        if path == "git/commits/" + SHA:
            return {"sha": SHA, "tree": {"sha": ROOT_TREE}}
        if path == "git/trees/" + ROOT_TREE:
            return {"sha": ROOT_TREE, "truncated": False, "tree": [{"path": "tools", "type": "tree", "mode": "040000", "sha": TOOLS_TREE}]}
        if path == "git/trees/" + TOOLS_TREE:
            return {"sha": TOOLS_TREE, "truncated": False, "tree": [{"path": "release_receipt.py", "type": "blob", "mode": "100644", "sha": "e" * 40}]}
        if path == "releases/tags/v" + VERSION:
            return release
        if path == f"git/ref/tags/{node_tag}":
            if route == "withheld":
                missing()
            return {"ref": f"refs/tags/{node_tag}", "object": {"type": "commit", "sha": SHA}}
        if path == f"releases/tags/{node_tag}":
            if route == "withheld":
                missing()
            return node_release
        if path == f"actions/runs/{CI}/attempts/{CI_ATTEMPT}":
            return product
        if path == f"actions/runs/{PUBLISHER}/attempts/{PUB_ATTEMPT}":
            return publisher
        if path == f"actions/runs/{CI}/attempts/{CI_ATTEMPT}/jobs?per_page=100":
            return {"total_count": len(product_jobs), "jobs": product_jobs}
        if path == f"actions/runs/{PUBLISHER}/attempts/{PUB_ATTEMPT}/jobs?per_page=100":
            return {"total_count": len(publisher_jobs), "jobs": publisher_jobs}
        if path.startswith("actions/artifacts/"):
            row = state["metadata"].get(int(path.rsplit("/", 1)[1]))
            if row is None:
                missing()
            if isinstance(row, Exception):
                raise row
            return row
        # The old/current run listing can now refer to unrelated reruns.
        if path.startswith("actions/runs?head_sha="):
            return {"total_count": 2, "workflow_runs": [
                {**product, "run_attempt": 99}, {**publisher, "run_attempt": 99}]}
        raise AssertionError("unexpected read: " + path)

    def fetch_asset(path, timeout):
        aid = int(path.rsplit("/", 1)[1])
        return data[aid]

    def verifier(cmd, **kwargs):
        assert cmd[:3] == ["gh", "attestation", "verify"]
        assert Path(cmd[3]).name == MATRIX and Path(cmd[3]).read_bytes() == matrix_data
        for flag, value in (("--repo", REPO), ("--signer-workflow", f"{REPO}/{WORKFLOW}"),
                            ("--signer-digest", SHA), ("--source-digest", SHA),
                            ("--source-ref", "refs/heads/main"), ("--predicate-type", PREDICATE)):
            assert cmd[cmd.index(flag) + 1] == value
        assert "--deny-self-hosted-runners" in cmd and "--bundle" not in cmd
        if state["verifier_absent"]:
            raise FileNotFoundError("gh attestation verifier unavailable")
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(verified), stderr="")

    monkeypatch.setattr(subprocess, "run", verifier)
    return state, read, fetch_asset


@pytest.mark.parametrize("route", ["withheld", "published"])
def test_expired_intermediates_require_verified_receipt_and_exact_attempts(monkeypatch, route):
    state, read, fetch_asset = world(monkeypatch, route)
    assert provenance.verify(SHA, VERSION, read, fetch_asset) == [CI, CI_ATTEMPT, PUBLISHER, PUB_ATTEMPT]
    assert not any(path.startswith("actions/runs?head_sha=") for path in state["calls"])
    assert any(path == f"actions/runs/{PUBLISHER}/attempts/{PUB_ATTEMPT}" for path in state["calls"])


@pytest.mark.parametrize("fault", ["verifier absent", "wrong signer", "wrong run", "wrong attempt",
                                  "wrong subject", "wrong route", "changed asset", "wrong input attempt",
                                  "failed publisher", "failed attestation step"])
def test_future_receipt_refuses_bad_proof_without_historical_fallback(monkeypatch, fault):
    state, read, fetch_asset = world(monkeypatch)
    if fault == "verifier absent":
        state["verifier_absent"] = True
    elif fault == "wrong signer":
        state["cert"]["buildSignerURI"] = "https://github.com/other/workflow"
    elif fault == "wrong run":
        state["cert"]["runInvocationURI"] = f"https://github.com/{REPO}/actions/runs/999/attempts/{PUB_ATTEMPT}"
    elif fault == "wrong attempt":
        state["cert"]["runInvocationURI"] = f"https://github.com/{REPO}/actions/runs/{PUBLISHER}/attempts/99"
    elif fault == "wrong subject":
        state["verified"][0]["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
    elif fault == "wrong route":
        state["receipt"]["node_route"]["kind"] = "published"
    elif fault == "changed asset":
        state["receipt"]["assets"][0]["digest"] = "sha256:" + "0" * 64
    elif fault == "wrong input attempt":
        state["receipt"]["ci_artifacts"][0]["attempt"] = 1
    elif fault == "failed publisher":
        state["publisher"]["conclusion"] = "failure"
    else:
        state["publisher_jobs"][1]["steps"][-2]["conclusion"] = "failure"
    with pytest.raises(ValueError):
        provenance.verify(SHA, VERSION, read, fetch_asset)



def retained_metadata(row):
    return {"id": row["id"], "name": row["name"], "digest": row["digest"],
            "size_in_bytes": row["size"], "expired": True,
            "workflow_run": {"id": CI, "repository_id": REPO_ID, "head_repository_id": REPO_ID,
                             "head_branch": "main", "head_sha": SHA}}


def test_expired_but_retained_metadata_must_match_authenticated_receipt(monkeypatch):
    state, read, fetch_asset = world(monkeypatch)
    row = state["receipt"]["ci_artifacts"][0]
    state["metadata"][row["id"]] = retained_metadata(row)
    assert provenance.verify(SHA, VERSION, read, fetch_asset) == [CI, CI_ATTEMPT, PUBLISHER, PUB_ATTEMPT]
    state["metadata"][row["id"]]["digest"] = "sha256:" + "f" * 64
    with pytest.raises(ValueError, match="retained input metadata differs"):
        provenance.verify(SHA, VERSION, read, fetch_asset)


@pytest.mark.parametrize("status", [403, 429, 503])
def test_intermediate_api_refusal_is_not_absence_even_with_attestation(monkeypatch, status):
    state, read, fetch_asset = world(monkeypatch)
    aid = state["receipt"]["ci_artifacts"][0]["id"]
    state["metadata"][aid] = subprocess.CalledProcessError(1, ["gh", "api"], stderr=f"gh: Error (HTTP {status})")
    with pytest.raises(subprocess.CalledProcessError):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_wrong_matrix_bytes_fail_before_attestation(monkeypatch):
    state, read, fetch_asset = world(monkeypatch)
    aid = next(row["id"] for row in state["release"]["assets"] if row["name"] == MATRIX)
    def tampered(path, timeout):
        return b"tampered" if path.endswith(f"/{aid}") else fetch_asset(path, timeout)
    with pytest.raises(ValueError, match="matrix digest"):
        provenance.verify(SHA, VERSION, read, tampered)


def test_published_node_route_asset_must_match_signed_inputs(monkeypatch):
    state, read, fetch_asset = world(monkeypatch, "published")
    state["node_release"]["assets"][0]["digest"] = "sha256:" + "f" * 64
    with pytest.raises(ValueError, match="published Node route assets"):
        provenance.verify(SHA, VERSION, read, fetch_asset)


@pytest.mark.parametrize("successful", [False, True])
def test_unrelated_publisher_retry_does_not_replace_original_exact_attempt(monkeypatch, successful):
    state, read, fetch_asset = world(monkeypatch)
    other = copy.deepcopy(state["verified"][0])
    vr = other["verificationResult"]
    vr["signature"]["certificate"]["runInvocationURI"] = (
        f"https://github.com/{REPO}/actions/runs/{PUBLISHER}/attempts/4")
    vr["statement"]["predicate"]["publisher"]["attempt"] = 4
    state["verified"].append(other)

    def alternate(path, timeout=30):
        if path == f"actions/runs/{PUBLISHER}/attempts/4":
            return {**state["publisher"], "run_attempt": 4,
                    "conclusion": "success" if successful else "failure"}
        return read(path, timeout)

    if successful:
        with pytest.raises(ValueError, match="no unique attested receipt"):
            provenance.verify(SHA, VERSION, alternate, fetch_asset)
    else:
        assert provenance.verify(SHA, VERSION, alternate, fetch_asset) == [CI, CI_ATTEMPT, PUBLISHER, PUB_ATTEMPT]


def test_incomplete_exact_source_tree_is_not_historical_fallback(monkeypatch):
    _, read, fetch_asset = world(monkeypatch)
    def truncated(path, timeout=30):
        result = read(path, timeout)
        if path == "git/trees/" + TOOLS_TREE:
            return {**result, "truncated": True}
        return result
    with pytest.raises(ValueError, match="incomplete exact source tree"):
        provenance.verify(SHA, VERSION, truncated, fetch_asset)



def test_attested_adhoc_mac_metadata_remains_nonpublic(monkeypatch):
    state, read, fetch_asset = world(monkeypatch)
    payload = b"build metadata not a public artifact"
    asset = {"id": 9999, "name": "build-result.json", "size": len(payload),
             "digest": "sha256:" + digest(payload), "state": "uploaded"}
    state["release"]["assets"].append(asset)
    state["data"][9999] = payload
    state["receipt"]["assets"].append({key: asset[key] for key in ("name", "size", "digest")})
    with pytest.raises(ValueError, match="asset set is incomplete"):
        provenance.verify(SHA, VERSION, read, fetch_asset)


def test_attested_desktop_manifest_binds_exact_ci_attempt(monkeypatch):
    state, read, fetch_asset = world(monkeypatch)
    asset = next(item for item in state["release"]["assets"] if item["name"] == "bezhands-desktop-installers.json")
    manifest = json.loads(state["data"][asset["id"]])
    manifest["ci_attempt"] = 1
    for platform, item in manifest["installers"].items():
        item["ci_artifact"] = f"native-{platform}-{SHA}-attempt-1"
    payload = json.dumps(manifest).encode()
    state["data"][asset["id"]] = payload
    asset.update(size=len(payload), digest="sha256:" + digest(payload))
    rec = next(item for item in state["receipt"]["assets"] if item["name"] == asset["name"])
    rec.update(size=asset["size"], digest=asset["digest"])
    with pytest.raises(ValueError, match="required CI attempt"):
        provenance.verify(SHA, VERSION, read, fetch_asset)
