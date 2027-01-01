"""Strict consumer of the future official publisher's matrix attestation.

No log fallback, no reconstructed historical receipt. All network effects are
read-only and isolated from the pure certificate/receipt decisions.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

REPO = "megamen32/bezhands"
REPO_ID = 1235588595
CI_PATH = ".github/workflows/public-ci.yml"
CI_WORKFLOW_ID = 381556670
PUBLISHER_PATH = ".github/workflows/publish-full-release.yml"
PUBLISHER_WORKFLOW_ID = 407620373
REF = "refs/heads/main"
SCHEMA = "bezhands.release-provenance/v1"
PREDICATE = f"https://github.com/{REPO}/attestations/release-provenance/v1"
MATRIX = "bezhands-release-matrix.json"
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
FULL_PAIRS = tuple(f"{platform}_{arch}" for platform in ("linux", "darwin", "windows", "android")
                   for arch in ("amd64", "arm64"))
NODE_PAIRS = tuple(f"{platform}-{arch}" for platform in ("linux", "darwin")
                   for arch in ("amd64", "arm64"))
MAX_MATRIX = 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def positive(value):
    return type(value) is int and value > 0


def valid_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value)


def exact_keys(obj, keys, message):
    require(isinstance(obj, dict) and set(obj) == set(keys), message)


def sha256(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def exact_tree_entry(read, tree_sha, path):
    require(isinstance(tree_sha, str) and SHA.fullmatch(tree_sha), "invalid source tree SHA")
    tree = read("git/trees/" + tree_sha)
    require(tree.get("sha") == tree_sha and tree.get("truncated") is False
            and isinstance(tree.get("tree"), list), "incomplete exact source tree")
    rows = tree["tree"]
    require(all(isinstance(row, dict) and isinstance(row.get("path"), str) for row in rows)
            and len({row["path"] for row in rows}) == len(rows), "invalid source tree entries")
    return next((row for row in rows if row["path"] == path), None)


def source_requires_receipt(sha, read):
    """Only historical source trees without the producer use the old proof path."""
    commit = read("git/commits/" + sha)
    require(commit.get("sha") == sha, "source commit was not exact")
    tools = exact_tree_entry(read, (commit.get("tree") or {}).get("sha"), "tools")
    if tools is None:
        return False
    require(tools.get("type") == "tree" and tools.get("mode") == "040000", "invalid tools tree")
    producer = exact_tree_entry(read, tools.get("sha"), "release_receipt.py")
    if producer is None:
        return False
    require(producer.get("type") == "blob" and producer.get("mode") in ("100644", "100755")
            and isinstance(producer.get("sha"), str) and SHA.fullmatch(producer["sha"]),
            "invalid receipt producer source")
    return True


def remote_assets(rows):
    require(isinstance(rows, list) and bool(rows), "missing release assets")
    assets, ids = {}, set()
    for row in rows:
        require(isinstance(row, dict), "invalid release asset")
        name, aid = row.get("name"), row.get("id")
        require(isinstance(name, str) and bool(name) and name not in assets and positive(aid)
                and aid not in ids and row.get("state") == "uploaded"
                and positive(row.get("size")) and valid_digest(row.get("digest")),
                "invalid or duplicated released asset identity")
        assets[name] = row
        ids.add(aid)
    return assets


def checked_matrix(release, fetch_asset):
    assets = remote_assets(release.get("assets"))
    matrix = assets.get(MATRIX) or {}
    require(matrix.get("size", 0) <= MAX_MATRIX and matrix.get("id"), "missing bounded release matrix")
    data = fetch_asset(f"repos/{REPO}/releases/assets/{matrix['id']}", 30)
    require(isinstance(data, bytes) and len(data) == matrix["size"]
            and sha256(data) == matrix["digest"], "release matrix digest or size differs from GitHub")
    return data, assets


def verified_attestations(matrix, source):
    """Cryptographic verification by GitHub CLI; no use of unverified API JSON."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / MATRIX
        path.write_bytes(matrix)
        command = ["gh", "attestation", "verify", str(path), "--repo", REPO,
                   "--signer-workflow", f"{REPO}/{PUBLISHER_PATH}", "--signer-digest", source,
                   "--source-digest", source, "--source-ref", REF, "--predicate-type", PREDICATE,
                   "--deny-self-hosted-runners", "--limit", "30", "--format", "json"]
        try:
            result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=60)
            require(len(result.stdout) <= 4 * 1024 * 1024, "attestation response exceeds bound")
            verified = json.loads(result.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as error:
            raise ValueError("required cryptographic receipt verification unavailable or failed; retry read later") from error
    require(isinstance(verified, list) and bool(verified), "no cryptographically verified receipt")
    return verified


def expected_input_names(source, attempt, route):
    require(route in ("withheld", "published"), "invalid Node route")
    names = {f"gptadmin-full-{pair}-{source}-{attempt}": "full" for pair in FULL_PAIRS}
    names.update({f"native-{platform}-{source}-attempt-{attempt}": "desktop"
                  for platform in ("windows", "macos")})
    if route == "withheld":
        names.update({f"gptadmin-node-{pair}-{source}-{attempt}": "node" for pair in NODE_PAIRS})
    return names


def check_inputs(receipt, source):
    names = expected_input_names(source, receipt["ci"]["attempt"], receipt["node_route"]["kind"])
    rows = receipt["ci_artifacts"]
    require(isinstance(rows, list) and len(rows) == len(names), "incomplete attested input metadata")
    seen, ids = set(), set()
    for row in rows:
        exact_keys(row, ("id", "name", "role", "attempt", "digest", "size"), "invalid attested input")
        name, aid = row["name"], row["id"]
        require(name in names and name not in seen and row["role"] == names[name]
                and positive(aid) and aid not in ids and row["attempt"] == receipt["ci"]["attempt"]
                and positive(row["size"]) and valid_digest(row["digest"]),
                "attested input identity, route, true attempt or digest differs")
        seen.add(name)
        ids.add(aid)
    require(seen == set(names), "incomplete attested input set")


def check_receipt_assets(receipt, remote):
    rows = receipt["assets"]
    require(isinstance(rows, list) and len(rows) == len(remote), "attested final asset set differs")
    seen = set()
    for row in rows:
        exact_keys(row, ("name", "size", "digest"), "invalid attested asset")
        name = row["name"]
        require(name in remote and name not in seen and positive(row["size"])
                and valid_digest(row["digest"]) and row["size"] == remote[name]["size"]
                and row["digest"] == remote[name]["digest"], "attested final asset digest or size differs")
        seen.add(name)
    require(seen == set(remote), "incomplete attested final asset set")
    manifest = receipt["verified_manifest"]
    exact_keys(manifest, ("name", "size", "digest"), "invalid attested verified assembly manifest")
    require(manifest["name"] == "manifest.json" and positive(manifest["size"])
            and valid_digest(manifest["digest"]), "invalid attested verified assembly manifest")


def check_matrix(data, remote, sha, version):
    try:
        matrix = json.loads(data)
    except (TypeError, ValueError) as error:
        raise ValueError("invalid verified release matrix") from error
    require(isinstance(matrix, dict) and matrix.get("schema") == "gptadmin.release-matrix/v2"
            and matrix.get("git_commit") == sha and matrix.get("build_version") == int(version),
            "verified matrix identity differs from stable release")
    expected = {f"bezhands-{platform}-{arch}-{edition}.{ext}": (platform, arch, edition)
                for platform, ext in (("windows", "zip"), ("macos", "tar.gz"),
                                      ("ubuntu", "tar.gz"), ("android", "tar.gz"))
                for arch in ("x64", "arm64") for edition in ("full", "client")}
    nodes = {f"bezhands-full-{pair}.tar.gz": tuple(pair.split("-")) for pair in NODE_PAIRS}
    for rows, names, node in ((matrix.get("artifacts"), expected, False),
                              (matrix.get("node_artifacts"), nodes, True)):
        require(isinstance(rows, list) and len(rows) == len(names), "incomplete verified matrix")
        seen = set()
        for row in rows:
            require(isinstance(row, dict), "invalid matrix entry")
            name = row.get("file")
            target = (row.get("platform"), row.get("arch")) if node else (
                row.get("platform"), row.get("arch"), row.get("edition"))
            require(name in names and name not in seen and target == names[name] and name in remote
                    and "sha256:" + row.get("sha256", "") == remote[name]["digest"]
                    and (node or row.get("size") == remote[name]["size"]),
                    "verified matrix bundle differs from published metadata")
            seen.add(name)
        require(seen == set(names), "incomplete verified matrix bundle set")


def receipt_from_verified(entry, matrix, remote, sha, version, ci_run):
    verified = entry.get("verificationResult") or {}
    cert = (verified.get("signature") or {}).get("certificate") or {}
    statement = verified.get("statement") or {}
    doc = statement.get("predicate")
    exact_keys(doc, ("schema", "repository", "release", "ci", "publisher", "node_route",
                     "ci_artifacts", "assets", "verified_manifest"), "invalid signed receipt schema")
    require(len(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode()) <= 64 * 1024,
            "verified receipt exceeds size bound")
    require(doc["schema"] == SCHEMA and doc["repository"] == {"name": REPO, "id": REPO_ID}
            and doc["release"] == {"tag": "v" + version, "version": int(version), "commit": sha},
            "receipt repository or stable source differs")
    publisher, product = doc["publisher"], doc["ci"]
    exact_keys(publisher, ("workflow", "workflow_id", "ref", "commit", "run_id", "attempt"),
               "invalid receipt publisher identity")
    exact_keys(product, ("workflow", "workflow_id", "run_id", "attempt", "event", "branch"),
               "invalid receipt product CI identity")
    require(publisher["workflow"] == PUBLISHER_PATH and publisher["workflow_id"] == PUBLISHER_WORKFLOW_ID
            and publisher["ref"] == REF and publisher["commit"] == sha
            and positive(publisher["run_id"]) and positive(publisher["attempt"]),
            "receipt publisher differs from official workflow")
    require(product["workflow"] == CI_PATH and product["workflow_id"] == CI_WORKFLOW_ID
            and product["run_id"] == ci_run and positive(product["run_id"]) and positive(product["attempt"])
            and ((product["branch"] == "main" and product["event"] in ("push", "workflow_dispatch"))
                 or (product["branch"] == "release/" + version and product["event"] == "workflow_dispatch")),
            "receipt does not bind approved product CI")
    base = f"https://github.com/{REPO}"
    expected = {"issuer": "https://token.actions.githubusercontent.com",
                "sourceRepositoryURI": base, "sourceRepositoryIdentifier": str(REPO_ID),
                "sourceRepositoryDigest": sha, "sourceRepositoryRef": REF,
                "sourceRepositoryVisibilityAtSigning": "public",
                "buildSignerURI": f"{base}/{PUBLISHER_PATH}@{REF}", "buildSignerDigest": sha,
                "runInvocationURI": f"{base}/actions/runs/{publisher['run_id']}/attempts/{publisher['attempt']}",
                "runnerEnvironment": "github-hosted", "buildTrigger": "workflow_dispatch"}
    subjects = statement.get("subject") or []
    require(all(cert.get(k) == v for k, v in expected.items()) and verified.get("verifiedTimestamps")
            and statement.get("predicateType") == PREDICATE and len(subjects) == 1
            and str(subjects[0].get("name", "")).rsplit("/", 1)[-1] == MATRIX
            and (subjects[0].get("digest") or {}).get("sha256") == sha256(matrix)[7:],
            "verified receipt signer, source, invocation or subject differs")
    check_inputs(doc, sha)
    check_receipt_assets(doc, remote)
    check_matrix(matrix, remote, sha, version)
    return doc


def exact_attempt(read, claimed, sha, *, publisher=False):
    run = read(f"actions/runs/{claimed['run_id']}/attempts/{claimed['attempt']}")
    expected = {"id": claimed["run_id"], "run_attempt": claimed["attempt"], "workflow_id": claimed["workflow_id"],
                "path": claimed["workflow"], "head_sha": sha, "status": "completed", "conclusion": "success",
                "name": "Publish verified full release" if publisher else "Public Product CI",
                "event": "workflow_dispatch" if publisher else claimed["event"],
                "head_branch": "main" if publisher else claimed["branch"]}
    require(all(run.get(k) == v for k, v in expected.items()) and all(
        (run.get(field) or {}).get("id") == REPO_ID and
        (run.get(field) or {}).get("full_name") == REPO for field in ("repository", "head_repository")),
        "receipt attempt is not the exact successful official run")
    return run


def confirmed_missing(error):
    # A missing immutable record is distinguished from timeout, refusal or other API errors.
    return isinstance(error, subprocess.CalledProcessError) and bool(
        re.search(r"\(HTTP (?:404|410)\)", error.stderr or ""))


def cross_check_intermediates(read, receipt, source):
    ci = receipt["ci"]
    for row in receipt["ci_artifacts"]:
        try:
            current = read(f"actions/artifacts/{row['id']}")
        except subprocess.CalledProcessError as error:
            if confirmed_missing(error):
                # Permitted only on this already cryptographically authenticated path.
                continue
            raise
        owner = current.get("workflow_run") or {}
        expected = {"id": ci["run_id"], "repository_id": REPO_ID, "head_repository_id": REPO_ID,
                    "head_branch": ci["branch"], "head_sha": source}
        require(current.get("id") == row["id"] and current.get("name") == row["name"]
                and current.get("digest") == row["digest"] and current.get("size_in_bytes") == row["size"]
                and type(current.get("expired")) is bool and all(owner.get(k) == v for k, v in expected.items()),
                "retained input metadata differs from signed receipt")


def check_node_route(read, receipt, remote, sha, version):
    route = receipt["node_route"]
    tag = f"node-v{version}-{sha[:12]}"
    ref_path, release_path = f"git/ref/tags/{tag}", f"releases/tags/{tag}"
    if route["kind"] == "withheld":
        exact_keys(route, ("kind",), "invalid withheld route")
        for path in (ref_path, release_path):
            try:
                read(path)
            except subprocess.CalledProcessError as error:
                if not confirmed_missing(error):
                    raise
            else:
                raise ValueError("withheld Node route has an existing published tag or release")
        return
    exact_keys(route, ("kind", "tag", "commit", "release_id", "assets"), "invalid published route")
    require(route["kind"] == "published" and route["tag"] == tag and route["commit"] == sha
            and positive(route["release_id"]), "published Node route identity differs")
    ref = read(ref_path)
    require(ref.get("ref") == "refs/tags/" + tag, "wrong Node tag")
    obj = ref.get("object") or {}
    for _ in range(4):
        if obj.get("type") == "commit":
            break
        require(obj.get("type") == "tag" and SHA.fullmatch(obj.get("sha", "")), "invalid annotated Node tag")
        obj = read("git/tags/" + obj["sha"])["object"]
    require(obj.get("type") == "commit" and obj.get("sha") == sha, "Node tag does not bind exact source")
    release = read(release_path)
    require(release.get("id") == route["release_id"] and release.get("tag_name") == tag
            and release.get("target_commitish") == sha and release.get("draft") is False
            and release.get("prerelease") is False and bool(release.get("published_at")),
            "published Node release identity differs")
    node_assets = remote_assets(release.get("assets"))
    expected = {f"bezhands-full-{pair}.tar.gz{suffix}" for pair in NODE_PAIRS for suffix in ("", ".sha256")}
    require(set(node_assets) == expected and isinstance(route["assets"], list)
            and len(route["assets"]) == len(expected), "published Node asset set differs")
    seen = set()
    for item in route["assets"]:
        exact_keys(item, ("name", "id", "digest", "size"), "invalid receipt Node asset")
        name = item["name"]
        require(name in expected and name not in seen and name in remote
                and all(item[key] == node_assets[name][key] for key in ("id", "digest", "size"))
                and all(item[key] == remote[name][key] for key in ("digest", "size")),
                "published Node route assets differ from full release")
        seen.add(name)
    require(seen == expected, "incomplete receipt Node assets")


def verify_required_jobs(product_jobs, publisher_jobs, route):
    def one(jobs, name):
        matches = [job for job in jobs if job.get('name') == name and job.get('conclusion') == 'success']
        require(len(matches) == 1, 'missing exact receipt job: ' + name)
        return matches[0]

    def step(job, name, outcome='success'):
        matches = [item for item in job.get('steps', []) if item.get('name') == name]
        require(len(matches) == 1 and matches[0].get('status') == 'completed'
                and matches[0].get('conclusion') == outcome, 'missing exact receipt step: ' + name)

    for name in (*(f'Release bundles ({pair})' for pair in FULL_PAIRS),
                 'Desktop installers / Windows native installer',
                 'Desktop installers / macOS native installer', 'Verify both macOS ShellMCP release packages'):
        one(product_jobs, name)
    step(one(product_jobs, 'Release bundles (linux_amd64)'), 'Check the exact release Ubuntu package through its lifecycle')
    for suite in ('general', 'ordered', 'restart-upgrade'):
        job = one(product_jobs, f'Linux Node runtime acceptance ({suite})')
        for name in ('Verify the exact Node package before runtime acceptance',
                     'Verify the accepted Node package is unchanged',
                     'Retain exact runtime acceptance receipt'):
            step(job, name)
    step(one(product_jobs, 'Public product CI gate'),
         'Verify all Linux Node gates exercised the exact immutable archive')
    step(one(publisher_jobs, 'Select exact successful Public Product CI artifacts'),
         'Verify CI identity and select all immutable artifact IDs')
    publish = one(publisher_jobs, 'Verify and publish the complete release')
    step(publish, 'Download exact Node packages from CI when the Node release is withheld',
         'success' if route == 'withheld' else 'skipped')
    for name in ('Download complete release shards from the exact CI attempt',
                 'Download native desktop artifacts from the exact CI attempt',
                 'Verify public source, CI, Source-Commit and matching Node release',
                 'Assemble and verify all 16 exact-source release bundles',
                 'Prepare exact release provenance receipt',
                 'Attest exact release provenance receipt',
                 'Publish verified assets without changing latest'):
        step(publish, name)


def consume(read, fetch_asset, release, sha, version, ci_run):
    matrix, remote = checked_matrix(release, fetch_asset)
    candidates = []
    for entry in verified_attestations(matrix, sha):
        try:
            receipt = receipt_from_verified(entry, matrix, remote, sha, version, ci_run)
            product = exact_attempt(read, receipt["ci"], sha)
            publisher = exact_attempt(read, receipt["publisher"], sha, publisher=True)
            if not any(item[0] == receipt for item in candidates):
                candidates.append((receipt, product, publisher))
        except (ValueError, KeyError, TypeError, AttributeError):
            # Other signed attempts may be unrelated or failed. A network error
            # is not evidence that an attestation can safely be ignored.
            continue
    require(len(candidates) == 1, "no unique attested receipt from successful exact official attempts")
    receipt, product, publisher = candidates[0]
    cross_check_intermediates(read, receipt, sha)
    check_node_route(read, receipt, remote, sha, version)
    return receipt, product, publisher
