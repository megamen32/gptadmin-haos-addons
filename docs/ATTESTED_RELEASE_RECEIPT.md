# HAOS: durable verified release receipt

Future BezHands publishers can attach a custom GitHub artifact attestation
predicate of schema `bezhands.release-provenance/v1` to the existing release
matrix asset. It is not a new release asset and is not ordinary text logs.
See the upstream producer contract in BezHands PR #262.

- Identify producer support from the exact published source commit's root
  tree and tools tree. A complete historical source without the producer
  retains the prior strict live-artifact gate. An incomplete source/tree
  read does not qualify as historical. A source containing the producer
  requires a cryptographically verified receipt; absent or failed
  verification cannot fall back to the historical gate.
- Download the matrix by release asset ID and check its bounded size and
  SHA-256. Run GitHub's attestation verifier against those bytes with the
  canonical repository, official signer workflow, exact signer and source
  digest/ref, GitHub-hosted runner and custom predicate type. Require the
  verified certificate's actual repository ID, public source, issuer,
  signer and exact run/attempt invocation URI and verified timestamp.
  The signed predicate must agree with the exact source/tag and approved
  product CI ID; it cannot select a different verified run.
- Fetch the official attempt endpoints (not their latest retry) independently
  for both product CI and publisher. Validate repository, workflow IDs and
  paths, source, status, result, attempt, all required jobs and exact
  publisher/input verification steps. Reject conflicting successful
  attestations. A failed later unrelated attempt cannot replace the original
  exact successful one.
- Verify every actual selected input's name, role, ID, true attempt, size
  and digest. Cross-check any retained intermediate row against the signed
  receipt. A confirmed missing/expired intermediate is acceptable only
  after the authenticated receipt from the successful official publisher;
  unrelated API errors or changed metadata remain failures.
- Check every final release asset against the receipt and matrix; validate
  exact published Node release/tag/asset IDs and digests, or the absence of
  both Node tag and release for withheld. Existing checksums, sidecars and
  desktop manifests remain mandatory. For future receipt-producing source
  only, match the producer's explicit ad-hoc macOS contract (DMG and
  checksum public, build-result.json remains nonpublic) and exact CI attempt;
  historical releases retain their previous desktop policy.
- If the required verifier or attestation is not available, fail closed and
  retry a later read; do not dispatch or publish a release to create proof.
  No historical v1279 attestation is fabricated or accepted from logs.

This implementation is tested only with local synthetic verifier/API
responses and read-only public source metadata; it has not executed a
future official publisher or deployed an image.
