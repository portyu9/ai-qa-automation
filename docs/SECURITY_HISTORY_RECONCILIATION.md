# Historical binding-failure reconciliation

This is a separate current-state disposition, not a retrospective success certificate.

A repair whose original binder failed before any CI, CodeQL, or required-gate step ran may be considered only through exact canonical run/job classification. Executed validation failures, partial job inventories, ambiguous runs, reruns, and source identity drift stay blocked. The existing ordinary terminal-certificate rules are unchanged.

The existing controller still verifies independent repair authorship, canonical merge identity, exact source tree and ancestors, immutable route digests, and the original independent Trusted PR Gate. The new path additionally requires identical regular-file Git mode and blob at repair head, actual merge, and observed current main; a genuine changed base file; the exact alert fixed state; latest successful native current-main CI/security gates; and complete server-recorded Python CodeQL analysis for that exact main with zero findings.

The record explicitly says originalPostMergeVerified=false and originalRouteArtifactRecertified=false. An expired original artifact is never manufactured, silently ignored in an ordinary certificate, or replaced with an unrelated green scan. The retained repair and present health are the claim.

The issuer must be the actual trusted-main Security Auto-Heal workflow. An unedited canonical GitHub Actions comment with canonical JSON and digest is durable and idempotent. Future sweeps revalidate live current-main health, repair retention, fixed alert state, ancestor relation and issuer success. Unknown, edited, duplicate, failed-origin or rerun-origin records fail closed.

This path never merges a PR, dismisses an alert, alters permissions, relaxes the latest-gate requirement, or executes candidate code with privileged credentials. All identifiers are taken from native records and the already-validated repair metadata; no specific PR or alert receives an exemption.

Candidate qualification uses a temporary read-only formatter workflow because the local environment cannot reach the package index. It downloads only the Ruff version/hash already accepted in the lockfile and formats four explicitly listed files; it executes no candidate controller. Its artifact must be inspected and this temporary workflow removed before merge.

Completion requires the ordinary and new adversarial tests, exact-head qualification, actual-main validation, and a real controller-written current-state disposition. Passing unit tests alone do not close the historical incident.
