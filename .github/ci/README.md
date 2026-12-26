# Reusing PR validation on main

Only the initial ordinary push of one merged, local, ready PR can reuse
validation in `ci.yml`. The actual PR checkout, its two parents, the head
tree and the resulting merge or squash tree must agree. Each consumer requires
a single recent successful attempt with its own job and mandatory steps.
The token is read-only and scoped to the comparison step on push.
No PR code or artifact is downloaded by the decision helper.

Go tests and race detection also bind the generated frontend inputs. Keep fresh formatting, vet, security, diagnostics, embedded binaries, frontend artifacts and release checks.

Unknown provenance, API errors, stale inputs, manual runs and retries run
the original checks. Inspect the job summary for the PR, source run and tree.
Run `python3 -IB .github/ci/test_merge_proof.py` for offline regression tests.
Revert this change to restore unconditional execution.
