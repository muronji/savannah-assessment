# Secure SDLC: CI pipeline and local checks

The pipeline (`.github/workflows/security-pipeline.yml`) runs one script per job from this folder. **The same commands
run locally and in GitHub Actions**, so every gate can be reproduced and debugged on a developer machine.

| Stage | Script | What it does | Gate (fails the build when…) |
|---|---|---|---|
| Pre-commit (local) | `.pre-commit-config.yaml` | Gitleaks, private-key detection, large files, merge conflicts, JSON/YAML syntax, Bandit | any hook fails |
| Secrets | `ci_secrets.sh` | Gitleaks over the **full git history** with `.gitleaks.toml` (default rules + one documented exception, F-032) | any secret in any commit |
| SAST | `ci_sast.sh` | Bandit; Semgrep registry packs (python, OWASP Top 10, Dockerfile, docker-compose, secrets) + **project rules** (`semgrep/claims-rules.yml`), self-tested first | any finding |
| Dependencies | `ci_dependencies.sh` | `check_packages.py`: every pinned package/version **exists on PyPI** (typo-squat / AI-"hallucinated" package defence), is **exactly pinned**, and is **≥14 days old**; pip-audit on all lock files | missing/unpinned/too-new package, or a known vulnerability |
| Unit tests | `ci_unit_tests.sh` | API suite against a real PostgreSQL container (112 tests); AI proxy suite with no network (64) | any test fails |
| Images | `ci_images.sh` | builds our images; Trivy config/secret scan of the repo; Trivy vulnerability scan + **CycloneDX SBOM** per image; vendor images (Keycloak, PostgreSQL) scanned report-only | any **fixable** HIGH/CRITICAL in an image we build; any HIGH/CRITICAL misconfiguration |
| Integration (nightly / manual) | `ci_integration.sh` | full stack; real-token Keycloak (45), gateway/WAF (28) and AI (11) suites; OWASP ZAP baseline through the WAF | any test fails, or any ZAP WARN/FAIL |

## Project Semgrep rules (`semgrep/claims-rules.yml`)

| Rule | Invariant it protects |
|---|---|
| `claims-sql-built-at-runtime` | SQL is always ONE constant string with `%s` parameters (F-008, D-009): concatenation, f-strings, `%` and `.format()` in `execute`/`fetch_*` fail the build |
| `claims-route-without-authorisation` | every FastAPI route depends on `require_scopes(...)` (API) or `get_caller` (AI proxy); only schema-hidden health endpoints are exempt. Catches the most common AI-generated-code flaw: a new endpoint without authorisation |

`semgrep/claims-rules.py` is the rule self-test (lines marked `ruleid:` must be flagged, `ok:` must not).

## Supply-chain controls in the pipeline itself
- Third-party GitHub Actions pinned to **full commit SHAs** (tag in a comment); workflow `permissions: contents: read`; `persist-credentials: false`.
- Tools run from container images pinned by **digest** (Gitleaks, Trivy, ZAP, Python) or exact versions (Bandit, Semgrep, pip-audit, pre-commit).
- In CI a throwaway `.env` with random values is generated (`ci_common.sh: ensure_env`); locally an existing `.env` is never overwritten or created.
- Reports, SBOMs and logs are uploaded as artifacts (`ci-reports/`, git-ignored). Tokens are masked (`::add-mask::`) and redacted.

## Exceptions policy
False positives are handled only by the narrowest possible marker plus a written reason, never by global ignores:
`gitleaks:allow` on synthetic test fixtures, `# nosec B310` / `# nosemgrep: <rule>` on a reviewed line, a path exception
for generated ZAP reports (F-032), and reviewed package-age exceptions in `approved-recent-packages.txt` (currently none).

## Run locally
```bash
pipx install pre-commit==4.7.0 && pre-commit install        # once per clone (hooks run on every commit)
secure-sdlc/ci_secrets.sh && secure-sdlc/ci_sast.sh && secure-sdlc/ci_dependencies.sh
secure-sdlc/ci_unit_tests.sh                                  # needs .env (see .env.example)
SKIP_VENDOR=1 secure-sdlc/ci_images.sh                        # skip slow vendor-image scans locally
secure-sdlc/ci_integration.sh                                 # full stack; ~10 minutes
```

## What this pipeline can't do
- It protects the repository, not chat tools: a secret pasted into an AI assistant or web tool never reaches Git, so
  Gitleaks can't see it (policy, training and DLP controls are needed for that).
- Pattern-based SAST/DAST don't prove business logic. Tenant isolation and authorisation are covered by the dedicated
  BOLA / role-separation test suites, and a mutation check showed those tests fail when the ownership filter is removed.
- The pipeline hasn't run on GitHub yet: nothing has been pushed. Every job script was run locally (see `evidence/day3-ci/`).
