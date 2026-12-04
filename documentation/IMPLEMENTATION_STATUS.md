# Implementation Status

**Last updated:** 2026-12-01

Status labels: **Not started** · **In progress** · **Done (verified)** · **Blocked**
Deployment labels: **AWS — implemented** · **Local — demonstrated** · **AWS — proposed**

A component is only marked **Done (verified)** when a recorded test in
[TEST_RESULTS.md](TEST_RESULTS.md) supports it.

---

## Summary

| Area | Status | Deployment | Notes |
|---|---|---|---|
| Repository security foundations (`.gitignore`) | Done (verified) | Local | Reviewed again Day 1; T-001 |
| Project documentation | In progress | — | All core docs plus [ARCHITECTURE.md](ARCHITECTURE.md) created |
| AWS feasibility checks | Done (verified) | — | See [AWS feasibility](#aws-feasibility) |
| AWS cost guard (Budgets) | Done (verified) | **AWS — implemented** | USD 10/month alert; T-004 |
| Architecture diagrams (AWS target + local boundaries) | Done | — | Mermaid, in ARCHITECTURE.md §1–2 |
| Provider API (FastAPI router) | Done (verified) | **Local — demonstrated** | Register / list / read; T-006 |
| Claims API (FastAPI router) | Done (verified) | **Local — demonstrated** | Submit / list / read / history / status lifecycle; T-006 |
| PostgreSQL persistence | Done (verified) | **Local — demonstrated** | Least-privilege app role, CHECK constraints, seed; T-006, T-007 |
| Synthetic payor registry | Done (verified) | **Local — demonstrated** | `payors` table (read-only to app), FK from claims, unknown payor → 422; migration for existing DBs; T-014, T-015 (D-016) |
| Container image hygiene | Done (verified) | **Local — demonstrated** | Debian 13 base + upgrades, pip removed; 0 CRITICAL / 0 fixable OS CVEs; T-016, T-017 (D-015) |
| Input validation | Done (verified) | **Local — demonstrated** | Strict Pydantic schemas, synthetic-data guards; T-006 |
| Token validation **in the API** (RS256, iss, aud, exp, lifetime, scopes) | Done (verified) **with real Keycloak tokens** | **Local — demonstrated** | Unchanged validator; real JWKS, tampering, alg confusion, untrusted keys, expiry, issuer/audience, outages; T-023 to T-025 |
| Business authorisation (tenant isolation, BOLA) | Done (verified), **application layer only** | **Local — demonstrated** | Ownership in every SQL `WHERE`; cross-tenant → 404 (T-006, T-014). Organisations must be registered (403 otherwise, D-016). **No PostgreSQL RLS** (T-013, F-004) |
| Audit logging (JSON, no claim contents) | Done (verified) | **Local — demonstrated** | T-006, T-008 |
| API → Lambda / API Gateway mapping | Done (documented) | **AWS — proposed** | ARCHITECTURE.md §4 |
| Keycloak (client credentials) | Done (verified) | **Local — demonstrated** | 26.8.2 pinned by digest, dev mode, realm `claims`, 4 clients, RS256, 300 s, JSON events; key rotation and outage tested (D-017; T-023 to T-027). Limitations F-019 to F-021 |
| API gateway (APISIX 3.20.0, standalone) | Done (verified) | **Local — demonstrated** | OIDC bearer-only + JWKS, per-route scopes, request IDs, body limit, identity-header stripping, no Admin API; T-029 (D-018, D-019) |
| WAF (ModSecurity v3 + OWASP CRS 4.30.0) | Done (verified) | **Local — demonstrated** | PL1 blocking, JSON audit log without headers/bodies, only published entry point (127.0.0.1:8080); 7 attack classes blocked; T-029 |
| Rate limiting | Done (verified), per client IP | **Local — demonstrated** | 60/min (10/min provider registration and AI); spoofed forwarding headers ignored; per-identity limits not implemented (F-028); T-029, T-030 |
| AI proxy and guardrails | Done (verified) | **Local — demonstrated** | Separate FastAPI service, mock model only; injection/secret blocking, PII/PHI masking before the model, output inspection with canary; 64 unit/app + 11 end-to-end tests; limitations F-026, F-027 |
| SIEM (Wazuh) | **Done (manager only)** | **Local — demonstrated** | 3 live log sources + FIM, 23 rules; Suricata rules tested with synthetic events (D-022, T-043) |
| Security scanning (manual run) | Done (findings triaged) | Local | Gitleaks, Bandit, Semgrep, pip-audit, Trivy, **OWASP ZAP**; T-011, T-032, T-033 |
| Secure CI/CD pipeline | **Done (verified on GitHub Actions)** | **Runs on GitHub** | 6 jobs via `secure-sdlc/` scripts, pre-commit hooks, 2 project Semgrep rules, supply-chain gate, Trivy gate + SBOMs, nightly integration + ZAP; D-021, T-037, T-038 |

## Day log

### 2026-12-01 (Day 1)
- Removed a previously cloned third-party lab and its dedicated Docker resources (owner-authorised).
- Created `.gitignore` before any application files.
- Created initial project documentation.
- AWS feasibility: the old access key was invalid. After console sign-in (`aws login`), ran 41 read-only checks. Results below.
- Region investigated: CLI is `us-east-1`. `eu-north-1` came from the AWS CloudShell prompt, which takes the console's selected region. Owner confirmed `us-east-1` (D-007).
- Created AWS Budget `savannah-assessment-monthly-cost` (USD 10/month, email alerts, no SNS). Verified (T-004).
- One Bedrock `InvokeModel` call to Nova Micro was denied because the account is still being verified (T-005). No retry, no cost.
- Recorded approved decisions D-009 to D-013 (P-001 to P-005) and implementation details D-014.
- Created ARCHITECTURE.md: AWS target diagram with restriction labels, local boundary diagram, and the
  API Gateway/Lambda mapping.
- Built the API foundation: one FastAPI app (Provider and Claims routers), PostgreSQL 16 with a
  least-privilege role, strict validation, token validation, tenant isolation, JSON audit events.
  Dependencies pinned (14-day rule); images pinned by digest.
- Tests: 82 automated tests pass (T-006/T-007). Container smoke test passed (T-008).
- Issues found and fixed during the build: seed and test e-mails used `example.org` *subdomains*,
  which the validation rule correctly rejects. The data was corrected, not the rule. The first
  database initialisation therefore missed its seed rows; the corrected seed was applied to the
  existing volume, and a clean initialisation was verified in a throwaway container.

### 2026-12-01: Day 1 security closeout
- Final test run: **82/82 passed** (T-010). The initial 78/82 run (test-data defect) and its re-run are recorded separately (T-006, T-006b).
- OI-001 investigated: real but AWS-rejected long-term key, outside the repository (F-001).
- Synthetic seed UUIDs replaced with clearly artificial ones (F-012). Lab database seed rows updated; no other data changed.
- Scanners run and classified (T-011). Authorisation edge cases probed (T-012). RLS checked: not configured (T-013).
- Findings register created: [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md).

### 2026-12-01: Day 2 items 1–2 (owner-approved: F-002, F-003, image hygiene)
- Synthetic payor registry and organisation-registration check (D-016). F-002 and F-003 closed.
- 12 new permanent tests (`api/tests/test_access_matrix.py`); full suite **94/94** (T-014).
- Lab database migrated with `api/db/migrations/001-payor-registry.sql`; fresh-install schema verified identical (T-015).
- Image 0.2.0: Debian 13 base + `apt-get upgrade`, pip removed (D-015). OS CVEs 386 → 226, CRITICAL 2 → 0, fixable 11 → 0 (T-016).
- API container recreated on 0.2.0 (database container and volume untouched); smoke test passed (T-017).
- Not changed (not approved): F-008 (B608 cosmetic). Nothing committed.

### 2026-12-01: Verification and owner decisions (F-014, F-015, R-001 to R-006)
- D-016 approved with clarification. Role, scope and registration separation verified (T-018).
- F-014: payor-led provider onboarding **kept as intended design** (option c). Boundaries verified, 13/13 (T-020).
  PoC limitations documented: F-016 (attribution by client ID), F-017 (no provider-payor network).
- F-015: test helpers fixed; 4 regression tests; full suite **98/98** (T-021).
- R-001 to R-006 kept **open** as proposed residual risks (not accepted).
- Image identity recorded (T-019). Only test code (`api/tests/conftest.py`, `api/tests/test_auth.py`) changed.

### 2026-12-02: Permanent onboarding boundary tests
- 13 tests in `api/tests/test_payor_onboarding.py` (HTTP + database + audit outcomes); mutation check shows they catch a BOLA bug.
- Full suite **111/111** (T-022). Application code unchanged. F-016 open, F-017 documented, R-001 to R-006 open.

### 2026-12-02: Keycloak integration (D-017)
- Inspected auth, config, routers, tests and compose first. Scope names unchanged (5 scopes, no `claims:write`);
  no test-token fallback exists in the running service; only conflict was `OIDC_ISSUER` in `.env` (corrected).
- Keycloak 26.8.2 added to compose (dev mode, `identity` + `idp-edge` networks, 127.0.0.1:8081, 1 GB limit).
  Realm template + render script; secrets only in `.env` and the git-ignored rendered file.
- **No application code changed.** The API container was recreated only to pick up the corrected issuer and the identity network.
- Tests: 45 new real-token tests (`-m keycloak`): 38 + 7 admin/rotation, all pass. Live outage test passed.
  Regression 111 / 45 / 111 (T-023 to T-026).
- New findings F-018 (false positive) to F-021; F-022 (Keycloak image CVEs). Existing open findings unchanged.

### 2026-12-02: Day 2 Part 2 (D-018, D-019)
- **A. Keycloak close-out:** token lifetime limit 300 s; PostgreSQL and Keycloak admin passwords moved to Compose file secrets
  (`docker inspect` shows none); F-022 CVEs investigated (sqlite not loaded, CLI absent, guava loaded/low, JDK outbound-only).
  Regression revealed **F-023** (HTTP 500 after a db restart). Fixed with a pool connection check; regression test.
- **B. Gateway:** ModSecurity + CRS 4.30.0 → APISIX 3.20.0 (standalone) → API; API port removed; new internal networks
  `gateway`, `backend`; 28 end-to-end tests. Found and fixed F-024 (WAF CORS/Content-Type rewrite on 403s).
- **C. AI proxy:** `ai-proxy/` (FastAPI, no DB) + internal `mock-llm`; scope `ai:assist` added to all four clients (template + running
  realm via admin API, no reset). 64 unit/app + 11 end-to-end tests; mock received-log proves masking.
- **D. Scans:** fixture false positives handled inline; vendor images patched via thin derived images (F-025); ZAP baseline + active API scan clean.
- Regression: **260 tests pass** (112 default, 45 Keycloak, 28 gateway, 11 AI e2e, 64 AI unit) (T-034).

### 2026-12-02: Follow-ups and CI pipeline (D-020, D-021)
- F-008 closed; F-029 partly fixed (JSON 401, realm `claims`, no stream plugins); clean-up of superseded images and the `edge` network;
  three commits on `main` (history Gitleaks-clean; nothing pushed).
- CI pipeline: `.github/workflows/security-pipeline.yml` + `secure-sdlc/` scripts + `.pre-commit-config.yaml`. Every job validated locally.
  The new dependency gate found **F-033** (transitive packages < 14 days): re-locked; images now API 0.2.3, AI 0.1.1.
- Pushed to a private GitHub repository; the first GitHub runs exposed F-034 (vendor images not pulled) and F-035 (runner UID
  mismatch for Keycloak secret files). Both fixed; **the full pipeline now runs cleanly on GitHub** (T-041).

### 2026-12-03: Assessment answers
- Brief received. `ASSESSMENT_RESPONSES.md` written for 1A(a–f), 1B(1–6) and 2(a–g), citing tests and evidence. 1B.3 is a design
  pending the Wazuh build; Section 2 is a draft for the owner to personalise.

### 2026-12-03: SIEM (Wazuh)
- Wazuh 4.14.10 manager (no indexer, no `vm.max_map_count` change), no network, read-only log mounts (D-022).
- Onboarded the Claims API audit log, AI proxy audit log and WAF audit log; real-time FIM on a sandbox claims store.
- 23 custom rules; validated with `wazuh-logtest` and a live run (T-043). Found and fixed my own WAF rule defect (F-036).
- 1B.3 answer updated with real results.
- Fixed a documentation defect: findings F-016 to F-035 had been inserted inside the F-001 detail text instead of the
  findings table (my insertion offset bug on Day 2). All 35 rows are now one contiguous table; row text unchanged.

## Day 2 priorities (proposed, in order)

| # | Work | Why first | Closes |
|---|---|---|---|
| 1 | ✅ **Done 2026-12-01** except F-008 (not approved). **Small fixes to the API foundation**: unregistered provider → 403 + audit (F-002); decide payor-registry approach (F-003); write the two SQL constants as single literals (F-008); add probes A–K as permanent tests | Cheap, and the gateway will build on this API | F-002, F-003, F-008, matrix rows 8–24 |
| 2 | ✅ **Done 2026-12-01** (D-015). **Image hygiene**: newer `python:3.12-slim` base digest that includes the Debian zlib/PAM/zstd fixes, remove or upgrade `pip` in the runtime stage, re-scan | A HIGH fixable vulnerability in a library the app loads | F-005, F-006 |
| 3 | **Keycloak**: realm, `provider-system` / `payor-system` clients (client credentials), scopes, audience mapper, `provider_id` / `payor_code` claim mappers, short token lifetime; point the API at its JWKS; re-run T-006 with real tokens | Authentication can't be called implemented until this works | OI-005, matrix row 25 |
| 4 | **APISIX (standalone)**: routes from the OpenAPI spec, `openid-connect` with Keycloak discovery/JWKS, rate limits per client, request-size limit; remove the API's published port | Gateway enforcement and rate limiting | OI-007, matrix row 27 |
| 5 | **ModSecurity + OWASP CRS** in front of APISIX as the only published port; test legitimate vs malicious requests | Edge filtering | OI-007 |
| 6 | **AI proxy** with mock model and input/output guardrails (D-012) | Section 1A AI requirements | — |
| Later | RLS policies (F-004); `psycopg-binary` → source build or tracked bundled-lib versions (F-007); CI pipeline running the T-011 scanners on lock files (F-009, OI-008); Wazuh phase | Hardening and automation | F-004, F-007, F-009 |

## How to run (local)

```bash
cd ~/Savannah-Assessment
cp .env.example .env    # first time only, then replace both passwords (openssl rand -hex 24)
python3 scripts/render_realm.py && python3 scripts/render_secrets.py   # realm + Docker secret files from .env (never printed)
docker compose up -d --build                                          # db, keycloak, api, ai-proxy, mock-llm, apisix, waf
# API entry point: http://127.0.0.1:8080 (WAF -> APISIX). Tokens: http://127.0.0.1:8081/realms/claims/protocol/openid-connect/token
# Existing volume created before 2026-12-01 only (idempotent):
# docker compose exec -T db psql -v ON_ERROR_STOP=1 -U claims_admin -d claims -f - < api/db/migrations/001-payor-registry.sql
curl -s http://127.0.0.1:8000/health                     # {"status":"ok"}
secure-sdlc/ci_secrets.sh; secure-sdlc/ci_sast.sh; secure-sdlc/ci_dependencies.sh; secure-sdlc/ci_unit_tests.sh   # CI gates locally
docker compose --profile test run --rm api-tests         # run the 112 default tests
docker compose --profile test run --rm api-tests pytest -m keycloak   # 45 real-token Keycloak tests (~70 s)
docker compose restart apisix && docker compose --profile test run --rm api-tests pytest -m gateway   # 28 tests (restart resets rate counters)
docker compose restart apisix && docker compose --profile test run --rm api-tests pytest -m ai        # 11 tests
docker build -q --target test -t claims-lab-ai-tests:0.1.0 ai-proxy && docker run --rm --network none claims-lab-ai-tests:0.1.0   # 64 tests
docker compose logs api | grep claims_api_audit          # view audit events
docker compose stop                                      # stop (data kept in volume claims-lab_pgdata)
```

---

## AWS feasibility

**Checked:** 2026-12-01 (read-only calls only; no resources created)
**Identity:** `aws login --profile savannah` (console sign-in, temporary credentials) →
assumed role `AccountFullAccessRole`, account `0896****68`, region `us-east-1`.
The account is a **member of an AWS Organization**. Denials say *"explicit deny in a service
control policy"* (SCP), meaning the organisation blocks them and no IAM change in this account
can lift them. The SCP text itself cannot be read (`organizations:ListPoliciesForTarget` was
denied).

Earlier attempt: the old `default` profile's long-term key (`AKIA…`) returned
`InvalidClientTokenId`. It is stale and isn't used.

### Requested services

| Service | Read-only check | Result | Status | Impact on architecture | Alternative |
|---|---|---|---|---|---|
| Amazon API Gateway | `apigateway get-rest-apis`, `apigatewayv2 get-apis` | SCP explicit deny | **Denied** | Cannot deploy | Local API gateway; API Gateway in proposed Terraform |
| AWS Lambda | `lambda list-functions`, `get-account-settings` | SCP explicit deny | **Denied** | Cannot deploy | Local containers; Lambda in proposed Terraform |
| AWS WAF | `wafv2 list-web-acls` (REGIONAL and CLOUDFRONT), `list-available-managed-rule-groups` | 0 web ACLs; 17 managed rule groups visible | **Allowed (read)** | Create permission unproven. All attachable resources (API Gateway, ALB, Cognito) are denied except CloudFront | Local WAF for live blocking; an unattached AWS web ACL as configuration evidence, if create is permitted |
| Amazon Cognito | `cognito-idp list-user-pools` | SCP explicit deny | **Denied** | Can't be the real identity provider | Local OIDC identity provider; Cognito in proposed Terraform |
| Amazon RDS (PostgreSQL) | `rds describe-db-instances`, `describe-db-engine-versions` | SCP explicit deny | **Denied** | Cannot deploy | Local PostgreSQL container; RDS in proposed Terraform |
| Amazon Bedrock (models) | List calls, plus one `InvokeModel` (T-005) | Listing allowed. Invocation **denied: account still being verified** (not SCP); `authorizationStatus=NOT_AUTHORIZED` for all models checked | **Denied (for now)** | AI proxy can't use Bedrock yet | Local or mock model now; re-test after verification, with approval |
| Bedrock Guardrails | `bedrock list-guardrails` | SCP explicit deny | **Denied** | No managed guardrails | Guardrails built into the local AI proxy |
| Amazon CloudWatch | `logs describe-log-groups`, `cloudwatch list-metrics`, `describe-alarms` | 0 log groups; 19 usage metrics; 0 alarms | **Allowed (read)** | Candidate for real AWS log storage and alarms | — |
| AWS Secrets Manager | `secretsmanager list-secrets` | SCP explicit deny | **Denied** | Cannot store secrets in AWS | Git-ignored `.env` locally; Secrets Manager in proposed Terraform |
| AWS IAM | `iam get-account-summary`, `list-roles` | Allowed; 5 roles returned | **Allowed (read)** | Candidate for real least-privilege policies | — |

### Additional services checked

| Service | Result | Status |
|---|---|---|
| AWS Budgets (`describe-budgets`) | Allowed | **Allowed (read)**: candidate cost guard |
| Amazon S3 (`list-buckets`) | 0 buckets | **Allowed (read)** |
| Amazon CloudFront (`list-distributions`) | Allowed | **Allowed (read)** |
| AWS Organizations (`describe-organization`) | Allowed | Allowed (confirms org membership) |
| DynamoDB, EC2, ELB/ALB, ECS, ECR, KMS, SSM Parameter Store, CloudTrail, GuardDuty, Security Hub, AWS Config, SNS, EventBridge, Comprehend, Comprehend Medical | SCP explicit deny | **Denied** |

### What this means
- **No compute is available in AWS** (Lambda, EC2, ECS, ALB and API Gateway are all denied), so
  the APIs **must run locally**. That rules out deploying the API path to AWS.
- **Realistic AWS-implemented candidates** (each needs a create test and owner approval):
  IAM policies/roles, CloudWatch Logs + metric filters + alarms, an S3 bucket (SSE-S3 only, as
  KMS is denied), an AWS WAF web ACL (likely unattached), AWS Budgets, and Bedrock model
  invocation from the local AI proxy.
- **Alarm notifications** can't be delivered through SNS (denied). Alarms can still be created and
  their state shown.
- Security services (CloudTrail, GuardDuty, Security Hub, Config) are denied. They belong in the
  proposed production design and the SIEM discussion.

### Limits of these checks
- **Allowed (read)** only proves read access. Create permission is unproven until a create is
  attempted with owner approval.
- `iam simulate-principal-policy` doesn't evaluate SCPs, so it can't settle create permission
  either.
- Results reflect 2026-12-01 and may change if the organisation updates its policies.

### Changes made in AWS (owner-approved)

| Resource | Created | Cost | Teardown |
|---|---|---|---|
| AWS Budget `savannah-assessment-monthly-cost` (USD 10/month; email alerts at actual 50% and 80%, forecasted 100%) | 2026-12-01 | No charge for a standard budget | Delete after the assessment: `aws budgets delete-budget` |

**A budget is an alert, not a spending cap.** AWS doesn't stop services when it is exceeded.
Billing data lags by up to about 24 hours.
