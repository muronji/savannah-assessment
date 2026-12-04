# Decision Log

Each decision records what was decided, why, the alternatives considered, and its status.
Status values: **Approved** (decided by the owner), **Proposed** (awaiting owner approval),
**Superseded**.

---

## D-001 — Build the assessment independently, from scratch
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** All design, code, tests and evidence are original work. A previously cloned
  third-party lab, and its Docker resources, were removed from this machine before work began.
- **Why:** The submission must reflect the owner's own understanding and decisions.

## D-002 — Business scenario: healthcare claims exchange
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** Build a Healthcare Claims and Interoperability Security Platform with two sample
  APIs: Provider API and Claims API.
- **Why:** Claims combine PII/PHI with financial data and pass between organisations. That gives
  realistic reasons for each security control.

## D-003 — AWS is the primary target architecture
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** Design for AWS first. Deploy to AWS only where the account allows it. Where it
  doesn't, demonstrate locally and document the AWS production design.
- **Why:** Matches the owner's experience. Account restrictions make a full deployment unlikely.
- **Rule:** Never claim a service is deployed unless it has been verified.

## D-004 — Synthetic data and no real credentials
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** Use only invented, visibly fake data. Secrets stay in a git-ignored `.env`; only
  `.env.example`, holding placeholder values, is committed.

## D-005 — `.gitignore` created before any application files
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** Ignore secrets and env files (except `.env.example`), keys and certificates, AWS
  credential files, virtual environments, Python caches, build outputs, local databases and
  volumes, Terraform state, test artefacts and raw scanner output.
- **Why:** Prevent secrets from entering Git history. Removing a secret from history after a
  commit is hard, and the secret must be treated as leaked anyway.
- **Note:** `.log` files are ignored everywhere except under `evidence/`, so curated evidence can
  be committed deliberately.
- **Verified:** 21 sample paths were checked with `git check-ignore`. All behaved as intended.

## D-006 — Three-layer delivery approach (AWS / local / proposed)
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:**
  1. **AWS — implemented:** deploy only low-cost services the account actually permits, as shown
     by read-only checks, with owner approval for each resource.
  2. **Local — demonstrated:** the working, tested system runs in Docker. Each component stands
     in for a named AWS service.
  3. **AWS — proposed:** the full production design written as Terraform. It is validated and
     security-scanned (e.g. Checkov or Trivy) but **not applied**.
- **Why:** The AWS account has restrictions. This approach keeps AWS as the target while still
  producing tested, honest evidence.
- **Rules:** no attempts to bypass restrictions (no switching regions or accounts to get around a
  denial). Denials are recorded as design constraints. A cost alert comes before any billable
  resource. All AWS resources are torn down after the assessment.
- **Possible hybrid uses (subject to checks):** Cognito as the real identity provider for the
  local APIs; Bedrock `ApplyGuardrail` called from the local AI proxy.
- **Optional:** LocalStack emulation, to be decided on Day 2. Anything run there is labelled
  "emulated".

## D-007 — AWS region `us-east-1`; cost guard before billable calls
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** Use `us-east-1` for all AWS work. Create a USD 10/month AWS Budget with email alerts
  (actual 50% and 80%, forecasted 100%) before any billable call. No SNS (denied by SCP, and not needed).
- **Why us-east-1:** the CLI profiles are set to it; AWS Budgets runs from it; it has the widest
  Bedrock model choice. Earlier sightings of `eu-north-1` came from the CloudShell prompt, which uses
  the console's selected region, not the CLI's.
- **Note:** a budget alerts; it does not cap spending.

## D-008 — Bedrock test model: Amazon Nova Micro
- **Date:** 2026-12-01
- **Status:** Approved
- **Decision:** Use `amazon.nova-micro-v1:0` for the Bedrock test. It is among the cheapest on-demand
  text models in us-east-1 (USD 0.000035 / 1K input, 0.00014 / 1K output tokens). As Amazon's own
  model, it avoids AWS Marketplace subscriptions, which the organisation may block.
- **Outcome:** invocation denied while the account is being verified (T-005).

## D-009 (was P-001) — API framework: Python, FastAPI, Pydantic, PostgreSQL
- **Date:** 2026-12-01 · **Status:** Approved
- **Decision:** One FastAPI application with separate **Provider** and **Claims** routers.
  Strict Pydantic input validation, automatic OpenAPI documentation, PostgreSQL with
  parameterised queries only.
- **Why:** Typed validation rejects bad input before business logic runs. OpenAPI enables DAST
  (OWASP ZAP) and gateway routing. It suits the owner's Python security toolchain (Bandit, Semgrep,
  pip-audit, Trivy) and maps to Lambda behind API Gateway in the proposed AWS design.

## D-010 (was P-002) — Local gateway and WAF: ModSecurity + OWASP CRS → Apache APISIX
- **Date:** 2026-12-01 · **Status:** Approved
- **Decision:** ModSecurity with the OWASP Core Rule Set in front of Apache APISIX. APISIX runs in
  file-driven **standalone mode (no etcd)**. Its `openid-connect` plugin validates tokens using
  Keycloak discovery and JWKS (the identity provider's published signing keys). Its rate-limiting
  plugins throttle traffic.
- **Rule:** the gateway is not trusted alone. The APIs **independently** validate tokens and
  enforce business-level authorisation (which provider owns which claim).
- **AWS mapping:** CRS ≈ AWS WAF managed rule groups; APISIX ≈ Amazon API Gateway REST API (Cognito authoriser; corrected in D-023, originally JWT authoriser
  and throttling).

## D-011 (was P-003) — Identity: Keycloak, OAuth 2.0 client credentials
- **Date:** 2026-12-01 · **Status:** Approved; client list superseded by D-017 (four clients, one per organisation)
- **Decision:** Keycloak issues tokens to two machine clients, `provider-system` and
  `payor-system`, using the OAuth 2.0 **client credentials** grant. Scopes are narrow. Access tokens
  are RS256-signed and short-lived. Issuer, audience, expiry and scopes are validated.
  **Human login is out of scope.**
- **AWS mapping:** Keycloak realm ≈ Cognito user pool; client ≈ app client; client scopes ≈
  Cognito resource-server custom scopes. Cognito itself is SCP-denied (T-003).
- **Supersedes** the Cognito hybrid idea in D-006.

## D-012 (was P-004) — AI: separate FastAPI proxy, deterministic mock model by default
- **Date:** 2026-12-01 · **Status:** Approved
- **Decision:** A separate FastAPI AI proxy with a deterministic **mock model** as the default
  backend. Input and output guardrails are implemented and tested in the proxy.
- **Not allowed:** Ollama, external AI providers.
- **Bedrock:** optional future backend, only after account verification **and** a new explicit
  approval.

## D-013 (was P-005) — SIEM: Wazuh, separate testing phase
- **Date:** 2026-12-01 · **Status:** Approved
- **Decision:** Wazuh is the local SIEM. Because of WSL memory limits (7.6 GB), it is deployed in a
  separate testing phase. It collects JSON security events and runs claims-specific detection
  rules.
- **Constraints:** do not change `vm.max_map_count` (currently 65530; Wazuh's indexer needs
  262144) without asking the owner first. No AWS integration or additional AWS resources.

## D-014 — API foundation implementation details
- **Date:** 2026-12-01 · **Status:** Implementation choices within D-009 and D-011. The owner may revise them.
- **Runtime:** Python 3.12 in a container (`python:3.12-slim-bookworm`, pinned by digest; base image superseded by D-015). The host
  has Python 3.10, but FastAPI and Uvicorn now require 3.11 or newer. Tests also run in the
  container, so they use the same runtime as the app.
- **Dependency pinning:** each direct dependency is the newest release at least 14 days old
  (supply-chain safeguard), pinned exactly. The full resolved set is frozen in a lock file. Base
  images are pinned by digest; recency matters more there, for OS patches.
- **Tenancy model:**
  - A `provider-system` token carries a `provider_id` claim; a `payor-system` token carries a
    `payor_code` claim.
  - Providers see only their own claims. Payors see only claims addressed to them.
  - The server takes the provider from the **token**, never from the request body.
- **Not found vs forbidden:** another tenant's record returns **404**, not 403, so callers can't
  discover which IDs exist.
- **Identifiers:** random UUIDs, not sequential numbers, so they can't be guessed or enumerated.
- **Provider registration:** done by the payor (network onboarding, scope `providers:write`).
  **Confirmed by the owner on 2026-12-01 (F-014, option c)** as a deliberate business capability. Verified boundaries
  (T-020): payor identity only from the verified token; `providers:write` **and** payor org type required; every
  attempt audited with `payor_code`; identity fields in the body rejected (422); onboarding grants **no** access to
  the provider's claims. Providers can read only their own record.
  **Proof-of-concept limitations:** no provider-to-payor network relationships (any registered provider may claim
  against any registered payor; the provider directory is visible to all payors); the provider record stores the
  registering **client ID**, not the payor code (F-016).
- **Synthetic-data guard:** member numbers must match `SYN-MEM-######`. Patient names aren't
  collected at all (data minimisation).
- **Token validation is real code, not a stub.** The API validates RS256 JWTs against a JWKS URL.
  Until Keycloak is integrated, it is tested with RSA keys generated inside the test suite. With
  no reachable identity provider, the running API **fails closed** and rejects every request.
- **Error handling:** validation errors don't echo submitted values back (Pydantic includes them by
  default). Unexpected errors return a generic message with a request ID.
- **Database least privilege:** tables are owned by an admin role. The app connects as
  `claims_app`, which can only SELECT, INSERT and UPDATE. It can't DELETE or change the schema.

## D-015 — Runtime base image: Debian 13 (trixie), security upgrades at build, no pip
- **Date:** 2026-12-01 · **Status:** Approved (image hygiene approved by owner; option chosen after assessment)
- **Decision:** Base the API image on `python:3.12-slim-trixie@sha256:5b5fe805…` (Debian 13, Python 3.12.16),
  run `apt-get upgrade` in the base stage, and uninstall `pip` (plus `ensurepip`) from the runtime stage.
  The test stage keeps pip so it can install pytest.
- **Why:** of the options assessed, only trixie removed both CRITICAL OS findings: 229 vs 386 OS CVEs,
  0 vs 2 CRITICAL, 54 vs 100 HIGH. No newer bookworm digest existed. Debian 12 is now "oldstable".
  Removing pip removes 6 pip CVEs and the ability to install packages inside a running container.
- **Trade-off:** `apt-get upgrade` makes package versions depend on the build date, so builds aren't
  bit-for-bit reproducible. Mitigation: the base image is still pinned by digest, scan results are
  recorded per build, and images get rebuilt and rescanned regularly (CI, Day 2/3).
- **Result:** runtime image 0.2.0 has 226 OS CVEs (0 CRITICAL, 53 HIGH, 0 fixable) and 0 Python-package
  CVEs. Image 0.1.0 is kept locally for comparison or rollback.

## D-016 — Minimal synthetic payor registry and organisation-registration check
- **Date:** 2026-12-01 · **Status:** **Approved by owner with clarification** (2026-12-01)
- **Decision:**
  1. New table `payors` (`code` matching `PAYOR-SYN-###`, `name`), seeded with `PAYOR-SYN-001` and
     `PAYOR-SYN-002`. The application role has **SELECT only**: payors are managed by the database
     administrator, not through the API (proof-of-concept scope).
  2. `claims.payor_code` has a **foreign key** to `payors`. The API maps that specific constraint violation
     to **422 `unknown_payor`** with an audit event. Check and insert are one atomic step (no TOCTOU gap).
  3. Every protected route (in `require_scopes`) checks that the token's organisation is registered:
     `provider_id` must exist in `providers`, and `payor_code` must exist in `payors`. Otherwise **403**,
     with audit reason `organisation_not_registered` (previously an unregistered provider caused a 500).
- **Note for review:** applying the registration check to **payor** tokens goes slightly beyond the
  literal F-002 wording. Without it, a token naming an unregistered payor could still register providers
  (`providers:write`). It was included as part of "claims only for registered payors". Owner to confirm.
- **Existing databases:** `api/db/migrations/001-payor-registry.sql` (idempotent, transactional, aborts if any
  existing claim references an unregistered payor). Fresh installs get the same schema from `api/db/init/`.
- **Cost:** one extra indexed primary-key lookup per request.
- **Owner clarification (binding):**
  1. Both provider and payor tokens must belong to registered organisations.
  2. Registration does **not** grant permissions: scope and organisation-type checks still apply to every operation.
  3. Provider and payor roles keep separate, explicitly enforced permissions.
  4. A payor token must not register providers unless that is explicitly part of the design. **Resolved:** the owner
     chose to keep payor-led onboarding as intended design (F-014 option c; D-014). Boundaries verified in T-020.
- **Verification:** points 1–3 hold (T-018). Point 4 resolved by the F-014 decision (T-020).

## D-017 — Keycloak integration (real-token authentication)
- **Date:** 2026-12-02 · **Status:** Approved (deployment approach, version policy and client model approved by the owner)
- **Version:** Keycloak **26.8.2** (release published 2026-11-05; image rebuilt 2026-11-19), pinned as
  `quay.io/keycloak/keycloak:26.8.2@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3`.
  Chosen over 26.8.1 because 26.8.2 fixes 36 additional CVEs. The release passes the 14-day rule; the image
  rebuild date reflects an OS-layer refresh.
- **Mode:** dev mode (`start-dev --import-realm`), H2 database on the named volume `keycloak-data`. The realm is
  imported on first start; existing realms are not overwritten (`IGNORE_EXISTING`).
- **Realm `claims`:** RS256; access tokens 300 s; no registration, password reset or remember-me; brute-force
  protection on; only our own client scopes exist (`basic` with the `sub` mapper, plus the five permission scopes).
  No profile, email, roles, web-origins or acr scopes, so tokens carry no personal data.
- **Clients (supersedes the two-client model in D-011):** four confidential clients, one per synthetic organisation.
  Client credentials grant only (standard, implicit, direct-access, device and CIBA flows disabled; no refresh tokens):

  | Client | Organisation claim (hard-coded mapper) | Scopes (D-011) |
  |---|---|---|
  | `provider-a` | `provider_id = aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa` (Synthetic Riverside Clinic) | `claims:submit claims:read providers:read` |
  | `provider-b` | `provider_id = bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb` (Synthetic Highlands Hospital) | `claims:submit claims:read providers:read` |
  | `payor-a` | `payor_code = PAYOR-SYN-001` (Synthetic Payor Alpha) | `claims:read claims:adjudicate providers:read providers:write` |
  | `payor-b` | `payor_code = PAYOR-SYN-002` (Synthetic Payor Beta) | `claims:read claims:adjudicate providers:read providers:write` |

  Each client also has an audience mapper (`aud = claims-api`). Scope names are unchanged: the API enforces exactly
  these five, and `claims:write` doesn't exist anywhere.
- **Secrets:** generated (`openssl rand -hex 32`; admin `-hex 24`) into git-ignored `.env` (mode 600) only.
  `keycloak/realm-claims.template.json` (committed) holds placeholders. `scripts/render_realm.py` writes
  `keycloak/rendered/realm-claims.json` (git-ignored, file 600, directory 700), mounted read-only. The script never
  prints values and refuses missing or weak secrets.
- **Issuer and JWKS:** `KC_HOSTNAME=http://localhost:8081` fixes `iss` to `http://localhost:8081/realms/claims`, whether
  the token was requested externally or internally. The API fetches keys from
  `http://keycloak:8080/realms/claims/protocol/openid-connect/certs` over the internal `identity` network.
  **No application code changed.** The existing settings already separate issuer and JWKS URL; only `.env` was corrected.
- **Networks:** `identity` (internal) connects API, tests and Keycloak; `idp-edge` publishes `127.0.0.1:8081` only.
  Keycloak isn't on `data` (it can't reach the claims database, verified).
- **Resources:** `JAVA_OPTS_KC_HEAP=-Xms256m -Xmx512m`, `mem_limit: 1g` (about 670 MB in use at idle).
- **Logging:** `KC_LOG_CONSOLE_OUTPUT=json`; realm events (`CLIENT_LOGIN`, `CLIENT_LOGIN_ERROR`) via `jboss-logging` at
  INFO/WARN, for the SIEM phase.
- **Key rotation:** relies on PyJWT `PyJWKClient` (5-min JWKS cache; unknown `kid` → one refresh, at most every 30 s).
  Tested end to end (T-024).

## D-018 — Day 2 Part 2 plan decisions (owner: "approve as recommended", 2026-12-02)
- **Status:** Approved
1. `MAX_TOKEN_LIFETIME_SECONDS=300` (configuration only; equals Keycloak's access-token lifespan; longer tokens fail closed).
2. Compose **file-based secrets** for the PostgreSQL admin and app passwords (`POSTGRES_PASSWORD_FILE`, `APP_DB_PASSWORD_FILE`)
   and the Keycloak bootstrap admin password (entrypoint wrapper reads `/run/secrets/kc_admin_password`). db and Keycloak
   containers recreated; volumes kept. The API's `DATABASE_URL` stays an environment variable (documented limitation; it would need an app change).
3. F-022 (Keycloak image CVEs): document and monitor; no custom Keycloak image.
4. Versions: APISIX **3.20.0**, ModSecurity-CRS **4.30.0** (newest image build), ZAP **2.17.0**, each pinned by digest.
5. The API's `127.0.0.1:8000` port is removed; the WAF is the only published API entry point. Keycloak `127.0.0.1:8081` stays direct (PoC limitation).
6. Gateway authentication: APISIX `openid-connect` (bearer-only, JWKS) with per-route scopes; FastAPI keeps full validation and authorisation.
7. Rate limiting per client IP (real IP from the WAF); per-client-identity limiting documented as a limitation.
8. OWASP CRS paranoia level 1, blocking; audit log excludes request headers and bodies.
9. New scope `ai:assist` for all four clients (extends D-011/D-017); applied to the running realm via the admin API, no data reset.
10. PII/PHI detection is pattern- and context-based (no Presidio); free-text name detection is limited and documented.
11. Mock model in a separate internal container, with a test-only log of the prompts it receives (synthetic data only).
12. ZAP: passive baseline through the WAF; active API scan directly against the API on the internal network.

## D-019 — Implementation decisions made during Day 2 Part 2 (within D-018)
- **Date:** 2026-12-02 · **Status:** **Approved by owner** ("approve as recommended", 2026-12-02)
1. **F-023 fix:** API connection pool checks connections before use (`check=ConnectionPool.check_connection`). One-line app change; regression test added.
2. **Gateway layout:** one APISIX route per path and method, so each operation requires exactly its scope at the gateway
   (`claims:read`, `claims:submit`, `claims:adjudicate`, `providers:read`, `providers:write`, `ai:assist`). `client_id: claims-api` is
   used only for audience matching (`match_with_client_id`); the plugin's required `client_secret` is a documented non-secret
   placeholder (bearer-only + JWKS never uses it). APISIX runs 2 workers (from 16; 260 MB to 52 MB).
3. **Real client IP:** APISIX `real-ip` reads `X-Real-IP`, which the WAF always overwrites with its own peer address; only the WAF's
   fixed IP `10.89.0.10` is trusted. Client-supplied `X-Forwarded-For` / `X-Real-IP` can't change the rate-limit key (tested).
4. **F-024 fix:** the WAF image's `cors.conf` template is replaced with an empty one, so 403 responses keep their JSON content type and get no
   `Access-Control-Allow-Origin: *`.
5. **F-025 mitigation:** thin derived images add only distribution security updates to the pinned vendor APISIX and WAF images, then run as the
   vendor's non-root user again (`gateway/apisix/Dockerfile`, `gateway/waf/Dockerfile`): the same approach as D-015.
6. **AI proxy design:** separate service with no database access; token validation identical to the API, plus scope `ai:assist`;
   input policy block (injection, secrets) / mask (PII, synthetic PHI); server-side system prompt with a random per-process
   **canary** to detect prompt leakage in output; audit = SHA-256 + counts only; model errors → 503 without details.
   Mock model and proxy share one image (`claims-lab-ai:0.1.0`); the mock's deterministic test triggers
   (`#test-emit-sensitive`, `#test-emit-secret`, `#test-leak-system`) exist only in the mock.
7. **Scanner false positives** are handled with the narrowest inline exceptions plus a justification (`gitleaks:allow` on synthetic test fixtures;
   `# nosec B310` on a constant localhost URL). No global allow-lists.

## D-020 — Follow-up decisions (owner: "approve as recommended", 2026-12-02)
- **Status:** Approved
1. D-019 approved as implemented.
2. Fix F-008 (SQL as single constants) and F-029 (gateway error format). The API `DATABASE_URL` file secret stays a documented
   production-hardening item (F-021).
3. Clean-up: remove superseded images and the unused `claims-lab_edge` network; keep vendor base images, scanner images and all volumes.
4. Order of remaining work: CI pipeline, then written assessment answers, then Wazuh only if time allows (`vm.max_map_count` change
   temporary, for that session only).
5. Commit after a final secret scan of the committed contents, as logical commits on `main` (repository had no commits). Pushing is a separate decision.

## D-021 — CI pipeline design (owner approved the plan, 2026-12-02)
- **Status:** Approved
- **Decision:** GitHub Actions workflow `.github/workflows/security-pipeline.yml` whose jobs each call one script in `secure-sdlc/`
  (same commands locally and in CI): secrets (Gitleaks, full history), SAST (Bandit + Semgrep registry packs + two project
  rules with a self-test), dependencies (PyPI existence, exact pinning, 14-day age, pip-audit), unit tests, images (Trivy gate on
  fixable HIGH/CRITICAL + CycloneDX SBOMs + config scan) on every PR and push to `main`; full integration + ZAP baseline nightly
  or manually. Local `.pre-commit-config.yaml` (Gitleaks, private keys, large files, syntax, Bandit).
- **Supply chain:** actions pinned to commit SHAs; tool images by digest; `permissions: contents: read`; `persist-credentials: false`.
- **Validation:** `actionlint` 1.7.12 (pinned) on the workflow; pre-commit run on a throwaway clone in a container; every job
  script run locally (the workflow itself hasn't run on GitHub: nothing pushed).
- **Fixes made because the gates found real issues:** F-033 (transitive deps re-pinned; images API 0.2.3, AI 0.1.1); the synthetic
  private-key fixture now builds its header at runtime (pre-commit `detect-private-key`); F-018 false positives marked with
  narrow `nosemgrep` comments.

---

## D-022 — SIEM deployment (owner: "lets work w wazuh and keep suricata as documented design", 2026-12-03)

1. **Wazuh 4.14.10 manager only** (`wazuh/wazuh-manager@sha256:eabfa7ee…`; 4.14.11 is < 14 days old). No indexer or
   dashboard, so **no `vm.max_map_count` change** and ~0.4 GB RAM instead of ~4 GB. Alerts in `alerts.json`.
2. **Isolation:** `network_mode: none`; every log source mounted **read-only**; Compose profile `siem`; 1 GB memory limit.
   The vendor image runs its processes as root inside the container (accepted for the lab; F-037).
3. **Log sources:** Claims API audit, AI proxy audit, ModSecurity audit (JSON lines, built-in JSON decoder); real-time FIM
   on a sandbox claims store (`siem/fim-sandbox/`, git-ignored).
4. **App change:** optional audit-file output (`AUDIT_LOG_PATH`) in the API and AI proxy, same content as stdout, written to
   dedicated volumes. Off in the test container. Images: API 0.2.4, AI 0.1.2.
5. **Suricata:** documented design only. Its rules are tested with **synthetic** EVE events (`siem/simulate.py`, every event
   labelled `"lab_note": "SYNTHETIC"`).
6. **Time limit:** about 3 hours (owner-approved); the test containers aren't running during the phase.

---

## D-023 — Corrections after external review (owner: "approve as recommended", 2026-12-03)

1. **API Gateway type:** the proposed AWS design uses an API Gateway **REST API** (regional), not an HTTP API. AWS WAF web
   ACLs and usage plans aren't available for HTTP APIs. Authorisation: Cognito user pool authoriser with OAuth scopes per
   method; usage plans with an API key per client for quotas (keys meter, they don't authenticate).
2. **Organisation identity on AWS:** one Cognito app client per organisation; the API maps the token's `client_id` to the
   organisation in a registration table. No dependency on custom claims in machine-to-machine tokens (pre-token Lambda
   kept as an alternative: it needs the Cognito Essentials or Plus plan and the V3_0 trigger event for M2M tokens,
   confirmed in AWS documentation on 2026-12-03). Cognito access tokens have no `aud`, so the audience check
   becomes a `client_id` + scope-prefix check.
3. **Regions:** `us-east-1` is the assessment region (D-007). Proposed production: `af-south-1` for data. Bedrock in
   Cape Town is mainly Global cross-Region inference (worldwide processing), so the AI proxy calls Bedrock in `eu-west-1`
   with an EU geographic inference profile and an SCP denies Global inference (AWS docs, checked 2026-12-03). Masked
   prompts only; DPO to assess the transfer. Fallback: everything in `eu-west-1`.
4. **Documentation accuracy:** SIEM source table (3 live sources, FIM, synthetic Suricata, APISIX/Keycloak planned); no
   automatic host isolation; Shadow AI matches show contact, not data submission; incident 2(c) left open pending provider
   deletion; Section 2 personal and policy statements flagged for the owner.

---

## Pending decisions

None. P-001 to P-005 were approved on 2026-12-01 and recorded as D-009 to D-013.
