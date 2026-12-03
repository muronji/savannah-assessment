# Security Findings Register

**Last updated:** 2026-12-02 (Day 2 Part 2: Keycloak close-out, gateway/WAF, AI proxy, scans)

Classification: **Genuine** (a real weakness), **False positive** (a tool flag that is not a weakness),
**Expected** (correct behaviour that a tool reports), **Gap** (a missing control or test coverage).
Severity reflects this lab's context, not the scanner's default rating.

| ID | Finding | Class | Severity | Status | Evidence |
|---|---|---|---|---|---|
| F-001 | Stale long-term AWS access key (`AKIA************72UP`) and its secret in `~/.aws/credentials` `[default]`, also present once in local shell history | Genuine (credential hygiene) | Low now (AWS rejects the key: `InvalidClientTokenId`) | **Open: owner action** | T-002; closeout check (masked) |
| F-002 | Token with a valid-format but **unregistered** `provider_id` submitting a claim causes HTTP **500** (database foreign-key violation) instead of a clean denial | Genuine (bug) | Medium: fails safe (nothing written) but gives a noisy 500 with no audit event | **Closed**: organisation-registration check returns 403 + audit `organisation_not_registered`; also applied to payor tokens (D-016) | T-012 probe A (before); T-014 (after) |
| F-003 | Claims accepted for payor codes nobody has registered (e.g. `PAYOR-SYN-999`); there is no payor registry | Genuine (business-logic gap) | Medium | **Closed**: minimal synthetic payor registry plus foreign key; unknown payor → 422 `unknown_payor`, nothing stored (D-016) | T-012 probe G (before); T-014, T-015 (after) |
| F-004 | **No PostgreSQL row-level security.** Tenant isolation is enforced only in application SQL; `claims_app` can read every tenant's rows | Gap (defence in depth) | Medium | Open: Day 2+ hardening option | T-013 |
| F-005 | API base image (Debian 12.15): 386 OS-package CVEs. **11 have fixes**, including `zlib1g` CVE-2026-85091 (HIGH), and zlib **is loaded** by the app. 375 have no Debian fix; the 2 CRITICAL (sqlite, zlib-minizip) are in code the app doesn't load | Genuine (11 fixable) / accepted-unfixed (375) | High for the fixable zlib item; low for unloaded libraries | **Mitigated** (D-015): image 0.2.0 on Debian 13 + upgrades → **226 OS CVEs, 0 CRITICAL, 53 HIGH, 0 fixable**. Residual: 6 HIGH (no fix) in loaded libraries, assessed not reachable (see F-005 detail) | T-011 (before); T-016 (after) |
| F-006 | `pip` 25.0.1 ships in the runtime image (6 CVEs, fixed in newer pip). The app never runs pip | Genuine (low exploitability) | Low | **Closed**: pip and ensurepip removed from the runtime image (D-015); image Python-package CVEs = 0 | T-016 |
| F-007 | `psycopg-binary` bundles its own libpq, OpenSSL, Kerberos, LDAP and SASL. **Trivy and pip-audit do not inspect them** | Gap (scanner blind spot) | Medium (unknown) | Open: options in Day 2 priorities | T-011 reachability check |
| F-008 | Bandit B608 (MEDIUM/LOW confidence) on SQL constants in `claims.py` built by concatenating other constants | False positive (no input reached the SQL text) | Info | **Closed 2026-12-02 (D-020):** every query is now one literal constant (verified by AST); Bandit reports 0 findings; 112/112 tests pass | T-011, T-035 |
| F-009 | Trivy filesystem scan parsed `requirements.txt` but **not** `requirements.lock.txt` (filename not recognised) | Gap (tool coverage) | Low (pip-audit scanned both lock files) | Open: CI should scan lock files explicitly | T-011 |
| F-010 | Claim history shows `changed_by` client IDs (e.g. `payor-system`) to providers | Genuine (minor information exposure) | Low | Accepted for now; revisit with real client naming | T-012 probe K |
| F-011 | Gitleaks flags 2 passwords in `.env` | **Expected** (real local secrets, git-ignored; 0 findings in trackable files) | Info | Closed | T-011 |
| F-012 | Synthetic UUIDs `1111…` / `2222…` (final block of 12 identical digits) matched 12-digit AWS account-ID patterns in secret scans | **False positive** | Info | **Closed**: replaced with `aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa` / `bbbbbbbb-…` (still valid UUIDv4; validation unchanged) | T-010 |
| F-013 | Credential-hygiene issues found on the workstation **outside this project** | Genuine (out of scope) | — | Reported privately to the owner; no details recorded here, and nothing changed | — |
| F-014 | Payor tokens can register providers (`providers:write` + payor org type) | **Intended design** (owner decision 2026-12-01, option c) | — | **Closed (accepted as intended capability)**. Boundaries verified: identity from token, scope + org type required, audited, impersonation via body rejected, no claim access gained (T-020). PoC limitations recorded (F-016, F-017) | T-018, T-020 |
| F-015 | Test helpers `provider_token()` / `payor_token()` treated `scopes=[]` as "use default scopes" | Genuine (test-code defect) | Low | **Closed**: helpers use `DEFAULT if scopes is None else scopes`; 4 regression tests added; old behaviour reproduced to show the test catches it (T-021) | T-018, T-021 |
| F-016 | Provider records store `registered_by` = token **client ID**, not the registering **payor code**. If several payors shared one client ID, the database alone couldn't attribute an onboarding; the audit event does include `payor_code` | Genuine (attribution gap) | Low | Open: optional fix (store `payor_code` on the provider record) needs approval | T-020 (B1) |
| F-017 | **Proof-of-concept limitation:** no provider-to-payor network relationships. Any registered provider may submit claims to any registered payor; the provider directory is visible to every payor; onboarding doesn't link provider and payor | Gap (documented scope limitation) | Medium in production; accepted for PoC scope | Open: documented limitation | T-020 (B6) |
| F-018 | Semgrep `insecure-file-permissions` on `scripts/render_realm.py:64` and `scripts/render_secrets.py:38` (`os.chmod(dir, 0o700)`) | **False positive**: owner-only permission; a directory needs the owner's execute bit to be opened. The secret file itself is created `0o600` | Info | Open (documented; no change) | T-027 |
| F-019 | **Key-rotation timing** (PyJWT `PyJWKClient`): a newly rotated signing key is refused for up to **30 s** (unknown-kid refresh cooldown), and a key removed from Keycloak stays trusted by running API processes for up to **5 min** (JWKS cache lifespan) | Genuine (availability / revocation latency) | Low (fails closed; window bounded; tokens live 5 min) | Open. Mitigation: publish new keys before activating them (Keycloak passive key, then switch). An explicit `cooldown_duration`/`lifespan` setting is a possible code change, needing approval | T-024 |
| F-020 | **Keycloak dev mode (PoC limitation):** HTTP without TLS, H2 database, dev profile, master admin console on `127.0.0.1:8081`, outbound internet via `idp-edge` | Gap (documented scope limitation) | Medium in production; accepted for PoC | Open. Production: `start` mode with TLS and an external database (or Amazon Cognito, SCP-denied here) | D-017 |
| F-021 | **Secret-handling limits:** client authentication uses shared secrets (not `private_key_jwt`); the rendered realm file and Keycloak's H2 volume hold client secrets (file mode 600); the test container receives client secrets and the admin password as environment variables; **the API's `DATABASE_URL` (with the app DB password) is still a container environment variable** | Genuine (local-lab trade-offs) | Low | **Partly mitigated (D-018):** PostgreSQL and Keycloak admin passwords moved to Compose file secrets. `docker inspect` of db and Keycloak shows no secret values (T-028). Remaining items open | D-017, D-018, T-027, T-028 |
| F-022 | Keycloak image `26.8.2@sha256:7e66a96e…` (Red Hat UBI 9.9): **71 CVEs, 0 CRITICAL, 5 HIGH**, 15 with an upstream fix (OS 65 / Java 6). HIGH: CVE-2026-91403 (`java-21-openjdk-headless` 21.0.13.1, no fix); CVE-2026-119373, -119379, -119586 (`sqlite-libs` 3.34.1-11.el9_8 → fixed in 3.34.1-12.el9_9); CVE-2026-102554 (`guava` 33.6.0-jre → 33.7.2) | Genuine (third-party image) | Medium (identity provider; localhost only, not internet-exposed) | Open. Track Keycloak patch releases and re-pin; we don't modify the vendor image. Reachability not assessed | T-027 |
| F-023 | After a database restart, the API's connection pool handed out connections the server had closed → **HTTP 500** (`AdminShutdown`) on the next request (found when the db container was recreated for D-018) | Genuine (availability/resilience) | Medium (failed safe, nothing written; one failure per stale connection) | **Fixed**: `ConnectionPool(check=ConnectionPool.check_connection)` in `api/app/db.py`; regression test fails before (500) and passes after (T-028) | T-028 |
| F-024 | The WAF image's `cors.conf` rewrote **every 403** (including the API's and AI proxy's JSON errors) to `Content-Type: text/html` and added `Access-Control-Allow-Origin: *` plus permissive CORS methods | Genuine (misconfiguration in vendor default) | Low (error bodies only; no credentials) | **Fixed** (D-019 #4): template overridden; proxy 403 keeps `application/json`, no ACAO header (verified). Note: a first fix attempt mounted the file into `/etc/nginx/includes/` and broke the WAF start-up (restart loop); corrected by overriding the template | T-030 |
| F-025 | Vendor images had fixable OS CVEs: **APISIX 3.20.0-debian** (Debian 12) 315 CVEs, 2 CRITICAL, 11 fixable incl. zlib HIGH; **ModSecurity-CRS 4.30.0** (Alpine) 24 CVEs, all fixable (busybox, OpenSSL) | Genuine | High for fixable items in loaded libraries | **Mitigated** (D-019 #5): derived images with security updates. WAF → **0** CVEs; APISIX → 304, **0 fixable**. Residual APISIX: 2 CRITICAL with no Debian fix (libxml2 CVE-2026-6653 DoS on crafted XML: no XML parsing in our routes; zlib CVE-2023-45853 minizip, Debian won't-fix) and 41 HIGH (no fix). Reachability not proven | T-032 |
| F-026 | The **AI proxy doesn't check organisation registration** (no database access, by least-privilege design); it relies on Keycloak-issued, signed org claims | Gap (documented trade-off) | Low (only Keycloak-registered clients get `ai:assist`) | Open: documented | D-019 #6 |
| F-027 | **AI guardrail limitations:** injection detection is pattern-based (known English/Swahili phrasings, spacing/zero-width/base64 obfuscation) and misses novel paraphrases; names are detected only with context words ("Patient:", "Dr."), so free-text names are missed (pinned by a test); national IDs only with context; known false positive: the "name:" context also masks organisation names. Mock model's received-prompt log is **test-only** | Gap (documented limitation) | Medium in production | Open. Production: add an ML classifier / NER (e.g. Presidio, Amazon Comprehend Medical, Bedrock Guardrails: SCP-denied here) as extra layers | T-030, T-031 |
| F-028 | **Rate limiting is per client IP only**: per-client-identity (`azp`) limits not implemented; counters are local to APISIX memory (reset on restart; not shared across instances); all host-originated traffic shares one IP | Gap (documented, D-018 #7) | Low (lab) / Medium (production) | Open. Production: API Gateway usage plans per client, or APISIX with a shared Redis policy and a consumer/claim key | T-029 |
| F-029 | **Gateway error format / fingerprinting:** APISIX's own 401 was an nginx HTML page and `WWW-Authenticate` named the product (`realm="apisix"`); 404 route-not-found and 429 use APISIX's `{"error_msg": ...}` with `text/plain`; for invalid tokens the standard RFC 6750 `error_description` reveals the rejection reason | Genuine (minor information exposure / consistency) | Low | **Partly fixed (D-020):** gateway 401 is now JSON `{"error":"authentication_required"}` with `WWW-Authenticate: Bearer realm="claims"` (test enforced); unused stream plugins disabled (removed a start-up error). **Open:** 404/429 format and RFC 6750 `error_description` (would need a custom plugin/response rewriting) | T-029, T-035 |
| F-030 | **WAF audit content:** the audit log excludes request headers and bodies, but rule "matched data" and the URI (including query string) are recorded, so fragments of request content can appear when a rule fires | Genuine (logging privacy trade-off) | Low here (synthetic data); Medium in production | Open: production would mask/hash matched data or route WAF logs to a restricted store | T-029 |
| F-031 | **Scanner coverage limits:** ZAP baseline through the gateway sees one routed URL (OpenAPI not exposed through the gateway); active scan used one token for ≤4 min and doesn't exercise multi-tenant logic (covered by the BOLA suites); Trivy can't inspect `psycopg-binary` bundled libraries (F-007) | Gap (documented) | Info | Open: documented | T-033 |
| F-032 | Gitleaks `generic-api-key` matched 6 URLs in the generated ZAP API-scan HTML report (`http://api:8000/...`, e.g. cloud-metadata probe paths ZAP tried) | **False positive** (internal URLs; no credentials) | Info | **Handled (D-020):** repository `.gitleaks.toml` = full default rules plus a path exception for the two generated ZAP reports only. Control test: a real-looking secret in another file is still detected. Trade-off: those two report files are not scanned for secrets | T-036 |
| F-033 | **Transitive dependencies broke the 14-day rule:** the lock files pinned 5 indirect packages newer than 14 days (`annotated-doc` 0.0.7, `certifi` 2026.11.20, `packaging` 26.4, and `opentelemetry-api` **1.45.3 released the same day** the AI lock was generated). The policy had only been applied to direct dependencies | Genuine (supply-chain policy gap in my own lock generation) | Medium | **Fixed:** found by the new CI gate `check_packages.py`; transitive versions pinned to the newest ≥14-day releases (0.0.6, 2026.10.23, 26.3, 1.45.2); locks regenerated (`pip check` OK); gate: 55 packages, 0 failures; pip-audit clean; images rebuilt (API 0.2.3, AI 0.1.1) and suites re-run | T-037 |
| F-034 | **CI image job failed on GitHub (run 46870282860):** `ci_images.sh` scanned the vendor images (Keycloak, PostgreSQL) with `docker save` but never pulled them; on a fresh runner this fails with `reference does not exist`. All four gated images (API, AI, APISIX, WAF) had passed their gates before the failure. Local runs passed only because the images were already cached | Genuine (pipeline defect; not a vulnerability) | Medium (blocked the image job and, on nightly/manual runs, the integration job) | **Fixed (owner-approved):** pull by pinned digest only if absent (`docker image inspect … \|\| docker pull`). Gate, thresholds and tests unchanged | T-039 |
| F-035 | **CI integration job failed on GitHub:** Keycloak unhealthy (`dependency failed to start`). The Keycloak admin secret (`600`) and rendered realm (`700`/`600`) are owned by the user who renders them; GitHub's runner user is UID 1001, but Keycloak runs as UID 1000, so it couldn't read either. Locally hidden because the developer UID is also 1000. PostgreSQL was unaffected (its secret files are `644` for UID 70) | Genuine (pipeline/environment defect) | Medium (blocked integration + ZAP in CI) | **Fixed (owner-approved):** in `ci_integration.sh`, when the runner UID isn't 1000, `sudo chown` those Keycloak-only files to UID 1000, **keeping 600/700 modes** (loosening permissions rejected). Reproduced locally: UID 1001 → permission denied; UID 1000 → readable | T-040 |
| F-036 | My first Wazuh WAF rule matched `http_code=403` in the ModSecurity log, which also contains upstream denials passing through the WAF: 5 AI-proxy 403s were reported as "WAF blocked" | Genuine (detection-rule defect, mine) | Low | **Fixed**: rule 100121 matches `transaction.is_interrupted=true` (only requests ModSecurity itself stopped); verified with logtest and a clean live run | T-043 |
| F-037 | **SIEM lab limitations:** manager-only Wazuh (no dashboard/indexer; alerts in `alerts.json`); vendor image runs as root inside the container (no network, read-only mounts); APISIX access log and Keycloak events not yet onboarded; Suricata not deployed (synthetic events only); token-failure rule 100104 only sees requests that reach the API (the gateway rejects most first) | Gap (documented scope limitation) | Low (lab) | Open: documented | T-043 |

---

## F-001 detail: the old `AKIA` credential (OI-001)

- **Location:** `~/.aws/credentials`, profile `[default]`, file mode `600`, last modified 2026-03-18.
  Key ID `AKIA************72UP`; secret `4ohG********************************J7FF` (40 chars).
  The same key ID and a secret-shaped value appear once in `~/.bash_history` (one line, probably from
  a command that set the key).
- **Real or false positive?** **Real credential material, not a false positive.** The key ID has the
  genuine long-term IAM user format (`AKIA` + 16 characters) with a matching 40-character secret. It
  is not one of AWS's published example keys. AWS currently **rejects** it (`InvalidClientTokenId`,
  T-002), which means it has been deleted or deactivated, or its account closed. Practical risk today
  is therefore low.
- **Not in this repository:** a search of `~/Savannah-Assessment` found no `AKIA` key IDs.
- **Recommended owner actions (not done; need approval):** (1) in the IAM console, confirm the key is
  deleted rather than only inactive; (2) remove the `[default]` keys from `~/.aws/credentials` (the
  project uses `--profile savannah` via `aws login`); (3) remove the line from shell history.
- **Other `AKIA` matches on the workstation:** AWS CLI and VS Code toolkit bundled documentation
  (published example keys: false positives), and the items under F-013.

## Tenant isolation review (F-004)

| Layer | What is enforced | Evidence |
|---|---|---|
| Token → organisation | Exactly one of `provider_id` / `payor_code` per token; both or neither → 403. With Keycloak, the claim is set by a per-client hard-coded mapper and signed by Keycloak (tampering → 401) | T-006; real tokens T-023 |
| Application SQL | Every claim read/list/history/update includes `provider_id = <token>` or `payor_code = <token>` in the `WHERE` clause; the provider on new claims comes from the token | `api/app/routers/claims.py`; T-006 BOLA tests |
| Response | Cross-tenant → 404 (existence not revealed) | T-006, T-012 |
| **Database (PostgreSQL RLS)** | **Not configured.** `relrowsecurity = false` on all 3 tables, 0 policies. `claims_app` is not `BYPASSRLS`, so RLS *could* be added | T-013 |
| Database privileges | `claims_app` can't DELETE, alter the schema or rewrite history; CHECK constraints enforce synthetic formats | T-007 |

**Conclusion:** tenant isolation is **application-layer only**. A bug in a future query (for example
a missing `WHERE` clause) would not be caught by the database. **No claim of database-level tenant
isolation is made.**

**Option (not implemented):** PostgreSQL RLS policies on `claims` and `claim_events` that use
`current_setting('app.provider_id')` / `app.payor_code`, set per transaction with `SET LOCAL`. That
needs a small change to `db.py` and a test showing a deliberately unscoped query still returns only
the caller's rows. RDS for PostgreSQL supports the same feature.

## Authorisation model and required access tests

**Model:**

| Principal | Scopes (D-011) | Providers API | Claims API |
|---|---|---|---|
| `provider-system` (has `provider_id`) | `claims:submit claims:read providers:read` | Read **own** record only; list returns only itself; can't register | Submit (as itself); read/list/history of **own** claims; can't change status |
| `payor-system` (has `payor_code`) | `claims:read claims:adjudicate providers:read providers:write` | Register; read/list **all** providers | Read/list/history of claims **addressed to it**; change status along the lifecycle; can't submit |
| No token, invalid token | — | 401 | 401 |
| IdP unreachable | — | 503 (fail closed) | 503 |

Each request must pass **both** a scope check (`require_scopes`) **and** an organisation-type check
in the route, so a mis-issued scope alone isn't enough (verified by probes B and C).

**Onboarding boundaries (F-014 option c)** are covered by permanent tests in `api/tests/test_payor_onboarding.py` (T-022).

**Access-test matrix:** ✅ in automated suite · 🔎 verified by a one-off probe (T-012), to be added to the suite · ❌ required, not yet tested

| # | Case | Expected | Status |
|---|---|---|---|
| 1 | Any protected route without a token | 401 | ✅ |
| 2 | Invalid, forged, expired, wrong-issuer/audience tokens; alg=none; HS256 confusion | 401 | ✅ |
| 3 | IdP unreachable | 503 | ✅ |
| 4 | Missing scope | 403 | ✅ |
| 5 | Token with no / two organisation bindings | 403 | ✅ |
| 6 | Provider reads own provider record; reads other's → 404; list → only itself | 200 / 404 / [self] | ✅ |
| 7 | Payor registers a provider; provider can't (scope); provider with `providers:write` still can't (org type) | 201 / 403 / 403 | ✅ |
| 8 | Payor with only `claims:read` registers a provider | 403 | ✅ (probe J) |
| 9 | Payor lists all providers | 200 | ✅ (probe H) |
| 10 | Provider submits a claim; provider ID in the body rejected | 201 / 422 | ✅ |
| 11 | Payor submits a claim (no scope) | 403 | ✅ |
| 12 | Payor holding `claims:submit` submits a claim (org-type check) | 403 | ✅ (probe C) |
| 13 | Provider B reads / history of Provider A's claim | 404 | ✅ |
| 14 | Provider B's claim list excludes A's claims | only own | ✅ |
| 15 | Payor 2 reads payor 1's claim | 404 | ✅ |
| 16 | Payor 2 reads history of payor 1's claim | 404 | ✅ (probe E) |
| 17 | Payor 2 changes status of payor 1's claim | 404, status unchanged | ✅ |
| 18 | Provider changes status (no scope) | 403 | ✅ |
| 19 | Provider holding `claims:adjudicate` changes status (org-type check) | 403 | ✅ (probe B) |
| 20 | Status change on a non-existent claim | 404 | ✅ (probe F) |
| 21 | Invalid lifecycle transitions | 409 | ✅ |
| 22 | No token **and** invalid body | 401 (auth before validation) | ✅ (probe D) |
| 23 | Token for an **unregistered** provider (any route); unregistered payor token | 403 + audit event | ✅ (fixed F-002; was 500) |
| 24 | Claim addressed to an **unregistered** payor; direct DB insert; app role editing payors | 422, nothing stored / FK violation / privilege error | ✅ (fixed F-003; was 201) |
| 25 | Same tests with **real Keycloak tokens** (audience, `azp`, scope and org-claim mappers) | As above | ✅ 45 real-token tests (T-023, T-024) |
| 26 | Deliberately unscoped query blocked by the database (RLS) | 0 foreign rows | ❌ only if RLS is adopted (F-004) |
| 27 | Rate limits at the gateway | 429 | ✅ per client IP, spoofed forwarding headers ignored (T-029); per-identity limits: F-028 |

## F-005 detail: remaining image vulnerabilities after D-015 (image `claims-lab-api:0.2.0`)

- **Totals:** 226 OS-package CVEs (0 CRITICAL, 53 HIGH, 80 MEDIUM, 84 LOW, 9 UNKNOWN), **none with a Debian fix**;
  0 Python-package CVEs.
- **HIGH findings in libraries the running API actually loads** (from `/proc/1/maps`):

  | Package | CVE | Debian status | Assessment |
  |---|---|---|---|
  | `libssl3t64` (OpenSSL 3.5.9) | CVE-2026-107494, CVE-2026-124709 | fix deferred | Denial of service in OpenSSL's **QUIC** code. The API's TLS use (Python `ssl`) and database connections don't use QUIC. Not reachable here |
  | `libuuid1` (util-linux 2.41.5) | CVE-2026-76642, -78408, -78409, -78410 | affected | Bugs in util-linux **mount/nsenter tools**, reported against every binary package of that source. The UUID library code isn't involved. Not reachable here |

- **All other HIGH findings** are in packages the API process doesn't load (util-linux tools, `login`, `sqlite`,
  `ncurses`, `perl-base`, systemd libraries).
- **Not accepted:** kept open as proposed residual risks (R-001 to R-006 below), re-scanned on every rebuild. The reachability
  assessment rests on the CVE descriptions and the loaded-library list. It isn't a proof.
- **Still open:** F-007 (libraries bundled in `psycopg-binary` aren't scanned).

## Residual-risk register: HIGH findings remaining in libraries the API loads (image 0.2.0)

**Status of R-001 to R-006: OPEN, proposed residual risks. NOT formally accepted, NOT closed, and NOT proven unexploitable**
(owner decision 2026-12-01).

Image `claims-lab-api:0.2.0`, ID `sha256:100250c833ec…a7e4`, base `python:3.12-slim-trixie@sha256:5b5fe805…5016`
(Debian 13.8, Python 3.12.16). Scanner: Trivy 0.76.2. "Loaded" = shared library mapped by the running API process.

| ID | CVE | Package (installed version) | Severity (CVSS v3) | Debian / remediation status | Reachability assessment (not proven) | Risk status |
|---|---|---|---|---|---|---|
| R-001 | CVE-2026-107494 | `libssl3t64` 3.5.9-1~deb13u1 | HIGH (7.5) | No fix available (Debian: fix deferred). Monitor; rebuild when fixed | DoS via unbounded **QUIC** frame queueing. The API uses OpenSSL only through Python `ssl` (TLS over TCP); it doesn't create QUIC connections. Assessed not reachable in this deployment | **Open, proposed residual risk (not accepted)** |
| R-002 | CVE-2026-124709 | `libssl3t64` 3.5.9-1~deb13u1 | HIGH (7.5) | No fix available (Debian: fix deferred). Monitor; rebuild when fixed | DoS via memory leak in **QUIC** stream handling. Same reasoning as R-001. Assessed not reachable in this deployment | **Open, proposed residual risk (not accepted)** |
| R-003 | CVE-2026-76642 | `libuuid1` 2.41.5-0+deb13u1 | HIGH (7.8) | No fix available (Debian: affected). Monitor; rebuild when fixed | util-linux **external mount helper** runs privileged after failure. A mount-tool bug, listed against every binary package built from util-linux. The API loads only the UUID library and never mounts. Assessed not reachable in this deployment | **Open, proposed residual risk (not accepted)** |
| R-004 | CVE-2026-78408 | `libuuid1` 2.41.5-0+deb13u1 | HIGH (7.9) | No fix available (Debian: affected). Monitor; rebuild when fixed | util-linux **nsenter `--join-cgroup`** cgroup leak. A tool bug; nsenter isn't used, and the container runs as non-root with no capabilities. Assessed not reachable in this deployment | **Open, proposed residual risk (not accepted)** |
| R-005 | CVE-2026-78409 | `libuuid1` 2.41.5-0+deb13u1 | HIGH (7.0) | No fix available (Debian: affected). Monitor; rebuild when fixed | util-linux **`X-mount.subdir`** resolution escape. Mount-tool bug. Assessed not reachable in this deployment | **Open, proposed residual risk (not accepted)** |
| R-006 | CVE-2026-78410 | `libuuid1` 2.41.5-0+deb13u1 | HIGH (7.8) | No fix available (Debian: affected). Monitor; rebuild when fixed | util-linux **restricted bind mounts** don't pin the source. Mount-tool bug. Assessed not reachable in this deployment | **Open, proposed residual risk (not accepted)** |

**Basis and limits:** the assessments rest on the CVE titles and descriptions, the loaded-library list (`/proc/1/maps`) and
the container's runtime restrictions (non-root UID 10001, read-only filesystem, `cap_drop: ALL`, `no-new-privileges`).
No exploit testing was done, so these are **assessments, not proof**. **Review triggers:** any rebuild; a Debian fix becoming available; the API adopting
QUIC/HTTP3; adding mount or namespace tooling. Evidence: `evidence/day2-authz-image/image-assessment-and-rescan.txt`,
`evidence/day2-verification/image-identity-and-python-inventory.txt`.

## F-022 detail: Keycloak image HIGH CVEs (investigated 2026-12-02)

| CVE | Package | Fix | Reachability evidence | Assessment |
|---|---|---|---|---|
| CVE-2026-91403 | `java-21-openjdk-headless` 21.0.13.1 | none | Concerns distrusting eMudhra intermediate CAs for **outbound** TLS. Keycloak here makes no outbound TLS connections (no identity brokering, no external IdPs) | Not reachable in this deployment (assessment) |
| CVE-2026-119373 | `sqlite-libs` 3.34.1-11.el9_8 | 3.34.1-12.el9_9 | FTS5 heap overflow. `libsqlite3` **not mapped** into the Keycloak JVM (`/proc/1/maps`: 0); Keycloak uses H2 | Not reachable (assessment) |
| CVE-2026-119379 | `sqlite-libs` | 3.34.1-12.el9_9 | Session-extension changeset overflow. Same: library not loaded | Not reachable (assessment) |
| CVE-2026-119586 | `sqlite-libs` | 3.34.1-12.el9_9 | `.recover` command injection in the **sqlite3 CLI**, which isn't present in the image | Not reachable (assessment) |
| CVE-2026-102554 | `guava` 33.6.0-jre | 33.7.2 | Denial of service during **Java deserialisation** of Guava collections. Guava **is loaded** (1 open fd), but Keycloak doesn't deserialise client-supplied Java objects over HTTP, and dev mode runs no cluster transport | Low reachability, **not proven** |

Status: **open**. Fixes require a Keycloak vendor image release (we don't modify the image, D-018). Re-check on each Keycloak patch release.

## Scanner false positives handled with inline exceptions (Day 2 Part 2)

| Tool | Location | Why it is a false positive | Handling |
|---|---|---|---|
| Gitleaks `aws-access-token`, `generic-api-key` | `ai-proxy/tests/test_guardrails.py`, `ai-proxy/tests/test_proxy_app.py`, `api/tests/test_ai_gateway.py` | Deliberately credential-shaped **synthetic** fixtures the guardrails must detect (e.g. `AKIAABCDEFGHIJKLMNOP`) | Inline `gitleaks:allow` on those lines only; test IDs renamed so values aren't printed |
| Bandit B310 | `scripts/keycloak_apply_ai_scope.py:27` | URL is the constant `http://127.0.0.1:8081`; no user-controlled scheme | Inline `# nosec B310` with justification comment |
| Bandit B608 ×2 | `api/app/routers/claims.py` | Constant SQL concatenation (F-008) | Unchanged (not approved) |
| Semgrep insecure-file-permissions ×2 | `scripts/render_realm.py`, `scripts/render_secrets.py` | `0o700` on a directory (F-018) | Documented |
| Trivy secret | APISIX vendor image `conf/cert/ssl_PLACE_HOLDER.key`, a `lua-resty-rsa` doc sample | Vendor placeholder / documentation; TLS not enabled | Documented |
| ZAP 100000 (Info) | API active scan, 34 instances | "Client error response": the API's intended 4xx answers to attack input | Documented |
