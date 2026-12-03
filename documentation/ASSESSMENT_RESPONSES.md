# SIL Information Security Analyst Assessment: Responses

<!--
REVIEW NOTE FOR THE CANDIDATE (delete before submission):
- Sections 1A and 1B are written from the implemented project and cite real tests and evidence.
- 1B.3 now reflects the live Wazuh build (2026-12-03). Suricata remains a documented design (synthetic events).
- Section 2 answers are drafts in your voice. Rewrite anything that doesn't reflect how you actually work.
- Mermaid diagrams render on GitHub. If you submit a PDF, export them to images first.
-->

**Project:** Healthcare Claims and Interoperability Security Platform (synthetic data only)
**Repository:** private GitHub repository `savannah-assessment` (available on request)
**Status labels:** **AWS — implemented** (deployed and verified in AWS) · **Local — demonstrated** (built and tested in the
local Docker lab) · **AWS — proposed** (production design, not deployed)

**About the environment.** AWS is my target platform. My AWS account is a managed Builder/organisation account whose
service control policies (SCPs) explicitly deny API Gateway, Lambda, Cognito, RDS, Secrets Manager, KMS, EC2, ECS, ELB,
GuardDuty, Security Hub, CloudTrail and Bedrock Guardrails (verified with 41 read-only checks, T-003). I therefore built and
tested the working system locally in Docker, mapped every component to its AWS equivalent, and only created what the
account allows: a USD 10/month AWS Budgets cost alert (**AWS — implemented**, T-004). I treated these restrictions as a
real-world constraint, not something to work around.

**Evidence base:** 260 automated tests (unit, database, real-token, gateway/WAF, AI proxy), all passing; a CI security
pipeline that runs green on GitHub Actions; 36 tracked security findings, each with a status. Test IDs (T-xxx) refer to
`documentation/TEST_RESULTS.md`, findings (F-xxx) to `documentation/SECURITY_FINDINGS.md`, decisions (D-xxx) to
`documentation/DECISIONS.md`.

---

# Section 1A: API Gateway & AI Guardrails

## 1A(a) Architecture (diagram)

The scenario is a claims exchange between healthcare **providers** (clinics, hospitals) and **payors** (insurers). Claims
carry health information and money, cross organisational boundaries and attract fraud, so every layer has a security job.

### Implemented architecture (local; every component tested)

```mermaid
flowchart LR
    subgraph EXT["External machine clients"]
        P["Provider systems<br/>provider-a / provider-b"]
        Y["Payor systems<br/>payor-a / payor-b"]
    end
    subgraph LAB["Docker lab · internal networks have no route except through the WAF"]
        K["Keycloak 26.8.2<br/>OAuth2 client credentials<br/>RS256, 5-min tokens"]
        W["WAF: ModSecurity v3 + OWASP CRS 4.30.0<br/>only published port 127.0.0.1:8080"]
        G["API gateway: Apache APISIX 3.20.0<br/>OIDC/JWKS, per-route scopes, rate limits"]
        A["Claims Platform API (FastAPI)<br/>Provider API + Claims API<br/>re-validates token, enforces ownership"]
        D[("PostgreSQL 16<br/>least-privilege app role")]
        X["AI security proxy (FastAPI)<br/>input/output guardrails, no DB access"]
        M["LLM (mock model in the lab)<br/>reachable ONLY from the AI proxy"]
        S["SIEM: Wazuh 4.14.10 manager<br/>no network; reads logs read-only"]
    end
    P -- "1 client credentials" --> K
    Y -- "1" --> K
    P -- "2 HTTPS + bearer token" --> W
    Y -- "2" --> W
    W -- "3 clean traffic only" --> G
    G -. "verify signature via JWKS" .-> K
    G -- "4 claims/providers routes" --> A
    G -- "4 /ai/assist" --> X
    A --> D
    X -- "5 masked prompt only" --> M
    W -. "audit log" .-> S
    G -. "access log (planned)" .-> S
    A -. "audit events" .-> S
    X -. "guardrail events" .-> S
    K -. "login events (planned)" .-> S
```

**Trust boundaries.** Docker networks separate tiers: `public` (WAF only) → `gateway` → `backend` (API, AI proxy) → `data`
(database) and `ai-internal` (model). The gateway can't reach the database; Keycloak can't reach the database; only the AI
proxy can reach the model (verified, T-029/T-030).

### Request walk-through
1. A machine client authenticates to Keycloak with its client ID and secret and receives a 5-minute RS256 JWT containing
   its scopes and a signed organisation claim (`provider_id` or `payor_code`).
2. Every API call enters through the **WAF** (OWASP CRS), which blocks injection, XSS, traversal, scanner and protocol attacks.
3. **APISIX** validates the token (signature via Keycloak's JWKS, issuer, audience, expiry), requires the scope for that
   specific operation, applies rate limits and strips spoofable identity headers.
4. The **API re-validates the token** and enforces business rules the gateway can't know, e.g. "provider A may only see
   provider A's claims", directly in its SQL.
5. AI requests go to the **AI security proxy**, which blocks or masks sensitive input **before** the model sees it, and
   inspects the model's output before returning it.
6. The WAF, API and AI proxy write one JSON security event per decision, collected by Wazuh. No prompts, tokens or claim contents are logged.

### Production architecture on AWS (AWS — proposed)

| Concern | Lab component | AWS production component |
|---|---|---|
| Edge filtering | ModSecurity + OWASP CRS | **AWS WAF** (`AWSManagedRulesCommonRuleSet`, `SQLiRuleSet`, `KnownBadInputsRuleSet`, rate-based rule) |
| API gateway | APISIX | **Amazon API Gateway** (HTTP API, JWT authoriser with route scopes, usage plans per client) |
| Identity | Keycloak | **Amazon Cognito** (app clients, resource server `claims-api` with custom scopes; pre-token Lambda adds the org claim) |
| APIs | FastAPI containers | **AWS Lambda** (same code via an ASGI adapter), in private subnets |
| Database | PostgreSQL | **Amazon RDS for PostgreSQL** (Multi-AZ, KMS encryption, RDS Proxy, no public IP) |
| Outbound AI proxy | FastAPI AI proxy + mock | **Lambda AI proxy** + **Amazon Bedrock** via VPC endpoint + **Bedrock Guardrails** as a second layer |
| Secrets | `.env` + Docker secrets | **AWS Secrets Manager** (rotation) |
| Logging / SIEM | Wazuh | **CloudWatch Logs**, **CloudTrail**, **GuardDuty**, **Security Hub**, forwarded to the SIEM |
| Egress control | internal Docker networks | **VPC endpoints** + **AWS Network Firewall** domain allow-list (sanctioned AI endpoints only) |

Detailed diagrams: `documentation/ARCHITECTURE.md` §1 (AWS target with restriction status), §2 (local boundaries), §4
(API Gateway/Lambda mapping), §5 (token flow), §6 (gateway/WAF), §7 (AI proxy).

## 1A(b) Step-by-step implementation plan

My cloud preference is **AWS** (my background, and the strongest managed security services for this design). Region:
`af-south-1` (Cape Town) for data residency closest to Kenya where services are available, else `eu-west-1`.

| Step | What | Tools / configuration | Status |
|---|---|---|---|
| 0 | **Guardrails before building**: cost alert, least-privilege IAM, account checks | AWS Budgets (USD 10/month, email alerts at 50%/80%/forecast 100%); read-only IAM/SCP feasibility checks | **AWS — implemented** (T-003, T-004) |
| 1 | **Repository hygiene** | `.gitignore` excluding secrets/keys/state; `.env.example` placeholders; Gitleaks config | Local — demonstrated (T-001) |
| 2 | **Data layer** | PostgreSQL 16; schema with CHECK constraints; app role limited to SELECT/INSERT/UPDATE (no DELETE/DDL); random UUID keys; synthetic seed data | Local — demonstrated (T-007, T-015) |
| 3 | **APIs** | FastAPI + Pydantic (strict schemas, `extra="forbid"`), parameterised SQL only, JSON audit events, safe errors | Local — demonstrated (T-006b, T-010) |
| 4 | **Identity** | Keycloak 26.8.2 (pinned by digest), realm `claims`, 4 confidential clients, client-credentials only, RS256, 300-s tokens, audience mapper, signed org claim; secrets rendered from `.env` into a git-ignored 600 file | Local — demonstrated (T-023 to T-025) |
| 5 | **Gateway** | APISIX 3.20.0 standalone (YAML, no etcd, no Admin API); `openid-connect` bearer-only + JWKS; route per operation with `required_scopes`; `limit-count`; `real-ip` trusting only the WAF; body-size limit; identity-header stripping | Local — demonstrated (T-029) |
| 6 | **WAF** | ModSecurity v3 + OWASP CRS 4.30.0, paranoia level 1 blocking, anomaly thresholds 5/4, JSON audit log without headers/bodies; the only published port | Local — demonstrated (T-029) |
| 7 | **AI proxy** | Separate FastAPI service; guardrails; model reachable only from the proxy | Local — demonstrated (T-030, T-031) |
| 8 | **Image hardening** | Pinned base digests, OS security updates at build, non-root, read-only filesystem, no capabilities, pip removed | Local — demonstrated (T-016, T-032) |
| 9 | **CI/CD security** | GitHub Actions: Gitleaks, Bandit, Semgrep (+ project rules), dependency gate + pip-audit, Trivy gate + SBOMs, nightly integration + ZAP | **Runs on GitHub** (T-038) |
| 10 | **SIEM** | Wazuh 4.14.10 manager; 4 JSON log sources + FIM; 23 claims-specific rules | Local — demonstrated (T-043) |
| 11 | **AWS production** | Terraform for the AWS column above: WAF web ACL on API Gateway, Cognito, Lambda in VPC, RDS + Proxy, Secrets Manager, Bedrock + Guardrails, CloudTrail/GuardDuty/Security Hub | AWS — proposed (SCP-denied here) |

Key configuration choices and why:
- **Defence in depth on identity:** the gateway rejects bad tokens early, but the API validates them again, so a gateway misconfiguration doesn't expose data.
- **Pinning everything** (image digests, exact package versions, Actions by commit SHA) with a **14-day minimum package age**,
  because supply-chain attacks usually target brand-new releases.
- **Fail closed:** if Keycloak's keys can't be fetched, requests get 503, never a pass (T-025).

## 1A(c) Two sample APIs behind the gateway and WAF

**Provider API** (`/api/v1/providers`): payors onboard and read providers; providers read only their own record.
**Claims API** (`/api/v1/claims`): providers submit claims; providers and payors read only claims they own or that are
addressed to them; payors move claims through a fixed lifecycle (`SUBMITTED → UNDER_REVIEW → APPROVED/REJECTED → PAID`),
with an append-only history.

| Route | Gateway scope | Who | Ownership rule |
|---|---|---|---|
| `GET /providers`, `/providers/{id}` | `providers:read` | provider, payor | provider: own record only |
| `POST /providers` | `providers:write` | payor | provider identity never taken from the body |
| `POST /claims` | `claims:submit` | provider | provider taken from the token; payor must be registered |
| `GET /claims`, `/claims/{id}`, `/history` | `claims:read` | provider, payor | SQL `WHERE` on the caller's organisation |
| `PATCH /claims/{id}/status` | `claims:adjudicate` | payor | only the addressee payor; only valid transitions |

**Deployed behind the gateway and WAF:** the API has **no published port**; the only way in is `127.0.0.1:8080` → WAF →
APISIX → API (Local — demonstrated, T-029).

**Results through the full chain** (real Keycloak tokens, 28 end-to-end tests, T-029):

| Test | Result | Evidence |
|---|---|---|
| Legitimate claim lifecycle and payor onboarding | 200/201, no WAF false positive | gateway suite |
| No / forged / tampered / `alg:none` token | 401 from the gateway | gateway suite |
| Missing scope (e.g. provider tries to adjudicate) | 403 from the gateway, nothing written to the database | gateway suite |
| SQL injection (query and JSON body) | 403, CRS rule 942100 | WAF audit log |
| XSS | 403, CRS 941xxx | WAF audit log |
| Path traversal / command injection | 403, CRS 930xxx / 932160 | WAF audit log |
| Log4Shell-style header / scanner user-agent | 403, CRS 944150 / 913100 | WAF audit log |
| Oversized body / malformed JSON | rejected (body limit) / 400 (rule 200002) | WAF audit log |
| Provider B reads provider A's claim (BOLA) | 404, denial audited | real-token and gateway suites |
| Rate limit, with spoofed `X-Forwarded-For` | 429 after 60/min; spoofing doesn't help | gateway suite |

Evidence: `evidence/day2-part2/partB-gateway-suite.txt`, `partB-waf-audit-and-apisix-log.txt`.

## 1A(d) Rate limiting, authentication strategies and secure data handling

### Rate limiting
- **Where:** at the gateway (APISIX `limit-count`), keyed on the **real client IP**. APISIX trusts the IP only from the WAF's fixed
  address, and the WAF always overwrites `X-Real-IP`, so clients can't spoof their way to a fresh quota (tested).
- **Tiers:** 60 requests/min for normal routes; **10/min** for provider onboarding and the AI route, which are higher-risk
  or more expensive. Responses carry `X-RateLimit-*` headers; excess requests get 429.
- **Production (AWS — proposed):** API Gateway **usage plans per client** (per-identity quotas), plus an AWS WAF rate-based rule
  per IP. Per-identity limiting isn't implemented in the lab (documented limitation F-028), and local counters reset on restart.

### Authentication strategy
- **Machine-to-machine:** OAuth 2.0 **client credentials**. Each provider/payor system is a confidential client. No passwords,
  no user sessions, no refresh tokens. Human login is out of scope.
- **Tokens:** RS256-signed, **5-minute lifetime**, audience `claims-api`, scopes per client (least privilege), and the
  organisation claim set by Keycloak (clients can't choose it). The API rejects tokens living longer than 300 seconds.
- **Validation in two places:** APISIX (signature, issuer, audience, scope) and the API itself (also `alg` must be RS256,
  required claims, lifetime, organisation registered in the database). Tested attacks: forged signatures, `alg:none`,
  HS256 key confusion, wrong issuer/audience, expired tokens, unknown signing keys: all rejected (T-023, T-024).
- **Key rotation:** tested live. A new signing key is accepted by the running API after a JWKS refresh without restart; forged
  tokens reusing the new key ID are rejected (T-024).
- **Production hardening (AWS — proposed):** `private_key_jwt` or mTLS client authentication instead of shared secrets (F-021).

### Secure data handling
- **Data minimisation:** claims carry a member number, not a patient name. Synthetic-only formats are enforced
  (`SYN-MEM-######`, `example.*` emails) in the API **and** in database CHECK constraints.
- **Input validation:** strict schemas (unknown fields rejected; prevents mass assignment), patterns, ranges, date windows.
- **Tenant isolation:** ownership is part of every SQL query; other tenants' records return 404 (existence not revealed).
  A mutation test proved the tests fail if the ownership filter is removed (T-022). Database row-level security isn't yet
  configured (F-004, documented).
- **Least privilege:** the app's database role can't delete or change the schema; the AI proxy has no database access;
  containers run non-root with read-only filesystems.
- **Secrets:** never in Git (Gitleaks on every commit); Docker file secrets instead of environment variables for the
  database and Keycloak admin (D-018).
- **Logging without PHI:** audit events hold IDs, outcomes and request IDs, never claim contents; AI logs hold a SHA-256 of
  the prompt, never the text; the WAF log excludes headers (tokens) and bodies.
- **In transit / at rest (AWS — proposed):** TLS everywhere, RDS + KMS encryption. The lab uses HTTP on localhost (F-020).

## 1A(e) Enforcing AI input/output guardrails

I enforce guardrails in a **dedicated AI security proxy** that is the **only** network path to the model, rather than in the
API gateway itself. The gateway authenticates the caller (scope `ai:assist`) and rate-limits (10/min); the proxy applies
content policy. This keeps complex content logic out of the edge and makes it testable on its own.

| Stage | Control | Implementation |
|---|---|---|
| Access | Only authorised clients, rate limited | APISIX: valid Keycloak token + `ai:assist`, 10/min; proxy re-validates the token |
| Input validation | Strict request schema | `prompt` ≤ 4,000 chars; only `prompt` + `task`; no client-supplied system prompt or model |
| Normalisation | Defeat obfuscation | Unicode NFKC, zero-width characters removed; base64 blobs decoded and re-checked |
| **Prompt injection** | **Block** (403) | Named rules: "ignore/disregard previous instructions", "reveal system prompt", role override, fake role tags, guardrail bypass, data-exfiltration links, **Swahili** phrasings, spaced-out and base64-encoded variants |
| **Secrets** | **Block** | Private keys, AWS keys, JWTs, connection strings, bearer tokens, `password=`/`client_secret=` |
| **PHI/PII leaving the network** | **Mask** before the model | `<PERSON_NAME>`, `<MEMBER_NUMBER>`, `<PHONE>` (Kenyan formats), `<EMAIL>`, `<NATIONAL_ID>`, `<KRA_PIN>`, `<DATE_OF_BIRTH>`, `<RECORD_ID>`; clinical codes and amounts are kept |
| Model call | Server-side system prompt | Includes a random **canary** token per process |
| **Output inspection** | Mask PII; **block** secrets and system-prompt leaks | Same detectors on the answer; the canary in the output means a prompt leak (502 `output_blocked`) |
| Logging | No sensitive text | SHA-256 of the prompt, counts, decision, rule name |

**Proof that PHI doesn't leave:** the mock model records exactly what it receives (test-only log). For a prompt with a
patient name, member number, phone, email and national ID, the model received only placeholders. Its log contains **0**
raw values and **0** blocked prompts (T-030; `evidence/day2-part2/partC-ai-proxy.txt`). 64 unit tests and 11 end-to-end tests
pass, and a mutation test showed the tests fail if masking is disabled (T-031).

**Honest limitations (F-027):** pattern-based injection detection catches known phrasings, not novel paraphrases; names are
detected only with context ("Patient:", "Dr."); free-text names are missed (pinned by a test). In production I'd add a second,
model-based layer: **Amazon Bedrock Guardrails** (prompt-attack and PII filters) plus an NER service such as **Amazon
Comprehend Medical**, keeping the deterministic proxy as the first line. Both are SCP-denied in my account (AWS — proposed).

**Network enforcement (AWS — proposed):** Lambda in private subnets with a VPC endpoint to Bedrock only; AWS Network
Firewall allow-list so nothing else can reach external AI services directly.

## 1A(f) Technical risks and mitigations

| Risk | Mitigation (implemented / proposed) | Residual |
|---|---|---|
| Broken object-level authorisation (one provider reads another's claims) | Ownership in every SQL query, 404 for foreign records, BOLA test suites, mutation test, Semgrep rule for routes without authorisation | No DB row-level security yet (F-004) |
| Gateway or WAF bypass | API has no published port; network isolation; API re-validates every token | Single-host lab |
| Token theft / replay | 5-minute tokens, audience restriction, TLS in production | Shared client secrets (F-021): move to `private_key_jwt`/mTLS |
| Signing-key compromise / rotation outage | JWKS refresh on unknown key ID, fail closed on JWKS outage (tested) | New key refused for up to 30 s; removed key cached ≤ 5 min (F-019) |
| Prompt injection / PHI leakage to the LLM | AI proxy guardrails (block/mask/output check), model reachable only via proxy | Pattern-based detection limits (F-027) |
| Supply-chain attack | Digest/version pinning, 14-day age gate, PyPI existence check (hallucinated packages), pip-audit, Trivy gate, SBOMs | Bundled libraries in `psycopg-binary` not scanned (F-007) |
| Vulnerable base/vendor images | OS updates at build; derived APISIX/WAF images (WAF 24 → 0 CVEs) | APISIX: 2 CRITICAL with no Debian fix, assessed not reachable (F-025); Keycloak image CVEs (F-022) |
| WAF false positives blocking legitimate claims | Paranoia level 1; legitimate traffic tested end to end | Tuning needed when moving to PL2 |
| Secrets in Git or logs | Gitleaks pre-commit + CI full-history scan; logs reviewed for tokens/secrets | Secrets pasted into chat tools (not visible to Git): policy + training |
| Denial of service | Rate limits, body-size limits, request timeouts | Per-IP only (F-028) |
| Misconfiguration drift | Everything as code, reviewed in Git, scanned by Trivy config checks | Lab is not production |

Full register with status: `documentation/SECURITY_FINDINGS.md` (36 findings).

---

# Section 1B: Security App Testing, Event Management & Secure AI SDLC

## 1B(1) Deployment plan for SIEM, DAST and SAST

| Capability | Tool (open source) | Why | Integration point | Status |
|---|---|---|---|---|
| **SAST** | **Bandit**, **Semgrep** (registry packs + 2 project rules) | Python-native; Semgrep rules are short and testable | Pre-commit (Bandit) and every pull request / push (CI `sast` job, fails on any finding) | Runs on GitHub |
| **Secrets** | **Gitleaks** | Fast, git-history aware | Pre-commit hook + CI full-history scan | Runs on GitHub |
| **SCA** | **pip-audit**, `check_packages.py`, **Trivy** (images, SBOM) | Known CVEs + supply-chain gate + container layers | CI `dependencies` and `images` jobs | Runs on GitHub |
| **DAST** | **OWASP ZAP 2.17.0** | Mature, scriptable, API-aware (OpenAPI) | Nightly/manual CI integration job (baseline through the WAF); active API scan against a test environment | Runs on GitHub |
| **SIEM** | **Wazuh** (+ **Suricata** as network sensor) | Free, JSON decoding, custom rules, FIM, agents | WAF, API audit and AI proxy logs, FIM; Suricata EVE (designed) | Local — demonstrated (see 1B.3) |

Rollout order: secrets and SAST first (cheapest, fastest feedback) → SCA → DAST in a non-blocking nightly lane → make DAST
blocking once the false-positive baseline is stable → SIEM correlation of runtime events. Pipeline details:
`secure-sdlc/README.md`.

## 1B(2) Pre-commit secret scanning and SCA for AI-hallucinated dependencies

**Secret scanning (two layers):**
1. **Pre-commit hook** (`.pre-commit-config.yaml`): Gitleaks + private-key detection run on every `git commit` on the
   developer's machine, so a secret never enters history. Hook revisions are pinned to commit SHAs.
2. **CI backstop:** Gitleaks scans the **entire history** on every push and pull request (a developer can skip local
   hooks; CI can't be skipped).

**What it can't do:** it protects the repository, not chat windows. A credential pasted into Copilot Chat or a public LLM
never reaches Git. That needs: organisation-managed AI tools with data-retention controls, the AI proxy as the sanctioned
path, browser/DLP or egress controls on consumer AI sites (1B.3 Shadow AI), short-lived credentials so a leaked one expires
quickly, and the Duty-to-Report culture (2f).

**SCA against AI-hallucinated dependencies:** AI assistants sometimes suggest packages that don't exist; attackers register
those names ("slopsquatting"). My dependency gate (`secure-sdlc/check_packages.py`, CI `dependencies` job) checks every
pinned package:
- the exact package **and version exist on PyPI** (otherwise: "does NOT exist (typo-squat or hallucinated package?)");
- it is **exactly pinned** (no ranges);
- it is **at least 14 days old** (reviewed exceptions only, in a tracked file).

It then runs **pip-audit** for known vulnerabilities and **Trivy** on built images. **It found a real gap in my own work:**
five *transitive* packages were newer than 14 days, one released the same day the lock file was generated. I re-pinned them
(F-033, T-037).

## 1B(3) SIEM monitoring for ransomware and Shadow AI, and onboarding a new log source

**Status: Local — demonstrated** (Wazuh 4.14.10, 2026-12-03, T-043). The network sensor for Shadow AI (Suricata) is a
documented design: I tested its detection rules with **synthetic** Suricata events, clearly labelled as such.

**How I deployed it.** I ran the **Wazuh manager only**, with no indexer or dashboard.
- The manager does the security work: it collects logs, decodes them, applies rules and writes alerts to `alerts.json`.
- The indexer/dashboard only adds search and visualisation, and would have needed a kernel setting change and about 4 GB of RAM.
- The manager runs with **no network at all**: it reads the platform's logs from read-only volume mounts.
- Configuration and rules are code: `siem/wazuh/ossec.conf` and `siem/wazuh/local_rules.xml`.
- In production it would run with the full stack (or alongside CloudWatch/Security Hub) and agents on hosts.

### Results (live run, all synthetic)

| Scenario | How it was generated | Wazuh alerts | Highest level |
|---|---|---|---|
| **Ransomware** | `siem/simulate.py ransomware`: 15 synthetic claim files "encrypted" (random bytes, `.locked` extension) + ransom note, in the monitored claims store | 13 × encryption extension (100131), 1 × ransom note (100132), 2 × **mass-encryption escalation** (100133) | **15** |
| **Shadow AI** | `siem/simulate.py shadow-ai`: synthetic Suricata DNS + TLS events for chatgpt.com, claude.ai, gemini.google.com, chat.deepseek.com, perplexity.ai, plus the sanctioned Bedrock endpoint | 5 × TLS session to consumer AI (100140), 6 × DNS lookup (100141), 1 × **sustained use from one host** (100142); **0 for Bedrock** | 12 |
| **Tenant enumeration (BOLA)** | Real tokens through WAF → gateway: provider-b requests provider-a's claim 12 times | 11 × denied (100101), 1 × **enumeration escalation** (100102) | 12 |
| **Web attack burst** | 12 SQL injections through the WAF | 11 × WAF block (100121), 1 × **attack burst** (100122) | 10 |
| **AI jailbreak attempts** | 6 prompt injections (English, Swahili, obfuscated, exfiltration link) | 5 × blocked prompt with rule name (100112), 1 × **repeated attempts** (100114) | 12 |

Evidence: `evidence/day3-siem/` (alert summary, full alerts as JSON, rule-tester input/output). Frequency rules replace the
alert that triggers them, so counts add up to the events sent (e.g. 11 + 1 = 12).

**Ransomware detection.**
- **What:** real-time file integrity monitoring on the claims document store, with rules for encryption-style extensions,
  ransom-note filenames, and a frequency rule (10 encrypted files within 2 minutes = level 15, isolate the host).
- **Production additions:**
  - Sysmon/auditd rules for backup destruction (`vssadmin delete shadows`, `wbadmin delete catalog`);
  - Wazuh active response to isolate the host;
  - immutable, offline backups.

**Shadow AI detection (unauthorised consumer LLM use).**
- **Design:** Suricata at the network egress writes TLS SNI and DNS events (`eve.json`). Wazuh's built-in Suricata decoder
  parses them, and my rules (100140 to 100142) match consumer AI domains as whole domains, not substrings.
  - The rule tester confirmed `notchatgpt.com.evil.example` does **not** match.
  - The sanctioned path (Bedrock via the AI proxy) doesn't alert.
- **Telling sanctioned from unsanctioned use:** the AI proxy's own audit log shows approved AI use (100111, 100112).
  The SIEM can therefore separate "AI through the proxy" from "AI around the proxy".
- **Production additions:** a maintained domain list (CDB list), user attribution from DHCP/directory logs, and an
  upload-volume threshold.

**Onboarding a new log source: the Claims API audit log (done).**
1. **Format:** the API already wrote one JSON line per security decision to stdout. I added an optional file output (`AUDIT_LOG_PATH`), with 3 new tests.
   - The file holds the same content as stdout: IDs and outcomes, no claim contents or tokens.
2. **Transport:** a dedicated volume, mounted **read-only** into Wazuh.
3. **Collect:** `<localfile>` with `log_format json`.
4. **Decode:** Wazuh's built-in JSON decoder, so no custom decoder was needed.
5. **Rules:** a base rule on `log_source`, then child rules by `reason`:
   - BOLA probe, role violation, token failure, business-rule violation, identity-provider outage;
   - frequency rules for enumeration.
6. **Test:**
   - `wazuh-logtest` with 12 sample events, including negative cases;
   - then live traffic.
7. **What testing caught:** my first WAF rule matched HTTP 403 in the WAF log. It also counted AI-proxy denials that only
   *passed through* the WAF. I switched it to ModSecurity's `is_interrupted` field (F-036).

**Not yet collected (documented):**
- APISIX access logs and Keycloak login events (both produce JSON, so onboarding follows the same steps);
- host agents.

## 1B(4) Handling incomplete logs during investigations

1. **Acknowledge the gap explicitly.** Record which sources are missing, for which time window, and why (outage, retention,
   never collected). Never fill gaps with assumptions.
2. **Correlate other sources.** In this design every request carries an `X-Request-ID` from the gateway to the API, so a
   missing API event can often be reconstructed from WAF, gateway, Keycloak login events and database state.
3. **Preserve what remains** (copies, hashes, chain of custody) before anything rotates or is overwritten.
4. **State confidence levels** in findings ("confirmed", "likely", "unknown") and what evidence would change them.
5. **Fix the cause:** add the missing source, extend retention, alert on "log source silent" (missing heartbeats).
   My own example: Trivy, pip-audit and ZAP each have blind spots; I documented them (F-031, F-007) rather than reporting "all clear".

## 1B(5) Compliance reporting in a multi-cloud environment

- **Map requirements once, to controls:** Kenya **Data Protection Act 2019** (ODPC registration, lawful processing, breach
  notification), health-sector requirements, **ISO 27001** Annex A, and **PCI DSS** where payments are involved.
- **Collect evidence centrally and automatically:** AWS Security Hub / AWS Config, Azure Policy / Defender for Cloud, Google
  Security Command Center, each forwarding findings to one SIEM or compliance data lake with **normalised fields** (account,
  resource, control ID, status, timestamp).
- **Policy as code:** the same checks (encryption, public exposure, logging enabled, MFA) in IaC scanning (Trivy config,
  Checkov) before deployment, and in cloud-native config rules after.
- **Reporting:** one dashboard per framework, trend over time, exceptions with owners and expiry dates. Evidence comes from
  pipelines (as this project does: test IDs, scan reports, SBOMs), not screenshots taken the day before an audit.
- **Data residency:** tag data stores with classification and region; alert on PHI outside approved regions.

## 1B(6) DAST in CI/CD with minimal impact, report interpretation, and AI-generated logic flaws

**Minimal-impact integration:**
- **Separate lane:** fast gates (secrets, SAST, SCA, unit tests) block every pull request in minutes; DAST runs in a
  **nightly/manual integration job** against an ephemeral stack built in CI, never production.
- **Two scan types:**
  - a **passive ZAP baseline through the WAF**, which tests the deployed protections;
  - an **active ZAP API scan straight against the API**, imported from its OpenAPI spec and time-boxed to 4 minutes, which tests the code without the WAF hiding flaws.
- Real, short-lived tokens are injected via ZAP's auth header, masked in CI logs.

**Report interpretation (my actual results, T-033):**
- **Baseline: 62 rules passed, 0 warnings, 0 failures.** **Active scan:** 12 operations, 48 URLs, **114 passed, 0 warnings**.
- **One informational alert: "client error response code" (34 instances).** Triage: these are the API's *intended* 4xx
  answers to attack input (422 validation, 404 tenant isolation), so it's a false positive. I checked that the database was
  unchanged (claims 0 → 0) and there were **no 5xx** errors during the attack phase.
- **Coverage gaps I'd report to stakeholders:** one token, 4 minutes, no multi-tenant logic (F-031). DAST alone isn't proof of security.

**Catching subtle logic flaws from AI code generators:** AI-generated code often compiles, passes happy-path tests, and
forgets authorisation or ownership checks. My strategy:
1. **Project-specific SAST rules that encode our invariants** (Semgrep, self-tested in CI):
   `claims-route-without-authorisation` fails the build if any new FastAPI route lacks a `require_scopes`/`get_caller`
   dependency; `claims-sql-built-at-runtime` fails on SQL built from strings.
2. **Authorisation test matrices, not just happy paths:** for every endpoint × role × tenant, an explicit expected result
   (27-row access matrix; 26 automated, the last one needs database row-level security, F-004). Examples: provider B reading provider A's claim; a payor holding every scope
   trying to submit a claim.
3. **Mutation checks:** deliberately remove the ownership filter or disable masking, and confirm the tests fail. If they
   don't, the tests are too weak. Both mutations were caught (T-022, T-031).
4. **Business-rule tests:** invalid status transitions, unregistered payors, mass-assignment fields, which is how F-002 (an HTTP
   500 for unregistered organisations) and F-003 (claims to non-existent payors) were found.
5. **Human review of AI-written code is mandatory** for authentication, authorisation and data-access code.

---

# Section 2: Soft Skills & Policy Enforcement

## 2(a) When the business refuses security controls because of cost

I start by understanding the actual constraint. "Too expensive" is often a budget-timing or priority question, not a "no".
Then I reframe the control in business terms: what could happen, how likely it is, and what it would cost (regulatory fines
under the Data Protection Act, breach response, downtime, loss of payor trust), compared with the cost of the control.

I offer **options rather than one big ask**: a minimum viable control now (often open source or configuration-only), a phased
plan, or a compensating control. In this project I faced a real version of this. My AWS account blocked most managed
security services, so I delivered the same controls with open-source tools and kept AWS as the documented target.

If the business still accepts the risk, I make sure that's a **documented, informed decision** by the right owner, with a
review date, recorded in the risk register. Then I keep monitoring for signals that would change the decision.

## 2(b) Prioritising multiple simultaneous alerts

I triage by **impact × likelihood × urgency**:
1. **Active harm to sensitive data or safety first:** confirmed ransomware execution, PHI exfiltration, compromised
   credentials in use.
2. **Asset criticality:** systems holding PHI or payment data, and identity systems, outrank test environments.
3. **Confidence:** correlated alerts from several sources (e.g. WAF blocks + gateway 401s + Keycloak login failures from one
   source) outrank a single low-fidelity alert.
4. **Containment window:** some things must be contained in minutes (an active session, a leaked secret); others can wait
   for analysis.

I use a severity matrix agreed in advance, so decisions are consistent under pressure, assign owners, communicate status
early, and **deduplicate** (many alerts are often one incident).

## 2(c) One-page incident report (simulated)

> **INCIDENT REPORT: SIM-2026-001 (simulated; all data synthetic)**
>
> **Title:** Patient PHI pasted into a public AI chatbot by a developer
> **Severity:** High (potential personal data breach)  **Status:** Closed  **Reporter:** the developer (self-reported)
>
> **Summary.** On 2026-12-03 at 10:12 EAT a developer debugging a claims export pasted a sample of 12 claim records
> (member numbers, names, diagnosis codes) into a public consumer AI chatbot to "fix a formatting bug", and self-reported at
> 10:31 under the Duty-to-Report policy.
>
> **Timeline (EAT).**
> - 10:12: data pasted into a public chatbot from a corporate laptop.
> - 10:31: developer reports to Security.
> - 10:40: incident opened, triage begins.
> - 10:55: chat history deleted and deletion request submitted to the AI provider.
> - 11:30: scope confirmed from SIEM egress logs and the developer's account.
> - 14:00: DPO assessment complete.
> - 16:00: controls tightened.
>
> **Impact.** 12 records of personal and health data disclosed to a third-party service outside our processing agreements. No
> credentials were involved. No evidence of further sharing.
>
> **Root cause.** No approved AI tool for debugging data; consumer AI sites reachable from the corporate network;
> production-like data available in a developer workstation export.
>
> **Containment & eradication.** Conversation deleted; opt-out of training confirmed; deletion request lodged with the
> provider; local export deleted.
>
> **Notification.** The Data Protection Officer assessed whether ODPC notification and data-subject notification are required
> under the Data Protection Act 2019 and documented the decision and rationale.
>
> **Corrective actions.**
> 1. Route developer AI use through the approved AI proxy, which masks PHI before any model (owner: Platform, 2 weeks).
> 2. Block consumer AI domains at egress; alert on Shadow AI in the SIEM (owner: Security, 1 week).
> 3. Synthetic test data only on workstations (owner: Engineering, 1 month).
> 4. Training on safe AI use, highlighting the Safe Harbor policy (owner: Security, 1 month).
>
> **Lessons learned.** The quick self-report limited the impact. The fix is a safe, sanctioned path, not just a ban.

## 2(d) Translating technical findings for business stakeholders

I lead with **business impact and decision needed**, not tool output. For each finding: what could happen ("another clinic
could read your patients' claims"), how likely it is, what it would cost or which regulation it touches, and what we
recommend, with effort and cost. I group dozens of SAST/DAST/SIEM results into a few risk themes, show **trends** (fewer high
findings each sprint, mean time to fix), and use a simple red/amber/green view. Technical details go in an appendix for the
engineers. In this project, for example, "392 container vulnerabilities" became "11 fixable issues, including one in a
library the application actually uses: fixed by rebuilding; the rest have no vendor fix and are monitored".

## 2(e) Collaboration between DevOps and Security on SAST/DAST rollout

- **Start with developers, not at them:** agree the goals together and pilot on one repository.
- **Fast, low-noise gates:** run fast scanners on every pull request and slow DAST nightly; **tune false positives before
  making a gate blocking**; use narrow, justified inline exceptions instead of global ignores (as in this project).
- **Same commands locally and in CI** (my `secure-sdlc/` scripts), so a failure is reproducible on a laptop, not a mystery.
- **Security champions** in each team; shared dashboards; blameless reviews when the pipeline catches something.
- **Measure what matters:** time to fix, not number of findings. In this project the pipeline caught real issues: stale
  transitive packages (F-033), a vendor-image pull bug and a runner permissions bug (F-034/F-035). Each became a quick fix,
  not a blame exercise.

## 2(f) "Duty to Report" (Safe Harbor): self-report vs cover-up

**Self-reported (a hardcoded database string pasted into a public LLM):**
- **Thank the developer and reinforce Safe Harbor:** no disciplinary action for an honest, prompt report. That's what keeps
  people reporting.
- **Act fast on the technical risk:** treat the credential as compromised and **rotate it immediately**. Review database and
  network logs for any use since exposure. Delete the chat and request deletion from the provider. Check whether data was
  reachable with that credential.
- **Fix the system:** why was a connection string hardcoded? Move it to Secrets Manager, enforce secret scanning (pre-commit +
  CI), and provide an approved AI path that strips secrets (the AI proxy blocks connection strings).
- Communicate openly (anonymised) as a lesson, so others learn without fear.

**Cover-up attempt:**
- The technical response is the same and urgent: rotate, investigate, contain. The exposure is now older, so the window of
  risk is larger.
- **Handle the conduct separately, through HR and policy:** Safe Harbor protects honest mistakes reported promptly, not
  concealment. Document the facts carefully and fairly, involve HR and management, and follow due process.
- Treat it as a signal: ask whether people fear reporting, and fix that culture issue too.

## 2(g) Balancing user privacy and security monitoring

- **Purpose limitation and transparency:** monitor for defined security purposes, written into policy and communicated to staff.
- **Data minimisation by design:** collect what detection needs, not everything. In this project the AI proxy logs a hash
  of each prompt, never the text; the WAF log excludes headers and bodies; audit events hold IDs, not claim contents.
- **Access control and accountability** over monitoring data: least privilege for analysts, audit of who searched what,
  retention limits.
- **Proportionality:** metadata first (e.g. "this device contacted a consumer AI domain"); content inspection only with
  justification and approval.
- **Legal basis:** align with the Data Protection Act 2019 (lawful basis, a DPIA for intrusive monitoring) and involve the DPO.

When privacy and security conflict, I look for designs that achieve **both**: pseudonymised logs, hashed identifiers,
aggregate alerting, rather than treating it as a trade-off by default.
