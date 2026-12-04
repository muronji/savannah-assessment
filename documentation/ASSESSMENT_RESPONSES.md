# SIL Information Security Analyst Assessment: Responses

**Project:** Healthcare Claims and Interoperability Security Platform (synthetic data only)
**Repository:** private GitHub repository `savannah-assessment` (access available on request)

## How to read this report

I label every control with what I actually did:

| Label | Meaning |
|---|---|
| **AWS — implemented** | Deployed and verified in my AWS account |
| **Local — demonstrated** | Built and tested in my Docker lab |
| **CI — verified** | Runs in my GitHub Actions pipeline, which completes successfully |
| **AWS — proposed** | Part of my production design; not deployed |

**Why most of the work is local.** AWS is my target platform, but my account is a managed organisation account whose
service control policies (SCPs) deny most of the services this design needs: API Gateway, Lambda, Cognito, RDS, Secrets
Manager, KMS, EC2, ECS, CloudTrail, GuardDuty, Security Hub, Bedrock Guardrails and others. I confirmed this with 41
read-only checks (T-003). Bedrock model access was still pending account verification when I tested it (T-005).

So I built and tested the working system in Docker and mapped each component to its AWS equivalent. In AWS I only
created what the account allowed: a USD 10/month AWS Budgets cost alert (**AWS — implemented**, T-004).

**Evidence.**
- 263 automated tests (unit, database, real-token, gateway and WAF, AI proxy), all passing.
- A CI security pipeline that completes successfully on GitHub Actions.
- 37 security findings, each with a status. That includes problems I found in my own work.

References: T-xxx are tests (`TEST_RESULTS.md`), F-xxx are findings (`SECURITY_FINDINGS.md`) and D-xxx are design
decisions (`DECISIONS.md`). Evidence files are in `evidence/`.

---

# Section 1A: API Gateway and AI Guardrails

## 1A(a) Architecture

The scenario is a claims exchange between healthcare **providers** (clinics, hospitals) and **payors** (insurers). Claims
contain health information, involve money and cross organisational boundaries. Each layer therefore has one clear job,
and no single layer is trusted to do everything.

### What I built and tested **[Local — demonstrated]**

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
    P -- "2 bearer token (HTTP in the lab, TLS in production)" --> W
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

**Why each component has its own job:**

| Component | Responsibility | Why it sits here |
|---|---|---|
| **Keycloak** (identity provider) | Authenticates each organisation's system and issues short-lived signed tokens with scopes and an organisation claim | Identity is issued by one trusted service; clients can't choose their own scopes or organisation |
| **WAF** (ModSecurity + OWASP CRS) | Blocks generic web attacks: SQL injection, XSS, path traversal, scanners, malformed requests | Generic attack patterns are best stopped at the edge, before any application code runs |
| **API gateway** (APISIX) | Checks the token, requires the right scope for each route, rate-limits, removes spoofable identity headers | Rejects unauthorised traffic early and consistently for every service behind it |
| **Claims API** | Re-checks the token and enforces business rules, such as "provider A may only see provider A's claims" | Only the application knows who owns a record; the gateway can't decide that |
| **PostgreSQL** | Stores data, with CHECK constraints and a least-privilege application role | A last line of defence if the application has a bug |
| **AI security proxy** | The only route to the model; filters what goes in and what comes out | Keeps AI content policy in one testable place, separate from the gateway |
| **Wazuh** | Collects security events and raises alerts | Detection needs its own view of the system |

**Network boundaries.** Docker networks separate the tiers: `public` (WAF only) → `gateway` → `backend` (API, AI proxy)
→ `data` (database), plus `ai-internal` (AI proxy to model). The gateway and Keycloak can't reach the database, and only
the AI proxy can reach the model. I verified this in testing (T-029, T-030).

### A request, step by step
1. A provider or payor system authenticates to Keycloak with its client ID and secret. It receives a 5-minute RS256
   token containing its scopes and its organisation (`provider_id` or `payor_code`).
2. The request enters through the **WAF**, which blocks known attack patterns.
3. **APISIX** validates the token: signature (using Keycloak's published keys), issuer, audience and expiry. It requires
   the scope for that specific operation and applies the rate limit.
4. The **API validates the token again** and applies ownership rules directly in its SQL queries.
5. AI requests go to the **AI proxy**. It blocks or masks sensitive input before the model sees it, and checks the
   model's answer before returning it.
6. The WAF, API and AI proxy each write one JSON security event per decision, which Wazuh collects. No prompts, tokens or
   claim contents are logged.

### Production design on AWS **[AWS — proposed]**

| Concern | Lab component | AWS component |
|---|---|---|
| Edge filtering | ModSecurity + OWASP CRS | **AWS WAF** web ACL on the API Gateway stage, using AWS managed rule groups (common, SQL injection, known bad inputs) and a rate-based rule |
| API gateway | APISIX | **API Gateway REST API**, with a Cognito user pool authoriser that checks OAuth scopes per method, and usage plans with one API key per client for quotas |
| Identity | Keycloak | **Amazon Cognito**: one app client per organisation (client credentials), resource server `claims-api` with custom scopes |
| APIs | FastAPI containers | **AWS Lambda** running the same code through an ASGI adapter, in private subnets |
| Database | PostgreSQL | **Amazon RDS for PostgreSQL**: Multi-AZ, KMS encryption, RDS Proxy, no public IP |
| AI proxy | FastAPI proxy + mock model | **Lambda** AI proxy + **Amazon Bedrock**, with **Bedrock Guardrails** as a second filter |
| Secrets | `.env` + Docker secrets | **AWS Secrets Manager** with rotation |
| Logging | Wazuh | **CloudWatch Logs**, **CloudTrail**, **GuardDuty** and **Security Hub**, forwarded to the SIEM |
| Egress control | Internal Docker networks | **VPC endpoints** + **AWS Network Firewall** allow-list |

I chose a **REST API** rather than an HTTP API because AWS WAF and usage plans are only available for REST APIs (AWS
documentation: [Choose between REST APIs and HTTP APIs](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vs-rest.html)).

**How the API knows which organisation is calling.** Locally, Keycloak adds a signed organisation claim to each token. On
AWS I wouldn't rely on a custom claim. Instead, each organisation gets its own Cognito app client, and the API looks up
the token's `client_id` in a registration table (organisation type, organisation ID, active flag). Unknown or deactivated
clients are refused.
- **Why:** it works on any Cognito plan, and it extends the organisation-registration check I already built and tested.
  Offboarding an organisation is one database change that takes effect immediately.
- **Alternative I considered:** a pre-token-generation Lambda that adds the claim. For machine-to-machine tokens this
  needs Cognito's Essentials or Plus plan and the trigger's version 3 event (AWS documentation).
- **One detail that changes:** Cognito access tokens contain `client_id` and scopes (for example
  `claims-api/claims:submit`) but no `aud` claim. On AWS, the API's audience check becomes a check on `client_id` and the
  scope prefix.

More diagrams: `ARCHITECTURE.md` §1 (AWS target and which services are blocked), §2 (local boundaries), §4 (API Gateway
and Lambda mapping), §5 (token flow), §6 (gateway and WAF), §7 (AI proxy).

## 1A(b) Step-by-step implementation plan

I chose **AWS** as my cloud platform. Its managed security services (WAF, Cognito, Bedrock Guardrails, GuardDuty,
Security Hub) cover this design well, and I have hands-on experience with each of them.

**Regions.**
- **For this assessment** I used `us-east-1`: my CLI profile, AWS Budgets and the Bedrock access check (D-007).
- **For production** I'd propose `af-south-1` (Cape Town), the closest AWS Region to Kenya, so claims and patient data
  stay in-region.
- **Bedrock** is the complication. In Cape Town, current models are offered mainly through *Global* cross-Region
  inference, which can process requests in any AWS commercial Region worldwide. I'd instead have the AI proxy call Bedrock
  in `eu-west-1` with an EU inference profile, so processing stays in the EU, and block Global inference with an SCP.
  Only already-masked prompts would leave the Region. That is still a cross-border transfer, which the Data Protection
  Officer would need to assess under Kenya's Data Protection Act 2019.
- **Fallback:** run everything in `eu-west-1` if Cape Town lacks a required service. Model availability per Region should
  be re-checked at build time.

| Step | What | How | Status |
|---|---|---|---|
| 0 | Cost guardrail and account checks | AWS Budgets (USD 10/month; email alerts at 50% and 80% of actual spend and 100% forecast); 41 read-only feasibility checks | **AWS — implemented** (T-003, T-004) |
| 1 | Repository hygiene | `.gitignore` for secrets, keys and state; `.env.example` placeholders; Gitleaks rules | **Local — demonstrated** (T-001) |
| 2 | Data layer | PostgreSQL 16; CHECK constraints; app role limited to SELECT/INSERT/UPDATE (no DELETE, no schema changes); random UUID keys; synthetic seed data | **Local — demonstrated** (T-007, T-015) |
| 3 | APIs | FastAPI + Pydantic with strict schemas (unknown fields rejected); parameterised SQL only; JSON audit events; error messages that leak nothing | **Local — demonstrated** (T-006b, T-010) |
| 4 | Identity | Keycloak 26.8.2 pinned by digest; 4 confidential clients; client credentials only; RS256; 300-second tokens; audience and organisation claims; client secrets kept out of Git | **Local — demonstrated** (T-023 to T-025) |
| 5 | Gateway | APISIX 3.20.0 from a YAML file (no admin API exposed); token validation; a route per operation with required scopes; rate limits; body-size limit; identity-header stripping | **Local — demonstrated** (T-029) |
| 6 | WAF | ModSecurity v3 + OWASP CRS 4.30.0 in blocking mode, paranoia level 1; JSON audit log; the only published port | **Local — demonstrated** (T-029) |
| 7 | AI proxy | Separate service with input/output guardrails; the model is reachable only from the proxy | **Local — demonstrated** (T-030, T-031) |
| 8 | Image hardening | Base images pinned by digest; OS security updates at build; non-root; read-only filesystem; no Linux capabilities; pip removed | **Local — demonstrated** (T-016, T-032) |
| 9 | CI/CD security | GitHub Actions: Gitleaks, Bandit, Semgrep, dependency gate + pip-audit, Trivy gate + SBOMs, scheduled integration tests + ZAP baseline | **CI — verified** (T-038, T-041) |
| 10 | SIEM | Wazuh 4.14.10 manager; 3 live log sources + file integrity monitoring; 23 custom rules | **Local — demonstrated** (T-043) |
| 11 | AWS production | Infrastructure as code for the AWS column above | **AWS — proposed** (blocked by SCPs) |

**Three decisions worth explaining:**
- **Tokens are checked twice.** The gateway rejects bad tokens early; the API checks them again. A gateway
  misconfiguration alone therefore doesn't open the data.
- **Everything is pinned:** image digests, exact package versions and GitHub Actions by commit SHA. New packages must
  be at least 14 days old, because supply-chain attacks often rely on brand-new malicious releases.
- **Failures are closed.** If the API can't fetch Keycloak's signing keys, requests get a 503 error, never a pass (T-025).

## 1A(c) Two sample APIs behind the gateway and WAF **[Local — demonstrated]**

- **Provider API** (`/api/v1/providers`): payors register and read providers; a provider can read only its own record.
- **Claims API** (`/api/v1/claims`): providers submit claims. Providers and payors can read only the claims they submitted
  or that are addressed to them. Payors move claims through a fixed lifecycle (`SUBMITTED → UNDER_REVIEW →
  APPROVED/REJECTED → PAID`), and each change is kept in an append-only history.

| Route | Required scope | Who | Ownership rule |
|---|---|---|---|
| `GET /providers`, `/providers/{id}` | `providers:read` | provider, payor | A provider sees only its own record |
| `POST /providers` | `providers:write` | payor | The registering payor comes from the token, not the request body |
| `POST /claims` | `claims:submit` | provider | Provider identity from the token; the payor must be registered |
| `GET /claims`, `/claims/{id}`, `/history` | `claims:read` | provider, payor | SQL `WHERE` clause on the caller's organisation |
| `PATCH /claims/{id}/status` | `claims:adjudicate` | payor | Only the payor the claim is addressed to; only valid transitions |

The API has **no published port**. The only way in is `127.0.0.1:8080` → WAF → APISIX → API.

**Results through the full chain**, using real Keycloak tokens (28 end-to-end tests, T-029):

| Test | Result |
|---|---|
| Normal claim lifecycle and payor onboarding | 200/201; no WAF false positives |
| Missing, forged, tampered or `alg:none` token | 401 from the gateway |
| Missing scope (e.g. a provider trying to approve a claim) | 403 from the gateway; nothing written to the database |
| SQL injection (query string and JSON body) | 403, CRS rule 942100 |
| XSS | 403, CRS 941 rules |
| Path traversal, command injection | 403, CRS 930 rules / 932160 |
| Log4Shell-style header, scanner user agent | 403, CRS 944150 / 913100 |
| Oversized body / malformed JSON | Rejected by the body limit / 400 (rule 200002) |
| Provider B reads provider A's claim | 404, and the denial is audited |
| Rate limit with a spoofed `X-Forwarded-For` header | 429 after 60 requests/min; spoofing doesn't reset the limit |

Evidence: `evidence/day2-part2/partB-gateway-suite.txt` and `partB-waf-audit-and-apisix-log.txt`.

## 1A(d) Rate limiting, authentication and secure data handling

### Rate limiting **[Local — demonstrated]**
- **Where:** at the gateway, counted per real client IP. APISIX accepts the client IP only from the WAF's fixed address,
  and the WAF always overwrites it, so a client can't fake a new IP to get a fresh quota. I tested this.
- **Limits:** 60 requests/min for normal routes, and 10/min for provider registration and the AI route, which carry more
  risk or cost more. Excess requests get 429.
- **Limitation (F-028):** limits are per IP, not per client identity, and counters reset when the gateway restarts.
  **[AWS — proposed]** fixes this with REST API usage plans (an API key per client, so each organisation has its own
  quota) plus an AWS WAF rate-based rule per IP. The API key is only for metering; authentication still uses the OAuth
  token.

### Authentication and authorisation **[Local — demonstrated]**
- **Machine-to-machine OAuth 2.0 (client credentials).** Each provider and payor system is a confidential client. There
  are no passwords, user sessions or refresh tokens; human login is out of scope.
- **Tokens:** RS256-signed, 5-minute lifetime, audience `claims-api`, and scopes limited to what that client needs. The
  organisation claim is set by Keycloak, so clients can't choose it. The API rejects tokens valid for more than 300
  seconds.
- **Checked twice.** APISIX checks the signature, issuer, audience and scope. The API checks those again, and also
  requires RS256, the required claims, the lifetime limit and that the organisation is registered.
  - **Attacks tested and rejected:** forged signatures, `alg:none`, HS256 key confusion, wrong issuer or audience, expired
    tokens and unknown signing keys (T-023, T-024).
- **Key rotation, tested live:** the running API accepted a new Keycloak signing key without a restart, and still
  rejected forged tokens reusing the new key ID (T-024). One limitation: a new key can be refused for up to 30 seconds,
  and a removed key can stay trusted for up to 5 minutes (F-019).
- **Authorisation** has two layers: the scope says *what* a client may do; ownership checks in SQL say *which records*.
- **Next step [AWS — proposed]:** client authentication with `private_key_jwt` or mTLS instead of shared secrets (F-021).

### Secure data handling **[Local — demonstrated]**
- **Minimise data:** claims carry a member number, not a patient name. Synthetic-only formats (`SYN-MEM-######`,
  `example.*` emails) are enforced in the API and in database CHECK constraints, so real data can't be loaded by accident.
- **Validate input strictly:** unknown fields are rejected, which prevents mass assignment. Patterns, ranges and date
  windows are checked.
- **Isolate tenants:** ownership is part of every SQL query. Another organisation's record returns 404, so its existence
  isn't revealed. A mutation test proved the tests fail if the ownership filter is removed (T-022). Database row-level
  security isn't configured yet (F-004).
- **Least privilege:** the app's database role can't delete rows or change the schema. The AI proxy has no database
  access. Containers run as non-root with read-only filesystems.
- **Secrets:** never committed. Gitleaks runs before each commit and in CI. The database and Keycloak admin passwords are
  Docker file secrets. One limitation: the API's database connection string is still an environment variable (F-021).
- **Logs without PHI:** audit events hold IDs, outcomes and request IDs, never claim contents. The AI proxy logs a
  SHA-256 hash of each prompt, never the text. The WAF log excludes request headers (where tokens are) and request bodies.
- **Encryption [AWS — proposed]:** TLS everywhere, plus RDS encryption with KMS. The lab uses plain HTTP on localhost
  (F-020).

## 1A(e) AI input and output guardrails **[Local — demonstrated]**

I put the guardrails in a **dedicated AI security proxy** rather than in the gateway. The gateway checks *who* is calling
(scope `ai:assist`) and how often (10 requests/min). The proxy checks *what* is being sent and returned. This keeps
content filtering in one place that I can test on its own. The model is on a separate network that only the proxy can
reach, so the guardrails can't be bypassed.

| Stage | What happens |
|---|---|
| **Access** | Valid token with `ai:assist`; the proxy re-validates it; rate limited |
| **Input format** | Only `prompt` (max 4,000 characters) and `task`. Clients can't send their own system prompt or choose the model |
| **Normalisation** | Unicode normalised and zero-width characters removed; base64 content decoded and checked again. This defeats simple obfuscation |
| **Prompt injection → block (403)** | Rules for "ignore/disregard previous instructions", "reveal the system prompt", role override, fake role tags, guardrail bypass and data-exfiltration links, including Swahili phrasings and spaced-out or base64-encoded versions |
| **Secrets → block** | Private keys, AWS keys, JWTs, connection strings, bearer tokens, `password=` and `client_secret=` |
| **PHI/PII → mask before the model** | Replaced with placeholders: `<PERSON_NAME>`, `<MEMBER_NUMBER>`, `<PHONE>` (Kenyan formats), `<EMAIL>`, `<NATIONAL_ID>`, `<KRA_PIN>`, `<DATE_OF_BIRTH>`, `<RECORD_ID>`. Diagnosis codes and amounts are kept, so the answer is still useful |
| **System prompt** | Set by the proxy, never by the client. It contains a random "canary" value that changes each time the service starts |
| **Output check** | The same detectors run on the answer: PII is masked, and secrets are blocked. If the canary appears, the system prompt has leaked, and the answer is blocked (502) |
| **Logging** | Decision, rule name, counts and a hash of the prompt; never the text |

**Proof that PHI didn't reach the model.** The mock model keeps a test-only log of exactly what it receives. I sent a
prompt containing a patient name, member number, phone number, email and national ID. The model received only
placeholders: its log contains **0 raw values**, and none of the blocked prompts (T-030,
`evidence/day2-part2/partC-ai-proxy.txt`). 64 unit tests and 11 end-to-end tests pass. A mutation test showed that
disabling the masking makes the tests fail (T-031).

**What pattern matching can and can't do (F-027).** These rules are fast, predictable and easy to test, but they have
clear limits:
- **Injection:** they catch known phrasings and their obfuscated variants, not new paraphrases. A determined attacker
  will find wording the rules don't cover.
- **Names:** they're detected only with context, such as "Patient:" or "Dr.". A name on its own in free text is missed;
  a test documents this gap.
- **Identifiers:** the detectors cover formats I defined, so unusual formats can slip through.

That's why, in production, I'd add a model-based second layer **[AWS — proposed]**: **Bedrock Guardrails** (prompt-attack
and sensitive-information filters) and a named-entity recognition service such as **Amazon Comprehend Medical**. The
deterministic proxy would stay as the first line. Both services are blocked in my account.

**Network enforcement [AWS — proposed]:** the AI proxy Lambda runs in private subnets, with Bedrock as its only allowed
AI destination (through a VPC endpoint, or one allow-listed path to `eu-west-1`). Global cross-Region inference is blocked
by SCP, and AWS Network Firewall stops anything else from reaching external AI services directly.

## 1A(f) Technical risks and mitigations

| Risk | Mitigation | What remains |
|---|---|---|
| One provider reads another's claims (broken object-level authorisation) | Ownership in every SQL query; 404 for other organisations' records; BOLA test suites; mutation test; Semgrep rule for routes without authorisation | No database row-level security yet (F-004) |
| Bypassing the gateway or WAF | API has no published port; network isolation; API re-validates every token | Single-host lab |
| Stolen or replayed tokens | 5-minute tokens; audience restriction; TLS in production | Shared client secrets (F-021); move to `private_key_jwt` or mTLS |
| Signing-key problems | Key refresh on unknown key ID; fails closed if keys are unavailable (tested) | Short trust windows during rotation (F-019) |
| Prompt injection, PHI sent to the LLM | AI proxy guardrails; model reachable only through the proxy | Pattern-matching limits (F-027) |
| Supply-chain attack | Pinning; 14-day age gate; PyPI existence check; pip-audit; Trivy gate; SBOMs | Libraries bundled inside `psycopg-binary` aren't scanned (F-007) |
| Vulnerable container images | OS updates at build; patched APISIX and WAF images (WAF went from 24 CVEs to 0) | APISIX: 2 critical CVEs with no Debian fix, assessed as not reachable (F-025); Keycloak image CVEs (F-022) |
| WAF blocking legitimate claims | Paranoia level 1; legitimate traffic tested end to end | Tuning needed before moving to a stricter level |
| Secrets in Git or logs | Gitleaks before commit and in CI; logs reviewed for tokens | Secrets pasted into chat tools are invisible to Git (see 1B(2)) |
| Denial of service | Rate limits; body-size limits; timeouts | Per-IP only (F-028) |
| Configuration drift | Everything as code; Trivy configuration checks in CI | The lab isn't production |

The full register, with status, is in `SECURITY_FINDINGS.md` (37 findings).

---

# Section 1B: Security Testing, Event Management and Secure AI SDLC

## 1B(1) Deployment plan for SAST, DAST and SIEM

| Capability | Tool | Why this tool | Where it runs | Status |
|---|---|---|---|---|
| **SAST** | Bandit, Semgrep (registry rules + 2 project rules) | Python-focused; Semgrep rules are short and testable | Bandit before each commit; both on every push and pull request (build fails on any finding) | **CI — verified** |
| **Secret scanning** | Gitleaks | Fast and scans Git history | Before each commit; full history in CI | **CI — verified** |
| **SCA** | pip-audit, my package check (`check_packages.py`), Trivy (images, SBOMs) | Known CVEs, supply-chain checks, container layers | CI `dependencies` and `images` jobs | **CI — verified** |
| **DAST** | OWASP ZAP 2.17.0 | Open source, scriptable, understands OpenAPI | Baseline scan through the WAF in the scheduled integration job; an active API scan that I ran manually | Baseline: **CI — verified**; active scan: **Local — demonstrated** (T-033) |
| **SIEM** | Wazuh (+ Suricata as network sensor) | Open source; JSON decoding, custom rules, file integrity monitoring | WAF, API and AI proxy logs; file monitoring; Suricata designed, not deployed | **Local — demonstrated** (see 1B(3)) |

**Rollout order:**
1. Secret scanning and SAST first: they're cheap and give developers fast feedback.
2. SCA next.
3. DAST in a separate, non-blocking scheduled job.
4. Make DAST blocking only once its false-positive rate is known.
5. Correlate runtime events in the SIEM.

Pipeline details: `secure-sdlc/README.md`.

## 1B(2) Pre-commit secret scanning and SCA for AI-hallucinated dependencies

These solve **two different problems**:
- **Secret scanning** finds credentials *we* wrote into our own code.
- **SCA (software composition analysis)** checks the third-party packages we *depend on*: whether they're real, pinned
  and free of known vulnerabilities.

You need both, because a clean secret scan says nothing about a malicious package, and vice versa.

**Secret scanning, in two layers [CI — verified]:**
1. **Pre-commit hook:** Gitleaks and a private-key check run on every `git commit` on the developer's machine, so a secret
   is caught before it enters history. Hook versions are pinned to commit SHAs.
2. **CI backstop:** Gitleaks scans the **entire history** on every push and pull request. Developers can skip local
   hooks, but they can't skip CI.

**What this can't do.** It protects the repository, not a chat window. A credential pasted into Copilot Chat or a public
LLM never reaches Git. That risk needs:
- approved AI tools with data-retention controls, and the AI proxy as the sanctioned route;
- egress controls or monitoring for consumer AI sites (1B(3));
- short-lived credentials, so a leaked one expires quickly;
- a reporting culture where people admit mistakes quickly (2(f)).

**Catching hallucinated packages [CI — verified].** AI coding assistants sometimes suggest packages that don't exist.
Attackers register those names and wait for someone to install them ("slopsquatting"). My dependency gate
(`secure-sdlc/check_packages.py`) checks every pinned package:
- the package **and the exact version exist on PyPI**; if not, it reports a possible hallucinated or typo-squatted name;
- it is **pinned to an exact version**;
- it is **at least 14 days old**, unless a reviewed exception is recorded in a tracked file.

Then pip-audit checks for known vulnerabilities, and Trivy scans the built images.

**It caught a gap in my own work:** five *transitive* packages (dependencies of my dependencies) were less than 14 days
old, including one released the same day I generated the lock file. I re-pinned them (F-033, T-037).

## 1B(3) SIEM monitoring for ransomware and Shadow AI, and onboarding a new log source **[Local — demonstrated]**

**What I deployed (T-043).** I ran the **Wazuh 4.14.10 manager only**, without the indexer or dashboard.
- The manager does the detection work: it collects logs, decodes them, applies rules and writes alerts to `alerts.json`.
- The indexer and dashboard add search and visualisation. They would have needed a host kernel setting change and about
  4 GB of RAM, so I left them out.
- The manager has **no network access**; it reads the logs from read-only mounts.
- Its configuration and rules are code: `siem/wazuh/ossec.conf` and `siem/wazuh/local_rules.xml`.
- In production I'd run the full Wazuh stack (or forward to CloudWatch and Security Hub), with agents on the hosts.

### Log sources

| Source | Collection | Data used in the test | Alert rules seen |
|---|---|---|---|
| Claims API audit log | JSON file, read-only | **Live**: real-token traffic through WAF and gateway | 100101, 100102 |
| AI proxy audit log | JSON file, read-only | **Live** | 100112, 100114 |
| ModSecurity WAF audit log | JSON file, read-only | **Live** | 100121, 100122 |
| Claims document folder | File integrity monitoring, real-time | **Live file activity** on synthetic files written by my simulator | 100130 to 100133 |
| Suricata network events | JSON file | **Synthetic events only**: no Suricata sensor and no real network capture | 100140 to 100142 |
| APISIX access log | Not collected | **Planned** | — |
| Keycloak login events | Not collected | **Planned** | — |

### Results (all data synthetic)

| Scenario | How I generated it | Alerts | Highest level (max 15) |
|---|---|---|---|
| **Ransomware** | Simulator "encrypted" 15 synthetic claim files (random bytes, `.locked` extension) and dropped a ransom note in the monitored folder | 13 encrypted-file alerts, 1 ransom-note alert, 2 mass-encryption escalations | **15** |
| **Shadow AI** | Synthetic Suricata DNS and TLS events for ChatGPT, Claude, Gemini, DeepSeek and Perplexity, plus the approved Bedrock endpoint | 5 TLS alerts, 6 DNS alerts, 1 sustained-use escalation; **0 for Bedrock** | 12 |
| **Tenant enumeration** | Real tokens: provider-b requested provider-a's claim 12 times | 11 denial alerts, 1 enumeration escalation | 12 |
| **Web attack burst** | 12 SQL-injection requests through the WAF | 11 WAF-block alerts, 1 attack-burst escalation | 10 |
| **AI jailbreak attempts** | 6 prompt injections (English, Swahili, obfuscated, exfiltration link) | 5 blocked-prompt alerts (each naming the rule), 1 repeated-attempts escalation | 12 |

When a frequency rule fires, its alert replaces the alert for the event that triggered it. That's why, for example, 11
denials plus 1 escalation equal the 12 requests sent. Evidence: `evidence/day3-siem/`.

**Ransomware.**
- **How it's detected:** real-time file monitoring on the claims document folder. Rules flag encryption-style file
  extensions and ransom-note filenames, and a frequency rule escalates to level 15 when 10 files are encrypted within 2
  minutes.
- **What it doesn't do:** the level-15 alert text recommends isolating the host, but **nothing was isolated**. I didn't
  configure or test Wazuh active response. The result is an alert for an analyst to act on.
- **What I'd add in production:**
  - rules for backup destruction (`vssadmin delete shadows`, `wbadmin delete catalog`) from Sysmon or auditd;
  - active response to isolate the host, tested carefully before relying on it;
  - immutable, offline backups.

**Shadow AI (staff using unapproved consumer AI tools).**
- **Design:** Suricata at the network exit records which domains devices look up (DNS) and connect to (TLS SNI). Wazuh
  decodes these events with its built-in Suricata decoder, and my rules match a list of consumer AI domains. Matching is
  on whole domains: a lookalike such as `notchatgpt.com.evil.example` doesn't match, which I confirmed with Wazuh's rule
  tester. The approved route, Bedrock through the AI proxy, doesn't alert.
- **What an alert proves, and what it doesn't:** a match shows that a device **looked up or connected to** a consumer AI
  service. It does **not** show that a prompt was submitted or that any data left, because TLS hides the content.
  Confirming a disclosure needs more evidence: endpoint or DLP logs, proxy logs, unusual upload volumes, or the user's
  account history.
- **What I tested:** the rules, using synthetic Suricata events. I did **not** test live network monitoring.
- **Approved versus unapproved use:** the AI proxy's audit log records approved AI use (rule 100111, confirmed with the
  rule tester), so the SIEM can tell "AI through the proxy" from "AI around the proxy".
- **What I'd add in production:** a maintained domain list, user attribution from DHCP or directory logs, and an alert
  on large uploads.

**Onboarding a new log source: the Claims API audit log (done).**
1. **Format:** the API already wrote one JSON line per security decision to standard output. I added an optional file
   output (`AUDIT_LOG_PATH`) with three tests. The file holds the same content: IDs and outcomes, no claim contents or
   tokens.
2. **Transport:** a dedicated volume, mounted read-only into Wazuh.
3. **Collection:** a Wazuh `localfile` entry with `log_format json`.
4. **Decoding:** Wazuh's built-in JSON decoder, so no custom decoder was needed.
5. **Rules:** a base rule on `log_source`, then child rules by `reason`:
   - BOLA probes, role violations, token failures, business-rule violations and identity-provider outages;
   - frequency rules for enumeration.
6. **Testing:** first `wazuh-logtest` with 12 sample events, including cases that should *not* alert, then live traffic.
7. **What testing caught:** my first WAF rule matched HTTP 403 responses in the WAF log, so it also counted AI-proxy
   denials that only *passed through* the WAF. I changed it to ModSecurity's `is_interrupted` field, which is true only
   when the WAF itself blocked the request (F-036).

**Not yet collected:** the APISIX access log and Keycloak login events. Both already produce JSON, so they'd follow the
same steps. There are no host agents either (F-037).

## 1B(4) Handling incomplete logs during an investigation

1. **Record the gap first.** Note which sources are missing, for which time window and why: an outage, retention expiry,
   or a source that was never collected. Then state what can't be concluded because of it. Never fill a gap with an
   assumption.
2. **Preserve what's left** before it rotates or is overwritten: copy the logs, hash the copies and record who handled
   them (chain of custody).
3. **Rebuild the timeline from other sources.**
   - In my design, every request gets an `X-Request-ID` that appears in both the WAF log and the API audit log, and both
     are in the SIEM. If an API event is missing, the WAF entry plus the database state can often show what happened.
   - APISIX and Keycloak also write JSON logs, but these aren't in the SIEM yet (F-037), so in my lab using them would be
     a manual step.
4. **State a confidence level for each conclusion:** *confirmed* (supported by more than one independent source),
   *likely* (one source, consistent with the rest) or *unknown*. Say what evidence would change it.
5. **Fix the cause afterwards:** add the missing source, extend retention, and alert when a log source goes silent.

I applied the same honesty to my own scanning: Trivy, pip-audit and ZAP each have blind spots, so I documented them
(F-007, F-031) instead of reporting "all clear".

## 1B(5) Compliance reporting in a multi-cloud environment **[proposed approach; not implemented]**

- **Map each requirement to controls once.** The main frameworks are Kenya's **Data Protection Act 2019** (registration
  with the Data Protection Commissioner, lawful processing, breach notification), health-sector requirements,
  **ISO 27001** and **PCI DSS** where card payments are involved. One control often satisfies several frameworks.
- **Collect evidence automatically and centrally.** Each cloud's native tools (AWS Security Hub and AWS Config, Microsoft
  Defender for Cloud and Azure Policy, Google Security Command Center) would forward findings to one place, using the same
  fields: account, resource, control, status and timestamp.
- **Run the same checks before and after deployment.** Scan infrastructure code before deployment (Trivy, Checkov), and use
  cloud-native configuration rules afterwards, so drift is caught.
- **Report trends and exceptions,** not snapshots: one view per framework, with each exception given an owner and an
  expiry date. Evidence should come from pipelines, as it does in this project (test IDs, scan reports, SBOMs), not from
  screenshots collected the day before an audit.
- **Data residency:** tag data stores with their classification and Region, and alert when health data appears outside an
  approved Region.

## 1B(6) DAST in CI/CD, interpreting the report, and logic flaws from AI-generated code

**Keeping DAST from slowing developers down.**
- Fast checks (secrets, SAST, SCA, unit tests) run on every push and pull request.
- DAST runs in a **separate scheduled job** against a temporary copy of the full stack built inside CI, never against
  production.
- **What the pipeline runs today [CI — verified]:** a passive **ZAP baseline scan through the WAF**, using a real
  short-lived token that is never printed in the logs. The job fails on any warning.
- **What I ran manually [Local — demonstrated] (T-033):** an **active ZAP API scan** directly against the API, built from
  its OpenAPI description and limited to 4 minutes. It goes around the WAF on purpose, so the WAF can't hide weaknesses in
  the code. Adding it to the scheduled job is a next step.

**Interpreting the results (T-033).**
- **Baseline: 62 checks passed, 0 warnings, 0 failures.** This is narrower than it sounds: through the gateway, ZAP could
  see only one routed URL, because the API description isn't exposed there.
- **Active scan: 12 operations and 48 URLs; 114 checks passed, 0 warnings.**
- **One informational alert, "client error response code" (34 instances).** I treated it as a false positive: these were
  the API's *intended* 4xx responses to attack input (422 for invalid input, 404 for other organisations' records). I
  confirmed nothing was changed (claims 0 → 0, providers 2 → 2) and that there were **no 500 errors** during the scan.
- **What the results don't show (F-031):** the scan used one token for 4 minutes, so it didn't test multi-tenant logic.
  The BOLA test suites cover that. A clean DAST report is one piece of evidence, not proof that the application is secure.

**Catching logic flaws in AI-generated code.** AI-generated code often compiles and passes happy-path tests, but forgets
an authorisation or ownership check. Scanners rarely catch that, because the code isn't "wrong" in a way they recognise.
My approach:
1. **SAST rules that encode the project's own rules (Semgrep).** `claims-route-without-authorisation` fails the build if
   a new route has no scope or caller check. `claims-sql-built-at-runtime` fails on SQL built from strings. Both rules
   have their own tests in CI.
2. **Authorisation test matrices, not just happy paths.** For each endpoint, role and organisation, there's an explicit
   expected result. The access matrix has 27 rows, and 26 are automated; the last one needs database row-level security
   (F-004). Examples: provider B reading provider A's claim; a payor holding every scope trying to submit a claim.
3. **Mutation checks.** I deliberately removed the ownership filter, and separately disabled the masking, and confirmed
   the tests failed. If they hadn't, the tests would have been too weak. Both changes were caught (T-022, T-031).
4. **Business-rule tests:** invalid status changes, unregistered payors and unexpected fields. These found F-002 (an HTTP
   500 for unregistered organisations) and F-003 (claims addressed to payors that didn't exist).
5. **Human review is required** for any AI-written code that touches authentication, authorisation or data access.

---

# Section 2: Soft Skills and Policy Enforcement

## 2(a) When the business refuses a recommended control because of cost

My first step would be to understand the real constraint. "Too expensive" can mean there's no budget this quarter, or
that the risk isn't understood, or that something else is a higher priority. Each needs a different response.

I'd then explain the control in business terms: what could go wrong, how likely it is, and what it would cost, for
example a regulatory penalty under the Data Protection Act, breach response, downtime, or losing a payor's trust. Then I'd
compare that with the cost of the control.

I'd offer **options rather than a single request**:
- a smaller version now, often open source or a configuration change;
- a phased plan;
- a compensating control.

This project gave me a small version of this situation. My AWS account blocked most managed security services, so I
built equivalent controls with open-source tools and kept AWS as the documented target design.

If the business still chooses to accept the risk, that's its decision to make. I'd make sure it's **documented and
informed**: made by the right owner, recorded in the risk register, and given a review date. I'd keep watching for
anything that should reopen the decision.

## 2(b) Prioritising several alerts at once

I'd rank alerts by **impact, likelihood and urgency**:
1. **Active harm first:** for example ransomware executing, health data leaving the network, or stolen credentials in use.
2. **Then by how critical the system is:** systems holding health or payment data, and the identity provider, come before
   test environments.
3. **Then by confidence:** several related alerts from different sources outrank a single low-confidence alert. For
   example, WAF blocks, gateway authentication failures and Keycloak login failures from the same source.
4. **Then by how long containment can wait:** a leaked secret or an attacker's active session needs action in minutes;
   other alerts can wait for analysis.

In practice I'd follow a severity matrix agreed in advance, so decisions stay consistent under pressure. I'd group alerts
that belong to the same incident, assign an owner to each incident, and send short status updates early.

## 2(c) One-page incident report (simulated)

> **INCIDENT REPORT SIM-2026-001 (simulated exercise; all data synthetic)**
>
> **Title:** Patient data pasted into a public AI chatbot by a developer
> **Severity:** High (personal data breach involving health data)
> **Status:** Contained; open until the AI provider confirms deletion
> **Reported by:** the developer (self-report)
>
> **Summary.** At 10:12 EAT a developer debugging a claims export pasted 12 claim records (member numbers, names,
> diagnosis codes) into a public AI chatbot to fix a formatting bug. They reported it to Security at 10:31 under the
> Duty-to-Report policy.
>
> **Timeline (EAT, same day).**
> - **10:12:** records pasted into the chatbot from a company laptop.
> - **10:31:** developer reports to Security.
> - **10:40:** incident opened; triage starts.
> - **10:55:** conversation deleted from the account; deletion request sent to the AI provider. Confirmation is pending.
> - **11:30:** scope confirmed from the developer's chat history: one conversation, 12 records. DNS/proxy logs showed no
>   other consumer AI sessions from that laptop that day (they show connections, not content).
> - **14:00:** risk assessment completed with the Data Protection Officer (DPO).
> - **16:00:** immediate controls applied (see corrective actions).
>
> **Impact.** Personal and health data of 12 members was disclosed to a third party outside our agreements. No credentials
> were involved. Whether the provider kept or used the data is unknown until deletion is confirmed.
>
> **Root cause.** There was no approved AI tool for debugging work. Consumer AI sites were reachable from company devices,
> and a production-like data export was on a developer laptop.
>
> **Containment.** Conversation deleted; the account's data-use settings checked; deletion request lodged with the
> provider; local export deleted.
>
> **Notification.** Health data is sensitive personal data under the Data Protection Act 2019, and deletion can't yet be
> confirmed, so a real risk of harm can't be ruled out. The recommendation is to notify the Data Protection Commissioner
> no later than 72 hours after becoming aware (that is, by 10:31 EAT three days later), and to inform the 12 members in
> writing.
> The DPO makes the final decision and records the reasons.
>
> **Corrective actions.**
> 1. Route developer AI use through the approved AI proxy, which masks personal data before the model sees it (Platform
>    team, 2 weeks).
> 2. Block consumer AI domains at the network exit, with SIEM alerts for attempts (Security team, 1 week).
> 3. Allow only synthetic test data on developer laptops (Engineering, 1 month).
> 4. Train staff on safe AI use, including the Duty-to-Report policy (Security team, 1 month).
>
> **Lessons learned.** The fast self-report limited the damage. Banning AI tools alone wouldn't fix the cause; people need
> a safe, approved way to get the same help.

## 2(d) Explaining technical findings to business stakeholders

I'd start with the **business impact and the decision needed**, not the tool output. For each finding I'd explain:
- what could happen, in plain words: "another clinic could read your patients' claims";
- how likely it is;
- what it could cost, or which regulation it affects;
- what I recommend, and the effort and cost involved.

Rather than presenting dozens of scanner results, I'd group them into a few risk themes, show the trend over time (for
example, fewer high-severity findings each sprint, and how long fixes take), and use a simple red/amber/green view.
Technical detail goes in an appendix for engineers.

**An example from this project.** My first container scan reported 392 vulnerabilities: 386 in operating-system packages
and 6 in the pip installer (T-011). Reported as a raw number, that sounds alarming and tells a manager nothing. For a
business audience, I'd put it like this:

> "11 of them had a fix available, including one in a library our application actually loads. We fixed them by moving to
> a newer base image and removing an installer tool the application doesn't need. The 226 that remain have no fix from
> the vendor yet. We checked the 6 high-severity ones in libraries our application uses and found no way for an attacker
> to reach them. We re-scan on every build."

Sources: F-005, F-006 and T-016.

## 2(e) DevOps and Security working together on SAST/DAST

I'd aim to make security checks something developers trust rather than work around:
- **Agree the goals together** and pilot on one repository before rolling out further.
- **Keep the gates fast and quiet.** Fast scanners run on every pull request; slower DAST runs on a schedule. I'd tune out
  false positives *before* making a check blocking. Where an exception is needed, it should be narrow and documented, not
  a global ignore rule. That's how I handled exceptions in this project.
- **Use the same commands locally and in CI.** My `secure-sdlc/` scripts do this, so a CI failure can be reproduced on a
  laptop.
- **Treat pipeline failures as fixes, not blame.** My own pipeline caught real problems in my work: packages that were
  too new (F-033), a vendor image the CI job wasn't pulling (F-034), and a file-permission mismatch on the CI runner
  (F-035). Each was a quick, documented fix.
- **Measure time to fix** rather than the number of findings, and share the dashboards with both teams.
- If the organisation has them, **security champions** in each development team can help keep this going day to day.

## 2(f) Duty to Report (Safe Harbor): self-report versus cover-up

**Scenario A: a developer reports that they pasted a hardcoded database connection string into a public LLM.**
- **Respond to the report positively.** I'd thank them and confirm that, under Safe Harbor, an honest and prompt report
  isn't punished. That's what makes people report early, which is when it matters most.
- **Act on the technical risk straight away.**
  - Treat the credential as compromised and **rotate it immediately**.
  - Review database and network logs for any use since the exposure.
  - Delete the conversation and request deletion from the provider.
  - Check what data the credential could reach, which decides whether this is also a personal data breach.
- **Fix why it happened:** move the connection string into a secrets manager, enforce secret scanning before commit and
  in CI, and provide an approved AI route that strips secrets. My AI proxy blocks connection strings.
- **Share the lesson** (anonymised), so others learn from it without fear.

**Scenario B: a developer did the same but tried to hide it.**
- **The technical response is the same, and more urgent:** the credential has been exposed for longer, so the window for
  misuse is bigger.
- **The conduct is a separate matter.** Safe Harbor protects honest mistakes that are reported promptly; it doesn't cover
  hiding them. I'd document the facts accurately and fairly and pass the conduct question to HR and management under the
  company's policy. Disciplinary decisions aren't mine to make.
- **Treat it as a warning sign.** I'd ask whether people are afraid to report, and whether the policy is well understood.

## 2(g) Balancing user privacy and security monitoring

- **Be clear about purpose.** Monitoring should be for defined security purposes, written in policy and explained to
  staff, so it isn't a surprise.
- **Collect only what detection needs.** This project does this already: the AI proxy logs a hash of each prompt, never
  the text; the WAF log excludes request headers and request bodies; audit events contain IDs, not claim contents.
- **Control access to monitoring data:** limit which analysts can see it, log who searched for what, and set retention
  limits.
- **Start with metadata.** "This device connected to a consumer AI site" is often enough to act on. Looking at content
  should need a clear justification and approval.
- **Check the legal basis** with the DPO, including a data protection impact assessment (DPIA) for more intrusive
  monitoring under the Data Protection Act 2019.

Where privacy and security seem to conflict, I'd look for designs that serve both, such as pseudonymised logs, hashed
identifiers and alerts on patterns rather than reading individual messages, instead of assuming one has to lose.
