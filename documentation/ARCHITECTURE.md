# Architecture

**Last updated:** 2026-12-02 (Keycloak, gateway/WAF and AI proxy built)

The architecture is designed for AWS first. Each component carries one of these labels:

| Label | Meaning |
|---|---|
| **IMPLEMENTED (AWS)** | Exists in the AWS account and has been verified |
| **SCP-DENIED** | Blocked by the AWS Organization's service control policy in this account (T-003) |
| **PENDING VERIFICATION** | Blocked only until AWS finishes verifying the account (T-005) |
| **PROPOSED** | Production design only; not deployed |
| **LOCAL: BUILT** | Running in the local Docker lab and tested |
| **LOCAL: PLANNED** | Approved local component, not built yet |

---

## 1. Target AWS production architecture (proposed)

```mermaid
flowchart LR
    subgraph EXT["External organisations"]
        PS["Provider systems<br/>(hospitals, clinics)"]
        PY["Payor systems<br/>(insurers)"]
    end

    subgraph AWS["AWS account · us-east-1 (assessment; production region proposed: af-south-1)"]
        WAF["AWS WAF<br/>managed rule groups<br/><b>PROPOSED</b><br/>(read allowed; nothing it can protect is permitted)"]
        APIGW["Amazon API Gateway REST API<br/>Cognito authoriser + usage plans<br/><b>SCP-DENIED</b>"]
        COG["Amazon Cognito<br/>client credentials + scopes<br/><b>SCP-DENIED</b>"]

        subgraph VPC["VPC · private subnets"]
            LP["Lambda: Provider API<br/><b>SCP-DENIED</b>"]
            LC["Lambda: Claims API<br/><b>SCP-DENIED</b>"]
            LAI["Lambda: AI proxy<br/>input/output guardrails<br/><b>SCP-DENIED</b>"]
            RDS[("Amazon RDS PostgreSQL<br/>encrypted, Multi-AZ<br/><b>SCP-DENIED</b>")]
        end

        BR["Amazon Bedrock<br/>Nova Micro<br/><b>PENDING VERIFICATION</b>"]
        BG["Bedrock Guardrails<br/><b>SCP-DENIED</b>"]
        SM["Secrets Manager<br/><b>SCP-DENIED</b>"]
        KMS["AWS KMS<br/><b>SCP-DENIED</b>"]
        CW["CloudWatch Logs + alarms<br/><b>PROPOSED</b><br/>(read allowed)"]
        SEC["CloudTrail · GuardDuty<br/>Security Hub · Config<br/><b>SCP-DENIED</b>"]
        BUD["AWS Budgets<br/>USD 10/month alert<br/><b>IMPLEMENTED (AWS)</b>"]
    end

    PS -->|HTTPS + access token| WAF
    PY -->|HTTPS + access token| WAF
    PS -. client credentials .-> COG
    PY -. client credentials .-> COG
    WAF --> APIGW
    APIGW -. validate JWT .-> COG
    APIGW --> LP
    APIGW --> LC
    APIGW --> LAI
    LP --> RDS
    LC --> RDS
    LAI --> BG --> BR
    LP -. DB credentials .-> SM
    LC -. DB credentials .-> SM
    RDS -. encryption keys .-> KMS
    LP -. logs .-> CW
    LC -. logs .-> CW
    LAI -. logs .-> CW
    CW -.-> SEC

    classDef denied fill:#fde2e2,stroke:#b42318,color:#4a0e0e
    classDef proposed fill:#eef2ff,stroke:#4338ca,color:#1e1b4b
    classDef done fill:#dcfce7,stroke:#15803d,color:#052e16
    classDef pending fill:#fef3c7,stroke:#b45309,color:#451a03
    class APIGW,COG,LP,LC,LAI,RDS,BG,SM,KMS,SEC denied
    class WAF,CW proposed
    class BUD done
    class BR pending
```

**What the account restrictions mean:** no compute service is available in this account (API Gateway,
Lambda, EC2, ECS and ELB are all SCP-denied). The working system therefore runs locally (section 2),
and the AWS design is delivered as documentation, with Terraform to follow. The only AWS resource
created is the cost-alert budget.

---

## 2. Local implementation and its boundaries

```mermaid
flowchart LR
    C["Test client<br/>(pytest / curl)"]

    subgraph HOST["WSL2 host · Docker"]
        subgraph EDGE["edge network · only published entry point"]
            MS["ModSecurity + OWASP CRS<br/><i>stands in for AWS WAF</i><br/><b>LOCAL: BUILT</b>"]
        end
        subgraph INT["internal network · no published ports (final design)"]
            AX["Apache APISIX (standalone)<br/>openid-connect + rate limiting<br/><i>stands in for API Gateway</i><br/><b>LOCAL: BUILT</b>"]
            KC["Keycloak 26.8.2 (dev mode)<br/>4 clients, client credentials<br/><i>stands in for Cognito</i><br/><b>LOCAL: BUILT</b>"]
            subgraph APP["FastAPI application · <i>stands in for Lambda</i>"]
                PR["Provider router<br/><b>LOCAL: BUILT</b>"]
                CR["Claims router<br/><b>LOCAL: BUILT</b>"]
                AUTH["JWT validation + tenant authorisation<br/><b>LOCAL: BUILT</b><br/>(verified with real Keycloak tokens)"]
            end
            PG[("PostgreSQL 16<br/><i>stands in for RDS</i><br/><b>LOCAL: BUILT</b>")]
            AI["AI proxy + mock model<br/><i>stands in for Lambda + Bedrock</i><br/><b>LOCAL: BUILT</b>"]
        end
        WZ["Wazuh SIEM<br/>separate test phase<br/><b>LOCAL: PLANNED</b>"]
    end

    C --> MS --> AX
    AX --> PR
    AX --> CR
    AX --> AI
    AX -. JWKS .-> KC
    AUTH -. JWKS .-> KC
    PR --> PG
    CR --> PG
    APP -. JSON audit events .-> WZ
    AI -. JSON guardrail events .-> WZ

    classDef built fill:#dcfce7,stroke:#15803d,color:#052e16
    classDef planned fill:#f3f4f6,stroke:#6b7280,color:#111827,stroke-dasharray:4 3
    class PR,CR,AUTH,PG,KC,MS,AX,AI built
    class WZ planned
```

**Tenant isolation:** enforced in the application's SQL (`WHERE` on the caller's organisation). PostgreSQL
row-level security is **not** configured (T-013, F-004), so there is no database-level tenant isolation yet.

**Current boundary (2026-12-02):** the FastAPI application, PostgreSQL and Keycloak are built. Keycloak sits on the internal
`identity` network (API and tests) and publishes `127.0.0.1:8081` through its own `idp-edge` network; it isn't on the `data`
network, so it can't reach the claims database. Earlier boundary: only the FastAPI application and PostgreSQL. During Day 1 the API
container publishes `127.0.0.1:8000` (localhost only) so it can be tested directly. Once APISIX and
ModSecurity are in place, that port is removed and the WAF becomes the only entry point.

---

## 3. Mapping to the AWS components

See [section 4](#4-how-the-application-maps-to-api-gateway-and-lambda) for how the FastAPI
application maps to API Gateway and Lambda.

| Concern | Local | AWS (proposed) | Account status |
|---|---|---|---|
| Edge filtering | ModSecurity + CRS | AWS WAF web ACL on the API Gateway **REST API** stage (`AWSManagedRulesCommonRuleSet`, `AWSManagedRulesSQLiRuleSet`, rate-based rule) | WAF read allowed; nothing it can attach to is permitted except CloudFront |
| Routing, token check, throttling | APISIX `openid-connect`, `limit-req` / `limit-count` | API Gateway **REST API**: Cognito user pool authoriser with OAuth scopes per method, stage throttling, usage plans + API key per client (HTTP APIs support neither AWS WAF nor usage plans) | SCP-denied |
| Identity | Keycloak realm, confidential clients, client scopes, signed org claim | Cognito user pool, one app client per organisation, resource server + custom scopes; the API maps `client_id` → organisation in a registration table (D-023) | SCP-denied |
| Business logic | FastAPI routers | Lambda functions | SCP-denied |
| Data | PostgreSQL 16 container, least-privilege app role | RDS PostgreSQL, IAM database auth or Secrets Manager rotation, KMS encryption | SCP-denied |
| AI | AI proxy + mock model | Lambda + Bedrock + Bedrock Guardrails | Bedrock pending verification; Guardrails SCP-denied |
| Logging and detection | JSON events → Wazuh | CloudWatch Logs, metric filters, alarms; GuardDuty; Security Hub | CloudWatch read allowed; others SCP-denied |
| Secrets | `.env` (git-ignored) | Secrets Manager | SCP-denied |
| Cost control | — | AWS Budgets | **Implemented** |

---

## 4. How the application maps to API Gateway and Lambda

**Status: PROPOSED.** Not deployed: API Gateway and Lambda are SCP-denied (T-003).

### 4.1 Request flow in AWS

```mermaid
sequenceDiagram
    participant P as provider-system
    participant C as Cognito (token endpoint)
    participant W as AWS WAF
    participant G as API Gateway (REST API)
    participant L as Lambda (Claims API)
    participant R as RDS PostgreSQL
    P->>C: client_credentials (client ID + secret)
    C-->>P: RS256 access token, 5-15 min, scope "claims:submit claims:read"
    P->>W: POST /api/v1/claims + Bearer token + x-api-key (usage plan)
    W->>G: request passes managed rules + rate-based rule
    G->>G: Cognito authoriser: signature, iss, exp, method OAuth scope, usage-plan quota
    G->>L: event + verified claims
    L->>L: same app code: validate again, client_id → organisation lookup, scope + ownership checks, Pydantic validation
    L->>R: parameterised INSERT as least-privilege DB role
    L-->>P: 201 + claim (request ID in header)
```

### 4.2 Component-by-component mapping

| Local (built Day 1) | AWS equivalent | Notes |
|---|---|---|
| `create_app()` FastAPI application | **Lambda** functions (Python 3.12 runtime) | The same FastAPI app runs in Lambda through an ASGI adapter (e.g. Mangum). The business logic doesn't change. |
| `providers` router (`/api/v1/providers…`) | Lambda function **`provider-api`** | One function per router keeps each IAM role and blast radius small. |
| `claims` router (`/api/v1/claims…`) | Lambda function **`claims-api`** | |
| Route list in `/openapi.json` | API Gateway **routes**, imported from the OpenAPI document | Routes not in the spec don't exist at the gateway. |
| `require_scopes(...)` per route | API Gateway REST API **Cognito user pool authoriser** with OAuth scopes per method (`claims-api/claims:submit`) | The gateway rejects missing scopes early. The Lambda still re-checks them (defence in depth). |
| `TokenValidator` (iss, aud, exp, RS256, lifetime) | Cognito authoriser (issuer, signature, expiry) + the same in-code validation. Cognito access tokens have no `aud`: the code checks `client_id` and the resource-server scope prefix instead | Cognito publishes its JWKS at `https://cognito-idp.us-east-1.amazonaws.com/<pool-id>/.well-known/jwks.json`. |
| Ownership checks in SQL `WHERE` clauses | Stay in the Lambda | API Gateway can't know which provider owns claim X. This must remain application logic. |
| Pydantic models (`extra="forbid"`, patterns, ranges) | Stay in the Lambda; optionally also API Gateway request validation | The gateway does a coarse check; the code keeps the strict rules. |
| JSON audit events on stdout | **CloudWatch Logs** (Lambda stdout goes there automatically) → metric filters → alarms | Same JSON format, so the same detection logic applies. |
| `DATABASE_URL` from `.env` | **Secrets Manager** secret (rotation enabled) or **RDS IAM authentication** | The Lambda execution role may read only that one secret. |
| `claims_app` least-privilege role | Same PostgreSQL role on **RDS**, inside private subnets | RDS gets no public IP; it's reachable only from the Lambda security group. |
| `payors` registry table (read-only to the app) + foreign key from `claims` | Same table and FK on **RDS**; payor onboarding via an admin process, not the public API | Organisation-registration check stays in the Lambda (D-016). |
| Container image (Debian 13 slim, no pip) | Lambda managed Python 3.12 runtime, or a container-image Lambda built the same way and scanned by Amazon ECR / Inspector | ECR and Inspector are SCP-denied in this account (proposed only). |
| Docker `data` network (internal) | **VPC private subnets** + security groups + VPC endpoints | No NAT is needed for RDS and Secrets Manager. |
| Request ID middleware | API Gateway `$context.requestId`, passed to the Lambda | Lets you correlate WAF, gateway and Lambda logs. |
| Container: non-root, read-only filesystem | Lambda: managed runtime, read-only except `/tmp` | |
| `/health`, `/ready` | Not routed publicly; CloudWatch metrics and alarms instead | |

### 4.3 IAM for the proposed Lambdas (least privilege)

| Role | Allowed | Explicitly not allowed |
|---|---|---|
| `claims-api-lambda-role` | `logs:CreateLogStream`, `logs:PutLogEvents` on its own log group; `secretsmanager:GetSecretValue` on the claims DB secret only; VPC networking (`AWSLambdaVPCAccessExecutionRole`) | Any `*` resource, other secrets, RDS admin, Bedrock |
| `provider-api-lambda-role` | Same pattern, with its own log group | Same |

### 4.4 What changes, and what doesn't, when moving to AWS

- **Unchanged:** validation, authorisation, SQL, audit event format and the tests (except the DB-privilege
  tests, which run against RDS in a test account).
- **Changes:** entry point (ASGI adapter handler), configuration source (Secrets Manager / environment
  variables), database connections (RDS Proxy is recommended, so short-lived Lambdas don't exhaust
  connections), and logging transport (CloudWatch).
- **Trade-off:** Lambda cold starts and per-invocation connections. RDS Proxy and provisioned
  concurrency mitigate them.

---

## 5. Identity and token validation (Keycloak; D-017)

**Status:** **LOCAL: BUILT** and tested with real tokens (T-023 to T-026). AWS equivalent: Amazon Cognito (**SCP-DENIED**, proposed only).

### 5.1 Flow

```mermaid
sequenceDiagram
    participant C as Machine client (e.g. provider-a)
    participant K as Keycloak realm "claims"
    participant A as Claims API
    participant D as PostgreSQL
    C->>K: POST /token (client_credentials, client_id + secret)
    K-->>C: RS256 JWT, 300 s: iss=http://localhost:8081/realms/claims, aud=claims-api, azp, scope, provider_id|payor_code
    C->>A: Bearer JWT
    A->>A: header alg must be RS256 (none/HS256 rejected)
    A->>K: GET /certs over the internal identity network (cached 5 min, unknown kid -> refresh, max once per 30 s)
    A->>A: verify signature, exact iss, aud, exp/iat (30 s skew), lifetime <= MAX_TOKEN_LIFETIME
    A->>A: exactly one org claim, required scopes, org type per route
    A->>D: organisation registered? then ownership-scoped SQL
    A-->>C: 2xx / 401 / 403 / 404 / 422 / 503 (fail closed), JSON audit event
```

### 5.2 Configuration

| Item | Value |
|---|---|
| Keycloak | 26.8.2 `@sha256:7e66a96e…ba38b3`, dev mode, H2 on volume `keycloak-data`, heap 512 MB, container limit 1 GB |
| Issuer (`OIDC_ISSUER`) | `http://localhost:8081/realms/claims` (fixed by `KC_HOSTNAME`, identical for internal and external token requests) |
| JWKS (`OIDC_JWKS_URL`) | `http://keycloak:8080/realms/claims/protocol/openid-connect/certs` (internal network) |
| Audience | `claims-api` (per-client audience mapper) |
| Clients | `provider-a`, `provider-b`, `payor-a`, `payor-b`: confidential, client credentials only, hard-coded org claim, D-011 scopes |
| Secrets | `.env` (600) → `scripts/render_realm.py` → `keycloak/rendered/realm-claims.json` (600, git-ignored, read-only mount) |
| Events | JSON console logs; `CLIENT_LOGIN` / `CLIENT_LOGIN_ERROR` for the SIEM phase |

### 5.3 Demonstrated locally vs proposed for AWS

| Control | Local (demonstrated) | AWS production (proposed) |
|---|---|---|
| Machine identity | Keycloak confidential clients, client secret | Cognito app clients with client secret, or `private_key_jwt` via a federated IdP |
| Permissions | Keycloak client scopes → `scope` claim | Cognito resource server `claims-api` with custom scopes |
| Org binding | Hard-coded claim mapper per client | Pre-token-generation Lambda trigger adds `provider_id` / `payor_code` |
| Token validation | API (PyJWT + JWKS), defence in depth | API Gateway Cognito authoriser **and** the same in-code validation |
| Key rotation | Tested: refresh on unknown kid, 30 s cooldown, 5 min cache (F-019) | Cognito-managed keys; same client-side behaviour |
| Secrets | `.env` + rendered file (F-021) | AWS Secrets Manager (SCP-denied here) |
| Transport | HTTP on localhost (dev mode, F-020) | TLS everywhere |

---

## 6. Gateway and WAF (D-010, D-018, D-019)

**Status:** **LOCAL: BUILT** and tested (T-029). AWS equivalent: AWS WAF + Amazon API Gateway (**PROPOSED**; SCP-denied).

```mermaid
flowchart LR
    H["Host client<br/>127.0.0.1:8080"] --> W["WAF: ModSecurity v3 + OWASP CRS 4.30.0<br/>PL1 blocking, anomaly 5/4<br/>JSON audit (no headers/bodies)<br/>net: public + gateway (10.89.0.10)"]
    W -->|X-Real-IP = peer| G["APISIX 3.20.0 standalone (no etcd, no Admin API)<br/>real-ip (trust WAF only) · client-control 64 KB · request-id<br/>openid-connect bearer-only + JWKS, iss/aud, per-route scope<br/>limit-count per client IP · strip identity headers<br/>net: gateway + backend + identity"]
    G -->|backend net| API["Claims API (re-validates token, scopes, org, ownership)"]
    G -->|backend net| AIP["AI proxy"]
    G -. JWKS .-> K["Keycloak (identity net)"]
```

| Route (method) | Scope at gateway | Limit/min/IP | Upstream |
|---|---|---|---|
| `/api/v1/claims`, `/api/v1/claims/*` (GET) | `claims:read` | 60 | API |
| `/api/v1/claims` (POST) | `claims:submit` | 60 | API |
| `/api/v1/claims/*` (PATCH) | `claims:adjudicate` | 60 | API |
| `/api/v1/providers`, `/*` (GET) | `providers:read` | 60 | API |
| `/api/v1/providers` (POST) | `providers:write` | 10 | API |
| `/api/v1/ai/assist` (POST) | `ai:assist` | 10 | AI proxy |
| anything else | — | — | 404 |

**AWS mapping:** CRS ≈ AWS WAF managed rule groups (`AWSManagedRulesCommonRuleSet`, `SQLiRuleSet`, `KnownBadInputsRuleSet`) + rate-based rule;
APISIX routes/scopes ≈ API Gateway REST API methods with a Cognito authoriser and OAuth scopes; per-client throttling ≈ usage plans with an API key per client (F-028).

## 7. AI security proxy (D-012, D-018, D-019)

**Status:** **LOCAL: BUILT** and tested (T-030, T-031). AWS equivalent: Lambda + Amazon Bedrock + Bedrock Guardrails (**PROPOSED**; Bedrock pending
account verification, Guardrails SCP-denied).

```mermaid
flowchart LR
    C["Client (ai:assist)"] --> W["WAF"] --> G["APISIX (ai:assist, 10/min)"] --> P["AI proxy (no DB)<br/>1 validate token + scope<br/>2 schema: prompt <= 4000, extra forbidden<br/>3 normalise (NFKC, zero-width, base64)<br/>4 BLOCK injection / secrets<br/>5 MASK PII + synthetic PHI<br/>6 server-side system prompt + canary"]
    P -->|ai-internal net, masked text only| M["mock-llm (deterministic)"]
    M --> P2["7 output: BLOCK canary/secrets, MASK PII"] --> C
    P -. "audit: sha256 + counts" .-> L["JSON logs (SIEM later)"]
```
