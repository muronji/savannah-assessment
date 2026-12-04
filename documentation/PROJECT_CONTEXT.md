# Project Context

**Project:** Healthcare Claims and Interoperability Security Platform
**Purpose:** Savannah Informatics — Information Security Analyst technical assessment
**Deadline:** 4 December 2026
**Owner:** Project candidate (all technical decisions require owner approval)
**Last updated:** 2026-12-04

---

## 1. Purpose

Demonstrate security engineering for a healthcare technology platform through an original,
limited-scope implementation. The emphasis is on security controls, their justification, and
honest evidence that they work. Feature completeness is not the goal.

## 2. Business scenario

A platform that lets **healthcare providers** (hospitals, clinics) exchange **insurance claims**
with **payors** (insurers) securely.

| Sample API | Responsibility |
|---|---|
| **Provider API** | Register and retrieve healthcare provider information |
| **Claims API** | Submit, retrieve and track synthetic insurance claims |

Why this scenario: claims carry personal and health information (PII/PHI) and financial data,
pass between organisations, and are a target for fraud. That gives realistic reasons for strong
authentication, authorisation, input validation, rate limiting, auditing and data protection.

## 3. Scope

**In scope**
- Two sample APIs (Provider, Claims) behind an API gateway and a web application firewall.
- Authentication and role-based authorisation.
- An AI gateway with guardrails (prompt injection, PII/PHI detection and redaction).
- Security monitoring (SIEM) and a secure CI/CD pipeline.
- Documentation and evidence for each control.

**Out of scope**
- Real patient, provider, payor or financial data.
- Full claims adjudication or real payment processing.
- Production-grade high availability, disaster recovery or compliance certification.
- Provider-to-payor network relationships (contracts, panels). Any registered provider may claim against any
  registered payor; payors onboard providers into a single shared directory (F-017).
- Payor onboarding through the API: payors are created by the database administrator only (D-016).

## 4. Data rules

- **Synthetic data only.** Names, identifiers and amounts are invented and visibly fake.
- **No real credentials** in code, configuration, documentation or evidence.
- Secrets live in a git-ignored `.env` locally (production: AWS Secrets Manager). Only
  `.env.example`, holding placeholder values, is committed.
- Evidence is redacted: no tokens, passwords or keys appear in saved outputs.

## 5. Architecture direction

AWS is the **primary target architecture**. Every component is reported as one of:

| Label | Meaning |
|---|---|
| **AWS — implemented** | Actually deployed in the AWS account and verified |
| **Local — demonstrated** | Running in the local Docker lab and tested |
| **AWS — proposed** | Production design only; not deployed |

Candidate AWS services: Amazon API Gateway, AWS WAF, Amazon Cognito, AWS Lambda, Amazon RDS for
PostgreSQL, Amazon Bedrock and Bedrock Guardrails, Amazon CloudWatch, AWS Secrets Manager, AWS IAM.

### Approved technology stack (see DECISIONS.md, D-009 to D-014)

| Concern | Local implementation | AWS production equivalent |
|---|---|---|
| Sample APIs | One FastAPI app (Provider and Claims routers), Python 3.12 | AWS Lambda behind Amazon API Gateway |
| Database | PostgreSQL 16 | Amazon RDS for PostgreSQL |
| WAF | ModSecurity v3 + OWASP CRS 4.30.0 (PL1, blocking) | AWS WAF (managed rule groups) |
| API gateway | Apache APISIX 3.20.0 (standalone, no etcd; OIDC + per-route scopes + rate limits) | Amazon API Gateway |
| Identity | Keycloak 26.8.2 (dev mode), 4 confidential clients, OAuth 2.0 client credentials, RS256, 300 s tokens | Amazon Cognito (resource servers and scopes) |
| AI | FastAPI AI proxy (no DB) + deterministic mock model; pattern-based guardrails (block injection/secrets, mask PII/PHI, output inspection) | Amazon Bedrock and Bedrock Guardrails |
| SIEM | Wazuh 4.14.10 manager (local — demonstrated, D-022); Suricata as documented design with synthetic events | CloudWatch, GuardDuty, Security Hub |
| Secrets | Git-ignored `.env` | AWS Secrets Manager |

The full diagram is in [ARCHITECTURE.md](ARCHITECTURE.md).

## 6. Constraints

- **AWS Builder account organisational restrictions.** API Gateway, Lambda and DynamoDB creation
  were previously denied. Some IAM and WAF operations appeared permitted. The current position
  is verified in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md#aws-feasibility). Restrictions
  are worked around with local demonstrations, **never bypassed**.
- **Local environment:** Ubuntu 22.04 on WSL2, with Docker and Docker Compose.
- **Time:** about three working days.
- **Original work:** built from scratch from the owner's own decisions. No third-party
  assessment submissions are reused.

## 7. Assumptions

- The assessors value clear reasoning, honest limitations and reproducible evidence over the
  number of services used.
- Free or open-source tools are acceptable for local demonstrations.
- Synthetic data is acceptable evidence for PII/PHI controls.

## 8. Repository layout

| Folder | Contents |
|---|---|
| `api/` | Provider API and Claims API |
| `ai-proxy/` | AI gateway and guardrails |
| `secure-sdlc/` | CI/CD pipeline and security-scanning configuration |
| `siem/` | Monitoring and detection configuration |
| `documentation/` | Project documentation (this folder) |
| `evidence/` | Curated, redacted test evidence |
