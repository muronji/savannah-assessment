# Assessment Responses

Written answers to the Savannah Informatics assessment questions. Each answer links to its
implementation and evidence, and states whether each control is **AWS — implemented**,
**Local — demonstrated** or **AWS — proposed**.

> **To do:** add the exact wording of each question from the official assessment brief, so every
> answer maps to a specific requirement.

---

## Section 1A — API Gateway and AI Guardrails

_Not yet answered. The written answer comes after the gateway, WAF, identity and AI components exist._

**Material available so far (Day 1):**

| Topic | Status | Where |
|---|---|---|
| Target AWS architecture and account restrictions | Documented | [ARCHITECTURE.md §1](ARCHITECTURE.md) |
| Local implementation boundaries | Documented | [ARCHITECTURE.md §2](ARCHITECTURE.md) |
| Two sample APIs (Provider, Claims) | Built and tested locally | `api/app/routers/`, T-006 |
| Input validation, tenant isolation (BOLA), safe errors, audit logging | Built and tested locally | `api/app/`, T-006 to T-008 |
| Authentication with Keycloak (client credentials, RS256, JWKS, key rotation, outage fail-closed) | Built and tested locally with real tokens | `keycloak/`, `api/app/auth.py`, D-017, T-023 to T-027 |
| API Gateway / Lambda mapping | Proposed (not deployable: SCP) | [ARCHITECTURE.md §4](ARCHITECTURE.md) |
| WAF (ModSecurity + CRS) in front of APISIX gateway; per-route scopes; rate limiting | Built and tested locally (28 e2e tests, WAF audit evidence) | `gateway/`, ARCHITECTURE.md §6, T-029 |
| AI security proxy: injection/secret blocking, PII/PHI masking before the model, output inspection | Built and tested locally (64 + 11 tests) | `ai-proxy/`, ARCHITECTURE.md §7, T-030, T-031 |
| Secure CI/CD: secrets, SAST (+ project rules), SCA + supply-chain gate, container scan + SBOM, DAST (ZAP), pre-commit | Pipeline built; every job validated locally (not yet run on GitHub) | `.github/workflows/`, `secure-sdlc/`, D-021, T-037, T-038 |

<!-- Add further sections from the assessment brief below. -->
