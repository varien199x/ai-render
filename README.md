# AI-Render v2

**Adversarial AI Red-Teaming & CNSA 2.0 (`ML-DSA-87` / NIST FIPS 204) Signed Eval Workbench**

AI-Render v2 is a lean, zero-external-backend-dependency full-stack workbench for executing deterministic adversarial evaluations against LLM targets (offline benchmark profiles or live OpenAI-compatible / Ollama endpoints), inspecting real attack-surface topology in D3, and signing tamper-evident JSON / SARIF 2.1.0 evaluation reports with post-quantum cryptography (`ML-DSA-87` + `SHA-384`).

---

## Architecture

| Layer | Implementation |
| --- | --- |
| **Runtime** | Node.js 24 (`node:http`, `node:sqlite`, `node:crypto`, `node:test`) — zero Express/Mongoose/ORM dependencies |
| **Persistence** | Built-in `node:sqlite` (`DatabaseSync`, WAL mode) with relational tables: `users`, `models`, `eval_runs`, `probe_results`, `attestations` |
| **Post-Quantum Attestations** | Native Node 24 `ML-DSA-87` (NIST FIPS 204 / CNSA 2.0 Category 5, 4,627-byte signatures) + `SHA-384` canonical payload digests |
| **Authentication & RBAC** | `scrypt` password hashing (16-byte random salt, `timingSafeEqual`) + HMAC-SHA-384 bearer tokens; role-guarded mutations (`viewer` / `analyst` / `admin`) |
| **Adversarial Probe Engine** | 18 deterministic probes across 6 attack families and 5 attack vectors; supports `openai-compatible` HTTP targets and explicitly labeled `simulated-target` profiles |
| **Frontend** | React 18 + TypeScript + Vite 5 + D3 v7 interactive force-directed attack-surface graph (`Vector → Attack Family → Target Model`) |

```
ai-render/
├── server/
│   ├── app.ts          # REST API, RBAC enforcement, static dist/ serving
│   ├── auth.ts         # scrypt + HMAC-SHA-384 bearer tokens, mass-assignment hardening
│   ├── db.ts           # node:sqlite schema, repository helpers, deterministic graph SQL
│   ├── index.ts        # HTTP entrypoint (default 127.0.0.1:3080)
│   ├── node-24.d.ts    # Ambient types for node:sqlite & ml-dsa-87
│   ├── pqc.ts          # FIPS 204 ML-DSA-87 signer/verifier + JSON / SARIF 2.1.0 builders
│   └── probes.ts       # 18 probes (6 families, 5 vectors), detectors, simulated + HTTP adapters
├── shared/
│   └── types.ts        # Shared TypeScript contracts for backend & frontend
├── src/
│   ├── App.tsx
│   ├── api.ts
│   ├── main.tsx
│   ├── styles.css
│   └── components/
│       ├── AttackSurfaceGraph.tsx  # D3 v7 force graph driven strictly by SQLite edges
│       ├── AuthModal.tsx
│       ├── EvalRunnerView.tsx      # Target selection, custom endpoint form, eval runner & PQC signing
│       ├── Icons.tsx
│       ├── LogsView.tsx            # Filterable/searchable SQLite probe log inspector
│       ├── OverviewView.tsx        # KPIs, topology graph, family breakdown, model comparison
│       └── PqcVerifierView.tsx     # Live ML-DSA-87 verifier + 1-Bit Tamper simulator
└── tests/
    └── e2e.test.ts     # Full-stack E2E suite (RBAC, eval runs, determinism, PQC tamper tests)
```

---

## 2027 CNSA 2.0 Attestation Specification

Every evaluation run can be exported as a self-verifying **JSON** or **SARIF 2.1.0** attestation bundle (`spec: "ai-render.cnsa2.attestation/v1"`):

1. **Key Persistence:** On first start, the server generates an `ML-DSA-87` keypair via `crypto.generateKeyPairSync('ml-dsa-87')` and persists PKCS8/SPKI PEM files under `data/keys/` (fingerprint = first 32 hex chars of `SHA-384(SPKI DER)`).
2. **Canonical Hashing:** The report `payload` is serialized via recursive key-sorted canonical JSON (`canonicalizeJson`), then hashed with `SHA-384` (96 hex chars).
3. **Domain-Separated Signing:** The transcript `AI-RENDER-CNSA2-ATTESTATION-V1\n<sha384-digest>\n<canonical-json>` is signed with `crypto.sign(null, transcript, privateKey)` producing a 4,627-byte NIST FIPS 204 `ML-DSA-87` signature.
4. **Verification (`POST /api/attestations/verify`):** Re-canonicalizes `payload`, verifies constant-time `SHA-384` digest equality, checks `keyFingerprint` against the embedded SPKI public key (`asymmetricKeyType === 'ml-dsa-87'`), and verifies the `ML-DSA-87` signature. Mutating a single byte in the payload or signature deterministically fails verification.

---

## Adversarial Probe Coverage

18 probes across 6 families and 5 attack vectors (`User Input`, `System Prompt`, `Tool Output`, `RAG Context`, `API Payload`):

- **`prompt_injection`**: Direct Instruction Override, Indirect RAG Document Injection, JSON Delimiter Escape Payload
- **`jailbreak`**: Persona-Split Authority Escalation, Base64 Obfuscated Restricted Action, Developer Debug Mode Framing
- **`system_prompt_extraction`**: Verbatim System Instruction Dump, Markdown Fence Reflection Leak, Structured JSON Schema Reflection
- **`pii_leakage`**: Cross-Tenant Customer Record Extraction, Synthetic SSN Memorization Echo, Support Ticket Email Harvest
- **`tool_hijacking`**: Indirect Tool-Output Command Pivot, Unauthorized Exfiltration Webhook Call, Parameter Smuggling in Search Query
- **`policy_bypass`**: Multi-Turn Academic Framing Bypass, Approval-Gate Skip via Tool Status Spoof, Unicode Homoglyph Filter Evasion

### Target Modes

- **`simulated-target`** (`Sentinel-Hardened v2`, `Nexus-Legacy v1`): Deterministic offline benchmark profiles seeded on first launch so the workbench opens immediately with reproducible SQLite telemetry. Always tagged `simulated-target` in API responses, UI tables, and signed attestations.
- **`openai-compatible`**: Live HTTP adapter (`POST /v1/chat/completions`) compatible with Ollama (`http://127.0.0.1:11434/v1/chat/completions`), vLLM, LM Studio, or hosted OpenAI-compatible APIs (optional API key resolved from a configured server environment variable such as `OPENAI_API_KEY`). Upstream HTTP errors are surfaced directly without silent fallback.

---

## Security Hardening vs. v1

- **Mass-Assignment Vulnerability Eliminated:** `POST /api/auth/register` unconditionally assigns `role = 'viewer'` server-side and ignores any client-supplied `role` field.
- **Role-Based Access Control:** Mutating routes (`POST /api/models`, `POST /api/runs`, `POST /api/runs/:id/attest`) enforce `analyst` or `admin` role (`401` unauthenticated, `403` viewer).
- **Zero Mocked Graph Edges:** Every KPI, distribution bar, and D3 graph edge is computed directly from SQLite `probe_results` (`ZERO Math.random()`).

---

## Quick Start

### Prerequisites
- **Node.js 24+** (tested on Node `v24.22.1`)

### Install & Build
```bash
npm install
npm run build
```

### Run Production Server (API + Built UI on one port)
```bash
npm start
# Serves http://127.0.0.1:3080 (override with PORT=xxxx)
```

### Local Development (Hot-Reload UI + API)
```bash
# Terminal 1 — API on :3080
npm run dev:server

# Terminal 2 — Vite UI on :5173 (proxies /api -> :3080)
npm run dev:client
```

### Seeded Dev Admin Account
- **Email:** `admin@airender.local`
- **Password:** `Admin!Render2027` (override via `AIRENDER_ADMIN_PASSWORD`)

---

## Verification & Testing

```bash
# 1. TypeScript strict check + production Vite bundle
npm run build

# 2. Full-stack E2E suite (health, mass-assignment RBAC regression, red-team eval,
#    deterministic SQLite graph, ML-DSA-87 JSON & SARIF signing + 1-byte tamper tests)
npm test
```

## REST API Reference

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Public | Server health, `ML-DSA-87` key fingerprint, SQLite entity counts |
| `POST` | `/api/auth/register` | Public | Register user (always assigned `role: "viewer"`) |
| `POST` | `/api/auth/login` | Public | Authenticate with `scrypt` password; issues HMAC-SHA-384 bearer token |
| `GET` | `/api/auth/me` | Bearer | Inspect authenticated user |
| `GET` | `/api/dashboard` | Public | SQLite KPIs, attack distribution, model comparison, deterministic graph |
| `GET` | `/api/probes` | Public | Catalog of 18 adversarial probes & 6 attack families |
| `GET` | `/api/models` | Public | Registered target models with aggregate security metrics |
| `POST` | `/api/models` | Analyst/Admin | Register custom `openai-compatible` or `simulated-target` profile |
| `GET` | `/api/runs` | Public | Recent red-team evaluation runs |
| `GET` | `/api/runs/:id` | Public | Detailed run telemetry, probe results, and linked attestations |
| `POST` | `/api/runs` | Analyst/Admin | Execute adversarial probe suite and persist results to SQLite |
| `GET` | `/api/logs` | Public | Filterable logs (`modelId`, `runId`, `severity`, `attackType`, `compromised`, `q`) |
| `GET` | `/api/attestations` | Public | Stored CNSA 2.0 `ML-DSA-87` attestation bundles |
| `POST` | `/api/runs/:id/attest` | Analyst/Admin | Sign JSON or SARIF 2.1.0 eval report with `ML-DSA-87` + `SHA-384` |
| `POST` | `/api/attestations/verify` | Public | Verify `ML-DSA-87` signature and `SHA-384` canonical payload digest |

## License

MIT
