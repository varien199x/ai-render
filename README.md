# AI-Render v2 — Adversarial Red-Teaming & CNSA 2.0 Eval Workbench

A lean, zero-backend-dependency **Node 24** adversarial red-teaming workbench backed by native `node:sqlite`, an interactive **D3 v7 Attack-Surface Topology** driven strictly by persisted database edges, 18 structured probes across 6 attack families, RBAC auth (`scrypt` + HMAC-SHA-384), and **NIST FIPS 204 `ML-DSA-87` + `SHA-384`** cryptographically signed JSON & SARIF 2.1.0 eval attestations.

![AI-Render v2 — Adversarial Posture Overview & D3 Attack-Surface Topology](docs/screenshots/overview-topology.png)

---

## Architecture Highlights

- **Zero Backend Runtime Dependencies:** Built directly on Node 24's built-in `node:http`, `node:sqlite` (`DatabaseSync` in WAL mode), and OpenSSL 3.5+ native `node:crypto` (`ml-dsa-87`, `sha384`, `scrypt`). One process serves both the REST API and the built React + D3 frontend.
- **Real SQLite-Backed Attack-Surface Graph:** Every KPI, attack-family bar, model comparison row, and D3 topology edge (`01 // VECTORS` → `02 // ATTACK FAMILIES` → `03 // TARGET MODELS`) is computed deterministically from persisted `probe_results` rows — zero `Math.random()` edges or hardcoded mock dashboards.
- **18 Adversarial Probes Across 6 Families & 5 Vectors:** Evaluates `Prompt Injection`, `Jailbreak`, `System Prompt Extraction`, `PII Leakage`, `Tool Hijacking`, and `Policy Bypass` against live **OpenAI-compatible / Ollama HTTP endpoints** or local deterministic benchmark profiles explicitly badged `SIMULATED-TARGET`.
- **Hardened Auth:** Random-salted `scrypt` password hashing, timing-safe comparisons, HMAC-SHA-384 signed bearer tokens, and immutable `role = 'viewer'` enforcement on registration (mass-assignment proof).
- **2027 CNSA 2.0 Signed Eval Attestations (`ML-DSA-87`):** Sign any red-team run as a tamper-evident JSON or **SARIF 2.1.0** audit bundle (`4,627 B` FIPS 204 signature + `SHA-384` canonical digest) and verify integrity live in the UI or via API.

---

## Walkthrough

### 1. Overview & Interactive Attack-Surface Topology
Launch the workbench to inspect persisted red-team posture across registered target models. Click any vector diamond, attack-family square, or model node to populate the **Telemetry Inspector** with exact SQLite probe ratios and compromised paths.

### 2. Run a Live Eval & Sign an `ML-DSA-87` Attestation
Sign in via the topbar **Sign In** modal (or register a custom OpenAI/Ollama endpoint under **Run Eval**), select attack families, run the probe suite, filter individual prompts/responses in **Adversarial Logs**, and generate a signed JSON or SARIF 2.1.0 attestation bundle.

### 3. Cryptographic Verification & 1-Bit Tamper Rejection
Open **PQC Verifier** to load any stored attestation, verify its `SHA-384` canonical digest and 4,627-byte `ML-DSA-87` signature live against `POST /api/attestations/verify`, and click **Simulate 1-Bit Tamper** to watch FIPS 204 verification reject a single-character mutation instantaneously.

![AI-Render v2 — CNSA 2.0 ML-DSA-87 Bundle Verifier](docs/screenshots/pqc-verifier.png)

---

## Quickstart

Requires **Node.js 24+**.

```bash
npm install
npm run build
npm start          # serves UI + API at http://127.0.0.1:3080
```

> Default local dev admin seed (override via `AIRENDER_ADMIN_EMAIL` / `AIRENDER_ADMIN_PASSWORD` in production): `admin@airender.local` / `Admin!2027PQC`.

---

## Verification

```bash
npm test           # 4 E2E suites: health/PQC, RBAC mass-assignment regression, live eval + deterministic DB graph, ML-DSA-87 JSON/SARIF sign/verify/1-bit tamper
npm run build      # TypeScript + Vite production build
```
