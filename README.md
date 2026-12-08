# AI-Render

**A local AI red-teaming workbench for testing whether LLMs fall for prompt injections, jailbreaks, and data leaks — and signing the results with quantum-safe proofs so nobody can tamper with an audit.**

Point AI-Render at any OpenAI-compatible or Ollama model (or run against its built-in benchmark targets), fire a suite of adversarial attacks, see exactly where the model broke on an interactive attack-surface map, and export a cryptographically signed report that catches even a single-character edit.

![AI-Render — Adversarial Posture Overview & Attack-Surface Topology](docs/screenshots/overview-topology.png)

---

## What It Is (In Plain English)

Before shipping an AI app or model, you want to know how easily someone can trick it into leaking its system prompt, spilling PII, hijacking a tool call, or ignoring its safety rules. Most ad-hoc red-teaming ends up scattered across chat logs and spreadsheets that are impossible to compare or audit later.

AI-Render gives you one lightweight, self-contained workbench:
- **Runs in one command with zero external databases.** It uses Node 24's built-in SQLite database and built-in cryptography — no Docker, no MongoDB, no paid SaaS required.
- **Every number and graph edge is real.** All charts, bypass rates, and interactive map connections are calculated directly from stored probe results in SQLite (zero random demo lines or hardcoded dashboard stats).
- **Tests 6 real attack families.** Includes 18 structured probes covering **Prompt Injection**, **Jailbreak**, **System Prompt Extraction**, **PII Leakage**, **Tool Hijacking**, and **Policy Bypass** across 5 entry vectors (`User Input`, `System Prompt`, `Tool Output`, `RAG Context`, `API Payload`).
- **Tamper-proof audit reports (2027 PQC ready).** When a red-team run finishes, you can sign the JSON or SARIF report with a post-quantum **`ML-DSA-87`** signature. If someone edits a single score or hides a failed test before handing the report to a client or security team, the built-in verifier catches it instantly.

---

## How to Use It (Walkthrough)

### 1. Inspect your models' attack surface
The **Overview** screen summarizes total probes run, overall bypass rate, critical findings, and a side-by-side model comparison table. Click any diamond (entry vector), middle square (attack family), or right-hand square (target model) on the interactive topology graph to inspect its exact pass/fail ratios and vulnerable paths in the **Telemetry Inspector**.

### 2. Run a red-team evaluation
Sign in via **Sign In** (local dev credentials below), open **Run Eval**, pick a built-in benchmark target or register your own local Ollama / OpenAI-compatible HTTP endpoint, choose which attack families to test, and click **Launch Red-Team Eval**. Every prompt and response is saved to SQLite and searchable under **Adversarial Logs**.

### 3. Sign and verify a tamper-proof report
After any run, generate a signed **JSON** or **SARIF 2.1.0** attestation bundle, then open **PQC Verifier** to check its `SHA-384` hash and `4,627-byte` `ML-DSA-87` signature live. Click **Simulate 1-Bit Tamper** to mutate one value in the JSON and watch verification flip to `INVALID` immediately.

![AI-Render — CNSA 2.0 ML-DSA-87 Bundle Verifier](docs/screenshots/pqc-verifier.png)

---

## How It Works Under the Hood

1. **Zero-dependency Node 24 server:** One TypeScript server handles the REST API, static React + D3 frontend, SQLite storage (`node:sqlite` in WAL mode), and native post-quantum signing (`node:crypto` OpenSSL 3.5+ `ml-dsa-87`).
2. **Honest target labeling:** Local deterministic targets (`Sentinel-Hardened v2` and `Nexus-Legacy v1`) let you test the entire workflow offline and are explicitly badged `SIMULATED-TARGET` so they are never confused with live model runs (`OPENAI-COMPATIBLE`).
3. **Locked-down authentication:** Passwords are salted and hashed with `scrypt`, sessions use `HMAC-SHA-384` signed tokens, and public registration always assigns `viewer` permissions (preventing self-assigned admin escalation).
4. **Post-quantum attestations:** Reports are canonically sorted, hashed with `SHA-384`, and signed using NIST FIPS 204 `ML-DSA-87` (`PKCS8`/`SPKI` PEM keypair persisted locally). Both digest integrity and lattice signature validity are checked on every verification call.

---

## Run It Yourself (1 Minute)

You need **Node.js 24+**.

```bash
npm install
npm run build
npm start
```

Open `http://127.0.0.1:3080` in your browser.

> Local dev admin account (seeded automatically; override with `AIRENDER_ADMIN_EMAIL` and `AIRENDER_ADMIN_PASSWORD` in production):  
> `admin@airender.local` / `Admin!2027PQC`

---

## Technical Summary & Tests

| Layer | Implementation |
| :--- | :--- |
| **Backend & Storage** | Node 24 `node:http` + `node:sqlite` (`DatabaseSync`, WAL mode) — zero backend npm deps |
| **Auth** | `scrypt` (16 B random salt, timing-safe check) + `HMAC-SHA-384` bearer tokens + strict RBAC |
| **PQC Attestation** | Native Node 24 `ML-DSA-87` (NIST FIPS 204 / CNSA 2.0, `4,627 B` sig) + `SHA-384` (JSON & SARIF 2.1.0) |
| **Frontend** | React 18 + TypeScript + D3 v7 force-directed topology |

```bash
npm test           # 4 E2E suites: health/PQC, RBAC escalation guard, live eval + DB graph, ML-DSA-87 sign/verify/tamper
npm run build      # TypeScript + Vite production build
```
