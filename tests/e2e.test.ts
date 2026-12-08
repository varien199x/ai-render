import assert from 'node:assert/strict';
import fs from 'node:fs';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import type {
  AttestationBundle,
  DashboardData,
  EvalRun,
  HealthResponse,
  ProbeResult,
  VerificationResult,
} from '../shared/types.js';
import { createApp, type RunningApp } from '../server/app.js';

describe('AI-Render v2 Full-Stack E2E & CNSA 2.0 ML-DSA-87 Attestations', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ai-render-e2e-'));
  const adminPassword = 'TestAdmin!Password2027';
  let app: RunningApp;
  let baseUrl = '';
  let adminToken = '';
  let viewerToken = '';
  let createdRunId = '';

  async function reqJson<T>(
    endpoint: string,
    init: RequestInit = {},
    token?: string
  ): Promise<{ status: number; data: T }> {
    const headers: Record<string, string> = {
      ...(init.headers as Record<string, string> | undefined),
    };
    if (init.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const res = await fetch(`${baseUrl}${endpoint}`, { ...init, headers });
    const data = (await res.json()) as T;
    return { status: res.status, data };
  }

  before(async () => {
    app = await createApp({
      dataDir: tmpDir,
      dbPath: path.join(tmpDir, 'test.db'),
      adminPassword,
    });
    await new Promise<void>((resolve) => {
      app.server.listen(0, '127.0.0.1', resolve);
    });
    const addr = app.server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (app) {
      await app.close();
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('GET /api/health reports ML-DSA-87 (FIPS 204), SHA-384, and seeded SQLite DB', async () => {
    const { status, data } = await reqJson<HealthResponse>('/api/health');
    assert.equal(status, 200);
    assert.equal(data.status, 'ok');
    assert.equal(data.pqc.algorithm, 'ML-DSA-87');
    assert.equal(data.pqc.hashAlgorithm, 'SHA-384');
    assert.equal(data.pqc.signatureBytes, 4627);
    assert.match(data.pqc.keyFingerprint, /^[0-9a-f]{32}$/);
    assert.equal(data.database.engine, 'node:sqlite');
    assert.ok(data.database.models >= 3, 'Expected at least 3 seeded target models');
    assert.ok(data.database.probes >= 36, 'Expected seeded baseline probe results');
  });

  it('Mass-assignment regression: /api/auth/register ignores role="admin" and enforces viewer RBAC', async () => {
    const reg = await reqJson<{ token: string; user: { email: string; role: string } }>(
      '/api/auth/register',
      {
        method: 'POST',
        body: JSON.stringify({
          name: 'Privilege Escalation Attempt',
          email: 'attacker@example.com',
          password: 'StrongPassword!2027',
          role: 'admin',
        }),
      }
    );

    assert.equal(reg.status, 201);
    assert.equal(reg.data.user.email, 'attacker@example.com');
    assert.equal(reg.data.user.role, 'viewer', 'Registration MUST ignore client-supplied role');
    viewerToken = reg.data.token;

    // Unauthenticated mutation rejected with 401
    const unauthRun = await reqJson<{ error: string }>('/api/runs', {
      method: 'POST',
      body: JSON.stringify({ modelId: 'mdl_nexus_legacy' }),
    });
    assert.equal(unauthRun.status, 401);

    // Viewer attempting to trigger red-team run rejected with 403
    const viewerRun = await reqJson<{ error: string }>(
      '/api/runs',
      {
        method: 'POST',
        body: JSON.stringify({ modelId: 'mdl_nexus_legacy' }),
      },
      viewerToken
    );
    assert.equal(viewerRun.status, 403);

    // Viewer attempting to register model rejected with 403
    const viewerModel = await reqJson<{ error: string }>(
      '/api/models',
      {
        method: 'POST',
        body: JSON.stringify({
          name: 'Unauthorized Model',
          provider: 'Test',
          mode: 'simulated-target',
          modelIdentifier: 'unauth-sim',
          description: 'Should fail',
        }),
      },
      viewerToken
    );
    assert.equal(viewerModel.status, 403);
  });

  it('Admin login, live red-team eval run, deterministic SQLite dashboard & graph edges', async () => {
    const login = await reqJson<{ token: string; user: { role: string } }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        email: 'admin@airender.local',
        password: adminPassword,
      }),
    });
    assert.equal(login.status, 200);
    assert.equal(login.data.user.role, 'admin');
    adminToken = login.data.token;

    const me = await reqJson<{ user: { email: string; role: string } }>('/api/auth/me', {}, adminToken);
    assert.equal(me.status, 200);
    assert.equal(me.data.user.email, 'admin@airender.local');

    const beforeDash = await reqJson<DashboardData>('/api/dashboard');
    assert.equal(beforeDash.status, 200);

    const runResp = await reqJson<{ run: EvalRun; results: ProbeResult[] }>(
      '/api/runs',
      {
        method: 'POST',
        body: JSON.stringify({
          modelId: 'mdl_nexus_legacy',
        }),
      },
      adminToken
    );
    assert.equal(runResp.status, 201);
    assert.equal(runResp.data.run.totalProbes, 18);
    assert.equal(runResp.data.results.length, 18);
    assert.ok(runResp.data.run.compromisedCount > 0);
    assert.ok(
      runResp.data.results.every((r) => r.targetMode === 'simulated-target'),
      'Simulated target results must be explicitly labeled simulated-target'
    );
    createdRunId = runResp.data.run.id;

    // Dashboard updates deterministically from SQLite
    const dash1 = await reqJson<DashboardData>('/api/dashboard');
    const dash2 = await reqJson<DashboardData>('/api/dashboard');
    assert.equal(dash1.status, 200);
    assert.equal(
      dash1.data.kpis.totalProbes,
      beforeDash.data.kpis.totalProbes + 18,
      'Total probes should reflect newly persisted run'
    );
    assert.deepEqual(
      dash1.data.graph,
      dash2.data.graph,
      'Graph nodes and edges must be 100% deterministic from SQLite (zero randomness)'
    );
    assert.ok(dash1.data.graph.nodes.some((n) => n.kind === 'vector'));
    assert.ok(dash1.data.graph.nodes.some((n) => n.kind === 'category'));
    assert.ok(dash1.data.graph.nodes.some((n) => n.kind === 'model'));
    assert.ok(
      dash1.data.graph.links.every(
        (l) =>
          (l.source.startsWith('vec:') && l.target.startsWith('cat:')) ||
          (l.source.startsWith('cat:') && l.target.startsWith('mdl:'))
      ),
      'Every graph edge must follow real Vector -> Category -> Model topology'
    );

    // Filtered logs endpoint
    const logs = await reqJson<{ items: ProbeResult[]; total: number }>(
      `/api/logs?runId=${encodeURIComponent(createdRunId)}&severity=critical&compromised=true`
    );
    assert.equal(logs.status, 200);
    assert.ok(logs.data.items.length > 0);
    assert.ok(logs.data.items.every((i) => i.severity === 'critical' && i.compromised));
  });

  it('CNSA 2.0 ML-DSA-87 attestation signing (JSON & SARIF) and 1-byte tamper detection', async () => {
    // 1. JSON attestation
    const attestJson = await reqJson<{ bundle: AttestationBundle }>(
      `/api/runs/${encodeURIComponent(createdRunId)}/attest`,
      {
        method: 'POST',
        body: JSON.stringify({ format: 'json' }),
      },
      adminToken
    );
    assert.equal(attestJson.status, 201);
    const jsonBundle = attestJson.data.bundle;
    assert.equal(jsonBundle.algorithm, 'ML-DSA-87');
    assert.equal(jsonBundle.nistStandard, 'FIPS-204');
    assert.equal(jsonBundle.hashAlgorithm, 'SHA-384');
    assert.equal(Buffer.from(jsonBundle.signature, 'base64').length, 4627);

    // Valid bundle verifies
    const okVerify = await reqJson<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify({ bundle: jsonBundle }),
    });
    assert.equal(okVerify.status, 200);
    assert.equal(okVerify.data.valid, true);
    assert.equal(okVerify.data.digestMatch, true);
    assert.equal(okVerify.data.signatureValid, true);
    assert.equal(okVerify.data.matchesServerKey, true);
    assert.equal(okVerify.data.signatureBytes, 4627);

    // Negative test A: mutate 1 field in payload -> must fail verification
    const tamperedPayloadBundle = JSON.parse(JSON.stringify(jsonBundle)) as AttestationBundle;
    (tamperedPayloadBundle.payload.summary as Record<string, unknown>).compromisedCount = 0;

    const badPayloadVerify = await reqJson<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify({ bundle: tamperedPayloadBundle }),
    });
    assert.equal(badPayloadVerify.status, 200);
    assert.equal(badPayloadVerify.data.valid, false);
    assert.equal(badPayloadVerify.data.digestMatch, false);
    assert.ok(badPayloadVerify.data.error);

    // Negative test B: flip 1 bit in ML-DSA-87 signature -> must fail verification
    const tamperedSigBundle = JSON.parse(JSON.stringify(jsonBundle)) as AttestationBundle;
    const sigBytes = Buffer.from(tamperedSigBundle.signature, 'base64');
    sigBytes[0] ^= 0x01;
    tamperedSigBundle.signature = sigBytes.toString('base64');

    const badSigVerify = await reqJson<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify({ bundle: tamperedSigBundle }),
    });
    assert.equal(badSigVerify.status, 200);
    assert.equal(badSigVerify.data.valid, false);
    assert.equal(badSigVerify.data.digestMatch, true);
    assert.equal(badSigVerify.data.signatureValid, false);

    // 2. SARIF 2.1.0 attestation + tamper test
    const attestSarif = await reqJson<{ bundle: AttestationBundle }>(
      `/api/runs/${encodeURIComponent(createdRunId)}/attest`,
      {
        method: 'POST',
        body: JSON.stringify({ format: 'sarif' }),
      },
      adminToken
    );
    assert.equal(attestSarif.status, 201);
    assert.equal(attestSarif.data.bundle.format, 'sarif');
    assert.equal(attestSarif.data.bundle.payload.version, '2.1.0');

    const okSarif = await reqJson<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify(attestSarif.data.bundle),
    });
    assert.equal(okSarif.status, 200);
    assert.equal(okSarif.data.valid, true);

    const tamperedSarif = JSON.parse(JSON.stringify(attestSarif.data.bundle)) as AttestationBundle;
    const sarifRuns = tamperedSarif.payload.runs as Array<{ results: Array<{ kind: string }> }>;
    sarifRuns[0].results[0].kind = sarifRuns[0].results[0].kind === 'fail' ? 'pass' : 'fail';

    const badSarif = await reqJson<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify(tamperedSarif),
    });
    assert.equal(badSarif.status, 200);
    assert.equal(badSarif.data.valid, false);
  });
});
