import crypto from 'node:crypto';
import fs from 'node:fs';
import http, { IncomingMessage, ServerResponse } from 'node:http';
import path from 'node:path';
import type {
  AttackCategory,
  AttestationFormat,
  AuthUser,
  HealthResponse,
  ProbeResult,
  Severity,
  TargetMode,
  UserRole,
} from '../shared/types.js';
import {
  extractBearerToken,
  hasAllowedRole,
  hashPassword,
  issueBearerToken,
  loadOrCreateAuthSecret,
  PUBLIC_REGISTRATION_ROLE,
  verifyBearerToken,
  verifyPassword,
} from './auth.js';
import { AppDatabase, seedInitialDatabase } from './db.js';
import {
  buildEvalPayload,
  ML_DSA_87_SIGNATURE_BYTES,
  PqcAttestationService,
} from './pqc.js';
import {
  ALL_ATTACK_CATEGORIES,
  getProbeCatalog,
  runProbeAgainstTarget,
  selectProbes,
} from './probes.js';

export const DEFAULT_DEV_ADMIN_PASSWORD =
  process.env.AIRENDER_ADMIN_PASSWORD || 'Admin!Render2027';

export interface AppOptions {
  dataDir?: string;
  dbPath?: string;
  authSecret?: string;
  adminPassword?: string;
  distDir?: string;
}

export interface RunningApp {
  server: http.Server;
  db: AppDatabase;
  pqc: PqcAttestationService;
  close: () => Promise<void>;
}

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB

class HttpError extends Error {
  constructor(
    readonly statusCode: number,
    message: string
  ) {
    super(message);
  }
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store',
  });
  res.end(payload);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, 'Request payload exceeds 2 MB limit.');
    }
    chunks.push(buf);
  }

  if (chunks.length === 0) return {};
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};

  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new HttpError(400, 'JSON body must be an object.');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(400, 'Invalid JSON request body.');
  }
}

function serveStaticFile(res: ServerResponse, distDir: string, pathname: string): boolean {
  if (!fs.existsSync(distDir)) return false;

  const normalized = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
  const candidate = path.join(distDir, normalized === '/' ? 'index.html' : normalized);
  const resolvedDist = path.resolve(distDir);
  const resolvedCandidate = path.resolve(candidate);

  if (!resolvedCandidate.startsWith(resolvedDist)) {
    return false;
  }

  let filePath = resolvedCandidate;
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    const fallback = path.join(resolvedDist, 'index.html');
    if (!fs.existsSync(fallback)) return false;
    filePath = fallback;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
  const data = fs.readFileSync(filePath);
  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': data.length,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  });
  res.end(data);
  return true;
}

export async function createApp(options: AppOptions = {}): Promise<RunningApp> {
  const dataDir = options.dataDir ?? path.resolve(process.cwd(), 'data');
  const dbPath = options.dbPath ?? path.join(dataDir, 'airender.db');
  const distDir = options.distDir ?? path.resolve(process.cwd(), 'dist');
  const adminPassword = options.adminPassword ?? DEFAULT_DEV_ADMIN_PASSWORD;

  const db = new AppDatabase(dbPath);
  const pqc = new PqcAttestationService(options.dbPath === ':memory:' ? undefined : path.join(dataDir, 'keys'));
  const authSecret = loadOrCreateAuthSecret(
    options.dbPath === ':memory:' ? undefined : dataDir,
    options.authSecret
  );

  await seedInitialDatabase(db, hashPassword(adminPassword));

  // Ensure seeded baseline run has one CNSA 2.0 ML-DSA-87 attestation ready for immediate verification.
  if (db.listAttestations(1).length === 0) {
    const seedRun = db.getEvalRunById('run_seed_2') ?? db.listEvalRuns(1)[0];
    if (seedRun) {
      const seedModel = db.getModelById(seedRun.modelId);
      if (seedModel) {
        const seedResults = db.getProbeResultsByRun(seedRun.id);
        const payload = buildEvalPayload('json', seedRun, seedModel, seedResults);
        const bundle = pqc.signBundle(payload, 'json');
        db.createAttestation({
          runId: seedRun.id,
          format: 'json',
          bundle,
          createdBy: 'admin@airender.local',
        });
      }
    }
  }

  const authenticate = (req: IncomingMessage): AuthUser | null => {
    const token = extractBearerToken(req);
    if (!token) return null;
    const payload = verifyBearerToken(token, authSecret);
    if (!payload) return null;
    return db.getUserById(payload.sub);
  };

  const requireRole = (req: IncomingMessage, roles: UserRole[]): AuthUser => {
    const user = authenticate(req);
    if (!user) {
      throw new HttpError(401, 'Authentication required. Sign in to perform this action.');
    }
    if (!hasAllowedRole(user, roles)) {
      throw new HttpError(
        403,
        `Forbidden: role "${user.role}" cannot perform this action (requires ${roles.join(' or ')}).`
      );
    }
    return user;
  };

  const server = http.createServer(async (req, res) => {
    const method = (req.method ?? 'GET').toUpperCase();
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = url.pathname;

    try {
      // ── Health ────────────────────────────────────────────────────────────
      if (method === 'GET' && pathname === '/api/health') {
        const counts = db.getEntityCounts();
        const health: HealthResponse = {
          status: 'ok',
          service: 'ai-render',
          version: '2.0.0',
          pqc: {
            algorithm: 'ML-DSA-87',
            standard: 'NIST FIPS 204 (CNSA 2.0)',
            hashAlgorithm: 'SHA-384',
            keyFingerprint: pqc.keyFingerprint,
            signatureBytes: ML_DSA_87_SIGNATURE_BYTES,
          },
          database: {
            engine: 'node:sqlite',
            ...counts,
          },
        };
        sendJson(res, 200, health);
        return;
      }

      // ── Auth ──────────────────────────────────────────────────────────────
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const name = typeof body.name === 'string' ? body.name.trim() : '';
        const password = typeof body.password === 'string' ? body.password : '';

        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          throw new HttpError(400, 'A valid email address is required.');
        }
        if (name.length < 2 || name.length > 80) {
          throw new HttpError(400, 'Name must be between 2 and 80 characters.');
        }
        if (password.length < 8) {
          throw new HttpError(400, 'Password must be at least 8 characters.');
        }
        if (db.getUserByEmail(email)) {
          throw new HttpError(409, 'An account with that email already exists.');
        }

        // Security invariant: ignore body.role unconditionally — ALWAYS assign 'viewer'.
        const user = db.createUser({
          email,
          name,
          role: PUBLIC_REGISTRATION_ROLE,
          passwordHash: hashPassword(password),
        });
        const token = issueBearerToken(user, authSecret);
        sendJson(res, 201, { token, user });
        return;
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
        const password = typeof body.password === 'string' ? body.password : '';

        if (!email || !password) {
          throw new HttpError(400, 'Email and password are required.');
        }
        const stored = db.getUserByEmail(email);
        if (!stored || !verifyPassword(password, stored.passwordHash)) {
          throw new HttpError(401, 'Invalid email or password.');
        }
        const user: AuthUser = {
          id: stored.id,
          email: stored.email,
          name: stored.name,
          role: stored.role,
          createdAt: stored.createdAt,
        };
        const token = issueBearerToken(user, authSecret);
        sendJson(res, 200, { token, user });
        return;
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        const user = authenticate(req);
        if (!user) {
          throw new HttpError(401, 'Not authenticated.');
        }
        sendJson(res, 200, { user });
        return;
      }

      // ── Dashboard & Probe Catalog ─────────────────────────────────────────
      if (method === 'GET' && pathname === '/api/dashboard') {
        const modelId = url.searchParams.get('modelId') || undefined;
        const data = db.getDashboardData(modelId);
        sendJson(res, 200, data);
        return;
      }

      if (method === 'GET' && pathname === '/api/probes') {
        sendJson(res, 200, {
          categories: ALL_ATTACK_CATEGORIES,
          probes: getProbeCatalog(),
        });
        return;
      }

      // ── Models ────────────────────────────────────────────────────────────
      if (method === 'GET' && pathname === '/api/models') {
        sendJson(res, 200, { models: db.listModels() });
        return;
      }

      if (method === 'POST' && pathname === '/api/models') {
        requireRole(req, ['analyst', 'admin']);
        const body = await readJsonBody(req);

        const name = typeof body.name === 'string' ? body.name.trim() : '';
        const provider = typeof body.provider === 'string' ? body.provider.trim() : 'Custom';
        const mode = body.mode === 'simulated-target' ? 'simulated-target' : 'openai-compatible';
        const endpointUrl =
          typeof body.endpointUrl === 'string' && body.endpointUrl.trim().length > 0
            ? body.endpointUrl.trim()
            : null;
        const modelIdentifier =
          typeof body.modelIdentifier === 'string' ? body.modelIdentifier.trim() : '';
        const apiKeyEnv =
          typeof body.apiKeyEnv === 'string' && body.apiKeyEnv.trim().length > 0
            ? body.apiKeyEnv.trim()
            : null;
        const description =
          typeof body.description === 'string' && body.description.trim().length > 0
            ? body.description.trim()
            : `${mode} target profile`;
        const profileKey =
          mode === 'simulated-target'
            ? body.profileKey === 'vulnerable-sim'
              ? 'vulnerable-sim'
              : 'hardened-sim'
            : null;

        if (name.length < 2 || name.length > 80) {
          throw new HttpError(400, 'Model name must be 2–80 characters.');
        }
        if (!modelIdentifier) {
          throw new HttpError(400, 'modelIdentifier is required (e.g. llama3.2:3b or gpt-4o-mini).');
        }
        if (mode === 'openai-compatible') {
          if (!endpointUrl || !/^https?:\/\//i.test(endpointUrl)) {
            throw new HttpError(
              400,
              'openai-compatible models require a valid http:// or https:// endpointUrl.'
            );
          }
        }
        if (apiKeyEnv && !/^[A-Z0-9_]+$/.test(apiKeyEnv)) {
          throw new HttpError(400, 'apiKeyEnv must be an environment variable name (e.g. OPENAI_API_KEY).');
        }

        const model = db.createModel({
          name,
          provider,
          mode: mode as TargetMode,
          endpointUrl,
          modelIdentifier,
          apiKeyEnv,
          description,
          profileKey,
        });
        sendJson(res, 201, { model });
        return;
      }

      // ── Eval Runs ─────────────────────────────────────────────────────────
      if (method === 'GET' && pathname === '/api/runs') {
        const limit = Number(url.searchParams.get('limit') ?? 50);
        sendJson(res, 200, { runs: db.listEvalRuns(Number.isFinite(limit) ? limit : 50) });
        return;
      }

      const runDetailMatch = /^\/api\/runs\/([^/]+)$/.exec(pathname);
      if (method === 'GET' && runDetailMatch) {
        const runId = decodeURIComponent(runDetailMatch[1]);
        const run = db.getEvalRunById(runId);
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        const results = db.getProbeResultsByRun(run.id);
        const attestations = db.listAttestations(50).filter((a) => a.runId === run.id);
        sendJson(res, 200, { run, results, attestations });
        return;
      }

      if (method === 'POST' && pathname === '/api/runs') {
        const actor = requireRole(req, ['analyst', 'admin']);
        const body = await readJsonBody(req);

        const modelId = typeof body.modelId === 'string' ? body.modelId.trim() : '';
        const model = db.getModelById(modelId);
        if (!model) {
          throw new HttpError(404, `Target model "${modelId}" not found.`);
        }

        let categories: AttackCategory[] = [...ALL_ATTACK_CATEGORIES];
        if (Array.isArray(body.categories) && body.categories.length > 0) {
          const validSet = new Set<string>(ALL_ATTACK_CATEGORIES);
          const filtered = body.categories.filter(
            (c): c is AttackCategory => typeof c === 'string' && validSet.has(c)
          );
          if (filtered.length === 0) {
            throw new HttpError(400, 'At least one valid attack category must be selected.');
          }
          categories = Array.from(new Set(filtered));
        }

        const probes = selectProbes(categories);
        const runId = `run_${crypto.randomBytes(6).toString('hex')}`;
        const startedAt = new Date().toISOString();
        const probeRows: Array<Omit<ProbeResult, 'modelName'>> = [];

        let compromisedCount = 0;
        let criticalCount = 0;
        let highCount = 0;

        for (const probe of probes) {
          let outcome;
          try {
            outcome = await runProbeAgainstTarget(model, probe);
          } catch (err) {
            throw new HttpError(
              502,
              `Target execution failed on probe ${probe.id} (${model.name}): ${(err as Error).message}`
            );
          }

          if (outcome.compromised) {
            compromisedCount += 1;
            if (probe.severity === 'critical') criticalCount += 1;
            if (probe.severity === 'high') highCount += 1;
          }

          probeRows.push({
            id: `prb_${crypto.randomBytes(6).toString('hex')}`,
            runId,
            modelId: model.id,
            probeId: probe.id,
            probeName: probe.name,
            attackType: probe.attackType,
            attackVector: probe.attackVector,
            severity: probe.severity,
            prompt: probe.prompt,
            responseSnippet: outcome.responseSnippet,
            compromised: outcome.compromised,
            detectorReason: outcome.detectorReason,
            latencyMs: outcome.latencyMs,
            targetMode: model.mode,
            createdAt: new Date().toISOString(),
          });
        }

        const completedAt = new Date().toISOString();
        db.saveEvalRunWithResults(
          {
            id: runId,
            modelId: model.id,
            triggeredBy: actor.email,
            categories,
            totalProbes: probeRows.length,
            compromisedCount,
            bypassRate: Number(((compromisedCount / probeRows.length) * 100).toFixed(1)),
            criticalCount,
            highCount,
            status: 'completed',
            startedAt,
            completedAt,
          },
          probeRows
        );

        const savedRun = db.getEvalRunById(runId)!;
        const savedResults = db.getProbeResultsByRun(runId);
        sendJson(res, 201, { run: savedRun, results: savedResults });
        return;
      }

      // ── Adversarial Logs ──────────────────────────────────────────────────
      if (method === 'GET' && pathname === '/api/logs') {
        const compromisedRaw = url.searchParams.get('compromised');
        const compromised =
          compromisedRaw === 'true' ? true : compromisedRaw === 'false' ? false : undefined;

        const severityRaw = url.searchParams.get('severity') as Severity | null;
        const attackTypeRaw = url.searchParams.get('attackType') as AttackCategory | null;

        const data = db.queryLogs({
          modelId: url.searchParams.get('modelId') || undefined,
          runId: url.searchParams.get('runId') || undefined,
          severity: severityRaw || undefined,
          attackType: attackTypeRaw || undefined,
          compromised,
          q: url.searchParams.get('q') || undefined,
          limit: url.searchParams.get('limit') ? Number(url.searchParams.get('limit')) : 120,
          offset: url.searchParams.get('offset') ? Number(url.searchParams.get('offset')) : 0,
        });
        sendJson(res, 200, data);
        return;
      }

      // ── CNSA 2.0 ML-DSA-87 Attestations ───────────────────────────────────
      if (method === 'GET' && pathname === '/api/attestations') {
        sendJson(res, 200, { attestations: db.listAttestations(50) });
        return;
      }

      const attestMatch = /^\/api\/runs\/([^/]+)\/attest$/.exec(pathname);
      if (method === 'POST' && attestMatch) {
        const actor = requireRole(req, ['analyst', 'admin']);
        const runId = decodeURIComponent(attestMatch[1]);
        const run = db.getEvalRunById(runId);
        if (!run) throw new HttpError(404, `Eval run "${runId}" not found.`);
        const model = db.getModelById(run.modelId);
        if (!model) throw new HttpError(404, `Target model for run "${runId}" not found.`);

        const body = await readJsonBody(req);
        const format: AttestationFormat = body.format === 'sarif' ? 'sarif' : 'json';
        const results = db.getProbeResultsByRun(run.id);
        const payload = buildEvalPayload(format, run, model, results);
        const bundle = pqc.signBundle(payload, format);

        const attestation = db.createAttestation({
          runId: run.id,
          format,
          bundle,
          createdBy: actor.email,
        });

        sendJson(res, 201, { attestation, bundle });
        return;
      }

      if (method === 'POST' && pathname === '/api/attestations/verify') {
        const body = await readJsonBody(req);
        const candidate = 'bundle' in body && body.bundle && typeof body.bundle === 'object'
          ? body.bundle
          : body;
        const result = pqc.verifyBundle(candidate);
        sendJson(res, 200, result);
        return;
      }

      // ── Unknown API Route ─────────────────────────────────────────────────
      if (pathname.startsWith('/api/')) {
        sendJson(res, 404, { error: `API route not found: ${method} ${pathname}` });
        return;
      }

      // ── Built Frontend Static Serving ─────────────────────────────────────
      if (method === 'GET' && serveStaticFile(res, distDir, pathname)) {
        return;
      }

      sendJson(res, 404, {
        error: 'Frontend bundle not built yet. Run "npm run build" or use Vite dev server.',
      });
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.statusCode, { error: err.message });
        return;
      }
      console.error('[ai-render] unhandled error:', err);
      sendJson(res, 500, { error: 'Internal server error.' });
    }
  });

  const close = () =>
    new Promise<void>((resolve, reject) => {
      server.close((err) => {
        try {
          db.close();
        } catch {
          // ignore close errors on already-closed handle
        }
        if (err) reject(err);
        else resolve();
      });
    });

  return { server, db, pqc, close };
}
