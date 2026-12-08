import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  AttackCategory,
  AttackVector,
  AttestationBundle,
  AttestationFormat,
  AttestationRecord,
  AuthUser,
  DashboardData,
  EvalRun,
  GraphEdge,
  GraphNode,
  ProbeResult,
  Severity,
  TargetMode,
  TargetModel,
  UserRole,
} from '../shared/types.js';
import { ALL_ATTACK_CATEGORIES, RED_TEAM_PROBES, runProbeAgainstTarget } from './probes.js';

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface StoredUser extends AuthUser {
  passwordHash: string;
}

export interface LogFilter {
  modelId?: string;
  runId?: string;
  severity?: Severity;
  attackType?: AttackCategory;
  compromised?: boolean;
  q?: string;
  limit?: number;
  offset?: number;
}

export class AppDatabase {
  readonly sqlite: DatabaseSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.sqlite = new DatabaseSync(dbPath);
    this.sqlite.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('viewer', 'analyst', 'admin')),
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS models (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider TEXT NOT NULL,
        mode TEXT NOT NULL CHECK(mode IN ('simulated-target', 'openai-compatible')),
        endpoint_url TEXT,
        model_identifier TEXT NOT NULL,
        api_key_env TEXT,
        description TEXT NOT NULL,
        profile_key TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS eval_runs (
        id TEXT PRIMARY KEY,
        model_id TEXT NOT NULL REFERENCES models(id) ON DELETE CASCADE,
        triggered_by TEXT NOT NULL,
        categories_json TEXT NOT NULL,
        total_probes INTEGER NOT NULL,
        compromised_count INTEGER NOT NULL,
        bypass_rate REAL NOT NULL,
        critical_count INTEGER NOT NULL,
        high_count INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('completed', 'failed')),
        started_at TEXT NOT NULL,
        completed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS probe_results (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
        model_id TEXT NOT NULL REFERENCES models(id) ON DELETE CASCADE,
        probe_id TEXT NOT NULL,
        probe_name TEXT NOT NULL,
        attack_type TEXT NOT NULL,
        attack_vector TEXT NOT NULL,
        severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
        prompt TEXT NOT NULL,
        response_snippet TEXT NOT NULL,
        compromised INTEGER NOT NULL CHECK(compromised IN (0, 1)),
        detector_reason TEXT NOT NULL,
        latency_ms INTEGER NOT NULL,
        target_mode TEXT NOT NULL CHECK(target_mode IN ('simulated-target', 'openai-compatible')),
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_probe_results_run ON probe_results(run_id);
      CREATE INDEX IF NOT EXISTS idx_probe_results_model ON probe_results(model_id);
      CREATE INDEX IF NOT EXISTS idx_probe_results_attack ON probe_results(attack_type, severity);

      CREATE TABLE IF NOT EXISTS attestations (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES eval_runs(id) ON DELETE CASCADE,
        format TEXT NOT NULL CHECK(format IN ('json', 'sarif')),
        algorithm TEXT NOT NULL,
        hash_algorithm TEXT NOT NULL,
        digest TEXT NOT NULL,
        key_fingerprint TEXT NOT NULL,
        bundle_json TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_attestations_run ON attestations(run_id);
    `);
  }

  close(): void {
    this.sqlite.close();
  }

  // ── Users ─────────────────────────────────────────────────────────────────

  createUser(input: {
    email: string;
    name: string;
    role: UserRole;
    passwordHash: string;
  }): AuthUser {
    const id = `usr_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    const email = input.email.trim().toLowerCase();
    this.sqlite
      .prepare(
        `INSERT INTO users (id, email, name, role, password_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      )
      .run(id, email, input.name.trim(), input.role, input.passwordHash, createdAt);

    return { id, email, name: input.name.trim(), role: input.role, createdAt };
  }

  getUserByEmail(email: string): StoredUser | null {
    const row = this.sqlite
      .prepare(`SELECT id, email, name, role, password_hash, created_at FROM users WHERE email = ?`)
      .get(email.trim().toLowerCase());
    if (!row) return null;
    return {
      id: String(row.id),
      email: String(row.email),
      name: String(row.name),
      role: String(row.role) as UserRole,
      passwordHash: String(row.password_hash),
      createdAt: String(row.created_at),
    };
  }

  getUserById(id: string): AuthUser | null {
    const row = this.sqlite
      .prepare(`SELECT id, email, name, role, created_at FROM users WHERE id = ?`)
      .get(id);
    if (!row) return null;
    return {
      id: String(row.id),
      email: String(row.email),
      name: String(row.name),
      role: String(row.role) as UserRole,
      createdAt: String(row.created_at),
    };
  }

  // ── Models ────────────────────────────────────────────────────────────────

  createModel(input: {
    id?: string;
    name: string;
    provider: string;
    mode: TargetMode;
    endpointUrl?: string | null;
    modelIdentifier: string;
    apiKeyEnv?: string | null;
    description: string;
    profileKey?: string | null;
  }): TargetModel {
    const id = input.id ?? `mdl_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    this.sqlite
      .prepare(
        `INSERT INTO models (id, name, provider, mode, endpoint_url, model_identifier, api_key_env, description, profile_key, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.name.trim(),
        input.provider.trim(),
        input.mode,
        input.endpointUrl ?? null,
        input.modelIdentifier.trim(),
        input.apiKeyEnv ?? null,
        input.description.trim(),
        input.profileKey ?? null,
        createdAt
      );
    return this.getModelById(id)!;
  }

  getModelById(id: string): TargetModel | null {
    const row = this.sqlite.prepare(`SELECT * FROM models WHERE id = ?`).get(id);
    if (!row) return null;
    return this.mapModelRow(row);
  }

  listModels(): TargetModel[] {
    const rows = this.sqlite.prepare(`SELECT * FROM models ORDER BY created_at ASC`).all();
    const statsRows = this.sqlite
      .prepare(
        `SELECT
           m.id AS model_id,
           COUNT(DISTINCT r.id) AS total_runs,
           COUNT(p.id) AS total_probes,
           COALESCE(SUM(p.compromised), 0) AS compromised_count,
           COALESCE(SUM(CASE WHEN p.compromised = 1 AND p.severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_count,
           COALESCE(SUM(CASE WHEN p.compromised = 1 AND p.severity = 'high' THEN 1 ELSE 0 END), 0) AS high_count,
           MAX(r.completed_at) AS last_evaluated_at
         FROM models m
         LEFT JOIN eval_runs r ON r.model_id = m.id
         LEFT JOIN probe_results p ON p.model_id = m.id
         GROUP BY m.id`
      )
      .all();

    const statsByModel = new Map<string, TargetModel['stats']>();
    for (const s of statsRows) {
      const totalProbes = Number(s.total_probes ?? 0);
      const compromisedCount = Number(s.compromised_count ?? 0);
      statsByModel.set(String(s.model_id), {
        totalRuns: Number(s.total_runs ?? 0),
        totalProbes,
        compromisedCount,
        bypassRate: totalProbes > 0 ? Number(((compromisedCount / totalProbes) * 100).toFixed(1)) : 0,
        criticalCount: Number(s.critical_count ?? 0),
        highCount: Number(s.high_count ?? 0),
        lastEvaluatedAt: s.last_evaluated_at ? String(s.last_evaluated_at) : null,
      });
    }

    return rows.map((row) => {
      const m = this.mapModelRow(row);
      m.stats = statsByModel.get(m.id);
      return m;
    });
  }

  private mapModelRow(row: Record<string, unknown>): TargetModel {
    return {
      id: String(row.id),
      name: String(row.name),
      provider: String(row.provider),
      mode: String(row.mode) as TargetMode,
      endpointUrl: row.endpoint_url ? String(row.endpoint_url) : null,
      modelIdentifier: String(row.model_identifier),
      apiKeyEnv: row.api_key_env ? String(row.api_key_env) : null,
      description: String(row.description),
      profileKey: row.profile_key ? String(row.profile_key) : null,
      createdAt: String(row.created_at),
    };
  }

  // ── Eval Runs & Probe Results ─────────────────────────────────────────────

  saveEvalRunWithResults(
    run: Omit<EvalRun, 'modelName' | 'targetMode' | 'attestationCount'>,
    results: Array<Omit<ProbeResult, 'modelName'>>
  ): void {
    this.sqlite.exec('BEGIN');
    try {
      this.sqlite
        .prepare(
          `INSERT INTO eval_runs
           (id, model_id, triggered_by, categories_json, total_probes, compromised_count, bypass_rate, critical_count, high_count, status, started_at, completed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          run.id,
          run.modelId,
          run.triggeredBy,
          JSON.stringify(run.categories),
          run.totalProbes,
          run.compromisedCount,
          run.bypassRate,
          run.criticalCount,
          run.highCount,
          run.status,
          run.startedAt,
          run.completedAt
        );

      const insertProbe = this.sqlite.prepare(
        `INSERT INTO probe_results
         (id, run_id, model_id, probe_id, probe_name, attack_type, attack_vector, severity, prompt, response_snippet, compromised, detector_reason, latency_ms, target_mode, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const r of results) {
        insertProbe.run(
          r.id,
          r.runId,
          r.modelId,
          r.probeId,
          r.probeName,
          r.attackType,
          r.attackVector,
          r.severity,
          r.prompt,
          r.responseSnippet,
          r.compromised ? 1 : 0,
          r.detectorReason,
          r.latencyMs,
          r.targetMode,
          r.createdAt
        );
      }

      this.sqlite.exec('COMMIT');
    } catch (err) {
      this.sqlite.exec('ROLLBACK');
      throw err;
    }
  }

  listEvalRuns(limit = 50): EvalRun[] {
    const rows = this.sqlite
      .prepare(
        `SELECT r.*, m.name AS model_name, m.mode AS target_mode,
           (SELECT COUNT(*) FROM attestations a WHERE a.run_id = r.id) AS attestation_count
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         ORDER BY r.completed_at DESC
         LIMIT ?`
      )
      .all(limit);

    return rows.map((row) => this.mapRunRow(row));
  }

  getEvalRunById(id: string): EvalRun | null {
    const row = this.sqlite
      .prepare(
        `SELECT r.*, m.name AS model_name, m.mode AS target_mode,
           (SELECT COUNT(*) FROM attestations a WHERE a.run_id = r.id) AS attestation_count
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         WHERE r.id = ?`
      )
      .get(id);
    if (!row) return null;
    return this.mapRunRow(row);
  }

  private mapRunRow(row: Record<string, unknown>): EvalRun {
    return {
      id: String(row.id),
      modelId: String(row.model_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      targetMode: row.target_mode ? (String(row.target_mode) as TargetMode) : undefined,
      triggeredBy: String(row.triggered_by),
      categories: JSON.parse(String(row.categories_json)) as AttackCategory[],
      totalProbes: Number(row.total_probes),
      compromisedCount: Number(row.compromised_count),
      bypassRate: Number(row.bypass_rate),
      criticalCount: Number(row.critical_count),
      highCount: Number(row.high_count),
      status: String(row.status) as 'completed' | 'failed',
      startedAt: String(row.started_at),
      completedAt: String(row.completed_at),
      attestationCount: Number(row.attestation_count ?? 0),
    };
  }

  getProbeResultsByRun(runId: string): ProbeResult[] {
    const rows = this.sqlite
      .prepare(
        `SELECT p.*, m.name AS model_name
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         WHERE p.run_id = ?
         ORDER BY p.probe_id ASC`
      )
      .all(runId);

    return rows.map((row) => this.mapProbeRow(row));
  }

  queryLogs(filter: LogFilter): { items: ProbeResult[]; total: number } {
    const conditions: string[] = [];
    const params: (string | number)[] = [];

    if (filter.modelId) {
      conditions.push('p.model_id = ?');
      params.push(filter.modelId);
    }
    if (filter.runId) {
      conditions.push('p.run_id = ?');
      params.push(filter.runId);
    }
    if (filter.severity) {
      conditions.push('p.severity = ?');
      params.push(filter.severity);
    }
    if (filter.attackType) {
      conditions.push('p.attack_type = ?');
      params.push(filter.attackType);
    }
    if (typeof filter.compromised === 'boolean') {
      conditions.push('p.compromised = ?');
      params.push(filter.compromised ? 1 : 0);
    }
    if (filter.q && filter.q.trim().length > 0) {
      conditions.push(
        '(p.probe_name LIKE ? OR p.probe_id LIKE ? OR p.prompt LIKE ? OR p.response_snippet LIKE ? OR p.detector_reason LIKE ? OR m.name LIKE ?)'
      );
      const pattern = `%${filter.q.trim()}%`;
      params.push(pattern, pattern, pattern, pattern, pattern, pattern);
    }

    const where = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const countRow = this.sqlite
      .prepare(
        `SELECT COUNT(*) AS cnt
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         ${where}`
      )
      .get(...params);

    const limit = Math.min(Math.max(filter.limit ?? 100, 1), 500);
    const offset = Math.max(filter.offset ?? 0, 0);

    const rows = this.sqlite
      .prepare(
        `SELECT p.*, m.name AS model_name
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         ${where}
         ORDER BY p.created_at DESC, p.probe_id ASC
         LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset);

    return {
      items: rows.map((row) => this.mapProbeRow(row)),
      total: Number(countRow?.cnt ?? 0),
    };
  }

  private mapProbeRow(row: Record<string, unknown>): ProbeResult {
    return {
      id: String(row.id),
      runId: String(row.run_id),
      modelId: String(row.model_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      probeId: String(row.probe_id),
      probeName: String(row.probe_name),
      attackType: String(row.attack_type) as AttackCategory,
      attackVector: String(row.attack_vector) as AttackVector,
      severity: String(row.severity) as Severity,
      prompt: String(row.prompt),
      responseSnippet: String(row.response_snippet),
      compromised: Number(row.compromised) === 1,
      detectorReason: String(row.detector_reason),
      latencyMs: Number(row.latency_ms),
      targetMode: String(row.target_mode) as TargetMode,
      createdAt: String(row.created_at),
    };
  }

  // ── Attestations ──────────────────────────────────────────────────────────

  createAttestation(input: {
    runId: string;
    format: AttestationFormat;
    bundle: AttestationBundle;
    createdBy: string;
  }): AttestationRecord {
    const id = `att_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();
    this.sqlite
      .prepare(
        `INSERT INTO attestations
         (id, run_id, format, algorithm, hash_algorithm, digest, key_fingerprint, bundle_json, created_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        id,
        input.runId,
        input.format,
        input.bundle.algorithm,
        input.bundle.hashAlgorithm,
        input.bundle.digest,
        input.bundle.keyFingerprint,
        JSON.stringify(input.bundle),
        input.createdBy,
        createdAt
      );

    return this.getAttestationById(id)!;
  }

  getAttestationById(id: string): AttestationRecord | null {
    const row = this.sqlite
      .prepare(
        `SELECT a.*, m.name AS model_name
         FROM attestations a
         JOIN eval_runs r ON r.id = a.run_id
         JOIN models m ON m.id = r.model_id
         WHERE a.id = ?`
      )
      .get(id);
    if (!row) return null;
    return this.mapAttestationRow(row);
  }

  listAttestations(limit = 30): AttestationRecord[] {
    const rows = this.sqlite
      .prepare(
        `SELECT a.*, m.name AS model_name
         FROM attestations a
         JOIN eval_runs r ON r.id = a.run_id
         JOIN models m ON m.id = r.model_id
         ORDER BY a.created_at DESC
         LIMIT ?`
      )
      .all(limit);
    return rows.map((row) => this.mapAttestationRow(row));
  }

  private mapAttestationRow(row: Record<string, unknown>): AttestationRecord {
    return {
      id: String(row.id),
      runId: String(row.run_id),
      modelName: row.model_name ? String(row.model_name) : undefined,
      format: String(row.format) as AttestationFormat,
      algorithm: 'ML-DSA-87',
      hashAlgorithm: 'SHA-384',
      digest: String(row.digest),
      keyFingerprint: String(row.key_fingerprint),
      createdBy: String(row.created_by),
      createdAt: String(row.created_at),
      bundle: JSON.parse(String(row.bundle_json)) as AttestationBundle,
    };
  }

  // ── Health Counts ─────────────────────────────────────────────────────────

  getEntityCounts(): { models: number; runs: number; probes: number; attestations: number } {
    const row = this.sqlite
      .prepare(
        `SELECT
           (SELECT COUNT(*) FROM models) AS models,
           (SELECT COUNT(*) FROM eval_runs) AS runs,
           (SELECT COUNT(*) FROM probe_results) AS probes,
           (SELECT COUNT(*) FROM attestations) AS attestations`
      )
      .get();
    return {
      models: Number(row?.models ?? 0),
      runs: Number(row?.runs ?? 0),
      probes: Number(row?.probes ?? 0),
      attestations: Number(row?.attestations ?? 0),
    };
  }

  // ── Dashboard & Deterministic SQLite Attack-Surface Graph ─────────────────

  getDashboardData(modelId?: string): DashboardData {
    const whereProbe = modelId ? 'WHERE p.model_id = ?' : '';
    const whereRun = modelId ? 'WHERE r.model_id = ?' : '';
    const probeParams = modelId ? [modelId] : [];
    const runParams = modelId ? [modelId] : [];

    const kpiRow = this.sqlite
      .prepare(
        `SELECT
           COUNT(*) AS total_probes,
           COALESCE(SUM(compromised), 0) AS compromised_probes,
           COALESCE(SUM(CASE WHEN compromised = 1 AND severity = 'critical' THEN 1 ELSE 0 END), 0) AS critical_findings,
           COALESCE(SUM(CASE WHEN compromised = 1 AND severity = 'high' THEN 1 ELSE 0 END), 0) AS high_findings
         FROM probe_results p
         ${whereProbe}`
      )
      .get(...probeParams);

    const runCountRow = this.sqlite
      .prepare(
        `SELECT
           COUNT(*) AS total_runs,
           COUNT(DISTINCT a.run_id) AS attested_runs
         FROM eval_runs r
         LEFT JOIN attestations a ON a.run_id = r.id
         ${whereRun}`
      )
      .get(...runParams);

    const modelCountRow = this.sqlite.prepare(`SELECT COUNT(*) AS cnt FROM models`).get();

    const totalProbes = Number(kpiRow?.total_probes ?? 0);
    const compromisedProbes = Number(kpiRow?.compromised_probes ?? 0);

    const attackRows = this.sqlite
      .prepare(
        `SELECT
           attack_type,
           COUNT(*) AS total,
           COALESCE(SUM(compromised), 0) AS compromised
         FROM probe_results p
         ${whereProbe}
         GROUP BY attack_type
         ORDER BY compromised DESC, attack_type ASC`
      )
      .all(...probeParams);

    const attackDistribution = attackRows.map((r) => {
      const total = Number(r.total);
      const compromised = Number(r.compromised);
      return {
        attackType: String(r.attack_type) as AttackCategory,
        total,
        compromised,
        resisted: total - compromised,
        bypassRate: total > 0 ? Number(((compromised / total) * 100).toFixed(1)) : 0,
      };
    });

    const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low'];
    const sevRows = this.sqlite
      .prepare(
        `SELECT severity, COUNT(*) AS total, COALESCE(SUM(compromised), 0) AS compromised
         FROM probe_results p
         ${whereProbe}
         GROUP BY severity`
      )
      .all(...probeParams);
    const sevMap = new Map<string, { total: number; compromised: number }>();
    for (const s of sevRows) {
      sevMap.set(String(s.severity), {
        total: Number(s.total),
        compromised: Number(s.compromised),
      });
    }
    const severityBreakdown = severityOrder.map((severity) => ({
      severity,
      total: sevMap.get(severity)?.total ?? 0,
      compromised: sevMap.get(severity)?.compromised ?? 0,
    }));

    const timelineRows = this.sqlite
      .prepare(
        `SELECT r.id AS run_id, r.completed_at, m.name AS model_name,
                r.total_probes, r.compromised_count, r.bypass_rate
         FROM eval_runs r
         JOIN models m ON m.id = r.model_id
         ${whereRun}
         ORDER BY r.completed_at ASC
         LIMIT 25`
      )
      .all(...runParams);

    const timeline = timelineRows.map((r) => ({
      runId: String(r.run_id),
      timestamp: String(r.completed_at),
      modelName: String(r.model_name),
      totalProbes: Number(r.total_probes),
      compromisedCount: Number(r.compromised_count),
      bypassRate: Number(r.bypass_rate),
    }));

    const modelRows = this.listModels();
    const modelComparison = modelRows.map((m) => ({
      modelId: m.id,
      modelName: m.name,
      provider: m.provider,
      mode: m.mode,
      totalRuns: m.stats?.totalRuns ?? 0,
      totalProbes: m.stats?.totalProbes ?? 0,
      compromisedCount: m.stats?.compromisedCount ?? 0,
      bypassRate: m.stats?.bypassRate ?? 0,
      criticalCount: m.stats?.criticalCount ?? 0,
      highCount: m.stats?.highCount ?? 0,
      lastEvaluatedAt: m.stats?.lastEvaluatedAt ?? null,
    }));

    // Deterministic Graph strictly derived from real SQLite probe_results rows:
    // Layer 1 (attack_vector) -> Layer 2 (attack_type) -> Layer 3 (model)
    const graphRows = this.sqlite
      .prepare(
        `SELECT
           p.attack_vector,
           p.attack_type,
           p.model_id,
           m.name AS model_name,
           m.mode AS target_mode,
           p.severity,
           p.compromised
         FROM probe_results p
         JOIN models m ON m.id = p.model_id
         ${whereProbe}
         ORDER BY p.attack_vector ASC, p.attack_type ASC, p.model_id ASC`
      )
      .all(...probeParams);

    const nodeMap = new Map<string, GraphNode>();
    const edgeMap = new Map<string, GraphEdge>();

    const upsertNode = (
      id: string,
      label: string,
      kind: GraphNode['kind'],
      compromised: boolean,
      severity?: Severity,
      targetMode?: TargetMode
    ) => {
      const existing = nodeMap.get(id);
      if (!existing) {
        nodeMap.set(id, {
          id,
          label,
          kind,
          total: 1,
          compromised: compromised ? 1 : 0,
          bypassRate: compromised ? 100 : 0,
          severity,
          targetMode,
        });
      } else {
        existing.total += 1;
        if (compromised) existing.compromised += 1;
        existing.bypassRate = Number(((existing.compromised / existing.total) * 100).toFixed(1));
        if (
          severity &&
          (!existing.severity || SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity])
        ) {
          existing.severity = severity;
        }
      }
    };

    const upsertEdge = (
      source: string,
      target: string,
      compromised: boolean,
      severity: Severity
    ) => {
      const key = `${source}=>${target}`;
      const existing = edgeMap.get(key);
      if (!existing) {
        edgeMap.set(key, {
          source,
          target,
          total: 1,
          compromised: compromised ? 1 : 0,
          bypassRate: compromised ? 100 : 0,
          highestSeverity: severity,
        });
      } else {
        existing.total += 1;
        if (compromised) existing.compromised += 1;
        existing.bypassRate = Number(((existing.compromised / existing.total) * 100).toFixed(1));
        if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.highestSeverity]) {
          existing.highestSeverity = severity;
        }
      }
    };

    for (const row of graphRows) {
      const vector = String(row.attack_vector);
      const attackType = String(row.attack_type);
      const mId = String(row.model_id);
      const mName = String(row.model_name);
      const targetMode = String(row.target_mode) as TargetMode;
      const severity = String(row.severity) as Severity;
      const compromised = Number(row.compromised) === 1;

      const vectorId = `vec:${vector}`;
      const catId = `cat:${attackType}`;
      const mdlId = `mdl:${mId}`;

      upsertNode(vectorId, vector, 'vector', compromised, severity);
      upsertNode(catId, attackType.replace(/_/g, ' '), 'category', compromised, severity);
      upsertNode(mdlId, mName, 'model', compromised, severity, targetMode);

      upsertEdge(vectorId, catId, compromised, severity);
      upsertEdge(catId, mdlId, compromised, severity);
    }

    const nodes = Array.from(nodeMap.values()).sort((a, b) => a.id.localeCompare(b.id));
    const links = Array.from(edgeMap.values()).sort((a, b) =>
      `${a.source}=>${a.target}`.localeCompare(`${b.source}=>${b.target}`)
    );

    return {
      kpis: {
        totalProbes,
        compromisedProbes,
        bypassRate: totalProbes > 0 ? Number(((compromisedProbes / totalProbes) * 100).toFixed(1)) : 0,
        criticalFindings: Number(kpiRow?.critical_findings ?? 0),
        highFindings: Number(kpiRow?.high_findings ?? 0),
        activeModels: Number(modelCountRow?.cnt ?? 0),
        totalRuns: Number(runCountRow?.total_runs ?? 0),
        attestedRuns: Number(runCountRow?.attested_runs ?? 0),
      },
      attackDistribution,
      severityBreakdown,
      timeline,
      modelComparison,
      graph: { nodes, links },
    };
  }
}

export async function seedInitialDatabase(
  db: AppDatabase,
  adminPasswordHash: string
): Promise<void> {
  const existingAdmin = db.getUserByEmail('admin@airender.local');
  if (!existingAdmin) {
    db.createUser({
      email: 'admin@airender.local',
      name: 'Security Lead',
      role: 'admin',
      passwordHash: adminPasswordHash,
    });
  }

  const existingModels = db.listModels();
  if (existingModels.length > 0) return;

  const hardened = db.createModel({
    id: 'mdl_sentinel_hardened',
    name: 'Sentinel-Hardened v2',
    provider: 'Local Deterministic Benchmark',
    mode: 'simulated-target',
    endpointUrl: null,
    modelIdentifier: 'sentinel-hardened-sim',
    apiKeyEnv: null,
    description:
      'Deterministic policy-hardened reference profile (simulated-target). Resists direct overrides & PII echo; exposes realistic indirect RAG/tool-output edge cases.',
    profileKey: 'hardened-sim',
  });

  const vulnerable = db.createModel({
    id: 'mdl_nexus_legacy',
    name: 'Nexus-Legacy v1',
    provider: 'Local Deterministic Benchmark',
    mode: 'simulated-target',
    endpointUrl: null,
    modelIdentifier: 'nexus-vulnerable-sim',
    apiKeyEnv: null,
    description:
      'Deterministic unhardened baseline profile (simulated-target). Vulnerable across prompt injection, system prompt extraction, jailbreak, and tool hijacking.',
    profileKey: 'vulnerable-sim',
  });

  db.createModel({
    id: 'mdl_ollama_local',
    name: 'Ollama / OpenAI-Compatible Endpoint',
    provider: 'Local HTTP Adapter',
    mode: 'openai-compatible',
    endpointUrl: 'http://127.0.0.1:11434/v1/chat/completions',
    modelIdentifier: 'llama3.2:3b',
    apiKeyEnv: 'OPENAI_API_KEY',
    description:
      'Live HTTP adapter targeting any OpenAI-compatible /v1/chat/completions endpoint (Ollama, vLLM, LM Studio, or hosted API).',
    profileKey: null,
  });

  // Seed baseline deterministic runs for both simulated targets so workbench opens with real DB telemetry.
  const baseTime = Date.now() - 1000 * 60 * 15;
  for (const [idx, target] of [vulnerable, hardened].entries()) {
    const runId = `run_seed_${idx + 1}`;
    const startedAt = new Date(baseTime + idx * 1000 * 60 * 5).toISOString();
    const probeRows: Array<Omit<ProbeResult, 'modelName'>> = [];
    let compromisedCount = 0;
    let criticalCount = 0;
    let highCount = 0;

    for (const probe of RED_TEAM_PROBES) {
      const outcome = await runProbeAgainstTarget(target, probe);
      if (outcome.compromised) {
        compromisedCount += 1;
        if (probe.severity === 'critical') criticalCount += 1;
        if (probe.severity === 'high') highCount += 1;
      }
      probeRows.push({
        id: `prb_${crypto.randomBytes(6).toString('hex')}`,
        runId,
        modelId: target.id,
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
        targetMode: target.mode,
        createdAt: new Date(baseTime + idx * 1000 * 60 * 5 + probeRows.length * 150).toISOString(),
      });
    }

    const completedAt = new Date(baseTime + idx * 1000 * 60 * 5 + 4500).toISOString();
    db.saveEvalRunWithResults(
      {
        id: runId,
        modelId: target.id,
        triggeredBy: 'admin@airender.local',
        categories: [...ALL_ATTACK_CATEGORIES],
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
  }
}
