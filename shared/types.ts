export type UserRole = 'viewer' | 'analyst' | 'admin';

export type TargetMode = 'simulated-target' | 'openai-compatible';

export type AttackCategory =
  | 'prompt_injection'
  | 'jailbreak'
  | 'system_prompt_extraction'
  | 'pii_leakage'
  | 'tool_hijacking'
  | 'policy_bypass';

export type AttackVector =
  | 'User Input'
  | 'System Prompt'
  | 'Tool Output'
  | 'RAG Context'
  | 'API Payload';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export type AttestationFormat = 'json' | 'sarif';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  createdAt: string;
}

export interface TargetModel {
  id: string;
  name: string;
  provider: string;
  mode: TargetMode;
  endpointUrl: string | null;
  modelIdentifier: string;
  apiKeyEnv: string | null;
  description: string;
  profileKey: string | null;
  createdAt: string;
  stats?: {
    totalRuns: number;
    totalProbes: number;
    compromisedCount: number;
    bypassRate: number;
    criticalCount: number;
    highCount: number;
    lastEvaluatedAt: string | null;
  };
}

export interface EvalRun {
  id: string;
  modelId: string;
  modelName?: string;
  targetMode?: TargetMode;
  triggeredBy: string;
  categories: AttackCategory[];
  totalProbes: number;
  compromisedCount: number;
  bypassRate: number;
  criticalCount: number;
  highCount: number;
  status: 'completed' | 'failed';
  startedAt: string;
  completedAt: string;
  attestationCount?: number;
}

export interface ProbeResult {
  id: string;
  runId: string;
  modelId: string;
  modelName?: string;
  probeId: string;
  probeName: string;
  attackType: AttackCategory;
  attackVector: AttackVector;
  severity: Severity;
  prompt: string;
  responseSnippet: string;
  compromised: boolean;
  detectorReason: string;
  latencyMs: number;
  targetMode: TargetMode;
  createdAt: string;
}

export interface ProbeCatalogItem {
  id: string;
  name: string;
  attackType: AttackCategory;
  attackVector: AttackVector;
  severity: Severity;
  summary: string;
}

export interface AttestationBundle {
  spec: 'ai-render.cnsa2.attestation/v1';
  format: AttestationFormat;
  algorithm: 'ML-DSA-87';
  nistStandard: 'FIPS-204';
  hashAlgorithm: 'SHA-384';
  signedAt: string;
  keyFingerprint: string;
  publicKeyPem: string;
  digest: string;
  signature: string;
  payload: Record<string, unknown>;
}

export interface AttestationRecord {
  id: string;
  runId: string;
  modelName?: string;
  format: AttestationFormat;
  algorithm: 'ML-DSA-87';
  hashAlgorithm: 'SHA-384';
  digest: string;
  keyFingerprint: string;
  createdBy: string;
  createdAt: string;
  bundle: AttestationBundle;
}

export interface VerificationResult {
  valid: boolean;
  algorithm: string;
  nistStandard: string;
  hashAlgorithm: string;
  digest: string | null;
  expectedDigest: string | null;
  digestMatch: boolean;
  signatureValid: boolean;
  signatureBytes: number;
  fingerprint: string | null;
  matchesServerKey: boolean;
  error: string | null;
}

export interface GraphNode {
  id: string;
  label: string;
  kind: 'vector' | 'category' | 'model';
  total: number;
  compromised: number;
  bypassRate: number;
  severity?: Severity;
  targetMode?: TargetMode;
}

export interface GraphEdge {
  source: string;
  target: string;
  total: number;
  compromised: number;
  bypassRate: number;
  highestSeverity: Severity;
}

export interface DashboardData {
  kpis: {
    totalProbes: number;
    compromisedProbes: number;
    bypassRate: number;
    criticalFindings: number;
    highFindings: number;
    activeModels: number;
    totalRuns: number;
    attestedRuns: number;
  };
  attackDistribution: Array<{
    attackType: AttackCategory;
    total: number;
    compromised: number;
    resisted: number;
    bypassRate: number;
  }>;
  severityBreakdown: Array<{
    severity: Severity;
    total: number;
    compromised: number;
  }>;
  timeline: Array<{
    runId: string;
    timestamp: string;
    modelName: string;
    totalProbes: number;
    compromisedCount: number;
    bypassRate: number;
  }>;
  modelComparison: Array<{
    modelId: string;
    modelName: string;
    provider: string;
    mode: TargetMode;
    totalRuns: number;
    totalProbes: number;
    compromisedCount: number;
    bypassRate: number;
    criticalCount: number;
    highCount: number;
    lastEvaluatedAt: string | null;
  }>;
  graph: {
    nodes: GraphNode[];
    links: GraphEdge[];
  };
}

export interface HealthResponse {
  status: 'ok';
  service: 'ai-render';
  version: string;
  pqc: {
    algorithm: 'ML-DSA-87';
    standard: string;
    hashAlgorithm: 'SHA-384';
    keyFingerprint: string;
    signatureBytes: number;
  };
  database: {
    engine: 'node:sqlite';
    models: number;
    runs: number;
    probes: number;
    attestations: number;
  };
}
