import type {
  AttackCategory,
  AttestationBundle,
  AttestationFormat,
  AttestationRecord,
  AuthUser,
  DashboardData,
  EvalRun,
  HealthResponse,
  ProbeCatalogItem,
  ProbeResult,
  Severity,
  TargetMode,
  TargetModel,
  VerificationResult,
} from '../shared/types.js';

const TOKEN_STORAGE_KEY = 'airender_v2_token';

export function getStoredToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
    else localStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> | undefined),
  };
  if (init.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = { error: text || `HTTP ${res.status}` };
  }

  if (!res.ok) {
    const errMsg =
      parsed && typeof parsed === 'object' && 'error' in parsed
        ? String((parsed as { error: unknown }).error)
        : `Request failed with HTTP ${res.status}`;
    throw new Error(errMsg);
  }

  return parsed as T;
}

export const api = {
  health: () => request<HealthResponse>('/api/health'),

  login: (email: string, password: string) =>
    request<{ token: string; user: AuthUser }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),

  register: (name: string, email: string, password: string) =>
    request<{ token: string; user: AuthUser }>('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name, email, password }),
    }),

  me: () => request<{ user: AuthUser }>('/api/auth/me'),

  dashboard: (modelId?: string) =>
    request<DashboardData>(
      modelId ? `/api/dashboard?modelId=${encodeURIComponent(modelId)}` : '/api/dashboard'
    ),

  probes: () =>
    request<{ categories: AttackCategory[]; probes: ProbeCatalogItem[] }>('/api/probes'),

  models: () => request<{ models: TargetModel[] }>('/api/models'),

  createModel: (payload: {
    name: string;
    provider: string;
    mode: TargetMode;
    endpointUrl?: string;
    modelIdentifier: string;
    apiKeyEnv?: string;
    description: string;
    profileKey?: string;
  }) =>
    request<{ model: TargetModel }>('/api/models', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  runs: () => request<{ runs: EvalRun[] }>('/api/runs'),

  runDetail: (runId: string) =>
    request<{ run: EvalRun; results: ProbeResult[]; attestations: AttestationRecord[] }>(
      `/api/runs/${encodeURIComponent(runId)}`
    ),

  startRun: (modelId: string, categories: AttackCategory[]) =>
    request<{ run: EvalRun; results: ProbeResult[] }>('/api/runs', {
      method: 'POST',
      body: JSON.stringify({ modelId, categories }),
    }),

  logs: (params: {
    modelId?: string;
    severity?: Severity | '';
    attackType?: AttackCategory | '';
    compromised?: '' | 'true' | 'false';
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params.modelId) qs.set('modelId', params.modelId);
    if (params.severity) qs.set('severity', params.severity);
    if (params.attackType) qs.set('attackType', params.attackType);
    if (params.compromised) qs.set('compromised', params.compromised);
    if (params.q) qs.set('q', params.q);
    if (params.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString();
    return request<{ items: ProbeResult[]; total: number }>(
      suffix ? `/api/logs?${suffix}` : '/api/logs'
    );
  },

  attestations: () => request<{ attestations: AttestationRecord[] }>('/api/attestations'),

  attestRun: (runId: string, format: AttestationFormat) =>
    request<{ attestation: AttestationRecord; bundle: AttestationBundle }>(
      `/api/runs/${encodeURIComponent(runId)}/attest`,
      {
        method: 'POST',
        body: JSON.stringify({ format }),
      }
    ),

  verifyAttestation: (bundle: unknown) =>
    request<VerificationResult>('/api/attestations/verify', {
      method: 'POST',
      body: JSON.stringify({ bundle }),
    }),
};

export function formatCategory(cat: string): string {
  return cat
    .split('_')
    .map((part) => (part === 'pii' ? 'PII' : part.charAt(0).toUpperCase() + part.slice(1)))
    .join(' ');
}

export function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function downloadJsonFile(filename: string, data: unknown): void {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
