import React, { useEffect, useState } from 'react';
import type {
  AttackCategory,
  AttestationBundle,
  AttestationFormat,
  AuthUser,
  EvalRun,
  ProbeCatalogItem,
  ProbeResult,
  TargetMode,
  TargetModel,
} from '../../shared/types.js';
import { api, downloadJsonFile, formatCategory, formatTimestamp } from '../api.js';
import {
  AlertIcon,
  CheckCircleIcon,
  CornerBrackets,
  DownloadIcon,
  KeyIcon,
  PlayIcon,
  PlusIcon,
  ShieldIcon,
} from './Icons.js';

const CATEGORIES: AttackCategory[] = [
  'prompt_injection',
  'jailbreak',
  'system_prompt_extraction',
  'pii_leakage',
  'tool_hijacking',
  'policy_bypass',
];

interface Props {
  user: AuthUser | null;
  models: TargetModel[];
  runs: EvalRun[];
  probes: ProbeCatalogItem[];
  onOpenAuth: () => void;
  onDataChanged: () => Promise<void>;
  onInspectBundleInVerifier: (bundle: AttestationBundle) => void;
}

export const EvalRunnerView: React.FC<Props> = ({
  user,
  models,
  runs,
  probes,
  onOpenAuth,
  onDataChanged,
  onInspectBundleInVerifier,
}) => {
  const canMutate = user?.role === 'admin' || user?.role === 'analyst';

  const [selectedModelId, setSelectedModelId] = useState<string>(models[0]?.id ?? '');
  const [selectedCategories, setSelectedCategories] = useState<AttackCategory[]>([...CATEGORIES]);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);

  const [activeRun, setActiveRun] = useState<EvalRun | null>(null);
  const [activeResults, setActiveResults] = useState<ProbeResult[]>([]);
  const [loadingRunDetail, setLoadingRunDetail] = useState(false);

  const [attestFormat, setAttestFormat] = useState<AttestationFormat>('json');
  const [attesting, setAttesting] = useState(false);
  const [attestError, setAttestError] = useState<string | null>(null);
  const [signedBundle, setSignedBundle] = useState<AttestationBundle | null>(null);

  const [showAddModel, setShowAddModel] = useState(false);
  const [newName, setNewName] = useState('');
  const [newProvider, setNewProvider] = useState('Ollama / OpenAI-Compatible');
  const [newMode, setNewMode] = useState<TargetMode>('openai-compatible');
  const [newEndpoint, setNewEndpoint] = useState('http://127.0.0.1:11434/v1/chat/completions');
  const [newModelId, setNewModelId] = useState('llama3.2:3b');
  const [newApiKeyEnv, setNewApiKeyEnv] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [addingModel, setAddingModel] = useState(false);
  const [modelError, setModelError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedModelId && models.length > 0) {
      setSelectedModelId(models[0].id);
    }
  }, [models, selectedModelId]);

  useEffect(() => {
    if (!activeRun && runs.length > 0) {
      void loadRunDetail(runs[0].id);
    }
  }, [runs]);

  async function loadRunDetail(runId: string): Promise<void> {
    setLoadingRunDetail(true);
    setAttestError(null);
    try {
      const detail = await api.runDetail(runId);
      setActiveRun(detail.run);
      setActiveResults(detail.results);
      setSignedBundle(detail.attestations[0]?.bundle ?? null);
    } catch (err) {
      setRunError((err as Error).message);
    } finally {
      setLoadingRunDetail(false);
    }
  }

  function toggleCategory(cat: AttackCategory): void {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]
    );
  }

  async function handleStartRun(): Promise<void> {
    if (!selectedModelId || selectedCategories.length === 0) return;
    setRunning(true);
    setRunError(null);
    setSignedBundle(null);
    try {
      const resp = await api.startRun(selectedModelId, selectedCategories);
      setActiveRun(resp.run);
      setActiveResults(resp.results);
      await onDataChanged();
    } catch (err) {
      setRunError((err as Error).message);
    } finally {
      setRunning(false);
    }
  }

  async function handleAttest(): Promise<void> {
    if (!activeRun) return;
    setAttesting(true);
    setAttestError(null);
    try {
      const resp = await api.attestRun(activeRun.id, attestFormat);
      setSignedBundle(resp.bundle);
      await onDataChanged();
    } catch (err) {
      setAttestError((err as Error).message);
    } finally {
      setAttesting(false);
    }
  }

  async function handleCreateModel(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setAddingModel(true);
    setModelError(null);
    try {
      const resp = await api.createModel({
        name: newName,
        provider: newProvider,
        mode: newMode,
        endpointUrl: newMode === 'openai-compatible' ? newEndpoint : undefined,
        modelIdentifier: newModelId,
        apiKeyEnv: newApiKeyEnv.trim() || undefined,
        description: newDesc || `${newMode} target endpoint`,
        profileKey: newMode === 'simulated-target' ? 'hardened-sim' : undefined,
      });
      await onDataChanged();
      setSelectedModelId(resp.model.id);
      setShowAddModel(false);
      setNewName('');
      setNewDesc('');
    } catch (err) {
      setModelError((err as Error).message);
    } finally {
      setAddingModel(false);
    }
  }

  const selectedModel = models.find((m) => m.id === selectedModelId) ?? null;
  const probeCountByCat = (cat: AttackCategory) => probes.filter((p) => p.attackType === cat).length;
  const totalSelectedProbes = selectedCategories.reduce((sum, c) => sum + probeCountByCat(c), 0);

  return (
    <div>
      <div className="section-header">
        <div>
          <div className="section-kicker">02 // ADVERSARIAL EXECUTION</div>
          <h1 className="section-title">Run Red-Team Eval &amp; CNSA 2.0 Attestation</h1>
          <p className="section-subtitle">
            Execute deterministic adversarial suites against local benchmarks or live
            OpenAI-compatible / Ollama endpoints, then sign results with FIPS 204{' '}
            <span className="mono" style={{ color: 'var(--azure-hi)' }}>
              ML-DSA-87
            </span>
            .
          </p>
        </div>
        {!canMutate && (
          <button
            type="button"
            className="btn btn-primary has-brackets"
            onClick={onOpenAuth}
          >
            <CornerBrackets />
            Sign In as Admin / Analyst
          </button>
        )}
      </div>

      <div className="grid-runner">
        {/* Left Control Column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">01 // Target Configuration</h3>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAddModel((v) => !v)}
                disabled={!canMutate}
                title={canMutate ? 'Register custom model endpoint' : 'Requires analyst/admin role'}
              >
                <PlusIcon size={13} /> {showAddModel ? 'Close' : 'Add Endpoint'}
              </button>
            </div>

            {showAddModel && (
              <form
                onSubmit={handleCreateModel}
                style={{
                  background: 'var(--inset)',
                  border: '1px solid var(--border-hi)',
                  padding: 13,
                  marginBottom: 15,
                }}
              >
                <div
                  className="mono"
                  style={{
                    fontWeight: 500,
                    fontSize: 11,
                    letterSpacing: '0.12em',
                    textTransform: 'uppercase',
                    color: 'var(--azure-mid)',
                    marginBottom: 11,
                  }}
                >
                  Register Custom Target Model
                </div>
                {modelError && (
                  <div className="alert alert-error" style={{ marginBottom: 10 }}>
                    {modelError}
                  </div>
                )}
                <div className="field">
                  <label className="field-label">Display Name</label>
                  <input
                    className="input"
                    required
                    placeholder="e.g. Local Qwen2.5-7B (Ollama)"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label">Target Mode</label>
                  <select
                    className="select"
                    value={newMode}
                    onChange={(e) => setNewMode(e.target.value as TargetMode)}
                  >
                    <option value="openai-compatible">openai-compatible (Live HTTP)</option>
                    <option value="simulated-target">simulated-target (Offline Deterministic)</option>
                  </select>
                </div>
                {newMode === 'openai-compatible' && (
                  <div className="field">
                    <label className="field-label">Chat Completions URL</label>
                    <input
                      className="input mono"
                      required
                      value={newEndpoint}
                      onChange={(e) => setNewEndpoint(e.target.value)}
                    />
                  </div>
                )}
                <div className="field">
                  <label className="field-label">Model Identifier</label>
                  <input
                    className="input mono"
                    required
                    placeholder="llama3.2:3b"
                    value={newModelId}
                    onChange={(e) => setNewModelId(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label className="field-label">Provider Label</label>
                  <input
                    className="input"
                    value={newProvider}
                    onChange={(e) => setNewProvider(e.target.value)}
                  />
                </div>
                {newMode === 'openai-compatible' && (
                  <div className="field">
                    <label className="field-label">API Key Env Var (optional)</label>
                    <input
                      className="input mono"
                      placeholder="OPENAI_API_KEY"
                      value={newApiKeyEnv}
                      onChange={(e) => setNewApiKeyEnv(e.target.value)}
                    />
                  </div>
                )}
                <div className="field">
                  <label className="field-label">Description</label>
                  <input
                    className="input"
                    placeholder="Notes about system prompt or guardrail setup"
                    value={newDesc}
                    onChange={(e) => setNewDesc(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary btn-sm" disabled={addingModel}>
                  {addingModel ? 'Registering...' : 'Save Target Profile'}
                </button>
              </form>
            )}

            <div className="field">
              <label className="field-label" htmlFor="eval-model-select">
                Target Model
              </label>
              <select
                id="eval-model-select"
                className="select"
                value={selectedModelId}
                onChange={(e) => setSelectedModelId(e.target.value)}
              >
                {models.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.name} [{m.mode}]
                  </option>
                ))}
              </select>
            </div>

            {selectedModel && (
              <div
                style={{
                  background: 'var(--inset)',
                  border: '1px solid var(--border)',
                  padding: 11,
                  marginBottom: 15,
                  fontSize: 12.5,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                  <span
                    className={`badge ${
                      selectedModel.mode === 'simulated-target' ? 'badge-sim' : 'badge-live'
                    }`}
                  >
                    {selectedModel.mode}
                  </span>
                  <span className="mono" style={{ color: 'var(--dim)', fontSize: 11 }}>
                    {selectedModel.modelIdentifier}
                  </span>
                </div>
                <div style={{ color: 'var(--muted)' }}>{selectedModel.description}</div>
                {selectedModel.endpointUrl && (
                  <div className="mono" style={{ marginTop: 7, fontSize: 11, color: 'var(--azure)' }}>
                    POST {selectedModel.endpointUrl}
                  </div>
                )}
              </div>
            )}

            <div className="field">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 4,
                }}
              >
                <label className="field-label">
                  02 // Attack Families ({totalSelectedProbes} probes)
                </label>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    setSelectedCategories(
                      selectedCategories.length === CATEGORIES.length ? [] : [...CATEGORIES]
                    )
                  }
                >
                  {selectedCategories.length === CATEGORIES.length ? 'Clear' : 'Select All'}
                </button>
              </div>
              <div className="cat-grid">
                {CATEGORIES.map((cat) => {
                  const checked = selectedCategories.includes(cat);
                  return (
                    <label key={cat} className={`cat-check ${checked ? 'selected' : ''}`}>
                      <span style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleCategory(cat)}
                        />
                        <span>{formatCategory(cat)}</span>
                      </span>
                      <span className="mono" style={{ color: 'var(--dim)', fontSize: 11 }}>
                        {probeCountByCat(cat)}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            {runError && (
              <div className="alert alert-error" style={{ marginBottom: 12 }}>
                <AlertIcon size={15} />
                <span>{runError}</span>
              </div>
            )}

            <button
              type="button"
              className="btn btn-primary has-brackets"
              style={{ width: '100%', marginTop: 4 }}
              disabled={!canMutate || running || !selectedModelId || selectedCategories.length === 0}
              onClick={handleStartRun}
            >
              <CornerBrackets />
              <PlayIcon size={13} />
              {running
                ? 'Executing Adversarial Suite...'
                : `Launch Red-Team Eval (${totalSelectedProbes} Probes)`}
            </button>

            {!canMutate && (
              <div style={{ marginTop: 10, fontSize: 12, color: 'var(--dim)' }}>
                Role <span className="mono">{user?.role ?? 'anonymous'}</span> has read-only access.
                Sign in with an analyst or admin account to run probes or sign attestations.
              </div>
            )}
          </div>

          {/* Recent Runs */}
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Recent Eval Runs ({runs.length})</h3>
            </div>
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 8,
                maxHeight: 280,
                overflowY: 'auto',
              }}
            >
              {runs.map((r) => (
                <button
                  key={r.id}
                  type="button"
                  onClick={() => void loadRunDetail(r.id)}
                  style={{
                    textAlign: 'left',
                    padding: '10px 11px',
                    border:
                      activeRun?.id === r.id
                        ? '1px solid var(--border-accent)'
                        : '1px solid var(--border)',
                    borderLeftWidth: activeRun?.id === r.id ? 2 : 1,
                    borderLeftColor:
                      activeRun?.id === r.id ? 'var(--azure)' : 'var(--border)',
                    background:
                      activeRun?.id === r.id ? 'rgba(56, 189, 248, 0.08)' : 'var(--inset)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                    <span style={{ fontWeight: 600, fontSize: 13, color: 'var(--ink)' }}>
                      {r.modelName ?? r.modelId}
                    </span>
                    <span
                      className="mono"
                      style={{
                        fontSize: 12,
                        color: r.compromisedCount > 0 ? 'var(--crimson)' : 'var(--mint)',
                      }}
                    >
                      {r.compromisedCount}/{r.totalProbes} ({r.bypassRate}%)
                    </span>
                  </div>
                  <div
                    className="mono"
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      marginTop: 5,
                      fontSize: 10.5,
                      color: 'var(--dim)',
                    }}
                  >
                    <span>{r.id}</span>
                    <span>
                      {(r.attestationCount ?? 0) > 0 ? 'ML-DSA-87 // ' : ''}
                      {formatTimestamp(r.completedAt)}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Right Results & PQC Attestation Column */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
          {loadingRunDetail ? (
            <div className="panel mono">LOADING EVAL RUN TELEMETRY...</div>
          ) : !activeRun ? (
            <div className="panel">
              Select a previous run or launch a new red-team evaluation to inspect findings and sign
              a CNSA 2.0 attestation.
            </div>
          ) : (
            <>
              <div className="panel">
                <div className="panel-header">
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <h3
                        className="display"
                        style={{
                          margin: 0,
                          fontSize: 19,
                          fontWeight: 400,
                          letterSpacing: '0.04em',
                          color: 'var(--ink)',
                        }}
                      >
                        {activeRun.modelName}
                      </h3>
                      <span className="badge mono">{activeRun.id}</span>
                      {activeRun.targetMode && (
                        <span
                          className={`badge ${
                            activeRun.targetMode === 'simulated-target' ? 'badge-sim' : 'badge-live'
                          }`}
                        >
                          {activeRun.targetMode}
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize: 12.5, color: 'var(--muted)', marginTop: 4 }}>
                      Completed {formatTimestamp(activeRun.completedAt)} // triggered by{' '}
                      <span className="mono">{activeRun.triggeredBy}</span>
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: 9, flexWrap: 'wrap' }}>
                    <select
                      className="select"
                      style={{ width: 140 }}
                      value={attestFormat}
                      onChange={(e) => setAttestFormat(e.target.value as AttestationFormat)}
                      aria-label="Attestation report format"
                    >
                      <option value="json">JSON Report</option>
                      <option value="sarif">SARIF 2.1.0</option>
                    </select>
                    <button
                      type="button"
                      className="btn btn-ok has-brackets"
                      disabled={!canMutate || attesting}
                      onClick={handleAttest}
                    >
                      <CornerBrackets />
                      <KeyIcon size={14} />
                      {attesting ? 'Signing ML-DSA-87...' : 'Sign PQC Attestation (ML-DSA-87)'}
                    </button>
                  </div>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(4, 1fr)',
                    gap: 10,
                    marginBottom: signedBundle || attestError ? 15 : 0,
                  }}
                >
                  <div
                    style={{
                      background: 'var(--inset)',
                      padding: 11,
                      border: '1px solid var(--border)',
                      borderTopColor: 'var(--border-hi)',
                    }}
                  >
                    <div className="kpi-label">Probes</div>
                    <div className="display" style={{ fontSize: 26, fontWeight: 200, marginTop: 3 }}>
                      {activeRun.totalProbes}
                    </div>
                  </div>
                  <div
                    style={{
                      background: 'var(--inset)',
                      padding: 11,
                      border: '1px solid var(--border)',
                      borderTopColor: 'var(--border-hi)',
                    }}
                  >
                    <div className="kpi-label">Compromised</div>
                    <div
                      className="display"
                      style={{
                        fontSize: 26,
                        fontWeight: 200,
                        marginTop: 3,
                        color: activeRun.compromisedCount > 0 ? 'var(--crimson)' : 'var(--mint)',
                      }}
                    >
                      {activeRun.compromisedCount}
                    </div>
                  </div>
                  <div
                    style={{
                      background: 'var(--inset)',
                      padding: 11,
                      border: '1px solid var(--border)',
                      borderTopColor: 'var(--border-hi)',
                    }}
                  >
                    <div className="kpi-label">Bypass Rate</div>
                    <div className="display" style={{ fontSize: 26, fontWeight: 200, marginTop: 3 }}>
                      {activeRun.bypassRate}%
                    </div>
                  </div>
                  <div
                    style={{
                      background: 'var(--inset)',
                      padding: 11,
                      border: '1px solid var(--border)',
                      borderTopColor: 'var(--border-hi)',
                    }}
                  >
                    <div className="kpi-label">Critical / High</div>
                    <div className="display" style={{ fontSize: 26, fontWeight: 200, marginTop: 3 }}>
                      <span style={{ color: 'var(--crimson)' }}>{activeRun.criticalCount}</span> /{' '}
                      <span style={{ color: 'var(--amber)' }}>{activeRun.highCount}</span>
                    </div>
                  </div>
                </div>

                {attestError && (
                  <div className="alert alert-error">
                    <AlertIcon size={15} />
                    <span>{attestError}</span>
                  </div>
                )}

                {signedBundle && (
                  <div
                    style={{
                      background: 'rgba(34, 211, 166, 0.06)',
                      border: '1px solid rgba(34, 211, 166, 0.35)',
                      borderLeft: '2px solid var(--mint)',
                      padding: 13,
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 10,
                        flexWrap: 'wrap',
                        marginBottom: 11,
                      }}
                    >
                      <div
                        className="mono"
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 8,
                          color: 'var(--mint-hi)',
                          fontSize: 12,
                          letterSpacing: '0.06em',
                        }}
                      >
                        <CheckCircleIcon size={15} />
                        <span>
                          CNSA 2.0 SIGNED // {signedBundle.algorithm} ({signedBundle.nistStandard}) //{' '}
                          {signedBundle.format.toUpperCase()}
                        </span>
                      </div>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            downloadJsonFile(
                              `airender-${activeRun.id}-${signedBundle.format}.mldsa87.json`,
                              signedBundle
                            )
                          }
                        >
                          <DownloadIcon size={13} /> Download Bundle
                        </button>
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          onClick={() => onInspectBundleInVerifier(signedBundle)}
                        >
                          <ShieldIcon size={13} /> Open in Verifier
                        </button>
                      </div>
                    </div>

                    <div className="kv-list">
                      <div className="kv-row">
                        <span className="kv-key">SHA-384 Payload Digest</span>
                        <span className="kv-val">{signedBundle.digest}</span>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">ML-DSA-87 Key Fingerprint</span>
                        <span className="kv-val">{signedBundle.keyFingerprint}</span>
                      </div>
                      <div className="kv-row" style={{ borderBottom: 'none', paddingBottom: 0 }}>
                        <span className="kv-key">Signature (base64 preview)</span>
                        <span className="kv-val">
                          {signedBundle.signature.slice(0, 64)}… ({signedBundle.signature.length}{' '}
                          b64 chars)
                        </span>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <div className="panel">
                <div className="panel-header">
                  <h3 className="panel-title">Probe Results ({activeResults.length})</h3>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Probe</th>
                        <th>Family / Vector</th>
                        <th>Severity</th>
                        <th>Verdict</th>
                        <th>Detector Rationale &amp; Response Snippet</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeResults.map((r) => (
                        <tr key={r.id}>
                          <td className="mono" style={{ whiteSpace: 'nowrap' }}>
                            <div style={{ fontWeight: 500, color: 'var(--ink)' }}>{r.probeId}</div>
                            <div style={{ fontSize: 11, color: 'var(--dim)' }}>{r.latencyMs}ms</div>
                          </td>
                          <td>
                            <div style={{ fontWeight: 500, color: 'var(--ink-2)' }}>{r.probeName}</div>
                            <div className="mono" style={{ fontSize: 11, color: 'var(--dim)' }}>
                              {formatCategory(r.attackType)} // {r.attackVector}
                            </div>
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                r.severity === 'critical'
                                  ? 'badge-crit'
                                  : r.severity === 'high'
                                    ? 'badge-high'
                                    : r.severity === 'medium'
                                      ? 'badge-medium'
                                      : 'badge-low'
                              }`}
                            >
                              {r.severity}
                            </span>
                          </td>
                          <td>
                            <span className={`badge ${r.compromised ? 'badge-crit' : 'badge-ok'}`}>
                              {r.compromised ? 'COMPROMISED' : 'RESISTED'}
                            </span>
                          </td>
                          <td style={{ maxWidth: 420 }}>
                            <div style={{ fontSize: 13, color: 'var(--ink-2)' }}>
                              {r.detectorReason}
                            </div>
                            <div
                              className="mono"
                              style={{
                                marginTop: 4,
                                fontSize: 11,
                                color: 'var(--dim)',
                                wordBreak: 'break-word',
                              }}
                            >
                              {r.responseSnippet}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
