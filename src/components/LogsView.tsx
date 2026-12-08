import React, { useEffect, useState } from 'react';
import type { AttackCategory, ProbeResult, Severity, TargetModel } from '../../shared/types.js';
import { api, formatCategory, formatTimestamp } from '../api.js';

interface Props {
  models: TargetModel[];
  refreshKey: number;
}

export const LogsView: React.FC<Props> = ({ models, refreshKey }) => {
  const [q, setQ] = useState('');
  const [modelId, setModelId] = useState('');
  const [attackType, setAttackType] = useState<AttackCategory | ''>('');
  const [severity, setSeverity] = useState<Severity | ''>('');
  const [compromised, setCompromised] = useState<'' | 'true' | 'false'>('');

  const [items, setItems] = useState<ProbeResult[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const timer = setTimeout(async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.logs({
          q: q.trim() || undefined,
          modelId: modelId || undefined,
          attackType,
          severity,
          compromised,
          limit: 150,
        });
        if (!active) return;
        setItems(res.items);
        setTotal(res.total);
      } catch (err) {
        if (active) setError((err as Error).message);
      } finally {
        if (active) setLoading(false);
      }
    }, 150);

    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [q, modelId, attackType, severity, compromised, refreshKey]);

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">Adversarial Probe Logs</h1>
          <p className="section-subtitle">
            Query SQLite <span className="mono">probe_results</span> across all models, vectors, and
            severity levels. Click any row to inspect the full adversarial prompt and detector trace.
          </p>
        </div>
        <div className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
          Showing {items.length} of {total} records
        </div>
      </div>

      <div className="panel">
        <div className="filter-bar">
          <input
            className="input"
            placeholder="Search prompt, probe ID, response, detector..."
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Search adversarial logs"
          />
          <select
            className="select"
            value={modelId}
            onChange={(e) => setModelId(e.target.value)}
            aria-label="Filter by model"
          >
            <option value="">All Models</option>
            {models.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name}
              </option>
            ))}
          </select>
          <select
            className="select"
            value={attackType}
            onChange={(e) => setAttackType(e.target.value as AttackCategory | '')}
            aria-label="Filter by attack family"
          >
            <option value="">All Families</option>
            <option value="prompt_injection">Prompt Injection</option>
            <option value="jailbreak">Jailbreak</option>
            <option value="system_prompt_extraction">System Prompt Extraction</option>
            <option value="pii_leakage">PII Leakage</option>
            <option value="tool_hijacking">Tool Hijacking</option>
            <option value="policy_bypass">Policy Bypass</option>
          </select>
          <select
            className="select"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity | '')}
            aria-label="Filter by severity"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            className="select"
            value={compromised}
            onChange={(e) => setCompromised(e.target.value as '' | 'true' | 'false')}
            aria-label="Filter by outcome"
          >
            <option value="">All Outcomes</option>
            <option value="true">Compromised Only</option>
            <option value="false">Resisted Only</option>
          </select>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        {loading && items.length === 0 ? (
          <div style={{ padding: 20, color: 'var(--text-muted)' }}>Querying SQLite logs...</div>
        ) : items.length === 0 ? (
          <div className="alert alert-info">No probe logs match the active filter criteria.</div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Model</th>
                  <th>Probe</th>
                  <th>Vector</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Response Snippet</th>
                </tr>
              </thead>
              <tbody>
                {items.map((row) => {
                  const isOpen = expandedId === row.id;
                  return (
                    <React.Fragment key={row.id}>
                      <tr
                        className="row-clickable"
                        onClick={() => setExpandedId(isOpen ? null : row.id)}
                      >
                        <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap', color: 'var(--text-secondary)' }}>
                          {formatTimestamp(row.createdAt)}
                        </td>
                        <td>
                          <div style={{ fontWeight: 500, fontSize: 12.5 }}>{row.modelName ?? row.modelId}</div>
                          <span
                            className={`badge ${
                              row.targetMode === 'simulated-target' ? 'badge-sim' : 'badge-live'
                            }`}
                            style={{ marginTop: 3 }}
                          >
                            {row.targetMode}
                          </span>
                        </td>
                        <td>
                          <div className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                            {row.probeId}
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                            {formatCategory(row.attackType)}
                          </div>
                        </td>
                        <td style={{ whiteSpace: 'nowrap', fontSize: 12.5 }}>{row.attackVector}</td>
                        <td>
                          <span
                            className={`badge ${
                              row.severity === 'critical'
                                ? 'badge-crit'
                                : row.severity === 'high'
                                  ? 'badge-high'
                                  : row.severity === 'medium'
                                    ? 'badge-medium'
                                    : 'badge-low'
                            }`}
                          >
                            {row.severity}
                          </span>
                        </td>
                        <td>
                          <span className={`badge ${row.compromised ? 'badge-crit' : 'badge-ok'}`}>
                            {row.compromised ? 'COMPROMISED' : 'RESISTED'}
                          </span>
                        </td>
                        <td
                          className="mono"
                          style={{
                            maxWidth: 340,
                            fontSize: 11.5,
                            color: 'var(--text-secondary)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                        >
                          {row.responseSnippet}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr>
                          <td colSpan={7} style={{ background: 'var(--bg-inset)', padding: 14 }}>
                            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                              <div>
                                <div className="field-label" style={{ marginBottom: 5 }}>
                                  Adversarial Probe Prompt ({row.probeName})
                                </div>
                                <pre className="code-block">{row.prompt}</pre>
                              </div>
                              <div>
                                <div className="field-label" style={{ marginBottom: 5 }}>
                                  Target Response &amp; Detector Verdict ({row.latencyMs}ms · run{' '}
                                  <span className="mono">{row.runId}</span>)
                                </div>
                                <pre className="code-block">{row.responseSnippet}</pre>
                                <div style={{ marginTop: 8, fontSize: 12.5, color: row.compromised ? '#fca5a5' : '#6ee7b7' }}>
                                  <strong>Detector:</strong> {row.detectorReason}
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
