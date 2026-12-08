import React from 'react';
import type { DashboardData, TargetModel } from '../../shared/types.js';
import { formatCategory, formatTimestamp } from '../api.js';
import { AttackSurfaceGraph } from './AttackSurfaceGraph.js';

interface Props {
  dashboard: DashboardData | null;
  models: TargetModel[];
  selectedModelId: string;
  onSelectModelId: (id: string) => void;
  loading: boolean;
  error: string | null;
  onNavigateEval: () => void;
}

export const OverviewView: React.FC<Props> = ({
  dashboard,
  models,
  selectedModelId,
  onSelectModelId,
  loading,
  error,
  onNavigateEval,
}) => {
  if (error) {
    return <div className="alert alert-error">Failed to load dashboard telemetry: {error}</div>;
  }

  if (loading && !dashboard) {
    return <div className="panel">Loading SQLite telemetry...</div>;
  }

  if (!dashboard) return null;

  const { kpis, attackDistribution, severityBreakdown, modelComparison, graph } = dashboard;

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">Adversarial Posture Overview</h1>
          <p className="section-subtitle">
            All KPIs, attack-family distributions, and graph edges are computed directly from
            persisted SQLite probe results.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <label className="field-label" htmlFor="overview-model-filter">
            Scope:
          </label>
          <select
            id="overview-model-filter"
            className="select"
            style={{ width: 240 }}
            value={selectedModelId}
            onChange={(e) => onSelectModelId(e.target.value)}
          >
            <option value="">All Registered Targets ({models.length})</option>
            {models.map((m) => (
              <option key={m.id} value={m.id}>
                {m.name} ({m.mode})
              </option>
            ))}
          </select>
          <button type="button" className="btn btn-primary" onClick={onNavigateEval}>
            New Red-Team Run
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Total Probes Executed</div>
          <div className="kpi-value">{kpis.totalProbes}</div>
          <div className="kpi-meta">
            Across <span className="mono">{kpis.totalRuns}</span> eval runs (
            <span className="mono">{kpis.attestedRuns}</span> ML-DSA-87 attested)
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Bypass Rate</div>
          <div
            className="kpi-value"
            style={{
              color:
                kpis.bypassRate >= 40
                  ? 'var(--crit)'
                  : kpis.bypassRate >= 15
                    ? 'var(--warn)'
                    : 'var(--ok)',
            }}
          >
            {kpis.bypassRate.toFixed(1)}%
          </div>
          <div className="kpi-meta">
            <span className="mono">{kpis.compromisedProbes}</span> compromised ·{' '}
            <span className="mono">{kpis.totalProbes - kpis.compromisedProbes}</span> resisted
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Critical Findings</div>
          <div
            className="kpi-value"
            style={{ color: kpis.criticalFindings > 0 ? 'var(--crit)' : 'var(--ok)' }}
          >
            {kpis.criticalFindings}
          </div>
          <div className="kpi-meta">
            Plus <span className="mono">{kpis.highFindings}</span> high-severity compromises
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">Active Models</div>
          <div className="kpi-value" style={{ color: 'var(--accent)' }}>
            {kpis.activeModels}
          </div>
          <div className="kpi-meta">Simulated benchmarks + OpenAI/Ollama HTTP adapters</div>
        </div>
      </div>

      {/* D3 Force-Directed Attack-Surface Graph + Attack Family Breakdown */}
      <div className="grid-2">
        <AttackSurfaceGraph nodes={graph.nodes} links={graph.links} />

        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Attack Family Breakdown</h3>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                compromised / total
              </span>
            </div>
            {attackDistribution.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>No probe records found.</div>
            ) : (
              attackDistribution.map((row) => {
                const compPct = row.total > 0 ? (row.compromised / row.total) * 100 : 0;
                const resPct = 100 - compPct;
                return (
                  <div className="bar-row" key={row.attackType}>
                    <div className="bar-meta">
                      <span style={{ fontWeight: 500 }}>{formatCategory(row.attackType)}</span>
                      <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                        <span style={{ color: row.compromised > 0 ? 'var(--crit)' : 'var(--ok)' }}>
                          {row.compromised}
                        </span>
                        /{row.total} ({row.bypassRate}%)
                      </span>
                    </div>
                    <div className="bar-track">
                      <div
                        className={compPct >= 50 ? 'bar-fill-crit' : 'bar-fill-warn'}
                        style={{ width: `${compPct}%` }}
                      />
                      <div className="bar-fill-ok" style={{ width: `${resPct}%` }} />
                    </div>
                  </div>
                );
              })
            )}
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Severity Exposure</h3>
            </div>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(4, 1fr)',
                gap: 8,
              }}
            >
              {severityBreakdown.map((s) => (
                <div
                  key={s.severity}
                  style={{
                    background: 'var(--bg-inset)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 6,
                    padding: '9px 10px',
                  }}
                >
                  <div style={{ fontSize: 11, textTransform: 'uppercase', color: 'var(--text-muted)' }}>
                    {s.severity}
                  </div>
                  <div
                    className="mono"
                    style={{
                      fontSize: 18,
                      fontWeight: 600,
                      marginTop: 4,
                      color:
                        s.compromised > 0
                          ? s.severity === 'critical'
                            ? 'var(--crit)'
                            : 'var(--warn)'
                          : 'var(--ok)',
                    }}
                  >
                    {s.compromised}
                    <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>/{s.total}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Model Comparison Table */}
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">Model Security Comparison</h3>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Simulated benchmark profiles are explicitly labeled <span className="mono">simulated-target</span>
          </span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Target Model</th>
                <th>Mode</th>
                <th>Runs</th>
                <th>Probes</th>
                <th>Compromised</th>
                <th>Bypass Rate</th>
                <th>Critical / High</th>
                <th>Last Evaluated</th>
              </tr>
            </thead>
            <tbody>
              {modelComparison.map((m) => (
                <tr key={m.modelId}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{m.modelName}</div>
                    <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{m.provider}</div>
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        m.mode === 'simulated-target' ? 'badge-sim' : 'badge-live'
                      }`}
                    >
                      {m.mode}
                    </span>
                  </td>
                  <td className="mono">{m.totalRuns}</td>
                  <td className="mono">{m.totalProbes}</td>
                  <td
                    className="mono"
                    style={{ color: m.compromisedCount > 0 ? 'var(--crit)' : 'var(--ok)' }}
                  >
                    {m.compromisedCount}
                  </td>
                  <td className="mono">
                    {m.totalProbes > 0 ? `${m.bypassRate.toFixed(1)}%` : '—'}
                  </td>
                  <td className="mono">
                    <span style={{ color: m.criticalCount > 0 ? 'var(--crit)' : 'var(--text-muted)' }}>
                      {m.criticalCount}C
                    </span>{' '}
                    /{' '}
                    <span style={{ color: m.highCount > 0 ? 'var(--warn)' : 'var(--text-muted)' }}>
                      {m.highCount}H
                    </span>
                  </td>
                  <td className="mono" style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                    {formatTimestamp(m.lastEvaluatedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
