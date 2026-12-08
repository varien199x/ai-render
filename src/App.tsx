import React, { useCallback, useEffect, useState } from 'react';
import type {
  AttestationBundle,
  AttestationRecord,
  AuthUser,
  DashboardData,
  EvalRun,
  HealthResponse,
  ProbeCatalogItem,
  TargetModel,
} from '../shared/types.js';
import { api, getStoredToken, setStoredToken } from './api.js';
import { AuthModal } from './components/AuthModal.js';
import { EvalRunnerView } from './components/EvalRunnerView.js';
import {
  GraphIcon,
  KeyIcon,
  LogsIcon,
  PlayIcon,
  ShieldIcon,
  UserIcon,
} from './components/Icons.js';
import { LogsView } from './components/LogsView.js';
import { OverviewView } from './components/OverviewView.js';
import { PqcVerifierView } from './components/PqcVerifierView.js';

type ActiveTab = 'overview' | 'eval' | 'logs' | 'verifier';

export const App: React.FC = () => {
  const [tab, setTab] = useState<ActiveTab>('overview');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [showAuthModal, setShowAuthModal] = useState(false);

  const [selectedModelId, setSelectedModelId] = useState('');
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [models, setModels] = useState<TargetModel[]>([]);
  const [runs, setRuns] = useState<EvalRun[]>([]);
  const [probes, setProbes] = useState<ProbeCatalogItem[]>([]);
  const [attestations, setAttestations] = useState<AttestationRecord[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [verifierBundle, setVerifierBundle] = useState<AttestationBundle | null>(null);

  const loadAll = useCallback(async (modelFilter: string) => {
    setLoading(true);
    setError(null);
    try {
      const [h, d, m, r, p, a] = await Promise.all([
        api.health(),
        api.dashboard(modelFilter || undefined),
        api.models(),
        api.runs(),
        api.probes(),
        api.attestations(),
      ]);
      setHealth(h);
      setDashboard(d);
      setModels(m.models);
      setRuns(r.runs);
      setProbes(p.probes);
      setAttestations(a.attestations);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll(selectedModelId);
  }, [loadAll, selectedModelId]);

  useEffect(() => {
    if (!getStoredToken()) return;
    api
      .me()
      .then((res) => setUser(res.user))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      });
  }, []);

  const handleDataChanged = useCallback(async () => {
    await loadAll(selectedModelId);
    setRefreshKey((k) => k + 1);
  }, [loadAll, selectedModelId]);

  function handleLogout(): void {
    setStoredToken(null);
    setUser(null);
  }

  function handleInspectBundleInVerifier(bundle: AttestationBundle): void {
    setVerifierBundle(bundle);
    setTab('verifier');
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <div className="brand-mark">
              <ShieldIcon size={16} />
            </div>
            <div className="brand-title">
              <span>AI-Render</span>
              <span className="brand-version">v2.0</span>
            </div>
          </div>

          <nav className="nav-tabs" aria-label="Workbench views">
            <button
              type="button"
              className={`nav-tab ${tab === 'overview' ? 'active' : ''}`}
              onClick={() => setTab('overview')}
            >
              <GraphIcon size={15} /> Overview
            </button>
            <button
              type="button"
              className={`nav-tab ${tab === 'eval' ? 'active' : ''}`}
              onClick={() => setTab('eval')}
            >
              <PlayIcon size={14} /> Run Red-Team Eval
            </button>
            <button
              type="button"
              className={`nav-tab ${tab === 'logs' ? 'active' : ''}`}
              onClick={() => setTab('logs')}
            >
              <LogsIcon size={15} /> Adversarial Logs
            </button>
            <button
              type="button"
              className={`nav-tab ${tab === 'verifier' ? 'active' : ''}`}
              onClick={() => setTab('verifier')}
            >
              <KeyIcon size={15} /> PQC Bundle Verifier
            </button>
          </nav>

          <div className="topbar-right">
            {health && (
              <div
                className="pqc-pill"
                title={`CNSA 2.0 Signer: ${health.pqc.algorithm} (${health.pqc.standard}) + ${health.pqc.hashAlgorithm}`}
              >
                <span className="pqc-dot" />
                <span>{health.pqc.algorithm}</span>
                <span style={{ color: 'var(--text-muted)' }}>·</span>
                <span>{health.pqc.keyFingerprint.slice(0, 10)}</span>
              </div>
            )}

            {user ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span className="badge" title={user.email}>
                  <UserIcon size={12} />
                  {user.name} · <strong style={{ color: 'var(--accent)' }}>{user.role}</strong>
                </span>
                <button type="button" className="btn btn-sm" onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setShowAuthModal(true)}
              >
                <UserIcon size={13} /> Sign In
              </button>
            )}
          </div>
        </div>
      </header>

      <main className="main-container">
        {tab === 'overview' && (
          <OverviewView
            dashboard={dashboard}
            models={models}
            selectedModelId={selectedModelId}
            onSelectModelId={setSelectedModelId}
            loading={loading}
            error={error}
            onNavigateEval={() => setTab('eval')}
          />
        )}

        {tab === 'eval' && (
          <EvalRunnerView
            user={user}
            models={models}
            runs={runs}
            probes={probes}
            onOpenAuth={() => setShowAuthModal(true)}
            onDataChanged={handleDataChanged}
            onInspectBundleInVerifier={handleInspectBundleInVerifier}
          />
        )}

        {tab === 'logs' && <LogsView models={models} refreshKey={refreshKey} />}

        {tab === 'verifier' && (
          <PqcVerifierView attestations={attestations} incomingBundle={verifierBundle} />
        )}
      </main>

      {showAuthModal && (
        <AuthModal
          onClose={() => setShowAuthModal(false)}
          onAuthenticated={(u) => setUser(u)}
        />
      )}
    </div>
  );
};
