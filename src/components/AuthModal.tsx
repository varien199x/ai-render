import React, { useState } from 'react';
import type { AuthUser } from '../../shared/types.js';
import { api, setStoredToken } from '../api.js';
import { AlertIcon, CornerBrackets } from './Icons.js';

interface Props {
  onClose: () => void;
  onAuthenticated: (user: AuthUser) => void;
}

export const AuthModal: React.FC<Props> = ({ onClose, onAuthenticated }) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('admin@airender.local');
  const [password, setPassword] = useState('Admin!Render2027');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent): Promise<void> {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const resp =
        mode === 'login'
          ? await api.login(email, password)
          : await api.register(name, email, password);
      setStoredToken(resp.token);
      onAuthenticated(resp.user);
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card has-brackets" onClick={(e) => e.stopPropagation()}>
        <CornerBrackets />
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 16,
            paddingBottom: 10,
            borderBottom: '1px solid var(--border)',
          }}
        >
          <h2
            className="display"
            style={{
              margin: 0,
              fontSize: 17,
              fontWeight: 400,
              letterSpacing: '0.1em',
              textTransform: 'uppercase',
            }}
          >
            {mode === 'login' ? 'Sign In // AI-Render' : 'Register Viewer Account'}
          </h2>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div style={{ display: 'flex', gap: 8, marginBottom: 15 }}>
          <button
            type="button"
            className={`chip ${mode === 'login' ? 'on' : ''}`}
            style={{ flex: 1 }}
            onClick={() => {
              setMode('login');
              setError(null);
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`chip ${mode === 'register' ? 'on' : ''}`}
            style={{ flex: 1 }}
            onClick={() => {
              setMode('register');
              setEmail('');
              setPassword('');
              setError(null);
            }}
          >
            Register
          </button>
        </div>

        {mode === 'login' ? (
          <div className="alert alert-info" style={{ marginBottom: 14, fontSize: 12 }}>
            <div>
              <strong>Local Dev Admin Seed:</strong>{' '}
              <span className="mono">admin@airender.local</span> /{' '}
              <span className="mono">Admin!Render2027</span> (override via{' '}
              <span className="mono">AIRENDER_ADMIN_PASSWORD</span>)
            </div>
          </div>
        ) : (
          <div className="alert alert-info" style={{ marginBottom: 14, fontSize: 12 }}>
            <div>
              Public registration always assigns role <span className="mono">viewer</span>{' '}
              server-side (mass-assignment hardened).
            </div>
          </div>
        )}

        {error && (
          <div className="alert alert-error" style={{ marginBottom: 12 }}>
            <AlertIcon size={15} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit}>
          {mode === 'register' && (
            <div className="field">
              <label className="field-label">Full Name</label>
              <input
                className="input"
                required
                minLength={2}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Security Analyst"
              />
            </div>
          )}

          <div className="field">
            <label className="field-label">Email</label>
            <input
              className="input"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@example.com"
            />
          </div>

          <div className="field">
            <label className="field-label">Password</label>
            <input
              className="input"
              type="password"
              required
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Minimum 8 characters"
            />
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            style={{ width: '100%', marginTop: 6 }}
            disabled={submitting}
          >
            {submitting
              ? 'Authenticating...'
              : mode === 'login'
                ? 'Sign In (scrypt + HMAC-SHA-384)'
                : 'Create Viewer Account'}
          </button>
        </form>
      </div>
    </div>
  );
};
