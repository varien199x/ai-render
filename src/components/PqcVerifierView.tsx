import React, { useEffect, useState } from 'react';
import type {
  AttestationBundle,
  AttestationRecord,
  VerificationResult,
} from '../../shared/types.js';
import { api, downloadJsonFile, formatTimestamp } from '../api.js';
import {
  AlertIcon,
  CheckCircleIcon,
  DownloadIcon,
  RefreshIcon,
  ShieldIcon,
} from './Icons.js';

interface Props {
  attestations: AttestationRecord[];
  incomingBundle: AttestationBundle | null;
}

function tamperOneField(bundle: AttestationBundle): { mutated: AttestationBundle; note: string } {
  const clone = JSON.parse(JSON.stringify(bundle)) as AttestationBundle;
  const payload = clone.payload;

  if (payload && typeof payload === 'object') {
    const summary = payload.summary as Record<string, unknown> | undefined;
    if (summary && typeof summary.compromisedCount === 'number') {
      const prev = summary.compromisedCount;
      summary.compromisedCount = prev === 0 ? 1 : 0;
      return {
        mutated: clone,
        note: `Tampered payload.summary.compromisedCount (${prev} -> ${summary.compromisedCount})`,
      };
    }

    const runs = payload.runs as Array<Record<string, unknown>> | undefined;
    if (Array.isArray(runs) && runs[0]) {
      const inv = runs[0].invocations as Array<Record<string, unknown>> | undefined;
      const props = inv?.[0]?.properties as Record<string, unknown> | undefined;
      if (props && typeof props.compromisedCount === 'number') {
        const prev = props.compromisedCount;
        props.compromisedCount = prev === 0 ? 1 : 0;
        return {
          mutated: clone,
          note: `Tampered SARIF payload.runs[0].invocations[0].properties.compromisedCount (${prev} -> ${props.compromisedCount})`,
        };
      }
    }

    payload._tampered = true;
    return { mutated: clone, note: 'Injected payload._tampered = true' };
  }

  return { mutated: clone, note: 'Mutated bundle payload' };
}

export const PqcVerifierView: React.FC<Props> = ({ attestations, incomingBundle }) => {
  const [selectedAttestationId, setSelectedAttestationId] = useState<string>('');
  const [rawJson, setRawJson] = useState<string>('');
  const [cleanSnapshot, setCleanSnapshot] = useState<string>('');
  const [tamperNote, setTamperNote] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [result, setResult] = useState<VerificationResult | null>(null);

  async function runVerification(jsonText: string): Promise<void> {
    setParseError(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText);
    } catch (err) {
      setResult(null);
      setParseError(`Invalid JSON: ${(err as Error).message}`);
      return;
    }

    setVerifying(true);
    try {
      const res = await api.verifyAttestation(parsed);
      setResult(res);
    } catch (err) {
      setParseError((err as Error).message);
      setResult(null);
    } finally {
      setVerifying(false);
    }
  }

  useEffect(() => {
    if (incomingBundle) {
      const formatted = JSON.stringify(incomingBundle, null, 2);
      setRawJson(formatted);
      setCleanSnapshot(formatted);
      setTamperNote(null);
      void runVerification(formatted);
      return;
    }

    if (!rawJson && attestations.length > 0) {
      const first = attestations[0];
      setSelectedAttestationId(first.id);
      const formatted = JSON.stringify(first.bundle, null, 2);
      setRawJson(formatted);
      setCleanSnapshot(formatted);
      setTamperNote(null);
      void runVerification(formatted);
    }
  }, [incomingBundle, attestations]);

  function handleSelectStored(id: string): void {
    setSelectedAttestationId(id);
    const rec = attestations.find((a) => a.id === id);
    if (!rec) return;
    const formatted = JSON.stringify(rec.bundle, null, 2);
    setRawJson(formatted);
    setCleanSnapshot(formatted);
    setTamperNote(null);
    void runVerification(formatted);
  }

  function handleSimulateTamper(): void {
    setParseError(null);
    try {
      const parsed = JSON.parse(rawJson) as AttestationBundle;
      const { mutated, note } = tamperOneField(parsed);
      const nextText = JSON.stringify(mutated, null, 2);
      setRawJson(nextText);
      setTamperNote(note);
      void runVerification(nextText);
    } catch (err) {
      setParseError(`Cannot tamper invalid JSON: ${(err as Error).message}`);
    }
  }

  function handleRestoreClean(): void {
    if (!cleanSnapshot) return;
    setRawJson(cleanSnapshot);
    setTamperNote(null);
    void runVerification(cleanSnapshot);
  }

  function handleDownload(): void {
    try {
      const parsed = JSON.parse(rawJson);
      downloadJsonFile('airender-attestation-bundle.mldsa87.json', parsed);
    } catch {
      setParseError('Fix JSON syntax before downloading.');
    }
  }

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">CNSA 2.0 PQC Bundle Verifier</h1>
          <p className="section-subtitle">
            Cryptographically verify NIST FIPS 204 <span className="mono">ML-DSA-87</span>{' '}
            signatures and <span className="mono">SHA-384</span> canonical payload digests against{' '}
            <span className="mono">POST /api/attestations/verify</span>.
          </p>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <select
            className="select"
            style={{ width: 290 }}
            value={selectedAttestationId}
            onChange={(e) => handleSelectStored(e.target.value)}
            aria-label="Load stored attestation bundle"
          >
            <option value="">Load Stored Attestation ({attestations.length})</option>
            {attestations.map((a) => (
              <option key={a.id} value={a.id}>
                {a.modelName ?? a.runId} · {a.format.toUpperCase()} · {formatTimestamp(a.createdAt)}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="grid-verifier">
        {/* Left JSON Input Panel */}
        <div className="panel">
          <div className="panel-header">
            <h3 className="panel-title">Attestation Bundle (JSON / SARIF 2.1.0)</h3>
            <div style={{ display: 'flex', gap: 7, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={verifying || !rawJson.trim()}
                onClick={() => void runVerification(rawJson)}
              >
                <ShieldIcon size={13} />
                {verifying ? 'Verifying...' : 'Verify ML-DSA-87'}
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={verifying || !rawJson.trim()}
                onClick={handleSimulateTamper}
              >
                <AlertIcon size={13} /> Simulate 1-Bit Tamper
              </button>
              {tamperNote && cleanSnapshot && (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={handleRestoreClean}
                >
                  <RefreshIcon size={13} /> Restore Original
                </button>
              )}
              <button type="button" className="btn btn-sm" onClick={handleDownload}>
                <DownloadIcon size={13} /> Download
              </button>
            </div>
          </div>

          {tamperNote && (
            <div className="alert alert-error" style={{ marginBottom: 10 }}>
              <AlertIcon size={15} />
              <span>
                <strong>Simulated Tamper Active:</strong> {tamperNote}. Signature was NOT re-issued.
              </span>
            </div>
          )}

          {parseError && (
            <div className="alert alert-error" style={{ marginBottom: 10 }}>
              <AlertIcon size={15} />
              <span>{parseError}</span>
            </div>
          )}

          <textarea
            className="textarea"
            rows={22}
            spellCheck={false}
            placeholder="Paste an AI-Render ML-DSA-87 attestation bundle here..."
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            aria-label="Attestation JSON bundle"
          />
        </div>

        {/* Right Verification Verdict Panel */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">Cryptographic Verification Verdict</h3>
            </div>

            {!result ? (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                Load a stored attestation or paste any signed bundle and click{' '}
                <strong>Verify ML-DSA-87</strong>.
              </div>
            ) : (
              <>
                <div
                  className={`alert ${result.valid ? 'alert-ok' : 'alert-error'}`}
                  style={{ marginBottom: 14, alignItems: 'center' }}
                >
                  {result.valid ? <CheckCircleIcon size={20} /> : <AlertIcon size={20} />}
                  <div>
                    <div style={{ fontWeight: 700, fontSize: 14 }}>
                      {result.valid
                        ? 'VERIFIED — Authentic CNSA 2.0 Attestation'
                        : 'INVALID — Verification Failed / Tampering Detected'}
                    </div>
                    <div style={{ fontSize: 12, marginTop: 2, opacity: 0.9 }}>
                      {result.valid
                        ? 'Canonical SHA-384 payload digest and 4,627-byte FIPS 204 ML-DSA-87 signature passed.'
                        : result.error}
                    </div>
                  </div>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">Signature Algorithm</span>
                    <span className="kv-val">
                      {result.algorithm} ({result.nistStandard})
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Hash Algorithm</span>
                    <span className="kv-val">{result.hashAlgorithm}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Digest Integrity</span>
                    <span
                      className="kv-val"
                      style={{ color: result.digestMatch ? 'var(--ok)' : 'var(--crit)' }}
                    >
                      {result.digestMatch ? 'MATCH' : 'MISMATCH'}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">ML-DSA-87 Signature</span>
                    <span
                      className="kv-val"
                      style={{ color: result.signatureValid ? 'var(--ok)' : 'var(--crit)' }}
                    >
                      {result.signatureValid ? 'VALID' : 'INVALID'} ({result.signatureBytes.toLocaleString()} B)
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Key Fingerprint</span>
                    <span className="kv-val">{result.fingerprint ?? '—'}</span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Local Signer Key Match</span>
                    <span
                      className="kv-val"
                      style={{ color: result.matchesServerKey ? 'var(--ok)' : 'var(--warn)' }}
                    >
                      {result.matchesServerKey ? 'Trusted Server Key' : 'External / Unmatched Key'}
                    </span>
                  </div>
                </div>

                <div style={{ marginTop: 14 }}>
                  <div className="field-label" style={{ marginBottom: 4 }}>
                    Computed SHA-384 Digest
                  </div>
                  <pre className="code-block" style={{ fontSize: 11 }}>
                    {result.digest ?? '—'}
                  </pre>
                </div>

                {!result.digestMatch && result.expectedDigest && (
                  <div style={{ marginTop: 10 }}>
                    <div className="field-label" style={{ marginBottom: 4, color: '#fca5a5' }}>
                      Declared Digest in Bundle (Mismatch)
                    </div>
                    <pre
                      className="code-block"
                      style={{ fontSize: 11, borderColor: 'rgba(239, 68, 68, 0.5)' }}
                    >
                      {result.expectedDigest}
                    </pre>
                  </div>
                )}
              </>
            )}
          </div>

          <div className="panel">
            <div className="panel-header">
              <h3 className="panel-title">2027 CNSA 2.0 Verification Contract</h3>
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)', lineHeight: 1.6 }}>
              Every attestation canonicalizes its JSON or SARIF 2.1.0 payload deterministically,
              computes a 384-bit <span className="mono">SHA-384</span> digest, and signs the
              domain-separated transcript with Node 24 native{' '}
              <span className="mono">ML-DSA-87</span> (NIST FIPS 204 Category 5). Modifying even a
              single digit in <span className="mono">compromisedCount</span> or any probe verdict
              breaks both digest equality and lattice signature verification.
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
