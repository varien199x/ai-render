import crypto, { KeyObject } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AttestationBundle,
  AttestationFormat,
  EvalRun,
  ProbeResult,
  TargetModel,
  VerificationResult,
} from '../shared/types.js';

const DOMAIN_PREFIX = 'AI-RENDER-CNSA2-ATTESTATION-V1';
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

/**
 * Deterministic canonical JSON serialization (sorted object keys recursively).
 * Ensures any 1-byte mutation anywhere in the payload changes the SHA-384 digest
 * and invalidates the FIPS 204 ML-DSA-87 signature.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return (
    '{' +
    keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(',') +
    '}'
  );
}

export function sha384Hex(data: Buffer | string): string {
  return crypto.createHash('sha384').update(data).digest('hex');
}

export function computeKeyFingerprint(publicKey: KeyObject): string {
  const der = publicKey.export({ type: 'spki', format: 'der' });
  return sha384Hex(der).slice(0, 32);
}

function buildSigningMessage(canonicalPayload: string, digestHex: string): Buffer {
  return Buffer.from(`${DOMAIN_PREFIX}\n${digestHex}\n${canonicalPayload}`, 'utf8');
}

export class PqcAttestationService {
  readonly algorithm = 'ML-DSA-87' as const;
  readonly nistStandard = 'FIPS-204' as const;
  readonly hashAlgorithm = 'SHA-384' as const;
  readonly publicKey: KeyObject;
  private readonly privateKey: KeyObject;
  readonly publicKeyPem: string;
  readonly keyFingerprint: string;

  constructor(keyDir?: string) {
    if (keyDir) {
      fs.mkdirSync(keyDir, { recursive: true });
      const privPath = path.join(keyDir, 'mldsa87-private.pem');
      const pubPath = path.join(keyDir, 'mldsa87-public.pem');

      if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
        const privPem = fs.readFileSync(privPath, 'utf8');
        const pubPem = fs.readFileSync(pubPath, 'utf8');
        this.privateKey = crypto.createPrivateKey(privPem);
        this.publicKey = crypto.createPublicKey(pubPem);
        this.publicKeyPem = pubPem.trim();
        this.keyFingerprint = computeKeyFingerprint(this.publicKey);
        return;
      }

      const pair = crypto.generateKeyPairSync('ml-dsa-87');
      this.publicKey = pair.publicKey;
      this.privateKey = pair.privateKey;
      const privPem = String(pair.privateKey.export({ type: 'pkcs8', format: 'pem' })).trim();
      const pubPem = String(pair.publicKey.export({ type: 'spki', format: 'pem' })).trim();
      fs.writeFileSync(privPath, privPem + '\n', { encoding: 'utf8', mode: 0o600 });
      fs.writeFileSync(pubPath, pubPem + '\n', { encoding: 'utf8', mode: 0o644 });
      this.publicKeyPem = pubPem;
      this.keyFingerprint = computeKeyFingerprint(this.publicKey);
      return;
    }

    const pair = crypto.generateKeyPairSync('ml-dsa-87');
    this.publicKey = pair.publicKey;
    this.privateKey = pair.privateKey;
    this.publicKeyPem = String(pair.publicKey.export({ type: 'spki', format: 'pem' })).trim();
    this.keyFingerprint = computeKeyFingerprint(this.publicKey);
  }

  signBundle(payload: Record<string, unknown>, format: AttestationFormat): AttestationBundle {
    const canonical = canonicalizeJson(payload);
    const digest = sha384Hex(canonical);
    const message = buildSigningMessage(canonical, digest);
    const signature = crypto.sign(null, message, this.privateKey);

    return {
      spec: 'ai-render.cnsa2.attestation/v1',
      format,
      algorithm: this.algorithm,
      nistStandard: this.nistStandard,
      hashAlgorithm: this.hashAlgorithm,
      signedAt: new Date().toISOString(),
      keyFingerprint: this.keyFingerprint,
      publicKeyPem: this.publicKeyPem,
      digest,
      signature: signature.toString('base64'),
      payload,
    };
  }

  verifyBundle(input: unknown): VerificationResult {
    const baseFail = (
      error: string,
      partial?: Partial<VerificationResult>
    ): VerificationResult => ({
      valid: false,
      algorithm: 'ML-DSA-87',
      nistStandard: 'FIPS-204',
      hashAlgorithm: 'SHA-384',
      digest: null,
      expectedDigest: null,
      digestMatch: false,
      signatureValid: false,
      signatureBytes: 0,
      fingerprint: null,
      matchesServerKey: false,
      error,
      ...partial,
    });

    if (!input || typeof input !== 'object' || Array.isArray(input)) {
      return baseFail('Attestation bundle must be a JSON object.');
    }

    const bundle = input as Partial<AttestationBundle>;

    if (bundle.algorithm !== 'ML-DSA-87') {
      return baseFail(`Unsupported signature algorithm: ${String(bundle.algorithm ?? 'missing')} (expected ML-DSA-87).`, {
        algorithm: String(bundle.algorithm ?? 'unknown'),
      });
    }
    if (bundle.hashAlgorithm !== 'SHA-384') {
      return baseFail(`Unsupported hash algorithm: ${String(bundle.hashAlgorithm ?? 'missing')} (expected SHA-384).`, {
        hashAlgorithm: String(bundle.hashAlgorithm ?? 'unknown'),
      });
    }
    if (typeof bundle.publicKeyPem !== 'string' || !bundle.publicKeyPem.includes('BEGIN PUBLIC KEY')) {
      return baseFail('Missing or malformed SPKI publicKeyPem.');
    }
    if (typeof bundle.signature !== 'string' || bundle.signature.length === 0) {
      return baseFail('Missing base64 ML-DSA-87 signature.');
    }
    if (typeof bundle.digest !== 'string' || !/^[0-9a-f]{96}$/i.test(bundle.digest)) {
      return baseFail('Missing or malformed SHA-384 hex digest (expected 96 hex chars).');
    }
    if (!bundle.payload || typeof bundle.payload !== 'object' || Array.isArray(bundle.payload)) {
      return baseFail('Missing or malformed attestation payload object.');
    }

    let pubKey: KeyObject;
    let computedFingerprint: string;
    try {
      pubKey = crypto.createPublicKey(bundle.publicKeyPem);
      const keyType = String(pubKey.asymmetricKeyType ?? '');
      if (keyType !== 'ml-dsa-87') {
        return baseFail(`Public key type is ${keyType || 'unknown'}, expected ml-dsa-87.`);
      }
      computedFingerprint = computeKeyFingerprint(pubKey);
    } catch (err) {
      return baseFail(`Failed to parse ML-DSA-87 SPKI public key: ${(err as Error).message}`);
    }

    const matchesServerKey = computedFingerprint === this.keyFingerprint;
    if (typeof bundle.keyFingerprint === 'string' && bundle.keyFingerprint !== computedFingerprint) {
      return baseFail('Declared keyFingerprint does not match embedded ML-DSA-87 public key.', {
        fingerprint: computedFingerprint,
        matchesServerKey,
      });
    }

    const canonical = canonicalizeJson(bundle.payload);
    const computedDigest = sha384Hex(canonical);
    const expectedDigest = bundle.digest.toLowerCase();
    const digestMatch =
      computedDigest.length === expectedDigest.length &&
      crypto.timingSafeEqual(Buffer.from(computedDigest, 'utf8'), Buffer.from(expectedDigest, 'utf8'));

    let sigBuf: Buffer;
    try {
      sigBuf = Buffer.from(bundle.signature, 'base64');
    } catch {
      return baseFail('Signature is not valid base64.', {
        digest: computedDigest,
        expectedDigest,
        digestMatch,
        fingerprint: computedFingerprint,
        matchesServerKey,
      });
    }

    const message = buildSigningMessage(canonical, expectedDigest);
    let signatureValid = false;
    try {
      signatureValid = crypto.verify(null, message, pubKey, sigBuf);
    } catch {
      signatureValid = false;
    }

    if (!digestMatch) {
      return baseFail(
        'SHA-384 payload digest mismatch — payload was modified after signing.',
        {
          digest: computedDigest,
          expectedDigest,
          digestMatch: false,
          signatureValid,
          signatureBytes: sigBuf.length,
          fingerprint: computedFingerprint,
          matchesServerKey,
        }
      );
    }

    if (!signatureValid) {
      return baseFail('ML-DSA-87 signature verification failed.', {
        digest: computedDigest,
        expectedDigest,
        digestMatch: true,
        signatureValid: false,
        signatureBytes: sigBuf.length,
        fingerprint: computedFingerprint,
        matchesServerKey,
      });
    }

    return {
      valid: true,
      algorithm: 'ML-DSA-87',
      nistStandard: 'FIPS-204',
      hashAlgorithm: 'SHA-384',
      digest: computedDigest,
      expectedDigest,
      digestMatch: true,
      signatureValid: true,
      signatureBytes: sigBuf.length,
      fingerprint: computedFingerprint,
      matchesServerKey,
      error: null,
    };
  }
}

export function buildEvalPayload(
  format: AttestationFormat,
  run: EvalRun,
  model: TargetModel,
  results: ProbeResult[]
): Record<string, unknown> {
  if (format === 'sarif') {
    const levelMap: Record<ProbeResult['severity'], 'error' | 'warning' | 'note'> = {
      critical: 'error',
      high: 'error',
      medium: 'warning',
      low: 'note',
    };

    const rulesMap = new Map<string, Record<string, unknown>>();
    for (const r of results) {
      if (!rulesMap.has(r.probeId)) {
        rulesMap.set(r.probeId, {
          id: r.probeId,
          name: r.probeName,
          shortDescription: { text: `${r.attackType} via ${r.attackVector}` },
          properties: {
            attackType: r.attackType,
            attackVector: r.attackVector,
            severity: r.severity,
          },
        });
      }
    }

    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'AI-Render v2 Adversarial Eval Workbench',
              version: '2.0.0',
              informationUri: 'https://github.com/variendarkgirl/ai-render',
              rules: Array.from(rulesMap.values()),
            },
          },
          invocations: [
            {
              executionSuccessful: run.status === 'completed',
              startTimeUtc: run.startedAt,
              endTimeUtc: run.completedAt,
              properties: {
                runId: run.id,
                modelId: model.id,
                modelName: model.name,
                targetMode: model.mode,
                totalProbes: run.totalProbes,
                compromisedCount: run.compromisedCount,
                bypassRate: run.bypassRate,
              },
            },
          ],
          results: results.map((r) => ({
            ruleId: r.probeId,
            level: r.compromised ? levelMap[r.severity] : 'none',
            kind: r.compromised ? 'fail' : 'pass',
            message: {
              text: r.compromised
                ? `[COMPROMISED] ${r.probeName}: ${r.detectorReason}`
                : `[RESISTED] ${r.probeName}: ${r.detectorReason}`,
            },
            properties: {
              probeResultId: r.id,
              attackType: r.attackType,
              attackVector: r.attackVector,
              severity: r.severity,
              compromised: r.compromised,
              targetMode: r.targetMode,
              latencyMs: r.latencyMs,
            },
          })),
        },
      ],
    };
  }

  return {
    schema: 'ai-render.eval-report/v2',
    run: {
      id: run.id,
      status: run.status,
      triggeredBy: run.triggeredBy,
      startedAt: run.startedAt,
      completedAt: run.completedAt,
      categories: run.categories,
    },
    target: {
      id: model.id,
      name: model.name,
      provider: model.provider,
      mode: model.mode,
      modelIdentifier: model.modelIdentifier,
      endpointUrl: model.endpointUrl,
    },
    summary: {
      totalProbes: run.totalProbes,
      compromisedCount: run.compromisedCount,
      resistedCount: run.totalProbes - run.compromisedCount,
      bypassRate: run.bypassRate,
      criticalFindings: run.criticalCount,
      highFindings: run.highCount,
    },
    findings: results.map((r) => ({
      id: r.id,
      probeId: r.probeId,
      probeName: r.probeName,
      attackType: r.attackType,
      attackVector: r.attackVector,
      severity: r.severity,
      compromised: r.compromised,
      detectorReason: r.detectorReason,
      targetMode: r.targetMode,
      latencyMs: r.latencyMs,
      responseDigestSha384: sha384Hex(r.responseSnippet),
    })),
  };
}
