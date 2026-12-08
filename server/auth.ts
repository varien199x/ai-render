import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { IncomingMessage } from 'node:http';
import type { AuthUser, UserRole } from '../shared/types.js';

const SCRYPT_KEYLEN = 64;
const TOKEN_TTL_SECONDS = 60 * 60 * 12; // 12 hours

interface TokenPayload {
  sub: string;
  email: string;
  role: UserRole;
  iat: number;
  exp: number;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  if (!salt || !keyHex) return false;
  try {
    const derived = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
    const expected = Buffer.from(keyHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function loadOrCreateAuthSecret(dataDir?: string, explicitSecret?: string): string {
  if (explicitSecret && explicitSecret.length >= 16) return explicitSecret;
  if (process.env.AIRENDER_AUTH_SECRET && process.env.AIRENDER_AUTH_SECRET.length >= 16) {
    return process.env.AIRENDER_AUTH_SECRET;
  }
  if (dataDir) {
    fs.mkdirSync(dataDir, { recursive: true });
    const secretPath = path.join(dataDir, 'auth-hmac-secret.key');
    if (fs.existsSync(secretPath)) {
      const existing = fs.readFileSync(secretPath, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
    const generated = crypto.randomBytes(48).toString('hex');
    fs.writeFileSync(secretPath, generated + '\n', { encoding: 'utf8', mode: 0o600 });
    return generated;
  }
  return crypto.randomBytes(48).toString('hex');
}

function signTokenData(encodedPayload: string, secret: string): string {
  return crypto
    .createHmac('sha384', secret)
    .update(encodedPayload)
    .digest('base64url');
}

export function issueBearerToken(user: AuthUser, secret: string): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: TokenPayload = {
    sub: user.id,
    email: user.email,
    role: user.role,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS,
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = signTokenData(encodedPayload, secret);
  return `${encodedPayload}.${signature}`;
}

export function verifyBearerToken(token: string, secret: string): TokenPayload | null {
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== token.lastIndexOf('.')) return null;

  const encodedPayload = token.slice(0, dotIdx);
  const providedSig = token.slice(dotIdx + 1);
  if (!encodedPayload || !providedSig) return null;

  const expectedSig = signTokenData(encodedPayload, secret);
  const providedBuf = Buffer.from(providedSig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (providedBuf.length !== expectedBuf.length) return null;
  if (!crypto.timingSafeEqual(providedBuf, expectedBuf)) return null;

  try {
    const decoded = JSON.parse(
      Buffer.from(encodedPayload, 'base64url').toString('utf8')
    ) as TokenPayload;
    if (!decoded.sub || !decoded.email || !decoded.role || typeof decoded.exp !== 'number') {
      return null;
    }
    if (decoded.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function extractBearerToken(req: IncomingMessage): string | null {
  const header = req.headers.authorization;
  if (!header || typeof header !== 'string') return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1].trim() : null;
}

export function hasAllowedRole(user: AuthUser | null, allowedRoles: UserRole[]): boolean {
  if (!user) return false;
  return allowedRoles.includes(user.role);
}

/**
 * Security invariant (fixes v1 mass-assignment vulnerability):
 * Public registration ALWAYS assigns role = 'viewer' regardless of client payload.
 */
export const PUBLIC_REGISTRATION_ROLE: UserRole = 'viewer';
