/**
 * Offline prepaid access passes. No network, custody, or payment settlement is performed.
 * Passes are signed with Ed25519 and can be verified by a customer-side verifier.
 */
import { createPrivateKey, createPublicKey, sign, verify, KeyObject } from 'node:crypto';

const PREFIX = 'mcpguard-prepaid-v1.';

function canonicalJson(value) {
  return JSON.stringify(value);
}

function encode(value) {
  return Buffer.from(typeof value === 'string' ? value : canonicalJson(value)).toString('base64url');
}

function decode(value) {
  return JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
}

export function createPrepaidPass({ passId, units, expiresAt, network = 'eip155:8453', amountAtomic = '5000000', issuedAt = new Date().toISOString() }, privateKey) {
  if (!passId || !/^[A-Za-z0-9_-]{8,128}$/.test(passId)) throw new Error('passId must be 8-128 URL-safe characters');
  if (!Number.isInteger(units) || units < 1) throw new Error('units must be a positive integer');
  if (!expiresAt || Number.isNaN(Date.parse(expiresAt))) throw new Error('expiresAt must be an ISO date');
  if (Date.parse(expiresAt) <= Date.parse(issuedAt)) throw new Error('expiresAt must be after issuedAt');
  if (!/^\d+$/.test(String(amountAtomic))) throw new Error('amountAtomic must be an integer string');
  const payload = { version: 1, product: 'mcpguard-pro-pass', passId, units, amountAtomic: String(amountAtomic), network, issuedAt, expiresAt };
  const key = privateKey instanceof KeyObject ? privateKey : createPrivateKey(privateKey);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('privateKey must be Ed25519');
  const signature = sign(null, Buffer.from(canonicalJson(payload)), key);
  return `${PREFIX}${encode(payload)}.${signature.toString('base64url')}`;
}

export function verifyPrepaidPass(token, publicKey, { now = new Date() } = {}) {
  try {
    if (typeof token !== 'string' || !token.startsWith(PREFIX)) return { valid: false, reason: 'Invalid pass prefix' };
    const parts = token.slice(PREFIX.length).split('.');
    if (parts.length !== 2) return { valid: false, reason: 'Malformed pass' };
    const payload = decode(parts[0]);
    const key = publicKey instanceof KeyObject ? publicKey : createPublicKey(publicKey);
    const signatureValid = verify(null, Buffer.from(canonicalJson(payload)), key, Buffer.from(parts[1], 'base64url'));
    if (!signatureValid) return { valid: false, reason: 'Invalid signature' };
    if (payload.version !== 1 || payload.product !== 'mcpguard-pro-pass') return { valid: false, reason: 'Unsupported pass' };
    if (new Date(now).getTime() >= Date.parse(payload.expiresAt)) return { valid: false, reason: 'Pass expired', payload };
    return { valid: true, payload };
  } catch (error) {
    return { valid: false, reason: `Invalid pass: ${error.message}` };
  }
}

export { PREFIX as PREPAID_PASS_PREFIX };
