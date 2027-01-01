// Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

/**
 * Signed requests to GTB (contract: demo-shop/SCHNITTSTELLE.md in the GTB repository).
 * GTB asks the person on the paired phone and answers with a UUID that only this site receives.
 */
import { createPrivateKey, randomBytes, sign } from 'node:crypto';

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const STATES = new Set(['OPEN', 'SCANNED', 'RETURN', 'APPROVED', 'DECLINED', 'EXPIRED', 'CANCELLED']);
/** What the seal register asks a new key to sign. */
const KEY_CHALLENGE = /^gtb-siegel-shop-key-v1:GS(?:-[0-9A-HJKMNP-TV-Z]{5}){4}:[A-Za-z0-9_-]{16,64}$/;

/** Opens the GTB app on the same phone. */
const APP_LINK = /^gtb-lab:\/\/open\?code=[A-Za-z0-9%-]{1,200}$/;

export const SEAL_ID = /^GS(-[0-9A-HJKMNP-TV-Z]{5}){4}$/;
export const isUuid = (value) => typeof value === 'string' && UUID.test(value);

const encode = (value) => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

/** A compact JWS with ES256 (RFC 7515). */
export function signJws(key, header, claims) {
  const input = `${encode({ alg: 'ES256', ...header })}.${encode(claims)}`;
  return `${input}.${sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
}

/** Signs nothing but a challenge of the seal register, so the key cannot be used for a foreign text. */
export function proveKey(privateKey, challenge) {
  if (!KEY_CHALLENGE.test(challenge)) throw new Error('This is not a check text of the GTB seal register.');
  return sign('sha256', Buffer.from(challenge), createPrivateKey(privateKey)).toString('base64');
}

export class Gtb {
  /** @param {{ origin: string, sealId: string, privateKey: string, fetch?: typeof fetch }} options */
  constructor({ origin, sealId, privateKey, fetch: request = fetch }) {
    this.origin = origin;
    this.sealId = sealId;
    this.key = createPrivateKey(privateKey);
    this.fetch = request;
  }

  /**
   * @param {string} back Path of the page to which the app returns on the same phone
   * @returns {Promise<{ request: string, qrPng: string, appLink?: string }>} an older GTB gives no link
   */
  async open(back) {
    const { request, qrPng, appLink } = await this.#call('open', { purpose: 'OWNER', person: true, back });
    if (!isUuid(request) || typeof qrPng !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(qrPng)) throw new Error('unexpected answer');
    return { request, qrPng, ...(typeof appLink === 'string' && APP_LINK.test(appLink) && { appLink }) };
  }

  async status(request) {
    const { state } = await this.#call('status', { request });
    if (!STATES.has(state)) throw new Error('unexpected answer');
    return state;
  }

  /**
   * Hands over the one-time code that the app gave to the browser. GTB relies on this site to have checked
   * that it is the browser which began.
   * @returns {Promise<boolean>} false for a wrong, late or used code
   */
  async takeReturn(request, code) {
    try {
      await this.#call('return', { request, code });
      return true;
    } catch (error) {
      if (error.status === 409) return false;
      throw error;
    }
  }

  /** The UUID of the person who approved. An older GTB answers without one, and then nobody gets in. */
  async person(request) {
    const { person } = await this.#call('redeem', { request });
    if (!isUuid(person)) throw new Error('GTB named no person');
    return person;
  }

  async cancel(request) {
    await this.#call('cancel', { request });
  }

  async #call(operation, claims) {
    const now = Math.floor(Date.now() / 1000);
    const response = await this.fetch(`${this.origin}/shop/v1/${operation}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/jose' },
      body: signJws(this.key, { typ: 'gtb-shop+jws', kid: this.sealId }, {
        ...claims, iss: this.sealId, aud: this.origin, op: operation, iat: now, exp: now + 60,
        jti: randomBytes(16).toString('base64url'),
      }),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    // GTB names no reason for 403: unknown or suspended seal, wrong key or a wrong clock.
    if (!response.ok) throw Object.assign(new Error(`${operation} answered ${response.status}`), { status: response.status });
    return response.json();
  }
}
