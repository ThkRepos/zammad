// Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

/**
 * A minimal OpenID Connect provider for exactly one client, Zammad. It has no accounts and no passwords:
 * GTB names the person, the main users decide on a page of their own who is let in.
 *
 * Zammad has no field for a client secret and is a public client, so PKCE (S256) binds each code to the
 * browser session that began. Only the authorization code flow exists. All state lives in memory for a few minutes,
 * so a restart only interrupts sign-ins that are running at that moment.
 */
import { createHash, generateKeyPairSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { signJws } from './gtb.mjs';
import { adminPage, page } from './page.mjs';
import { Refused } from './persons.mjs';

const LOGIN_SECONDS = 600;
const CODE_SECONDS = 60;
const TOKEN_SECONDS = 300;
/** A main user scans again after this time. */
const ADMIN_SECONDS = 1800;
const MAX_LOGINS = 1000;
/** GTB allows 64 open requests per seal, and each lives for a minute. */
const QR_PER_MINUTE = 40;
const BODY_LIMIT = 8192;
const COOKIE = '__Secure-gtb-login';
const ADMIN_COOKIE = '__Secure-gtb-admin';

const random = () => randomBytes(32).toString('base64url');
const sha256 = (value) => createHash('sha256').update(value).digest();
const same = (a, b) => timingSafeEqual(sha256(String(a)), sha256(String(b)));

/** Entries that end by themselves. The oldest gives way when the limit is reached. */
class Expiring extends Map {
  constructor(seconds) {
    super();
    this.milliseconds = seconds * 1000;
  }

  add(key, value) {
    const now = Date.now();
    for (const [old, entry] of this) {
      if (entry.until > now && this.size < MAX_LOGINS) break;
      this.delete(old);
    }
    this.set(key, { value, until: now + this.milliseconds });
  }

  find(key) {
    const entry = this.get(key);
    return entry && entry.until > Date.now() ? entry.value : undefined;
  }

  take(key) {
    const value = this.find(key);
    this.delete(key);
    return value;
  }
}

/**
 * @param {{ issuer: string, clientId: string, redirectUri: string,
 *   gtb: import('./gtb.mjs').Gtb, people: import('./persons.mjs').People, log?: Console }} options
 */
export function createProvider({ issuer, clientId, redirectUri, gtb, people, log = console }) {
  const base = new URL(issuer).pathname.replace(/\/$/, '');
  const { origin } = new URL(issuer);
  const keys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const kid = random().slice(0, 16);
  const logins = new Expiring(LOGIN_SECONDS);
  const codes = new Expiring(CODE_SECONDS);
  const tokens = new Expiring(TOKEN_SECONDS);
  const admins = new Expiring(ADMIN_SECONDS);
  let window = { minute: 0, count: 0 };

  const discovery = {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['ES256'],
    token_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: ['openid', 'profile'],
    claims_supported: ['sub', 'name', 'preferred_username'],
  };

  function authorize(req, res, query) {
    // Nothing is sent back to an address that is not the configured one.
    if (query.get('client_id') !== clientId || query.get('redirect_uri') !== redirectUri) return text(res, 400, 'Unknown client');
    const challenge = query.get('code_challenge') ?? '';
    if (query.get('response_type') !== 'code' || query.get('code_challenge_method') !== 'S256'
      || !/^[A-Za-z0-9_-]{43}$/.test(challenge) || !(query.get('scope') ?? '').split(' ').includes('openid')) {
      return text(res, 400, 'Unsupported request');
    }
    const id = random();
    logins.add(id, { challenge, state: query.get('state'), nonce: query.get('nonce'), request: null });
    res.setHeader('Set-Cookie', cookie(COOKIE, id, LOGIN_SECONDS));
    html(res, page);
  }

  const cookie = (name, value, seconds) => `${name}=${value}; Path=${base || '/'}; Max-Age=${seconds}; HttpOnly; Secure; SameSite=Strict`;
  const cookieOf = (req, name) => new RegExp(`(?:^|;\\s*)${name}=([A-Za-z0-9_-]{43})(?:;|$)`).exec(req.headers.cookie ?? '')?.[1];

  /** The QR code shows the request ID to everybody who sees the screen. Only the cookie of this browser leads to its result. */
  const loginOf = (req) => {
    const id = cookieOf(req, COOKIE);
    return { id, login: id && logins.find(id) };
  };

  async function qr(req, res) {
    const { login } = loginOf(req);
    if (!login) return json(res, 410, {});
    const minute = Math.floor(Date.now() / 60_000);
    if (window.minute !== minute) window = { minute, count: 0 };
    if (++window.count > QR_PER_MINUTE) return json(res, 429, {});
    const previous = login.request;
    login.request = null;
    login.uuid = null;
    // Without an answer the old request runs out at GTB within minutes.
    if (previous) await gtb.cancel(previous).catch(() => undefined);
    const { request, qrPng, appLink } = await gtb.open(`${base}/${login.admin ? 'admin' : 'return'}`);
    login.request = request;
    json(res, 200, { state: 'OPEN', qrPng, appLink });
  }

  /** The app has opened this page after an approval on the same phone. Its code counts only with the cookie of the browser that began. */
  async function comeBack(req, res) {
    const { id, login } = loginOf(req);
    let code;
    try { ({ code } = JSON.parse(await body(req))); } catch { return json(res, 400, {}); }
    if (typeof code !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(code)) return json(res, 400, {});
    if (!login?.request) return json(res, 410, {});
    login.returning = true;
    try {
      if (!await gtb.takeReturn(login.request, code)) return json(res, 410, {});
      await advance(res, id, login);
    } finally {
      login.returning = false;
    }
  }

  async function state(req, res) {
    const { id, login } = loginOf(req);
    if (!login?.request && !login?.uuid) return json(res, 410, {});
    // The first tab must not take the result away from the tab that the app has opened.
    if (login.returning) return json(res, 200, { state: 'RETURN' });
    await advance(res, id, login);
  }

  async function advance(res, id, login) {
    if (!login.uuid) {
      const { request } = login;
      const current = await gtb.status(request);
      if (current !== 'APPROVED') return json(res, 200, { state: current });
      const person = await gtb.person(request);
      if (login.request !== request) return json(res, 410, {});
      login.request = null;
      login.uuid = person;
    }
    const { uuid } = login;
    if (login.admin) return adminSignIn(res, id, uuid);
    if (people.name(uuid) === null) {
      // The page keeps asking, so the person gets in as soon as a main user agrees.
      const known = people.meet(uuid);
      if (!login.reported) log.warn(`sign-in refused, person is ${known.toLowerCase()}: ${uuid}`);
      login.reported = true;
      return json(res, 200, { state: known, person: uuid });
    }
    // One approval gives one code, even if the page asks twice at the same time.
    if (!logins.take(id)) return json(res, 410, {});
    const code = random();
    codes.add(code, { uuid, challenge: login.challenge, nonce: login.nonce });
    const target = new URL(redirectUri);
    target.searchParams.set('code', code);
    if (login.state !== null) target.searchParams.set('state', login.state);
    json(res, 200, { state: 'APPROVED', location: target.href });
  }

  async function token(req, res) {
    const form = new URLSearchParams(await body(req));
    // Zammad 7.3 also sends a Basic header without a secret, which proves nothing and is ignored.
    if (form.get('client_id') !== clientId) return json(res, 401, { error: 'invalid_client' });
    if (form.get('grant_type') !== 'authorization_code') return json(res, 400, { error: 'unsupported_grant_type' });
    const grant = codes.take(form.get('code') ?? '');
    const verifier = form.get('code_verifier') ?? '';
    if (!grant || form.get('redirect_uri') !== redirectUri || !same(sha256(verifier).toString('base64url'), grant.challenge)) {
      return json(res, 400, { error: 'invalid_grant' });
    }
    const name = people.name(grant.uuid);
    if (name === null) return json(res, 400, { error: 'invalid_grant' });
    const now = Math.floor(Date.now() / 1000);
    const access = random();
    tokens.add(access, { sub: grant.uuid, name, preferred_username: name });
    log.info(`sign-in: ${grant.uuid}`);
    json(res, 200, {
      access_token: access, token_type: 'Bearer', expires_in: TOKEN_SECONDS, scope: 'openid profile',
      id_token: signJws(keys.privateKey, { typ: 'JWT', kid }, {
        iss: issuer, sub: grant.uuid, aud: clientId, iat: now, exp: now + TOKEN_SECONDS,
        ...(grant.nonce === null ? {} : { nonce: grant.nonce }),
      }),
    });
  }

  function userinfo(req, res) {
    const claims = tokens.find(/^Bearer ([A-Za-z0-9_-]{43})$/i.exec(req.headers.authorization ?? '')?.[1]);
    if (claims) return json(res, 200, claims);
    res.setHeader('WWW-Authenticate', 'Bearer error="invalid_token"');
    json(res, 401, { error: 'invalid_token' });
  }

  function adminSignIn(res, id, uuid) {
    logins.delete(id);
    if (!people.isAdmin(uuid)) {
      log.warn(`main user page refused: ${uuid}`);
      return json(res, 200, { state: 'NOADMIN' });
    }
    const session = random();
    admins.add(session, uuid);
    log.info(`main user signed in: ${uuid}`);
    res.setHeader('Set-Cookie', cookie(ADMIN_COOKIE, session, ADMIN_SECONDS));
    json(res, 200, { state: 'ADMIN' });
  }

  function adminLogin(req, res) {
    if (req.headers.origin !== origin) return json(res, 403, {});
    const id = random();
    logins.add(id, { admin: true, request: null });
    res.setHeader('Set-Cookie', cookie(COOKIE, id, LOGIN_SECONDS));
    json(res, 200, {});
  }

  /** Asked again for every step, so a main user who is blocked loses the page at once. */
  const asAdmin = (step) => async (req, res) => {
    if (req.headers.origin !== origin) return json(res, 403, {});
    const uuid = admins.find(cookieOf(req, ADMIN_COOKIE));
    if (!uuid || !people.isAdmin(uuid)) return json(res, 401, {});
    await step(req, res, uuid);
  };

  const list = (res, me) => json(res, 200, { me, people: people.list() });

  async function adminChange(req, res, me) {
    let wanted;
    try { wanted = JSON.parse(await body(req)); } catch { return json(res, 400, {}); }
    const { person, action, name } = wanted ?? {};
    try {
      people.change(person, action, name);
    } catch (error) {
      if (!(error instanceof Refused)) throw error;
      return json(res, 409, { error: error.message });
    }
    log.info(`main user ${me}: ${action} ${person}`);
    list(res, me);
  }

  function adminLogout(req, res) {
    admins.delete(cookieOf(req, ADMIN_COOKIE));
    res.setHeader('Set-Cookie', cookie(ADMIN_COOKIE, '', 0));
    json(res, 200, {});
  }

  const routes = {
    'GET /.well-known/openid-configuration': (req, res) => json(res, 200, discovery),
    'GET /jwks': (req, res) => json(res, 200, { keys: [{ ...keys.publicKey.export({ format: 'jwk' }), kid, alg: 'ES256', use: 'sig' }] }),
    'GET /health': (req, res) => json(res, 200, { ok: true }),
    'GET /authorize': authorize,
    'POST /qr': qr,
    'POST /state': state,
    'GET /return': (req, res) => html(res, page),
    'POST /return': comeBack,
    'POST /token': token,
    'GET /userinfo': userinfo,
    'GET /admin': (req, res) => html(res, adminPage),
    'POST /admin/login': adminLogin,
    'POST /admin/list': asAdmin((req, res, me) => list(res, me)),
    'POST /admin/change': asAdmin(adminChange),
    'POST /admin/logout': asAdmin(adminLogout),
  };

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const route = url.pathname.startsWith(`${base}/`) ? routes[`${req.method} ${url.pathname.slice(base.length)}`] : undefined;
      if (!route) return text(res, 404, 'Not found');
      await route(req, res, url.searchParams);
    } catch (error) {
      // Neither key, code nor cookie may reach the log.
      log.error(`request failed: ${error instanceof Error ? error.message : 'unknown'}`);
      if (res.headersSent) res.destroy();
      else json(res, 503, { error: 'temporarily_unavailable' });
    }
  });
}

const HEADERS = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff' };

function html(res, content) {
  const nonce = random();
  res.writeHead(200, {
    ...HEADERS,
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src data:; `
      + "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  });
  res.end(content(nonce));
}

function json(res, status, value) {
  res.writeHead(status, { ...HEADERS, 'Content-Type': 'application/json' });
  res.end(JSON.stringify(value));
}

function text(res, status, value) {
  res.writeHead(status, { ...HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(value);
}

async function body(req) {
  let value = '';
  for await (const chunk of req) {
    value += chunk;
    if (value.length > BODY_LIMIT) throw new Error('body too large');
  }
  return value;
}
