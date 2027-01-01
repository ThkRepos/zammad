// Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

/** Run with `node --test contrib/gtb-login/gtb-login.test.mjs`. GTB is simulated, the requests are those of Zammad. */
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, verify } from 'node:crypto';
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import { Gtb, proveKey } from './gtb.mjs';
import { People } from './persons.mjs';
import { createProvider } from './provider.mjs';

const SEAL = 'GS-00000-00000-00000-00001';
const ANNA = '11111111-1111-4111-8111-111111111111';
const STRANGER = '22222222-2222-4222-8222-222222222222';
const REDIRECT = 'https://zamm.example.test/auth/openid_connect/callback';
const CODE = 'c'.repeat(43);
const sealKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const directory = mkdtempSync(join(tmpdir(), 'gtb-login-'));
const file = join(directory, 'people.json');
const quiet = { info() {}, warn() {}, error() {} };
const read = (part) => JSON.parse(Buffer.from(part, 'base64url'));

let server;
let origin;
let issuer;
let people;
let requests;
let answer;
let appLink;

/** Checks the signature like GTB does and answers from `requests`. */
async function fakeGtb(url, { body }) {
  const [header, claims, signature] = body.split('.');
  const { op, request, aud, iss, person, purpose, back, code } = read(claims);
  assert.equal(url, `https://gtb.example.test/shop/v1/${op}`);
  assert.deepEqual(read(header), { alg: 'ES256', typ: 'gtb-shop+jws', kid: SEAL });
  assert.equal(aud, 'https://gtb.example.test');
  assert.equal(iss, SEAL);
  assert.ok(verify('sha256', Buffer.from(`${header}.${claims}`),
    { key: sealKey.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
  if (answer) return answer;
  if (op === 'open') {
    assert.deepEqual({ person, purpose }, { person: true, purpose: 'OWNER' });
    const id = randomUUID();
    requests.set(id, { state: 'OPEN', back });
    return Response.json({ request: id, qrPng: 'iVBORw0KGgo=', appLink });
  }
  const entry = requests.get(request);
  if (op === 'return') {
    if (entry.state !== 'RETURN' || code !== CODE) return new Response('', { status: 409 });
    entry.state = 'APPROVED';
  }
  if (op === 'cancel') entry.state = 'CANCELLED';
  if (op === 'redeem') return entry.state === 'APPROVED' ? Response.json(entry.result) : new Response('', { status: 409 });
  return Response.json({ state: entry.state });
}

before(async () => {
  const gtb = new Gtb({
    origin: 'https://gtb.example.test', sealId: SEAL, fetch: fakeGtb,
    privateKey: sealKey.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  });
  const { createServer } = await import('node:net');
  const port = await new Promise((resolve) => {
    const probe = createServer().listen(0, '127.0.0.1', () => { const { port: free } = probe.address(); probe.close(() => resolve(free)); });
  });
  people = new People({ file });
  origin = `http://127.0.0.1:${port}`;
  issuer = `${origin}/gtb-login`;
  server = createProvider({ issuer, clientId: 'zammad', redirectUri: REDIRECT, gtb, people, log: quiet });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
});
after(() => { server.close(); server.closeAllConnections(); rmSync(directory, { recursive: true }); });
beforeEach(() => { rmSync(file, { force: true }); people.appoint(ANNA, 'Anna'); requests = new Map(); answer = null; appLink = undefined; });

async function begin(change = {}) {
  const verifier = randomBytes(64).toString('hex');
  const wanted = {
    client_id: 'zammad', redirect_uri: REDIRECT, response_type: 'code', scope: 'openid profile', state: 'the-state', nonce: 'the-nonce',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', ...change,
  };
  const response = await fetch(`${issuer}/authorize?${new URLSearchParams(wanted)}`);
  const cookie = response.headers.get('set-cookie')?.split(';')[0];
  const post = (step, headers = { cookie }) => fetch(`${issuer}/${step}`, { method: 'POST', headers });
  return { response, verifier, post, cookie };
}

const approve = (person) => { for (const entry of requests.values()) Object.assign(entry, { state: 'APPROVED', result: { person } }); };

const send = (step, cookie, value, headers) => fetch(`${issuer}/${step}`, {
  method: 'POST', headers: Object.fromEntries(Object.entries({ cookie, origin, ...headers }).filter(([, v]) => v !== undefined)),
  ...(value && { body: JSON.stringify(value) }),
});

async function approvedCode(login, person = ANNA) {
  await login.post('qr');
  approve(person);
  const { location } = await (await login.post('state')).json();
  const target = new URL(location);
  assert.equal(target.origin + target.pathname, REDIRECT);
  assert.equal(target.searchParams.get('state'), 'the-state');
  return target.searchParams.get('code');
}

const redeem = (code, verifier, change = {}, headers = {}) => fetch(`${issuer}/token`, {
  method: 'POST', headers,
  body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'zammad', redirect_uri: REDIRECT, code, code_verifier: verifier, ...change }),
});

async function adminScan(person) {
  const cookie = (await send('admin/login')).headers.get('set-cookie').split(';')[0];
  await send('qr', cookie);
  approve(person);
  const response = await send('state', cookie);
  return { ...(await response.json()), cookie: response.headers.get('set-cookie') };
}

async function signInAsMain(person) {
  const { state, cookie } = await adminScan(person);
  assert.equal(state, 'ADMIN');
  return (step, value, headers) => send(step, cookie.split(';')[0], value, headers);
}

test('a listed person signs in, and the code counts once', async () => {
  const login = await begin();
  assert.match(login.response.headers.get('set-cookie'), /HttpOnly; Secure; SameSite=Strict/);
  const code = await approvedCode(login);
  // Zammad 7.3 adds a Basic header without a secret.
  const response = await redeem(code, login.verifier, {}, { authorization: `Basic ${Buffer.from('zammad:').toString('base64')}` });
  const { access_token: access, id_token: id } = await response.json();
  const [header, claims, signature] = id.split('.');
  const { keys: [jwk] } = await (await fetch(`${issuer}/jwks`)).json();
  assert.equal(read(header).kid, jwk.kid);
  assert.ok(verify('sha256', Buffer.from(`${header}.${claims}`),
    { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')));
  const { iss, sub, aud, nonce } = read(claims);
  assert.deepEqual({ iss, sub, aud, nonce }, { iss: issuer, sub: ANNA, aud: 'zammad', nonce: 'the-nonce' });
  const info = await fetch(`${issuer}/userinfo`, { headers: { authorization: `Bearer ${access}` } });
  assert.deepEqual(await info.json(), { sub: ANNA, name: 'Anna', preferred_username: 'Anna' });
  assert.equal((await redeem(code, login.verifier)).status, 400);
  assert.equal((await login.post('state')).status, 410);
});

test('without the verifier of the session that began, a code is worth nothing', async () => {
  for (const verifier of ['', 'x'.repeat(64)]) {
    const login = await begin();
    const code = await approvedCode(login);
    assert.deepEqual(await (await redeem(code, verifier)).json(), { error: 'invalid_grant' });
    // One wrong try uses the code up.
    assert.equal((await redeem(code, login.verifier)).status, 400);
  }
  const login = await begin();
  assert.equal((await redeem(await approvedCode(login), login.verifier, { client_id: 'other' })).status, 401);
});

test('foreign clients, addresses and flows are refused without a redirect', async () => {
  for (const change of [{ client_id: 'other' }, { redirect_uri: 'https://evil.example.test/' }, { response_type: 'token' },
    { code_challenge_method: 'plain' }, { code_challenge: '' }, { scope: 'profile' }]) {
    const { response } = await begin(change);
    assert.equal(response.status, 400, JSON.stringify(change));
    assert.equal(response.headers.get('set-cookie'), null);
  }
  assert.equal((await fetch(`${issuer}/userinfo`)).status, 401);
});

test('a new person waits, and gets in without a second scan once a main user agrees', async () => {
  const login = await begin();
  await login.post('qr');
  approve(STRANGER);
  const state = async () => (await login.post('state')).json();
  assert.deepEqual(await state(), { state: 'WAITING', person: STRANGER });
  const main = await signInAsMain(ANNA);
  assert.deepEqual(await (await main('admin/change', { person: STRANGER, action: 'allow', name: ' ' })).json(), { error: 'NAME' });
  assert.equal((await main('admin/change', { person: STRANGER, action: 'allow', name: ' Bob\n Beispiel ' })).status, 200);
  assert.equal(people.name(STRANGER), 'Bob Beispiel');
  assert.equal((await state()).state, 'APPROVED');
});

test('a blocked person stays outside, also with a code already given', async () => {
  const login = await begin();
  const code = await approvedCode(login);
  people.appoint(STRANGER, 'Bob');
  people.change(ANNA, 'block');
  assert.equal((await redeem(code, login.verifier)).status, 400);
  const again = await begin();
  await again.post('qr');
  approve(ANNA);
  assert.deepEqual(await (await again.post('state')).json(), { state: 'BLOCKED', person: ANNA });
});

test('only main users change the list, and only from this address', async () => {
  people.meet(STRANGER);
  assert.equal((await adminScan(STRANGER)).state, 'NOADMIN');
  const main = await signInAsMain(ANNA);
  const wanted = { person: STRANGER, action: 'allow', name: 'Bob' };
  assert.equal((await main('admin/change', wanted, { origin: 'https://evil.example.test' })).status, 403);
  assert.equal((await main('admin/change', wanted, { origin: undefined })).status, 403);
  assert.equal((await main('admin/change', wanted, { cookie: undefined })).status, 401);
  assert.equal(people.name(STRANGER), null);
  await main('admin/logout');
  assert.equal((await main('admin/change', wanted)).status, 401);
});

test('the last main user stays, and the waiting list has a limit', () => {
  for (const action of ['block', 'member']) assert.throws(() => people.change(ANNA, action), { message: 'LAST' });
  const all = Array.from({ length: 60 }, () => randomUUID());
  all.forEach((uuid) => people.meet(uuid));
  assert.deepEqual(people.list().slice(1).map(({ person }) => person), all.slice(10));
  assert.equal(statSync(file).mode & 0o777, 0o600);
  for (const wrong of ['', 'FFFF', '0000 0000', 'Bob']) assert.throws(() => people.appoint(wrong, 'x'));
  writeFileSync(file, '{');
  assert.throws(() => people.name(ANNA));
});

test('only the browser that started the sign-in gets the result', async () => {
  const login = await begin();
  await login.post('qr');
  approve(ANNA);
  assert.equal((await login.post('state', {})).status, 410);
  const other = await begin();
  assert.equal((await other.post('state')).status, 410);
});

test('on the phone with the app the result needs the code and the browser that started', async () => {
  appLink = 'gtb-lab://open?code=gtb-lab-owner%3Av1%3Ax';
  const login = await begin();
  assert.equal((await (await login.post('qr')).json()).appLink, appLink);
  const [entry] = requests.values();
  assert.equal(entry.back, '/gtb-login/return');
  Object.assign(entry, { state: 'RETURN', result: { person: ANNA } });
  const other = await begin();
  await other.post('qr');
  assert.equal((await send('return', other.cookie, { code: CODE })).status, 410);
  assert.equal((await send('return', login.cookie, { code: 'x'.repeat(43) })).status, 410);
  assert.equal((await (await send('return', login.cookie, { code: CODE })).json()).state, 'APPROVED');
});

test('nobody gets in while GTB is down or does not name the person', async () => {
  const login = await begin();
  await login.post('qr');
  for (const entry of requests.values()) Object.assign(entry, { state: 'APPROVED', result: { owner: true } });
  assert.equal((await login.post('state')).status, 503);
  answer = new Response('', { status: 403 });
  assert.equal((await login.post('qr')).status, 503);
});

test('the key of the seal signs only check texts of the register', () => {
  const pem = sealKey.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const challenge = `gtb-siegel-shop-key-v1:${SEAL}:${'a'.repeat(22)}`;
  assert.ok(verify('sha256', Buffer.from(challenge), sealKey.publicKey, Buffer.from(proveKey(pem, challenge), 'base64')));
  assert.throws(() => proveKey(pem, 'something else'));
});
