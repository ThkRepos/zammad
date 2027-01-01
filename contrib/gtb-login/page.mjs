// Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

/** The sign-in page and the page for main users. Everything is inline and covered by a nonce, so they load nothing from elsewhere. */

const STYLE = `
:root { color-scheme: light dark; --bg: #f5f4f8; --card: #fff; --text: #1d1a26; --muted: #5d576b; --accent: #5b2bd6; --on: #fff; --line: #dcd8e6 }
@media (prefers-color-scheme: dark) { :root { --bg: #14121a; --card: #1f1c28; --text: #f1eff6; --muted: #b3adc2; --accent: #a98bff; --on: #14121a; --line: #3a3547 } }
* { box-sizing: border-box }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, sans-serif }
main { width: 100%; max-width: 400px; padding: 28px 24px; background: var(--card); border: 1px solid var(--line); border-radius: 16px; text-align: center }
h1 { margin: 0 0 8px; font-size: 1.4rem }
p { margin: 0 0 16px; color: var(--muted); overflow-wrap: anywhere }
#qr { display: block; width: 256px; max-width: 100%; aspect-ratio: 1; margin: 0 auto 16px; background: #fff; border-radius: 12px; image-rendering: pixelated }
#uuid { display: block; margin: 0 0 16px; padding: 12px; border: 1px solid var(--line); border-radius: 8px; font: 0.95rem/1.4 ui-monospace, monospace; overflow-wrap: anywhere; user-select: all; color: var(--text) }
button { min-height: 44px; padding: 0 20px; border: 0; border-radius: 10px; background: var(--accent); color: var(--on); font: inherit; font-weight: 600; cursor: pointer }
a.button { margin: 0 0 16px; padding: 10px 20px; border-radius: 10px; background: var(--accent); color: var(--on); font-weight: 600; text-decoration: none }
button:focus-visible, a:focus-visible { outline: 3px solid var(--accent); outline-offset: 3px }
a { display: inline-block; margin-top: 16px; padding: 10px; color: var(--accent) }
small { color: var(--muted) }
#code { display: block; margin: 0 0 16px; font: 700 1.8rem/1.3 ui-monospace, monospace; letter-spacing: 0.05em }
main.wide { max-width: 640px; align-self: start; text-align: start }
h2 { margin: 24px 0 8px; font-size: 1.05rem }
ul { margin: 0; padding: 0; list-style: none }
li { padding: 12px 0; border-top: 1px solid var(--line); overflow-wrap: anywhere }
li small { display: block }
form { display: flex; flex-wrap: wrap; gap: 8px; align-items: end; margin-top: 8px }
label { flex: 1 1 200px }
input { display: block; width: 100%; min-height: 44px; padding: 0 12px; border: 1px solid var(--muted); border-radius: 10px; background: var(--card); color: var(--text); font: inherit }
input:focus-visible { outline: 3px solid var(--accent); outline-offset: 1px }
button.quiet { background: transparent; color: var(--accent); border: 1px solid var(--line) }
.actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px }
#note { margin: 16px 0 0; padding: 12px; border: 1px solid var(--accent); border-radius: 8px; color: var(--text) }
[hidden] { display: none !important }
`;

/** Shows the QR code and asks until GTB, and where needed a main user, has answered. */
const SCAN = `
const $ = (id) => document.getElementById(id);
const base = location.pathname.replace(/\\/(authorize|return|admin)$/, '/');
const shortCode = (uuid) => uuid.slice(0, 4).toUpperCase() + ' ' + uuid.slice(4, 8).toUpperCase();
const texts = {
  OPEN: 'Öffne die GTB-App, wähle „Web-Anmeldung“ und scanne den Code.',
  APP: 'Bestätige die Anmeldung in der GTB-App.',
  SCANNED: 'Bestätige die Anmeldung jetzt auf dem Handy. Prüfe vorher, ob dort ' + location.hostname + ' steht.',
  RETURN: 'Bestätigt. Weiter geht es in dem Tab, den die App geöffnet hat.',
  CHECKING: 'Die Bestätigung wird geprüft.',
  APPROVED: 'Bestätigt. Du wirst angemeldet.',
  ADMIN: 'Bestätigt.',
  DECLINED: 'Die Anmeldung wurde auf dem Handy abgelehnt.',
  EXPIRED: 'Der Code ist abgelaufen.',
  CANCELLED: 'Die Anmeldung wurde abgebrochen.',
  BUSY: 'Gerade laufen zu viele Anmeldungen. Bitte versuche es in einer Minute erneut.',
  FAILED: 'GTB ist gerade nicht erreichbar. Bitte versuche es erneut.',
  GONE: 'Diese Anmeldung ist nicht mehr gültig. Bitte beginne von vorn.',
  WAITING: 'Du wartest auf Freigabe. Nenne einem Hauptbenutzer diesen Code. Sobald du freigegeben bist, geht es hier von selbst weiter.',
  BLOCKED: 'Dein Zugang ist gesperrt. Wende dich an einen Hauptbenutzer.',
  NOADMIN: 'Diese Seite ist nur für Hauptbenutzer.',
};
const post = async (step, value) => {
  const answer = await fetch(base + step, { method: 'POST', signal: AbortSignal.timeout(20000), ...(value && { body: JSON.stringify(value) }) });
  if (answer.status === 429) return { state: 'BUSY' };
  if (answer.status === 410) return { state: 'GONE' };
  if (answer.status === 401) return { state: 'SIGNIN' };
  if (!answer.ok && answer.status !== 409) throw new Error();
  return answer.json();
};
let failures = 0;
// Whether this page has opened the app, which then opens a second tab.
let linked = false;
// The app opens this page with a one-time code, or without one after a refusal. The code must not stay in the history.
const arrived = /^#gtb-(?:back|return=([A-Za-z0-9_-]{43}))$/.exec(location.hash);
if (arrived) history.replaceState(null, '', location.pathname);
function show({ state, qrPng, appLink, person }) {
  $('text').textContent = texts[state];
  if (qrPng) $('qr').src = 'data:image/png;base64,' + qrPng;
  $('qr').hidden = state !== 'OPEN';
  // Only Android has the app.
  if (appLink && /Android/i.test(navigator.userAgent)) { $('open').href = appLink; $('app').hidden = false; $('text').textContent = texts.APP; }
  if (state !== 'OPEN') $('app').hidden = true;
  $('code').textContent = state === 'WAITING' ? shortCode(person) : '';
  $('code').hidden = state !== 'WAITING';
  $('again').hidden = ['OPEN', 'SCANNED', 'APPROVED', 'ADMIN', 'WAITING', 'BLOCKED', 'GONE', 'CHECKING'].includes(state);
}
async function start() {
  failures = 0;
  linked = false;
  $('again').hidden = true;
  try { await prepare(); show(await post('qr')); } catch { return show({ state: 'FAILED' }); }
  if (!$('qr').hidden) setTimeout(poll, 1500);
}
async function poll() {
  let answer;
  try { answer = await post('state'); failures = 0; } catch {
    if (++failures > 5) return show({ state: 'FAILED' });
    return setTimeout(poll, 2000);
  }
  follow(linked && answer.state === 'GONE' ? { state: 'RETURN' } : answer);
}
async function comeBack() {
  show({ state: 'CHECKING' });
  if (!arrived?.[1]) return poll();
  try { follow(await post('return', { code: arrived[1] })); } catch { show({ state: 'FAILED' }); }
}
function follow(answer) {
  // An unchanged code keeps the text that belongs to it.
  if (answer.state !== 'OPEN') show(answer);
  if (answer.state === 'APPROVED' || answer.state === 'ADMIN') return done(answer);
  if (answer.state === 'OPEN' || answer.state === 'SCANNED') setTimeout(poll, 1500);
  if (answer.state === 'WAITING') setTimeout(poll, 3000);
}
$('again').addEventListener('click', start);
$('open').addEventListener('click', () => { linked = true; });
`;

const SIGN_IN = `${SCAN}
const prepare = async () => {};
const done = ({ location: target }) => location.replace(target);
if (location.pathname === base + 'return') comeBack(); else start();
`;

const ADMIN = `${SCAN}
const errors = {
  NAME: 'Bitte gib einen Namen mit höchstens 128 Zeichen ein.',
  LAST: 'Es muss mindestens ein Hauptbenutzer bleiben. Mach zuerst jemand anderen zum Hauptbenutzer.',
  STATE: 'Das hat inzwischen jemand anderes geändert.',
  UNKNOWN: 'Diese Person steht nicht mehr in der Liste.',
};
const prepare = () => post('admin/login');
const done = () => load();
let shown = '';
let timer;
const el = (tag, content, more) => { const node = Object.assign(document.createElement(tag), more); node.append(...[content].flat().filter(Boolean)); return node; };
const button = (label, act, quiet) => { const b = el('button', label, { type: 'button', className: quiet ? 'quiet' : '' }); b.addEventListener('click', act); return b; };
const day = (value) => new Date(value).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' });
function note(text, link) {
  $('note').replaceChildren(text, ...(link ? [' ', el('a', 'Benutzer in Zammad öffnen', { href: '/#manage/users' })] : []));
  $('note').hidden = !text;
}
async function change(person, action, name) {
  note('');
  let answer;
  try { answer = await post('admin/change', { person: person.person, action, name }); } catch { return note('Das hat nicht geklappt. Bitte versuche es erneut.'); }
  if (answer.error) { note(errors[answer.error]); return load(true); }
  render(answer, true);
  if (action === 'block' && person.state === 'ACTIVE') {
    note(person.name + ' kann sich nicht mehr neu anmelden. Eine offene Sitzung in Zammad läuft aber weiter. Setze deshalb dort auch den Benutzer auf inaktiv.', true);
  }
}
function block(person) {
  // A second click instead of a browser dialog.
  return function () {
    if (this.dataset.sure) return change(person, 'block');
    this.dataset.sure = '1';
    this.textContent = 'Wirklich sperren?';
  };
}
function row(person, me) {
  const code = shortCode(person.person);
  if (person.state !== 'ACTIVE') {
    const input = el('input', '', { value: person.name, maxLength: 128, required: true, autocomplete: 'off' });
    const form = el('form', [el('label', ['Name', input]), el('button', 'Freigeben'), person.state === 'WAITING' && button('Sperren', block(person), true)]);
    form.addEventListener('submit', (event) => { event.preventDefault(); change(person, 'allow', input.value); });
    return el('li', [el('strong', person.name ? person.name : 'Code ' + code), el('small', (person.state === 'WAITING' ? 'Angefragt am ' : 'Code ' + code + ', gesperrt am ') + day(person.since)), form]);
  }
  return el('li', [
    el('strong', person.name + (person.person === me ? ' (du)' : '')),
    el('small', (person.admin ? 'Hauptbenutzer, ' : '') + 'Code ' + code),
    el('div', [
      button(person.admin ? 'Hauptbenutzer entziehen' : 'Zum Hauptbenutzer machen', () => change(person, person.admin ? 'member' : 'admin'), true),
      button('Sperren', block(person), true),
    ], { className: 'actions' }),
  ]);
}
function render({ me, people }, always) {
  const next = JSON.stringify(people);
  // Never takes a name away that is being typed.
  if (!always && (next === shown || $('lists').contains(document.activeElement))) return;
  shown = next;
  const part = (title, state, empty) => {
    const rows = people.filter((person) => person.state === state);
    return rows.length || empty ? [el('h2', title), rows.length ? el('ul', rows.map((person) => row(person, me))) : el('p', empty)] : [];
  };
  $('lists').replaceChildren(
    ...part('Wartet auf Freigabe', 'WAITING', 'Gerade wartet niemand. Neue Personen melden sich in Zammad mit „GTB“ an und erscheinen dann hier.'),
    ...part('Freigegeben', 'ACTIVE', 'Noch niemand.'), ...part('Gesperrt', 'BLOCKED'));
}
async function load(always) {
  clearTimeout(timer);
  let answer;
  try { answer = await post('admin/list'); } catch { note('Die Liste ist gerade nicht erreichbar.'); timer = setTimeout(load, 5000); return; }
  const signedIn = answer.state !== 'SIGNIN';
  $('scan').hidden = signedIn;
  $('people').hidden = !signedIn;
  if (!signedIn) { shown = ''; $('lists').replaceChildren(); note(''); return start(); }
  render(answer, always === true);
  timer = setTimeout(load, 5000);
}
$('out').addEventListener('click', async () => { clearTimeout(timer); await post('admin/logout').catch(() => {}); location.assign('/'); });
if (arrived) { $('scan').hidden = false; comeBack(); } else load();
`;

const frame = (nonce, title, main, script) => `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
${main}
<script nonce="${nonce}">${script}</script>
</body>
</html>
`;

const scan = `<p id="text" role="status">Code wird geladen.</p>
<div id="app" hidden><a id="open" class="button">GTB-App auf diesem Handy öffnen</a><p>Oder mit einem anderen Handy scannen:</p></div>
<img id="qr" alt="QR-Code für die GTB-App" hidden>
<strong id="code" hidden></strong>
<button id="again" type="button" hidden>Neuen Code anzeigen</button>
<noscript><p>Für die Anmeldung muss JavaScript eingeschaltet sein.</p></noscript>`;

export const page = (nonce) => frame(nonce, 'Mit GTB anmelden', `<main>
<h1>Mit GTB anmelden</h1>
${scan}
<div><a href="/#login">Zurück</a> <a href="admin">Personen verwalten</a></div>
</main>`, SIGN_IN);

export const adminPage = (nonce) => frame(nonce, 'Personen verwalten', `<main id="scan" hidden>
<h1>Personen verwalten</h1>
${scan}
<div><a href="/">Zu Zammad</a></div>
</main>
<main id="people" class="wide" hidden>
<h1>Personen verwalten</h1>
<p>Gib nur frei, wer dir seinen Code selbst genannt hat. GTB nennt hier keine Namen.</p>
<p id="note" role="status" hidden></p>
<div id="lists"></div>
<div class="actions"><button id="out" type="button" class="quiet">Abmelden</button></div>
</main>`, ADMIN);
