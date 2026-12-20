// Runs firebase/database.rules.json on Google's Realtime Database emulator, as
// several users, some of them hostile. Only talks to this computer.
//
//   node scripts/check-rules.mjs <java> <firebase-database-emulator.jar>
//
// The emulator is at
// https://storage.googleapis.com/firebase-preview-drop/emulator/firebase-database-emulator-v4.11.2.jar
// and needs Java 11 or later. It does not know `\s` in a pattern, which Firebase
// itself accepts, so a range of characters takes its place here.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const [java, jar] = process.argv.slice(2);
if (!jar) {
  console.error('usage: node scripts/check-rules.mjs <java> <firebase-database-emulator.jar>');
  process.exit(2);
}
const PORT = 9123;
const base = `http://127.0.0.1:${PORT}`;
const owner = { Authorization: 'Bearer owner' };
const ns = 'ns=hermes-test';
const rules = readFileSync(new URL('../firebase/database.rules.json', import.meta.url), 'utf8').replaceAll('/\\\\s/', '/[\\u0001- ]/');

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
/** A sign-in as the emulator takes it, without a signature. */
function user(uid, { verified = true, email = `${uid}@example.com` } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode({
    sub: uid, user_id: uid, uid, email, email_verified: verified, aud: 'hermes-test',
    iss: 'https://securetoken.google.com/hermes-test', iat: now - 10, exp: now + 3600,
  })}.`;
}
const call = (method, path, auth, body, headers) => fetch(`${base}/${path}.json?${ns}${auth ? `&auth=${auth}` : ''}`, {
  method, headers, body: body === undefined ? undefined : JSON.stringify(body),
});

const KEY = 'aZ09_-'.repeat(271).slice(0, 1622);
const sealed = length => `hermes1.${'aZ09_-'.repeat(3100).slice(0, length - 8)}`;
let made = 0;
const newId = () => `-Oabc000000000000${String(made++).padStart(3, '0')}`;
const message = (uid, changes = {}) => ({
  from: uid, fromEmail: `${uid}@example.com`, to: ['peter@example.com'], body: 'hello', sentAt: { '.sv': 'timestamp' },
  kind: 'chat', ...changes,
});
const [bruce, peter, mallory] = ['bruce', 'peter', 'mallory'].map(uid => user(uid));
const send = (auth, uid, changes, id = newId()) => () => call('PATCH', '', auth, { [`inbox/peter/${id}`]: message(uid, changes) });

// Peter has accepted Bruce. Mallory is a stranger.
const start = { contacts: { peter: { bruce: true } }, keys: { peter: KEY }, emailToUid: { 'peter@example,com': 'peter' } };
const cases = [
  ['Mallory reads a public key', true, () => call('GET', 'keys/peter', mallory)],
  ['someone unverified reads a key', false, () => call('GET', 'keys/peter', user('x', { verified: false }))],
  ['someone signed out reads a key', false, () => call('GET', 'keys/peter')],
  ['Mallory lists all keys', false, () => call('GET', 'keys', mallory)],
  ['Bruce publishes his key', true, () => call('PUT', 'keys/bruce', bruce, KEY)],
  ['Bruce replaces his key', true, () => call('PUT', 'keys/bruce', bruce, `B${KEY.slice(1)}`)],
  ['Mallory replaces the key of Peter', false, () => call('PUT', 'keys/peter', mallory, KEY)],
  ['Mallory deletes the key of Peter', false, () => call('DELETE', 'keys/peter', mallory)],
  ['Mallory replaces all keys', false, () => call('PUT', 'keys', mallory, { peter: KEY })],
  ['Mallory takes over the address of Peter', false, () => call('PUT', 'emailToUid/peter@example,com', mallory, 'mallory')],
  ['Mallory publishes with an unverified address', false, () => call('PUT', 'keys/mallory', user('mallory', { verified: false }), KEY)],
  ...[['too short', KEY.slice(1)], ['too long', `${KEY}A`], ['with a plus sign', `+${KEY.slice(1)}`], ['with a line break', `${KEY.slice(1)}\n`],
    ['that is a number', 7], ['that is an object', { x: KEY }], ['with a hidden priority', { '.value': KEY, '.priority': 'x' }],
    ['of a megabyte', 'A'.repeat(1 << 20)]].map(([what, key]) => [`a key ${what}`, false, () => call('PUT', 'keys/bruce', bruce, key)]),
  ['something below a key', false, () => call('PUT', 'keys/bruce/x', bruce, KEY)],
  ['Bruce deletes his key', true, () => call('DELETE', 'keys/bruce', bruce)],
  ['readable chat', true, send(bruce, 'bruce')],
  ['readable chat of 4000 characters', true, send(bruce, 'bruce', { body: 'x'.repeat(4000) })],
  ['readable chat of 4001 characters', false, send(bruce, 'bruce', { body: 'x'.repeat(4001) })],
  ['encrypted chat of 4001 characters', true, send(bruce, 'bruce', { body: sealed(4001) })],
  ['encrypted chat of 18,000 characters', true, send(bruce, 'bruce', { body: sealed(18_000) })],
  ['encrypted chat of 18,001 characters', false, send(bruce, 'bruce', { body: sealed(18_001) })],
  ['encrypted chat with a line break', false, send(bruce, 'bruce', { body: `${sealed(5000)}\n` })],
  ['long readable text behind the mark', false, send(bruce, 'bruce', { body: `${sealed(5000)} and so on` })],
  ['long text with another mark', false, send(bruce, 'bruce', { body: sealed(5000).replace('hermes1', 'hermes2') })],
  ['a claim about its protection', false, send(bruce, 'bruce', { protection: 'sealed' })],
  ['Mallory sends encrypted chat', false, send(mallory, 'mallory', { body: sealed(5000) })],
  ['Mallory sends as Bruce', false, send(mallory, 'bruce', { body: sealed(5000) })],
  ['Mallory sends with the address of Bruce', false, send(mallory, 'mallory', { fromEmail: 'bruce@example.com' })],
  ['Mallory hides 5000 characters in an invitation', false, send(mallory, 'mallory', { body: sealed(5000), kind: 'invite' }, 'mallory')],
  ['Mallory sends an invitation', true, send(mallory, 'mallory', { kind: 'invite' }, 'mallory')],
  ['Mallory sends a second invitation', false, send(mallory, 'mallory', { kind: 'invite' }, 'mallory')],
  ['Mallory gets herself accepted', false, () => call('PUT', 'contacts/peter/mallory', mallory, true)],
  ['Bruce backdates a message', false, send(bruce, 'bruce', { sentAt: 1 })],
  ['Peter reads his inbox', true, () => call('GET', 'inbox/peter', peter)],
  ['Bruce reads the inbox of Peter', false, () => call('GET', 'inbox/peter', bruce)],
  ['Mallory reads the whole database', false, () => call('GET', '', mallory)],
  ['Mallory deletes the inbox of Peter', false, () => call('DELETE', 'inbox/peter', mallory)],
];

const server = spawn(java, ['-jar', jar, '--host', '127.0.0.1', '--port', String(PORT)], { stdio: 'ignore' });
let failure;
server.on('error', error => { failure = error; });
let wrong = 0;
try {
  for (let tries = 0; ; tries++) {
    if (failure) throw failure;
    try { await fetch(`${base}/.json?${ns}`); break; } catch (error) {
      if (tries > 60) throw error;
      await new Promise(resolve => setTimeout(resolve, 500));
    }
  }
  const loaded = await fetch(`${base}/.settings/rules.json?${ns}`, { method: 'PUT', headers: owner, body: rules });
  if (!loaded.ok) throw new Error(`the emulator does not take the rules: ${await loaded.text()}`);
  if (!(await call('PUT', '', undefined, start, owner)).ok) throw new Error('could not fill the database');
  for (const [name, allowed, attempt] of cases) {
    const { status } = await attempt();
    const right = allowed ? status === 200 : [400, 401, 403].includes(status);
    if (!right) wrong++;
    console.log(`${right ? 'ok   ' : 'WRONG'}  ${allowed ? 'allowed' : 'refused'}  ${name}${right ? '' : ` (got ${status})`}`);
  }
} finally {
  server.kill();
}
console.log(`\n${cases.length} cases, ${wrong} wrong`);
process.exit(wrong ? 1 : 0);
