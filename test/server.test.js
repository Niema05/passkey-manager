const { after, before, test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const temporaryDirectory = fs.mkdtempSync(path.join(os.tmpdir(), 'passkey-manager-'));
process.env.DATABASE_PATH = path.join(temporaryDirectory, 'test.db');
process.env.ORIGIN = 'http://localhost:3000';
process.on('exit', () => fs.rmSync(temporaryDirectory, { recursive: true, force: true }));

const app = require('../server');
const db = require('../database');

let server;
let origin;

before(async () => {
  server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  origin = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  db.close();
  fs.rmSync(temporaryDirectory, { recursive: true, force: true });
});

async function post(pathname, body, requestOrigin = process.env.ORIGIN) {
  return fetch(`${origin}${pathname}`, {
    method: 'POST',
    headers: {
      Origin: requestOrigin,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });
}

test('les clés et le profil ne sont pas accessibles sans session', async () => {
  const profile = await fetch(`${origin}/api/me`);
  const passkeys = await fetch(`${origin}/api/passkeys`);

  assert.equal(profile.status, 401);
  assert.equal(profile.headers.get('cache-control'), 'no-store');
  assert.equal(passkeys.status, 401);
});

test('les requêtes de modification provenant d’une autre origine sont refusées', async () => {
  const response = await post(
    '/api/register/options',
    { username: 'alice' },
    'https://untrusted.example'
  );

  assert.equal(response.status, 403);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users').get().count, 0);
});

test('préparer une inscription ne réserve pas un identifiant avant vérification', async () => {
  const response = await post('/api/register/options', { username: 'alice' });

  assert.equal(response.status, 200);
  assert.ok((await response.json()).challenge);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users').get().count, 0);
});

test('un identifiant existant ne peut pas être réinscrit sans sa session', async () => {
  db.prepare('INSERT INTO users (username, webauthn_user_id) VALUES (?, ?)').run('alice', 'existing-user');

  const response = await post('/api/register/options', { username: 'alice' });

  assert.equal(response.status, 409);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM users').get().count, 1);
});
