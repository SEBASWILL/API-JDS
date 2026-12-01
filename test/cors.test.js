import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';

let s;
before(async () => { s = await startServer({ CORS_ORIGINS: 'https://cashly.lat,https://www.cashly.lat' }); });
after(() => s.stop());

const get = (headers = {}) => fetch(`${s.base}/health`, { headers });
const preflight = (origin) => fetch(`${s.base}/v1/auth/login`, {
  method: 'OPTIONS',
  headers: { Origin: origin, 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type' },
});

test('la web de cashly.lat (con y sin www) puede usar la API', async () => {
  for (const origin of ['https://cashly.lat', 'https://www.cashly.lat']) {
    const r = await get({ Origin: origin });
    assert.equal(r.status, 200);
    assert.equal(r.headers.get('access-control-allow-origin'), origin);
    const p = await preflight(origin);
    assert.equal(p.status, 204);
    assert.equal(p.headers.get('access-control-allow-origin'), origin);
  }
});

test('otra web recibe 403 en JSON (también en el preflight)', async () => {
  for (const origin of ['https://otro-sitio.com', 'http://cashly.lat', 'https://cashly.lat.evil.com']) {
    const r = await get({ Origin: origin });
    assert.equal(r.status, 403);
    assert.deepEqual(await r.json(), { error: 'Origen no permitido' });
    assert.equal(r.headers.get('access-control-allow-origin'), null);
    assert.equal((await preflight(origin)).status, 403);
  }
});

test('la app móvil y el Atajo (sin Origin) no se bloquean', async () => {
  assert.equal((await get()).status, 200);
  assert.equal((await s.api('POST', '/v1/auth/login', { email: 'x@test.com', password: 'una-clave-larga-123' })).status, 401);
});

test('con CORS_ORIGINS=* se acepta cualquier web', async () => {
  const open = await startServer({ CORS_ORIGINS: '*' });
  try {
    const r = await fetch(`${open.base}/health`, { headers: { Origin: 'https://otro-sitio.com' } });
    assert.equal(r.status, 200);
  } finally {
    await open.stop();
  }
});
