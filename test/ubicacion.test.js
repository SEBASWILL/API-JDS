import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';

let s;
before(async () => { s = await startServer(); });
after(() => s.stop());

const BOGOTA = { lat: 4.6533816, lng: -74.0836333, accuracy: 12.5 };

test('UB-01: la ubicación se guarda y vuelve en la lista y en el detalle', async () => {
  const { accessToken: t } = await s.register('ub01@test.com');
  const c = await s.api('POST', '/v1/transactions', { merchant: 'Juan Valdez', amount: 9000, source: 'ios-app', location: BOGOTA }, t);
  assert.equal(c.status, 201);
  assert.deepEqual(c.body.location, BOGOTA);
  assert.deepEqual((await s.api('GET', `/v1/transactions/${c.body.id}`, null, t)).body.location, BOGOTA);
  assert.deepEqual((await s.api('GET', '/v1/transactions', null, t)).body.items[0].location, BOGOTA);
  // accuracy es opcional
  const sinPrecision = await s.api('POST', '/v1/transactions', { merchant: 'D1', amount: 5000, location: { lat: 6.25, lng: -75.56 } }, t);
  assert.equal(sinPrecision.status, 201);
  assert.deepEqual(sinPrecision.body.location, { lat: 6.25, lng: -75.56 });
});

test('UB-02: sin ubicación, el gasto se guarda igual', async () => {
  const { accessToken: t } = await s.register('ub02@test.com');
  const c = await s.api('POST', '/v1/transactions', { merchant: 'Éxito', amount: 45000 }, t);
  assert.equal(c.status, 201);
  assert.equal(c.body.location, null);
  const n = await s.api('POST', '/v1/transactions', { merchant: 'Ara', amount: 1000, location: null }, t);
  assert.equal(n.status, 201);
  assert.equal(n.body.location, null);
});

test('UB-03: coordenadas inválidas o con campos de más responden 400', async () => {
  const { accessToken: t } = await s.register('ub03@test.com');
  for (const location of [
    { lat: 91, lng: 0 }, { lat: -91, lng: 0 }, { lat: 0, lng: 181 }, { lat: 0, lng: -181 },
    { lat: '4.6', lng: -74 }, { lat: 4.6 }, { lat: 4.6, lng: -74, accuracy: -1 },
    { lat: 4.6, lng: -74, accuracy: 100001 }, { lat: 4.6, lng: -74, altitud: 2600 }, 'Bogotá',
  ]) {
    const r = await s.api('POST', '/v1/transactions', { merchant: 'X', amount: 1000, location }, t);
    assert.equal(r.status, 400, JSON.stringify(location));
  }
  assert.equal((await s.api('GET', '/v1/transactions', null, t)).body.total, 0);
});

test('UB-04: se puede quitar o cambiar la ubicación con PATCH', async () => {
  const { accessToken: t } = await s.register('ub04@test.com');
  const c = await s.api('POST', '/v1/transactions', { merchant: 'Rappi', amount: 30000, location: BOGOTA }, t);
  const otra = { lat: 3.45, lng: -76.53 };
  assert.deepEqual((await s.api('PATCH', `/v1/transactions/${c.body.id}`, { location: otra }, t)).body.location, otra);
  const quitada = await s.api('PATCH', `/v1/transactions/${c.body.id}`, { location: null }, t);
  assert.equal(quitada.status, 200);
  assert.equal(quitada.body.location, null);
  assert.equal((await s.api('GET', `/v1/transactions/${c.body.id}`, null, t)).body.location, null);
  assert.equal((await s.api('PATCH', `/v1/transactions/${c.body.id}`, { location: { lat: 100, lng: 0 } }, t)).status, 400);
});

test('UB-05: las coordenadas quedan cifradas, no aparecen en la base', async () => {
  const { accessToken: t } = await s.register('ub05@test.com');
  const secreta = { lat: 4.7110123, lng: -74.0721456 };
  const c = await s.api('POST', '/v1/transactions', { merchant: 'Secreto', amount: 1000, location: secreta }, t);
  const row = await s.db.get('SELECT * FROM transactions WHERE id = $1', [c.body.id]);
  const texto = Object.values(row).map((v) => (Buffer.isBuffer(v) || v instanceof Uint8Array
    ? Buffer.from(v).toString('latin1') + Buffer.from(v).toString('hex') + Buffer.from(v).toString('base64')
    : String(v))).join('|');
  assert.ok(row.data && Buffer.from(row.data).length > 40, 'la fila debe tener el dato cifrado');
  for (const n of ['4.7110123', '-74.0721456', '7110123', '0721456', 'location']) {
    assert.ok(!texto.includes(n), `la fila contiene "${n}" en claro`);
  }
});

test('UB-06: otro usuario no ve las ubicaciones ajenas', async () => {
  const ana = await s.register('ub06-ana@test.com');
  const beto = await s.register('ub06-beto@test.com');
  const c = await s.api('POST', '/v1/transactions', { merchant: 'Casa', amount: 1000, location: BOGOTA }, ana.accessToken);
  assert.equal((await s.api('GET', `/v1/transactions/${c.body.id}`, null, beto.accessToken)).status, 404);
  assert.equal((await s.api('PATCH', `/v1/transactions/${c.body.id}`, { location: null }, beto.accessToken)).status, 404);
  assert.equal((await s.api('GET', '/v1/transactions', null, beto.accessToken)).body.total, 0);
  assert.deepEqual((await s.api('GET', `/v1/transactions/${c.body.id}`, null, ana.accessToken)).body.location, BOGOTA);
});
