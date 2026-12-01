import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from './helpers.js';

// Verificador falso: "ok-*" es válido para cashly.lat, "otro-host" es válido pero de otro dominio.
const calls = [];
async function fakeVerify(secret, token) {
  calls.push({ secret, token });
  if (token === 'caido') throw new Error('timeout');
  if (token === 'otro-host') return { success: true, hostname: 'malo.com' };
  return { success: token.startsWith('ok-'), hostname: 'cashly.lat' };
}

let s;
before(async () => {
  s = await startServer({ RECAPTCHA_SECRET: 'secreto-prueba', RECAPTCHA_HOSTNAMES: 'cashly.lat', CORS_ORIGINS: 'https://cashly.lat' }, { verifyRecaptcha: fakeVerify });
});
after(() => s.stop());

const PW = 'una-clave-larga-123';
async function post(path, body, headers = {}) {
  const res = await fetch(s.base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}
const web = (token) => ({ Origin: 'https://cashly.lat', ...(token ? { 'X-Recaptcha-Token': token } : {}) });

test('desde el navegador, register/login/recover exigen el reCAPTCHA', async () => {
  for (const [path, body] of [
    ['/v1/auth/register', { email: 'web@test.com', password: PW }],
    ['/v1/auth/login', { email: 'web@test.com', password: PW }],
    ['/v1/auth/recover', { email: 'web@test.com', recoveryKey: 'x', newPassword: PW }],
  ]) {
    const sin = await post(path, body, web());
    assert.equal(sin.status, 400, path);
    assert.equal(sin.body.recaptchaRequired, true);

    const malo = await post(path, body, web('falso'));
    assert.equal(malo.status, 400, path);
    assert.equal(malo.body.recaptchaRequired, true);
  }
  assert.equal(calls.at(-1).secret, 'secreto-prueba');

  const ok = await post('/v1/auth/register', { email: 'web@test.com', password: PW }, web('ok-1'));
  assert.equal(ok.status, 201);
});

test('token de otro dominio se rechaza; si Google no responde es 503', async () => {
  const body = { email: 'host@test.com', password: PW };
  assert.equal((await post('/v1/auth/login', body, web('otro-host'))).status, 400);
  const down = await post('/v1/auth/login', body, web('caido'));
  assert.equal(down.status, 503);
  assert.equal(down.body.recaptchaRequired, undefined);
});

test('la app móvil (sin Origin) no necesita reCAPTCHA', async () => {
  const n = calls.length;
  const r = await post('/v1/auth/register', { email: 'movil@test.com', password: PW });
  assert.equal(r.status, 201);
  const l = await post('/v1/auth/login', { email: 'movil@test.com', password: PW });
  assert.equal(l.status, 403); // llega a la ruta: falta verificar el correo
  assert.equal(calls.length, n); // no se consultó a Google
});

test('otras rutas de auth no piden reCAPTCHA', async () => {
  const r = await post('/v1/auth/resend-code', { email: 'web@test.com' }, web());
  assert.equal(r.status, 200);
});

test('CORS permite el encabezado X-Recaptcha-Token', async () => {
  const res = await fetch(s.base + '/v1/auth/login', {
    method: 'OPTIONS',
    headers: { Origin: 'https://cashly.lat', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type,x-recaptcha-token' },
  });
  assert.match(res.headers.get('access-control-allow-headers') || '', /X-Recaptcha-Token/i);
});
