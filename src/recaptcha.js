/**
 * reCAPTCHA v2 ("No soy un robot") para las rutas de contraseña: register, login y recover.
 *
 * - Sin RECAPTCHA_SECRET (desarrollo y pruebas) no se exige nada.
 * - Solo se exige a peticiones de navegador (traen el encabezado Origin, como la web). La app móvil no
 *   envía Origin y sigue entrando sin reCAPTCHA; para ella queda el límite de intentos de /v1/auth/*.
 * - La web manda el token en el encabezado X-Recaptcha-Token (no en el cuerpo, que es estricto).
 * - Cada token sirve una sola vez y vence a los 2 minutos (regla de Google).
 */

const VERIFY_URL = 'https://www.google.com/recaptcha/api/siteverify';

/** Pregunta a Google si el token es válido. Devuelve la respuesta de siteverify. */
export async function googleVerify(secret, token, remoteip) {
  const body = new URLSearchParams({ secret, response: token });
  if (remoteip) body.set('remoteip', remoteip);
  const res = await fetch(VERIFY_URL, { method: 'POST', body, signal: AbortSignal.timeout(5000) });
  if (!res.ok) throw new Error(`siteverify respondió ${res.status}`);
  return res.json();
}

/** Middleware de Express. `verify` se puede reemplazar en las pruebas. */
export function requireRecaptcha(config, verify = googleVerify) {
  return async (req, res, next) => {
    if (!config.recaptchaSecret || !req.get('Origin')) return next();

    const token = req.get('X-Recaptcha-Token');
    if (!token || token.length > 4000) {
      return res.status(400).json({ error: 'Marca la casilla "No soy un robot"', recaptchaRequired: true });
    }
    let result;
    try {
      result = await verify(config.recaptchaSecret, token, req.ip);
    } catch (err) {
      console.error('[recaptcha] no se pudo verificar:', err.message);
      return res.status(503).json({ error: 'No se pudo verificar el reCAPTCHA: inténtalo de nuevo' });
    }
    const hostOk = !config.recaptchaHostnames.length || config.recaptchaHostnames.includes(result.hostname);
    if (!result.success || !hostOk) {
      return res.status(400).json({ error: 'El reCAPTCHA venció o no es válido: vuelve a marcar la casilla', recaptchaRequired: true });
    }
    next();
  };
}
