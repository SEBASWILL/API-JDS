import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { authRouter } from './routes/auth.js';
import { tokensRouter } from './routes/tokens.js';
import { ingestRouter } from './routes/ingest.js';
import { transactionsRouter } from './routes/transactions.js';
import { reportsRouter } from './routes/reports.js';
import { goalsRouter } from './routes/goals.js';
import { adminRouter } from './routes/admin.js';
import { errorHandler } from './middleware.js';
import { createMailer } from './mailer.js';
import fs from 'node:fs';

// La versión sale del package.json: para publicar una nueva, solo se cambia allí.
const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
export const VERSION = pkg.version;

export function createApp(db, config, { mailer = createMailer(config), verifyRecaptcha } = {}) {
  const app = express();
  if (config.trustProxy) app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use(helmet());
  // Solo las webs de CORS_ORIGINS pueden usar la API desde un navegador; cualquier otra recibe 403.
  // La app móvil, el Atajo de iOS y los servidores no envían "Origin", así que no se ven afectados.
  const allowAnyOrigin = config.corsOrigins.includes('*');
  app.use((req, res, next) => {
    const origin = req.get('origin');
    if (!origin || allowAnyOrigin || config.corsOrigins.includes(origin)) return next();
    res.status(403).json({ error: 'Origen no permitido' });
  });
  app.use(cors({
    origin: allowAnyOrigin ? true : config.corsOrigins,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Recaptcha-Token'],
  }));
  app.use(express.json({ limit: '20kb' }));

  app.get('/', (_req, res) => res.json({ name: pkg.name, version: VERSION, status: 'ok' }));
  app.get('/health', (_req, res) => res.json({ ok: true, version: VERSION }));
  app.use('/v1/auth', authRouter(db, config, mailer, verifyRecaptcha));
  app.use('/v1/ingest-tokens', tokensRouter(db));
  app.use('/v1/ingest', ingestRouter(db));
  app.use('/v1/transactions', transactionsRouter(db));
  app.use('/v1/reports', reportsRouter(db, config));
  app.use('/v1/goals', goalsRouter(db, config));
  app.use('/v1/admin', adminRouter(db, config));
  app.use((_req, res) => res.status(404).json({ error: 'Ruta no encontrada' }));
  app.use(errorHandler);
  return app;
}
