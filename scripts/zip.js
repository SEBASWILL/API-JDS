// Arma mi-api.zip para subirlo a AWS Elastic Beanstalk:  npm run zip
// Solo lleva package.json, package-lock.json y src/ (nada de .env, node_modules, data ni pruebas).
// Usa el tar de Windows (bsdtar), que escribe las rutas con "/" como exige el Linux de Beanstalk.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const out = path.join(root, 'mi-api.zip');
const files = ['package.json', 'package-lock.json', 'src'];

// En Windows se usa siempre el tar del sistema (el de Git Bash no sabe crear .zip). En macOS, tar ya es bsdtar.
const tar = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'tar';

fs.rmSync(out, { force: true });
execFileSync(tar, ['-a', '-c', '-f', out, ...files], { cwd: root, stdio: 'inherit' });

const header = fs.readFileSync(out).subarray(0, 2).toString();
if (header !== 'PK') throw new Error('El archivo generado no es un .zip (¿tar sin soporte para zip?)');
console.log(`✔ ${path.relative(process.cwd(), out) || out} listo (${Math.round(fs.statSync(out).size / 1024)} KB). Súbelo en Elastic Beanstalk → Upload and deploy.`);
