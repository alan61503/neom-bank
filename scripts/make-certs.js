'use strict';
/*
 * make-certs.js — generate a self-signed certificate for local HTTPS (9445).
 * Local use only. Uses the system `openssl` binary. If openssl is not
 * available the app still runs over plain HTTP on 9082.
 */
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const dir = path.join(__dirname, '..', 'certs');
fs.mkdirSync(dir, { recursive: true });
const key = path.join(dir, 'key.pem');
const cert = path.join(dir, 'cert.pem');

// Locate openssl. On Windows it is often not on PATH for PowerShell/cmd, but Git
// for Windows ships one; honour $OPENSSL first, then fall back to the Git copy.
function findOpenssl() {
  if (process.env.OPENSSL) return process.env.OPENSSL;
  if (process.platform === 'win32') {
    try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return 'openssl'; } catch {}
    const roots = [process.env.ProgramFiles, process.env['ProgramFiles(x86)'], process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Programs')];
    for (const r of roots.filter(Boolean)) {
      for (const rel of ['Git/usr/bin/openssl.exe', 'Git/mingw64/bin/openssl.exe']) {
        const p = path.join(r, rel);
        if (fs.existsSync(p)) return p;
      }
    }
  }
  return 'openssl';
}

try {
  execFileSync(findOpenssl(), [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', key, '-out', cert,
    '-days', '365',
    '-subj', '/C=IN/ST=Karnataka/L=Bengaluru/O=Neom Bank Ltd./CN=127.0.0.1',
    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
  ], { stdio: 'inherit' });
  console.log('Self-signed certificate written to', dir);
  console.log('Start the app with: npm start  (HTTPS on https://127.0.0.1:9445)');
} catch (err) {
  console.error('Could not generate certs with openssl:', err.message);
  console.error('The app will still run over plain HTTP on http://localhost:9082');
  process.exitCode = 1;
}
