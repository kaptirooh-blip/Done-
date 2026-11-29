import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import express from 'express';
import { createRoohBrowserBackend } from './services/api/createApiApp.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolvePersistentSecret(dataDir: string): string {
  if (process.env.SESSION_SECRET) {
    return process.env.SESSION_SECRET;
  }
  const secretFile = path.join(dataDir, '.session-secret');
  if (fs.existsSync(secretFile)) {
    const existing = fs.readFileSync(secretFile, 'utf8').trim();
    if (existing.length >= 32) return existing;
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretFile, generated, { mode: 0o600 });
  return generated;
}

async function startServer() {
  const dataDir = path.resolve(__dirname, 'data');
  const dbPath = process.env.ROOH_DB_PATH || path.join(dataDir, 'rooh.sqlite');
  const sessionSecret = dbPath === ':memory:' ? process.env.SESSION_SECRET : resolvePersistentSecret(dataDir);

  const { app, sessionGateway, sessionManager } = createRoohBrowserBackend({
    dbPath,
    sessionSecret,
  });

  // Dedicated static media streaming route supporting HTTP 206 Partial Content
  const mediaDir = path.resolve(__dirname, 'public', 'media');
  if (fs.existsSync(mediaDir)) {
    app.use('/media', express.static(mediaDir, { acceptRanges: true, maxAge: '1h' }));
  }

  if (process.env.NODE_ENV !== 'production') {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  const server = http.createServer(app);
  sessionGateway.attachToServer(server);

  // Periodic background sweep to destroy expired sessions cleanly
  const sweepTimer = setInterval(() => {
    sessionManager.sweepExpiredSessions();
  }, 15_000);
  sweepTimer.unref();

  const PORT = Number(process.env.PORT || 3000);
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[ROOH CLOUD & BROWSER V1.0] Gateway listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('[ROOH CLOUD & BROWSER V1.0] Fatal startup error:', err);
  process.exit(1);
});
