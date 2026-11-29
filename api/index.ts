import os from 'node:os';
import path from 'node:path';
import { createRoohBrowserBackend } from '../services/api/createApiApp.ts';

// Vercel Functions only allow writes under the OS temp directory.
const { app } = createRoohBrowserBackend({
  dbPath: process.env.ROOH_DB_PATH || path.join(os.tmpdir(), 'rooh.sqlite'),
  sessionSecret: process.env.SESSION_SECRET,
});

export default app;
