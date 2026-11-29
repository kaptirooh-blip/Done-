import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import { createRoohBrowserBackend } from '../../services/api/createApiApp.ts';
import {
  filterSearchResultsByOperators,
  parseDeepSearchQuery,
} from '../../services/search/searchService.ts';

test('M4 Deep Search parses site:, exact quotes, exclusions, filetype:, intitle: and filters results accurately', () => {
  const { cleanQuery, operators } = parseDeepSearchQuery(
    'site:eff.org "zero trust" -telemetry filetype:pdf intitle:surveillance architecture'
  );
  assert.equal(operators.site, 'eff.org');
  assert.deepEqual(operators.exactPhrases, ['zero trust']);
  assert.deepEqual(operators.excludedTerms, ['telemetry']);
  assert.equal(operators.filetype, 'pdf');
  assert.equal(operators.intitle, 'surveillance');
  assert.ok(cleanQuery.includes('architecture'));

  const filtered = filterSearchResultsByOperators(
    [
      {
        id: '1',
        title: 'Surveillance Self-Defense Guide',
        url: 'https://ssd.eff.org/docs/guide.pdf',
        displayDomain: 'ssd.eff.org',
        snippet: 'Applying zero trust controls across browser isolation containers.',
        category: 'privacy',
        engineSource: 'Test',
      },
      {
        id: '2',
        title: 'Surveillance Telemetry Report',
        url: 'https://ssd.eff.org/docs/report.pdf',
        displayDomain: 'ssd.eff.org',
        snippet: 'Contains zero trust telemetry benchmarks.',
        category: 'privacy',
        engineSource: 'Test',
      },
      {
        id: '3',
        title: 'Other Site Guide',
        url: 'https://other.org/guide.pdf',
        displayDomain: 'other.org',
        snippet: 'Surveillance and zero trust guide.',
        category: 'privacy',
        engineSource: 'Test',
      },
    ],
    operators
  );

  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, '1');
});

test('M4–M5 End-to-End API & WebSocket: Silence, Time Machine, Bridge Handoff, Memory, Session Vault, and Watchtower', async () => {
  const bundle = createRoohBrowserBackend({ dbPath: ':memory:', sessionSecret: 'v2-e2e-secret' });
  const server = http.createServer(bundle.app);
  bundle.sessionGateway.attachToServer(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsBaseUrl = `ws://127.0.0.1:${addr.port}`;

  try {
    // User A + Device 1 registers
    const regRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'v2_e2e_user',
        password: 'StrongPassword999!',
        deviceLabel: 'Linux Desktop',
        platform: 'Linux',
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = (await regRes.json()) as { accessToken: string; user: { id: string } };
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${regData.accessToken}` };

    // Device 2 logs in for cross-device Bridge test
    const login2Res = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'v2_e2e_user',
        password: 'StrongPassword999!',
        deviceLabel: 'Android Phone',
        platform: 'Android',
      }),
    });
    assert.equal(login2Res.status, 200);
    const dev2Data = (await login2Res.json()) as { accessToken: string; device: { id: string } };
    const headersDev2 = { 'Content-Type': 'application/json', Authorization: `Bearer ${dev2Data.accessToken}` };

    // Create isolated privacy session
    const sessRes = await fetch(`${baseUrl}/api/v1/sessions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        routingMode: 'privacy',
        silencePolicy: { notifications: 'deny', popups: 'deny' },
      }),
    });
    assert.equal(sessRes.status, 201);
    const { session } = (await sessRes.json()) as { session: { id: string } };

    // Connect WS & update ROOH SILENCE over WebSocket
    const ticketRes = await fetch(`${baseUrl}/api/v1/sessions/${session.id}/connect-ticket`, {
      method: 'POST',
      headers,
    });
    const { wsPath } = (await ticketRes.json()) as { wsPath: string };
    const ws = new WebSocket(`${wsBaseUrl}${wsPath}`);

    await new Promise<void>((resolve, reject) => {
      let sent = false;
      ws.once('error', reject);
      ws.on('message', (raw) => {
        const msg = JSON.parse(raw.toString()) as {
          type: string;
          state?: { silencePolicy?: { notifications: string; popups: string } };
        };
        if (msg.type === 'viewport:state' && !sent) {
          sent = true;
          ws.send(JSON.stringify({ type: 'updateSilencePolicy', silencePolicy: { notifications: 'prompt', popups: 'deny' } }));
          return;
        }
        if (msg.type === 'viewport:state' && msg.state?.silencePolicy?.notifications === 'prompt') {
          resolve();
        }
      });
    });

    // Save & restore Time Machine snapshot
    const tmCreate = await fetch(`${baseUrl}/api/v1/v2/time-machine`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        sessionId: session.id,
        ttlMinutes: 30,
        page: {
          title: 'Security Spec',
          url: 'https://example.org/spec',
          finalUrl: 'https://example.org/spec',
          statusCode: 200,
          contentType: 'text/html',
          summary: 'Archived snapshot',
          headings: [{ level: 1, text: 'Spec' }],
          paragraphs: ['Approved snapshot paragraph'],
          links: [],
          loadedAt: new Date().toISOString(),
        },
      }),
    });
    assert.equal(tmCreate.status, 201);
    const { snapshot } = (await tmCreate.json()) as { snapshot: { id: string } };

    const tmGet = await fetch(`${baseUrl}/api/v1/v2/time-machine/${snapshot.id}`, { headers });
    assert.equal(tmGet.status, 200);

    // Memory note CRUD
    const memCreate = await fetch(`${baseUrl}/api/v1/v2/memory`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        title: 'Isolation Checklist',
        sourceUrl: 'https://example.org/spec',
        tags: ['security', 'v2'],
        contentText: 'Verify zero persistent profile state on container exit.',
      }),
    });
    assert.equal(memCreate.status, 201);
    const { note } = (await memCreate.json()) as { note: { id: string } };

    // Encrypted Session Vault backup
    const svCreate = await fetch(`${baseUrl}/api/v1/v2/session-vault`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        label: 'Primary Hardened Profile',
        encryptedBlob: Buffer.from('opaque-ciphertext').toString('base64'),
        nonce: Buffer.from('12-byte-nonc').toString('base64'),
        kdfSalt: Buffer.from('16-byte-salt-val').toString('base64'),
      }),
    });
    assert.equal(svCreate.status, 201);
    const { backup } = (await svCreate.json()) as { backup: { id: string } };

    // Bridge cross-device handoff: create on device 1, claim on device 2, replay must fail
    const brCreate = await fetch(`${baseUrl}/api/v1/v2/bridge/handoffs`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        sessionId: session.id,
        targetDeviceId: dev2Data.device.id,
        activeUrl: 'https://example.org/spec',
      }),
    });
    assert.equal(brCreate.status, 201);
    const { handoffCode } = (await brCreate.json()) as { handoffCode: string };

    const claimOk = await fetch(`${baseUrl}/api/v1/v2/bridge/handoffs/claim`, {
      method: 'POST',
      headers: headersDev2,
      body: JSON.stringify({ handoffCode }),
    });
    assert.equal(claimOk.status, 200);

    const claimReplay = await fetch(`${baseUrl}/api/v1/v2/bridge/handoffs/claim`, {
      method: 'POST',
      headers: headersDev2,
      body: JSON.stringify({ handoffCode }),
    });
    assert.equal(claimReplay.status, 400);

    // Watchtower reflects live backend telemetry counts
    const guardRes = await fetch(`${baseUrl}/api/v1/guard/status`, { headers });
    assert.equal(guardRes.status, 200);
    const guardJson = (await guardRes.json()) as {
      watchtower: {
        activeSessionsCount: number;
        snapshotsCount: number;
        memoryNotesCount: number;
      };
    };
    assert.equal(guardJson.watchtower.activeSessionsCount, 1);
    assert.equal(guardJson.watchtower.snapshotsCount, 1);
    assert.equal(guardJson.watchtower.memoryNotesCount, 1);

    // Clean up individual records
    assert.equal((await fetch(`${baseUrl}/api/v1/v2/memory/${note.id}`, { method: 'DELETE', headers })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/v1/v2/session-vault/${backup.id}`, { method: 'DELETE', headers })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/v1/v2/time-machine/${snapshot.id}`, { method: 'DELETE', headers })).status, 200);

    ws.close();
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    bundle.db.close();
  }
});
