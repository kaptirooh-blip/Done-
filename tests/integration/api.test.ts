import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import { createRoohBrowserBackend } from '../../services/api/createApiApp.ts';

test('end-to-end API, WebSocket remote session streaming, search privacy, and ROOH GUARD termination', async () => {
  const bundle = createRoohBrowserBackend({
    dbPath: ':memory:',
    sessionSecret: 'integration-test-secret',
  });

  const server = http.createServer(bundle.app);
  bundle.sessionGateway.attachToServer(server);

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;
  const wsBaseUrl = `ws://127.0.0.1:${address.port}`;

  try {
    // 1. Unauthenticated visitors cannot access sessions or search
    const unauthSessions = await fetch(`${baseUrl}/api/v1/sessions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routingMode: 'normal' }),
    });
    assert.equal(unauthSessions.status, 401);

    // 2. Register ROOH ID
    const regRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'e2e_user',
        password: 'SuperSecurePassword1',
        deviceLabel: 'Test Workstation',
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = (await regRes.json()) as { accessToken: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${regData.accessToken}`,
    };

    // 3. Create browser session & single-use ticket
    const sessRes = await fetch(`${baseUrl}/api/v1/sessions`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ routingMode: 'normal' }),
    });
    assert.equal(sessRes.status, 201);
    const sessJson = (await sessRes.json()) as { session: { id: string } };

    const ticketRes = await fetch(
      `${baseUrl}/api/v1/sessions/${sessJson.session.id}/connect-ticket`,
      { method: 'POST', headers: authHeaders }
    );
    assert.equal(ticketRes.status, 200);
    const ticketJson = (await ticketRes.json()) as { wsPath: string };

    // 4. Connect over real WebSocket & navigate internal rooh://network + verify termination
    const ws = new WebSocket(`${wsBaseUrl}${ticketJson.wsPath}`);
    let sentNavigate = false;

    await new Promise<void>((resolve, reject) => {
      ws.once('error', reject);
      ws.on('message', (raw) => {
        const parsed = JSON.parse(raw.toString()) as {
          type: string;
          state?: { tabs: Array<{ url: string }> };
        };
        if (parsed.type === 'viewport:state' && !sentNavigate) {
          sentNavigate = true;
          ws.send(JSON.stringify({ type: 'navigate', url: 'rooh://network' }));
          return;
        }
        if (
          parsed.type === 'viewport:state' &&
          parsed.state?.tabs.some((t) => t.url === 'rooh://network')
        ) {
          resolve();
        }
      });
    });

    // 5. Query ROOH SEARCH and verify query string never leaks into ROOH GUARD audit log
    const secretQuery = 'unique-nonlogged-privacy-query-9981';
    const searchRes = await fetch(
      `${baseUrl}/api/v1/search?q=${encodeURIComponent(secretQuery)}&category=privacy`,
      { headers: authHeaders }
    );
    assert.equal(searchRes.status, 200);
    const searchData = (await searchRes.json()) as { results: unknown[] };
    assert.ok(searchData.results.length > 0);

    const eventsRes = await fetch(`${baseUrl}/api/v1/guard/events`, { headers: authHeaders });
    const eventsData = (await eventsRes.json()) as { events: Array<{ detail: string }> };
    assert.equal(
      eventsData.events.some((e) => e.detail.includes(secretQuery)),
      false,
      'Search queries must never appear in audit logs'
    );

    // 6. Terminate via ROOH GUARD and verify live WebSocket closes cleanly
    const closedPromise = new Promise<number>((resolve) => {
      ws.once('close', (code) => resolve(code));
    });

    const revokeRes = await fetch(`${baseUrl}/api/v1/guard/revoke-session`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ sessionId: sessJson.session.id }),
    });
    assert.equal(revokeRes.status, 200);

    const closeCode = await closedPromise;
    assert.equal(closeCode, 4003);

    // 7. ROOH CLOUD zero-knowledge vault endpoints store ONLY opaque IDs and ciphertext
    const cfgSave = await fetch(`${baseUrl}/api/v1/vault/config`, {
      method: 'PUT',
      headers: authHeaders,
      body: JSON.stringify({
        kdfSalt: 'c2FsdA==',
        kdfParams: 'argon2id-t2-m16384-p1',
        encryptedMasterKey: 'ZW5jbWs=',
        masterKeyNonce: 'bm9uY2Ux',
        encryptedRecoveryCheck: 'cmVjbWs=',
        recoveryCheckNonce: 'bm9uY2Uy',
        keyVersion: 1,
      }),
    });
    assert.equal(cfgSave.status, 200);

    const objSave = await fetch(`${baseUrl}/api/v1/vault/objects`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        opaqueObjectId: 'obj_aabbccddeeff001122334455',
        encryptedSize: 128,
        paddedSize: 4096,
        encryptedMetadataBlob: 'bWV0YWNpcGhlcg==',
        encryptedMetadataNonce: 'bWV0YW5vbmNl',
        wrappedDek: 'd3JhcHBlZGRlaw==',
        wrappedDekNonce: 'd3JhcG5vbmNl',
        ciphertextB64: 'Y2lwaGVydGV4dA==',
      }),
    });
    assert.equal(objSave.status, 201);

    const listObjs = await fetch(`${baseUrl}/api/v1/vault/objects`, { headers: authHeaders });
    const listJson = (await listObjs.json()) as { objects: Array<{ opaqueObjectId: string }> };
    assert.equal(listJson.objects.length, 1);
    assert.equal(listJson.objects[0].opaqueObjectId, 'obj_aabbccddeeff001122334455');
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    bundle.db.close();
  }
});

test('Wikipedia resolver bypasses Wikimedia 429 HTML challenge cleanly via MediaWiki API', async () => {
  const { fetchWikipediaArticle } = await import('../../services/session-gateway/sessionGateway.ts');
  const page = await fetchWikipediaArticle('https://en.wikipedia.org/wiki/North_Maharashtra_University');
  assert.ok(page, 'Wikipedia article should resolve via MediaWiki API');
  assert.equal(page.statusCode, 200);
  assert.match(page.title, /North Maharashtra University/i);
  assert.ok(page.paragraphs.length > 0);
});

test('public registration claims kaptirooh cleanly, guest-session isolates guests, zero IP tracked, and suggest/bangs work', async () => {
  const bundle = createRoohBrowserBackend({
    dbPath: ':memory:',
    sessionSecret: 'public-zero-ip-secret',
  });
  const server = http.createServer(bundle.app);
  bundle.sessionGateway.attachToServer(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    // 1. Public visitor can register "kaptirooh" with their own custom password (not pre-locked)
    const regRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '203.0.113.77',
      },
      body: JSON.stringify({
        username: 'kaptirooh',
        password: 'MyPublicPassword#2026',
        displayName: 'Founder Public',
        deviceLabel: 'Public Phone',
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = (await regRes.json()) as {
      user: { id: string; username: string };
      accessToken: string;
    };
    assert.equal(regData.user.username, 'kaptirooh');

    // Can immediately log back in with that password
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.99',
      },
      body: JSON.stringify({
        username: 'kaptirooh',
        password: 'MyPublicPassword#2026',
      }),
    });
    assert.equal(loginRes.status, 200);

    // 2. Guest session works without touching or impersonating kaptirooh
    const guestRes = await fetch(`${baseUrl}/api/v1/auth/guest-session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceLabel: 'Guest Tab' }),
    });
    assert.equal(guestRes.status, 201);
    const guestData = (await guestRes.json()) as {
      user: { username: string };
      accessToken: string;
    };
    assert.match(guestData.user.username, /^guest_/);

    // 3. Zero IP columns or tracked IPs anywhere in SQLite tables
    const deviceCols = bundle.db.raw.prepare('PRAGMA table_info(devices)').all() as Array<{
      name: string;
    }>;
    assert.equal(
      deviceCols.some((c) => c.name.includes('ip')),
      false,
      'devices table must contain zero IP columns'
    );
    const allEvents = bundle.audit.getEventsForUser(regData.user.id, 20);
    assert.equal(
      allEvents.some((evt) => evt.detail.includes('203.0.113.77') || evt.detail.includes('198.51.100.99')),
      false,
      'Forwarded IPs must never be logged into security_events'
    );

    // 4. Autocomplete suggest & !gh bang shortcut work
    const suggestRes = await fetch(`${baseUrl}/api/v1/search/suggest?q=typescript`, {
      headers: { Authorization: `Bearer ${guestData.accessToken}` },
    });
    assert.equal(suggestRes.status, 200);
    const suggestJson = (await suggestRes.json()) as { suggestions: string[] };
    assert.ok(Array.isArray(suggestJson.suggestions));

    const bangRes = await fetch(`${baseUrl}/api/v1/search?q=${encodeURIComponent('!gh brave')}`, {
      headers: { Authorization: `Bearer ${guestData.accessToken}` },
    });
    assert.equal(bangRes.status, 200);
    const bangJson = (await bangRes.json()) as {
      backendEngine: string;
      results: Array<{ engineSource: string; displayDomain: string }>;
    };
    assert.ok(bangJson.results.length > 0);
    assert.match(bangJson.results[0].engineSource, /GitHub|HN|duckduckgo/i);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    bundle.db.close();
  }
});
