import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateOrReservedIp, validateDestinationUrl } from '../../shared/validation/networkPolicy.ts';
import { validateTransferPolicy } from '../../shared/validation/transferPolicy.ts';

test('blocks cloud metadata endpoints, loopback, and private RFC1918 ranges', () => {
  const blockedTargets = [
    'http://169.254.169.254/latest/meta-data/',
    'http://metadata.google.internal/computeMetadata/v1/',
    'http://127.0.0.1:3000/api/v1/health',
    'http://localhost:5432/',
    'http://10.0.0.5/',
    'http://172.16.0.10/',
    'http://192.168.1.1/',
    'http://[::1]/',
    'http://2130706433/',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'https://example.com:6901/',
  ];

  for (const url of blockedTargets) {
    const verdict = validateDestinationUrl(url, 'normal');
    assert.equal(verdict.allowed, false, `Expected ${url} to be blocked`);
  }
});

test('disallows .onion destinations because Tor browser mode is removed', () => {
  const onionUrl = 'https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/';
  const verdict = validateDestinationUrl(onionUrl, 'normal');
  assert.equal(verdict.allowed, false);
  assert.match(verdict.reason || '', /Tor browser mode removed/i);
});

test('allows valid public HTTPS URLs and built-in rooh:// internal routes', () => {
  const pub = validateDestinationUrl('https://example.com/path', 'normal');
  assert.equal(pub.allowed, true);
  assert.equal(pub.hostname, 'example.com');

  const internal = validateDestinationUrl('rooh://search?q=privacy', 'normal');
  assert.equal(internal.allowed, true);
  assert.equal(internal.isInternalRoute, true);

  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
});

test('enforces download/upload transfer bounds, blocks executables, and strips path traversal', () => {
  const safePdf = validateTransferPolicy({
    sessionId: 'sess_1',
    direction: 'download',
    filename: '../../secret/audit-report.pdf',
    mimeType: 'application/pdf',
    sizeBytes: 12000,
  });
  assert.equal(safePdf.status, 'approved');
  assert.equal(safePdf.filename, 'audit-report.pdf');
  assert.ok(safePdf.expiresAt);

  const blockedExe = validateTransferPolicy({
    sessionId: 'sess_1',
    direction: 'download',
    filename: 'installer.exe',
    mimeType: 'application/octet-stream',
    sizeBytes: 4096,
  });
  assert.equal(blockedExe.status, 'blocked');

  const oversized = validateTransferPolicy({
    sessionId: 'sess_1',
    direction: 'upload',
    filename: 'huge.zip',
    mimeType: 'application/zip',
    sizeBytes: 60 * 1024 * 1024,
  });
  assert.equal(oversized.status, 'blocked');
});
