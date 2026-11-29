import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import {
  analyzePrivacyLens,
  analyzeThreatRadar,
  inspectDownloadBuffer,
} from '../../services/security/privacyThreatAnalyzer.ts';
import {
  openSealedMediaOffline,
  sealMediaWithRoohKey,
} from '../../src/crypto/roohOfflineMediaCrypto.ts';

test('Benchmark: Privacy Lens & Threat Radar analyze 50KB HTML payloads under budget', () => {
  const block = `
    <div class="card"><p>Research paragraph content with clean markup.</p>
    <a href="https://example.org/doc">Link</a></div>
  `.repeat(400);
  const html = `<html><head><script src="https://www.googletagmanager.com/gtag/js"></script></head><body>${block}</body></html>`;

  const iterations = 100;
  const start = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    const lens = analyzePrivacyLens(html, 'https://example.org/article', false);
    const radar = analyzeThreatRadar('https://example.org/article', html, 'text/html');
    assert.ok(lens.grade);
    assert.ok(radar.riskLevel);
  }
  const elapsedMs = performance.now() - start;
  const perOpMs = elapsedMs / iterations;
  assert.ok(perOpMs < 25, `Expected combined Privacy/Threat scan < 25ms per 50KB page, got ${perOpMs.toFixed(2)}ms`);
});

test('Benchmark: Download Vault SHA-256 & magic-byte scanner sustains high throughput on 1MB buffers', () => {
  const payload = new Uint8Array(1024 * 1024);
  payload.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);

  const start = performance.now();
  for (let i = 0; i < 20; i += 1) {
    const res = inspectDownloadBuffer({
      filename: 'benchmark-frame.png',
      declaredMime: 'image/png',
      bytes: payload,
    });
    assert.equal(res.riskLevel, 'safe');
  }
  const elapsedMs = performance.now() - start;
  const perMbMs = elapsedMs / 20;
  assert.ok(perMbMs < 40, `Expected 1MB inspection < 40ms, got ${perMbMs.toFixed(2)}ms`);
});

test('Benchmark: Offline ROOH-KEY XChaCha20-Poly1305 seal & unseal round-trip for 512KB media buffer', () => {
  const sample = new Uint8Array(512 * 1024);
  sample.fill(0x41);

  const t0 = performance.now();
  const sealed = sealMediaWithRoohKey({
    bytes: sample,
    filename: 'clip.mp4',
    mimeType: 'video/mp4',
  });
  const sealMs = performance.now() - t0;

  const t1 = performance.now();
  const opened = openSealedMediaOffline({
    encryptedBytes: sealed.encryptedBytes,
    roohKeyOrPassphrase: sealed.roohKeyString,
  });
  const openMs = performance.now() - t1;

  assert.equal(opened.integrityVerified, true);
  assert.equal(opened.bytes.length, sample.length);
  assert.ok(sealMs < 500, `Seal took ${sealMs.toFixed(2)}ms`);
  assert.ok(openMs < 500, `Open took ${openMs.toFixed(2)}ms`);
});
