import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyPlaybackFailure,
  detectDrmInManifest,
  inspectVideoAudioState,
} from '../../src/browser/mediaPlaybackDiagnostics.ts';

test('detectDrmInManifest identifies Widevine/PlayReady/FairPlay without bypassing DRM', () => {
  const widevineMpd = `<MPD><Period><AdaptationSet><ContentProtection schemeIdUri="urn:uuid:edef8ba9-79d6-4ace-a3c8-27dcd51d21ed" /></AdaptationSet></Period></MPD>`;
  assert.equal(detectDrmInManifest(widevineMpd), true);

  const sampleAesHls = `#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://key"\n#EXTINF:6.0,\nseg.ts`;
  assert.equal(detectDrmInManifest(sampleAesHls), true);

  const clearHls = `#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="https://cdn.example.com/key.bin"\n#EXTINF:6.0,\nseg.ts`;
  assert.equal(detectDrmInManifest(clearHls), false);
});

test('classifyPlaybackFailure maps error states to clear actionable diagnostics', () => {
  assert.equal(classifyPlaybackFailure({ isDrmEncrypted: true }).message, 'DRM-protected content unsupported.');
  assert.equal(classifyPlaybackFailure({ httpStatus: 401 }).message, 'Authentication required.');
  assert.equal(classifyPlaybackFailure({ httpStatus: 404 }).message, 'Media resource unavailable.');
  assert.equal(classifyPlaybackFailure({ mediaErrorCode: 2 }).message, 'Network connection failed.');
  assert.equal(classifyPlaybackFailure({ mediaErrorCode: 4 }).message, 'Unsupported media format.');
  assert.equal(classifyPlaybackFailure({ initFailed: true }).message, 'Browser media initialization failed.');
});

test('inspectVideoAudioState refuses to falsely claim active audio when muted or track missing', () => {
  const mutedTelemetry = inspectVideoAudioState({
    muted: true,
    volume: 0.85,
    readyState: 4,
    currentTime: 2.0,
    webkitAudioDecodedByteCount: 12000,
  });
  assert.equal(mutedTelemetry.isAudible, false);
  assert.equal(mutedTelemetry.statusLabel, 'Muted (Tap to Unmute)');

  const silentTrackTelemetry = inspectVideoAudioState({
    muted: false,
    volume: 0.85,
    readyState: 4,
    currentTime: 2.0,
    webkitAudioDecodedByteCount: 0,
  });
  assert.equal(silentTrackTelemetry.hasAudioTrack, false);
  assert.equal(silentTrackTelemetry.isAudible, false);
  assert.equal(silentTrackTelemetry.statusLabel, 'Remote audio unavailable');

  const activeTelemetry = inspectVideoAudioState({
    muted: false,
    volume: 0.85,
    readyState: 4,
    currentTime: 2.0,
    webkitAudioDecodedByteCount: 32000,
  });
  assert.equal(activeTelemetry.hasAudioTrack, true);
  assert.equal(activeTelemetry.isAudible, true);
  assert.equal(activeTelemetry.statusLabel, 'Audio Active');
});
