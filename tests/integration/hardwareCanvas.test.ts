import test from 'node:test';
import assert from 'node:assert/strict';
import { HardwareCanvasVideoRenderer } from '../../src/browser/HardwareCanvasVideoRenderer.ts';

test('HardwareCanvasVideoRenderer initializes with 2D fallback or WebGL context without throwing', () => {
  // Mock canvas and video
  const mockCanvas = {
    getContext: (type: string) => {
      if (type === 'webgl2' || type === 'webgl') return null;
      if (type === '2d') {
        return {
          imageSmoothingEnabled: false,
          imageSmoothingQuality: 'low',
          drawImage: () => {},
        };
      }
      return null;
    },
    width: 0,
    height: 0,
  } as unknown as HTMLCanvasElement;

  const mockVideo = {
    videoWidth: 1280,
    videoHeight: 720,
    readyState: 4,
    currentTime: 2.5,
  } as unknown as HTMLVideoElement;

  let reportedMetrics = null;
  const renderer = new HardwareCanvasVideoRenderer(mockCanvas, mockVideo, (m) => {
    reportedMetrics = m;
  });

  assert.ok(renderer);
  assert.equal(renderer.backendType, '2D Hardware-Backed');

  // Trigger manual render
  renderer.render();
  assert.equal(mockCanvas.width, 1280);
  assert.equal(mockCanvas.height, 720);
  assert.equal(renderer.totalFrames, 1);

  renderer.destroy();
});
