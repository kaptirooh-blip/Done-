import test from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveKnownEmbedUrl,
  extractEmbeddedMediaFromHtml,
  extractYouTubeVideoId,
  rewriteHlsManifest,
} from '../../services/media/mediaResolver.ts';

test('extractYouTubeVideoId parses watch, short, shorts, and embed URLs', () => {
  assert.equal(extractYouTubeVideoId('https://www.youtube.com/watch?v=dQw4w9WgXcQ'), 'dQw4w9WgXcQ');
  assert.equal(extractYouTubeVideoId('https://youtu.be/5qap5aO4i9A?t=12'), '5qap5aO4i9A');
  assert.equal(extractYouTubeVideoId('https://www.youtube.com/shorts/abcdefghijk'), 'abcdefghijk');
  assert.equal(extractYouTubeVideoId('https://example.com/video.mp4'), null);
});

test('deriveKnownEmbedUrl generates embed URLs across video and adult platforms', () => {
  const xv = deriveKnownEmbedUrl('https://www.xvideos.com/video.kabcd1234/sample-clip');
  assert.equal(xv?.platform, 'XVideos');
  assert.equal(xv?.embedUrl, 'https://www.xvideos.com/embedframe/kabcd1234');

  const ph = deriveKnownEmbedUrl('https://www.pornhub.com/view_video.php?viewkey=ph64a123456');
  assert.equal(ph?.platform, 'Pornhub');
  assert.equal(ph?.embedUrl, 'https://www.pornhub.com/embed/ph64a123456');

  const xh = deriveKnownEmbedUrl('https://xhamster.com/videos/sample-video-xh98765');
  assert.equal(xh?.platform, 'xHamster');
  assert.equal(xh?.embedUrl, 'https://xhamster.com/embed/xh98765');

  const vm = deriveKnownEmbedUrl('https://vimeo.com/76979871');
  assert.equal(vm?.platform, 'Vimeo');
  assert.equal(vm?.embedUrl, 'https://player.vimeo.com/video/76979871?autoplay=1');
});

test('extractEmbeddedMediaFromHtml extracts OG video, player scripts, and gallery images', () => {
  const sampleHtml = `
    <html>
      <head>
        <title>Sample Stream Page</title>
        <meta property="og:image" content="https://cdn.example.com/poster.jpg" />
        <script>
          html5player.setVideoUrlLow('https://cdn.example.com/low.mp4');
          html5player.setVideoUrlHigh('https://cdn.example.com/hd-720p.mp4');
          html5player.setVideoHLS('https://cdn.example.com/master.m3u8');
        </script>
      </head>
      <body>
        <div data-preview="https://cdn.example.com/thumbs/hover_preview.mp4"></div>
        <img src="/thumb1.jpg" />
        <img src="/blank.gif" data-original="https://cdn.example.com/real-lazy.jpg" />
        <img src="https://cdn.example.com/1x1.png" data-thumb_url="https://cdn.example.com/adult-thumb.jpg" />
        <img data-src="https://cdn.example.com/thumb2.webp" />
      </body>
    </html>
  `;

  const extracted = extractEmbeddedMediaFromHtml(sampleHtml, 'https://example.com/watch/1');
  assert.equal(extracted.title, 'Sample Stream Page');
  assert.equal(extracted.videos[0].url, 'https://cdn.example.com/hd-720p.mp4');
  assert.equal(extracted.videos[0].quality, '720p HD');
  assert.ok(!extracted.videos.some((v) => v.url.includes('hover_preview.mp4')));
  assert.ok(extracted.videos.some((v) => v.url.endsWith('.m3u8')));
  assert.ok(extracted.images.some((i) => i.url === 'https://example.com/thumb1.jpg'));
  assert.ok(extracted.images.some((i) => i.url === 'https://cdn.example.com/real-lazy.jpg'));
  assert.ok(extracted.images.some((i) => i.url === 'https://cdn.example.com/adult-thumb.jpg'));
  assert.ok(extracted.images.some((i) => i.url === 'https://cdn.example.com/thumb2.webp'));
});

test('rewriteHlsManifest routes segment and child playlist URIs through media proxy with referer', () => {
  const manifest = `#EXTM3U
#EXT-X-VERSION:3
#EXT-X-KEY:METHOD=AES-128,URI="key.bin"
#EXTINF:6.0,
seg-1.ts
https://cdn.other.com/seg-2.ts`;

  const rewritten = rewriteHlsManifest(
    manifest,
    'https://cdn.example.com/hls/index.m3u8',
    'tok123',
    'https://www.example.com/'
  );
  assert.match(rewritten, /\/api\/v1\/media\/proxy\?url=https%3A%2F%2Fcdn\.example\.com%2Fhls%2Fkey\.bin&token=tok123&referer=/);
  assert.match(rewritten, /\/api\/v1\/media\/proxy\?url=https%3A%2F%2Fcdn\.example\.com%2Fhls%2Fseg-1\.ts&token=tok123&referer=/);
  assert.match(rewritten, /\/api\/v1\/media\/proxy\?url=https%3A%2F%2Fcdn\.other\.com%2Fseg-2\.ts&token=tok123&referer=/);
});
