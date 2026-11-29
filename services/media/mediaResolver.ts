import dns from 'node:dns/promises';
import type { ResolvedMediaItem, ResolvedMediaPayload } from '../../shared/types/index.ts';
import { isPrivateOrReservedIp, validateDestinationUrl } from '../../shared/validation/networkPolicy.ts';

export const BROWSER_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export function buildMediaProxyPath(targetUrl: string, token?: string, referer?: string): string {
  const qs = new URLSearchParams({ url: targetUrl });
  if (token) qs.set('token', token);
  if (referer) qs.set('referer', referer);
  return `/api/v1/media/proxy?${qs.toString()}`;
}

export function normalizeMediaInputUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}

export function extractYouTubeVideoId(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (host === 'youtu.be') {
      const id = parsed.pathname.split('/').filter(Boolean)[0];
      return id && /^[a-zA-Z0-9_-]{11}$/.test(id) ? id : null;
    }
    if (host.endsWith('youtube.com') || host.endsWith('youtube-nocookie.com')) {
      const v = parsed.searchParams.get('v');
      if (v && /^[a-zA-Z0-9_-]{11}$/.test(v)) return v;
      const parts = parsed.pathname.split('/').filter(Boolean);
      if ((parts[0] === 'embed' || parts[0] === 'shorts' || parts[0] === 'live' || parts[0] === 'v') && parts[1]) {
        return /^[a-zA-Z0-9_-]{11}$/.test(parts[1]) ? parts[1] : null;
      }
    }
    return null;
  } catch {
    const match = rawUrl.match(/(?:youtu\.be\/|youtube\.com\/(?:embed\/|shorts\/|live\/|watch\?v=|v\/))([a-zA-Z0-9_-]{11})/);
    return match ? match[1] : null;
  }
}

// YouTube rejects embeds without a Referer (Error 153), so the embedding page must use a
// referrer policy that sends at least the origin (strict-origin-when-cross-origin).
export function buildYouTubeEmbedUrl(videoId: string): string {
  return `https://www.youtube-nocookie.com/embed/${videoId}?autoplay=1&playsinline=1&rel=0&modestbranding=1`;
}

export function deriveKnownEmbedUrl(rawUrl: string): { embedUrl: string; platform: string } | null {
  try {
    const ytId = extractYouTubeVideoId(rawUrl);
    if (ytId) {
      return {
        embedUrl: buildYouTubeEmbedUrl(ytId),
        platform: 'YouTube',
      };
    }

    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/^m\./, '');
    const path = parsed.pathname;

    // Vimeo: https://vimeo.com/123456789
    if (host === 'vimeo.com') {
      const m = path.match(/^\/(?:channels\/[^/]+\/|groups\/[^/]+\/videos\/)?(\d+)/);
      if (m) return { embedUrl: `https://player.vimeo.com/video/${m[1]}?autoplay=1`, platform: 'Vimeo' };
    }

    // Dailymotion: https://www.dailymotion.com/video/x8abcde or dai.ly/x8abcde
    if (host === 'dailymotion.com') {
      const m = path.match(/\/video\/([a-zA-Z0-9]+)/);
      if (m) return { embedUrl: `https://www.dailymotion.com/embed/video/${m[1]}?autoplay=1`, platform: 'Dailymotion' };
    }
    if (host === 'dai.ly') {
      const id = path.split('/').filter(Boolean)[0];
      if (id) return { embedUrl: `https://www.dailymotion.com/embed/video/${id}?autoplay=1`, platform: 'Dailymotion' };
    }

    // XVideos: https://www.xvideos.com/video.xxxx/... or /video12345/...
    if (host.endsWith('xvideos.com') || host.endsWith('xvideos.es') || host.endsWith('xvideos2.com')) {
      if (path.startsWith('/embedframe/')) {
        return { embedUrl: parsed.toString(), platform: 'XVideos' };
      }
      const newFormat = path.match(/^\/video\.([a-zA-Z0-9]+)/);
      if (newFormat) {
        return { embedUrl: `https://www.xvideos.com/embedframe/${newFormat[1]}`, platform: 'XVideos' };
      }
      const legacyFormat = path.match(/^\/video(\d+)/);
      if (legacyFormat) {
        return { embedUrl: `https://www.xvideos.com/embedframe/${legacyFormat[1]}`, platform: 'XVideos' };
      }
    }

    // Pornhub: https://www.pornhub.com/view_video.php?viewkey=ph...
    if (host.endsWith('pornhub.com') || host.endsWith('pornhub.org')) {
      if (path.startsWith('/embed/')) {
        return { embedUrl: parsed.toString(), platform: 'Pornhub' };
      }
      const viewkey = parsed.searchParams.get('viewkey');
      if (viewkey) {
        return { embedUrl: `https://www.pornhub.com/embed/${encodeURIComponent(viewkey)}`, platform: 'Pornhub' };
      }
    }

    // xHamster: https://xhamster.com/videos/...-1234567 or -xhXYZ
    if (host.endsWith('xhamster.com') || host.endsWith('xhamster.desi') || host.endsWith('xhamster2.com')) {
      if (path.startsWith('/embed/')) {
        return { embedUrl: parsed.toString(), platform: 'xHamster' };
      }
      const m = path.match(/\/videos\/[^/]+-([a-zA-Z0-9]+)$/);
      if (m) {
        return { embedUrl: `https://xhamster.com/embed/${m[1]}`, platform: 'xHamster' };
      }
    }

    // RedTube: https://www.redtube.com/123456
    if (host.endsWith('redtube.com')) {
      const m = path.match(/^\/(\d+)/);
      if (m) return { embedUrl: `https://embed.redtube.com/?id=${m[1]}`, platform: 'RedTube' };
    }

    // XNXX: https://www.xnxx.com/video-abc123/...
    if (host.endsWith('xnxx.com') || host.endsWith('xnxx2.com')) {
      const m = path.match(/^\/video-([a-zA-Z0-9]+)/);
      if (m) return { embedUrl: `https://www.xnxx.com/embedframe/${m[1]}`, platform: 'XNXX' };
    }

    // EPorner: https://www.eporner.com/video-AbCdEf/...
    if (host.endsWith('eporner.com')) {
      const m = path.match(/\/(?:video-|hd-porn\/)([a-zA-Z0-9]+)/);
      if (m) return { embedUrl: `https://www.eporner.com/embed/${m[1]}/`, platform: 'EPorner' };
    }

    // SpankBang: https://spankbang.com/abcde/video/...
    if (host.endsWith('spankbang.com')) {
      const m = path.match(/^\/([a-zA-Z0-9]+)\/video/);
      if (m) return { embedUrl: `https://spankbang.com/${m[1]}/embed/`, platform: 'SpankBang' };
    }

    // YouPorn: https://www.youporn.com/watch/123456/...
    if (host.endsWith('youporn.com')) {
      const m = path.match(/^\/watch\/(\d+)/);
      if (m) return { embedUrl: `https://www.youporn.com/embed/${m[1]}/`, platform: 'YouPorn' };
    }

    // Streamable: https://streamable.com/abcde
    if (host === 'streamable.com') {
      const id = path.split('/').filter(Boolean)[0];
      if (id && id !== 'e') return { embedUrl: `https://streamable.com/e/${id}?autoplay=1`, platform: 'Streamable' };
    }

    // Rumble: https://rumble.com/embed/v... or rumble.com/v...-title.html
    if (host === 'rumble.com') {
      if (path.startsWith('/embed/')) return { embedUrl: parsed.toString(), platform: 'Rumble' };
    }

    // TikTok: https://www.tiktok.com/@user/video/1234567890
    if (host.endsWith('tiktok.com')) {
      const m = path.match(/\/video\/(\d+)/);
      if (m) return { embedUrl: `https://www.tiktok.com/embed/v2/${m[1]}`, platform: 'TikTok' };
    }

    // Streamtape / Strtape: https://streamtape.com/v/XXXXX/... or /e/XXXXX
    if (
      host.endsWith('streamtape.com') ||
      host.endsWith('strtape.site') ||
      host.endsWith('streamtape.to') ||
      host.endsWith('streamta.pe') ||
      host.endsWith('streamadblocker.xyz') ||
      host.endsWith('streamtape.net')
    ) {
      const m = path.match(/\/(?:v|e)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://streamtape.com/e/${m[1]}`, platform: 'Streamtape' };
    }

    // LuluStream / Luluvdoo: https://luluvdoo.com/d/XXXXX or /e/XXXXX
    if (
      host.endsWith('luluvdoo.com') ||
      host.endsWith('lulustream.com') ||
      host.endsWith('luluvdo.com') ||
      host.endsWith('ponhd.com')
    ) {
      const m = path.match(/\/(?:e|d)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://luluvdoo.com/e/${m[1]}`, platform: 'LuluStream' };
    }

    // DoodStream: https://dood.to/d/XXXXX or /e/XXXXX
    if (
      host.endsWith('doodstream.com') ||
      host.endsWith('dood.to') ||
      host.endsWith('dood.so') ||
      host.endsWith('dood.la') ||
      host.endsWith('dood.ws') ||
      host.endsWith('dood.pm') ||
      host.endsWith('dood.li') ||
      host.endsWith('ds2play.com') ||
      host.endsWith('dood.cx') ||
      host.endsWith('dood.sh')
    ) {
      const m = path.match(/\/(?:e|d)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://dood.to/e/${m[1]}`, platform: 'DoodStream' };
    }

    // Bigwarp: https://bigwarp.io/XXXXX or bigwarp.pro/XXXXX
    if (host.endsWith('bigwarp.io') || host.endsWith('bigwarp.pro')) {
      const m = path.match(/\/(?:embed-|g\/|v\/|)([a-zA-Z0-9_-]+)$/);
      if (m && m[1]) return { embedUrl: `https://bigwarp.pro/${m[1]}`, platform: 'Bigwarp' };
    }

    // Filemoon: https://filemoon.sx/e/XXXXX or /d/XXXXX
    if (host.endsWith('filemoon.sx') || host.endsWith('filemoon.to') || host.endsWith('filemoon.in')) {
      const m = path.match(/\/(?:e|d)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://filemoon.sx/e/${m[1]}`, platform: 'Filemoon' };
    }

    // Mixdrop: https://mixdrop.co/e/XXXXX or /f/XXXXX
    if (
      host.endsWith('mixdrop.co') ||
      host.endsWith('mixdrop.to') ||
      host.endsWith('mixdrop.sx') ||
      host.endsWith('mixdrop.ch') ||
      host.endsWith('mixdrop.bz')
    ) {
      const m = path.match(/\/(?:e|f)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://mixdrop.co/e/${m[1]}`, platform: 'Mixdrop' };
    }

    // Vidhide: https://vidhidepro.com/v/XXXXX or /e/XXXXX
    if (
      host.endsWith('vidhidepro.com') ||
      host.endsWith('vidhide.com') ||
      host.endsWith('vidhidevip.com') ||
      host.endsWith('vidhide.top')
    ) {
      const m = path.match(/\/(?:v|e|d)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://vidhidepro.com/e/${m[1]}`, platform: 'Vidhide' };
    }

    // Streamwish: https://streamwish.to/e/XXXXX
    if (
      host.endsWith('streamwish.to') ||
      host.endsWith('streamwish.com') ||
      host.endsWith('awish.pro') ||
      host.endsWith('dwish.pro') ||
      host.endsWith('strwish.com')
    ) {
      const m = path.match(/\/(?:e|d|v)\/([a-zA-Z0-9_-]+)/);
      if (m) return { embedUrl: `https://streamwish.to/e/${m[1]}`, platform: 'Streamwish' };
    }

    // Mp4Upload: https://www.mp4upload.com/XXXXX
    if (host.endsWith('mp4upload.com')) {
      const m = path.match(/\/(?:embed-)?([a-zA-Z0-9_-]+)(?:\.html)?$/);
      if (m && m[1]) return { embedUrl: `https://www.mp4upload.com/embed-${m[1]}.html`, platform: 'Mp4Upload' };
    }

    // Voe: https://voe.sx/XXXXX
    if (host.endsWith('voe.sx')) {
      const m = path.match(/\/(?:e\/)?([a-zA-Z0-9_-]+)$/);
      if (m && m[1]) return { embedUrl: `https://voe.sx/e/${m[1]}`, platform: 'Voe' };
    }

    // Upstream: https://upstream.to/XXXXX
    if (host.endsWith('upstream.to')) {
      const m = path.match(/\/(?:embed-|)([a-zA-Z0-9_-]+)(?:\.html)?$/);
      if (m && m[1]) return { embedUrl: `https://upstream.to/embed-${m[1]}.html`, platform: 'Upstream' };
    }
  } catch {
    return null;
  }
  return null;
}

function decodeHtmlAttr(val: string): string {
  return val
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\\u002F/gi, '/')
    .replace(/\\\//g, '/')
    .trim();
}

function resolveAbsoluteUrl(raw: string, baseUrl: string): string | null {
  const cleaned = decodeHtmlAttr(raw);
  if (!cleaned || cleaned.startsWith('data:') || cleaned.startsWith('blob:') || cleaned.startsWith('javascript:')) {
    return null;
  }
  try {
    const resolved = new URL(cleaned, baseUrl).toString();
    if (resolved.startsWith('http://') || resolved.startsWith('https://')) {
      return resolved;
    }
  } catch {
    return null;
  }
  return null;
}

function guessQuality(url: string, hint?: string): string | undefined {
  const combined = `${hint || ''} ${url}`.toLowerCase();
  if (combined.includes('.mpd')) return 'DASH';
  if (combined.includes('.m3u8')) return 'HLS';
  if (combined.includes('2160') || combined.includes('4k')) return '4K';
  if (combined.includes('1080')) return '1080p';
  if (combined.includes('720') || combined.includes('high') || combined.includes('hd')) return '720p HD';
  if (combined.includes('480')) return '480p';
  if (combined.includes('360') || combined.includes('low') || combined.includes('sd')) return '360p';
  return hint || undefined;
}

export interface ExtractedHtmlMedia {
  title: string;
  summary: string;
  videos: ResolvedMediaItem[];
  images: ResolvedMediaItem[];
  audios: ResolvedMediaItem[];
  embeds: ResolvedMediaItem[];
}

export function extractEmbeddedMediaFromHtml(html: string, baseUrl: string): ExtractedHtmlMedia {
  const titleMatch =
    html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title["']/i) ||
    html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlAttr(titleMatch[1].replace(/<[^>]+>/g, ' ')).slice(0, 140) : new URL(baseUrl).hostname;

  const descMatch =
    html.match(/<meta[^>]+(?:property=["']og:description["']|name=["']description["'])[^>]+content=["']([^"']+)["']/i) ||
    html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+(?:property=["']og:description["']|name=["']description["'])/i);
  const summary = descMatch ? decodeHtmlAttr(descMatch[1]).slice(0, 260) : '';

  const videos: ResolvedMediaItem[] = [];
  const images: ResolvedMediaItem[] = [];
  const audios: ResolvedMediaItem[] = [];
  const embeds: ResolvedMediaItem[] = [];
  const seenVideos = new Set<string>();
  const seenImages = new Set<string>();
  const seenAudios = new Set<string>();
  const seenEmbeds = new Set<string>();

  const addVideo = (raw: string, qualityHint?: string, posterUrl?: string) => {
    const abs = resolveAbsoluteUrl(raw, baseUrl);
    if (!abs || seenVideos.has(abs)) return;
    if (/\.(?:jpg|jpeg|png|webp|gif|svg|css|js|vtt|srt)(?:[?#]|$)/i.test(abs)) return;

    // Check if this URL is actually an external player / embed host landing page
    const hostEmbed = deriveKnownEmbedUrl(abs);
    if (hostEmbed) {
      addEmbed(hostEmbed.embedUrl, `${hostEmbed.platform} Player`);
      return;
    }

    // Filter out file downloaders / landing pages that end in fake .mp4
    if (/(?:upfiles\.com|frdl\.io|dgdrive\.site|dropgalaxy\.|mediafire\.com|mega\.nz|rapidgator|gofile\.io)/i.test(abs)) {
      return;
    }

    // Skip short hover-preview/storyboard/ad clips so main feature streams always win
    if (
      qualityHint === 'Detected Media' &&
      /(?:thumb|preview|teaser|trailer|storyboard|sprite|_t\.mp4|169x94|320x180)/i.test(abs)
    ) {
      return;
    }
    seenVideos.add(abs);
    videos.push({
      url: abs,
      kind: 'video',
      title,
      quality: guessQuality(abs, qualityHint),
      mimeType: abs.toLowerCase().includes('.mpd')
        ? 'application/dash+xml'
        : abs.toLowerCase().includes('.m3u8')
          ? 'application/vnd.apple.mpegurl'
          : abs.toLowerCase().includes('.webm')
            ? 'video/webm'
            : 'video/mp4',
      posterUrl,
    });
  };

  const addImage = (raw: string, label?: string) => {
    const abs = resolveAbsoluteUrl(raw, baseUrl);
    if (!abs || seenImages.has(abs)) return;
    if (/favicon|sprite|pixel|1x1|blank\.gif|spacer|logo-mini/i.test(abs)) return;
    seenImages.add(abs);
    images.push({
      url: abs,
      kind: 'image',
      title: label || title,
    });
  };

  const addAudio = (raw: string) => {
    const abs = resolveAbsoluteUrl(raw, baseUrl);
    if (!abs || seenAudios.has(abs)) return;
    seenAudios.add(abs);
    audios.push({ url: abs, kind: 'audio', title });
  };

  const addEmbed = (raw: string, label?: string) => {
    const abs = resolveAbsoluteUrl(raw, baseUrl);
    if (!abs || seenEmbeds.has(abs)) return;
    if (/doubleclick|googlesyndication|adsystem|facebook\.com\/tr/i.test(abs)) return;
    seenEmbeds.add(abs);
    embeds.push({ url: abs, kind: 'embed', title: label || title });
  };

  // 1. OpenGraph & Twitter Meta Tags
  const metaPatterns: Array<{ re: RegExp; type: 'video' | 'image' | 'embed' }> = [
    { re: /<meta[^>]+property=["']og:video(?::secure_url|:url)?["'][^>]+content=["']([^"']+)["']/gi, type: 'video' },
    { re: /<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:video(?::secure_url|:url)?["']/gi, type: 'video' },
    { re: /<meta[^>]+name=["']twitter:player:stream["'][^>]+content=["']([^"']+)["']/gi, type: 'video' },
    { re: /<meta[^>]+name=["']twitter:player["'][^>]+content=["']([^"']+)["']/gi, type: 'embed' },
    { re: /<meta[^>]+property=["']og:image(?::secure_url|:url)?["'][^>]+content=["']([^"']+)["']/gi, type: 'image' },
    { re: /<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:image(?::secure_url|:url)?["']/gi, type: 'image' },
    { re: /<meta[^>]+name=["']twitter:image(?::src)?["'][^>]+content=["']([^"']+)["']/gi, type: 'image' },
  ];

  for (const { re, type } of metaPatterns) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(html)) !== null) {
      const val = m[1];
      if (type === 'video') {
        if (/\.(?:mp4|webm|m3u8|mov|m4v)(?:[?#]|$)/i.test(val)) {
          addVideo(val, 'OG Stream');
        } else {
          addEmbed(val, 'OG Player');
        }
      } else if (type === 'embed') {
        addEmbed(val, 'Player Embed');
      } else {
        addImage(val, title);
      }
    }
  }

  // 1.5. Schema.org itemprop embedURL / contentURL
  const schemaEmbedRe = /<meta[^>]+itemprop=["']embedURL?["'][^>]+content=["']([^"']+)["']/gi;
  let schemaMatch: RegExpExecArray | null;
  while ((schemaMatch = schemaEmbedRe.exec(html)) !== null) {
    const known = deriveKnownEmbedUrl(schemaMatch[1]);
    addEmbed(known ? known.embedUrl : schemaMatch[1], known ? `${known.platform} Player` : 'Schema Player');
  }

  const schemaContentRe = /<meta[^>]+itemprop=["']contentURL?["'][^>]+content=["']([^"']+)["']/gi;
  while ((schemaMatch = schemaContentRe.exec(html)) !== null) {
    addVideo(schemaMatch[1], 'Schema Stream');
  }

  const poster = images[0]?.url;

  // 2. HTML5 <video>, <source>, <audio>
  const videoTagRe = /<(?:video|source)[^>]+src=["']([^"']+)["'][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = videoTagRe.exec(html)) !== null) {
    addVideo(m[1], undefined, poster);
  }

  const audioTagRe = /<audio[^>]+src=["']([^"']+)["'][^>]*>/gi;
  while ((m = audioTagRe.exec(html)) !== null) {
    addAudio(m[1]);
  }

  // 2.5. IFrames (including LiteSpeed lazy-load, data-src, data-litespeed-src, data-lazy-src)
  const iframeTagRe = /<iframe\b([^>]*?)>/gi;
  while ((m = iframeTagRe.exec(html)) !== null && embeds.length < 10) {
    const attrs = m[1];
    const srcMatch = attrs.match(/\b(?:data-litespeed-src|data-src|data-lazy-src|src)\s*=\s*["']([^"']+)["']/i);
    const candidate = srcMatch ? srcMatch[1] : null;
    if (candidate && !candidate.startsWith('about:') && !candidate.startsWith('data:')) {
      const known = deriveKnownEmbedUrl(candidate);
      addEmbed(known ? known.embedUrl : candidate, known ? `${known.platform} Player` : 'Embedded Player');
    }
  }

  // 2.8. Scan video server links (Streamtape, LuluStream, DoodStream, Bigwarp, etc.)
  const aLinkRe = /<a\b[^>]*?href=["'](https?:\/\/[^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  while ((m = aLinkRe.exec(html)) !== null && embeds.length < 12) {
    const href = m[1];
    const linkText = decodeHtmlAttr(m[2].replace(/<[^>]+>/g, ' ')).trim();
    const known = deriveKnownEmbedUrl(href);
    if (known) {
      const serverLabel = linkText.length > 2 && linkText.length < 50
        ? linkText
        : `${known.platform} Server`;
      addEmbed(known.embedUrl, serverLabel);
    }
  }

  // 3. Player Script Stream Extraction (XVideos html5player, Pornhub mediaDefinitions, xHamster xplayer, JSON-LD, generic mp4/m3u8)
  const scriptStreamPatterns: Array<{ re: RegExp; quality: string }> = [
    { re: /html5player\.setVideoHLS\(\s*['"]([^'"]+)['"]\s*\)/gi, quality: 'HLS' },
    { re: /html5player\.setVideoUrlHigh\(\s*['"]([^'"]+)['"]\s*\)/gi, quality: '720p HD' },
    { re: /html5player\.setVideoUrlLow\(\s*['"]([^'"]+)['"]\s*\)/gi, quality: '360p' },
    { re: /"(?:contentUrl|videoUrl|video_url|mp4Url|hlsUrl|fallback)"\s*:\s*"([^"]+)"/gi, quality: 'Stream' },
    { re: /"(?:1080p|720p|480p|360p|240p|auto|hls)"\s*:\s*"(https?:\\?\/\\?\/[^"]+)"/gi, quality: 'Adaptive Stream' },
    { re: /"(?:videoUrl|src|file|url)"\s*:\s*"(https?:\\?\/\\?\/[^"]+\.(?:mp4|m3u8|mpd|webm)(?:\?[^"]*)?)"/gi, quality: 'Direct Stream' },
    { re: /data-(?:hls|dash|mp4|video|src)=["'](https?:\/\/[^"']+\.(?:mp4|m3u8|mpd|webm)[^"']*)["']/gi, quality: 'Data Stream' },
    { re: /(https?:\/\/[^\s"'<>\\]+\.(?:mp4|m3u8|mpd|webm)(?:\?[^\s"'<>\\]*)?)/gi, quality: 'Detected Media' },
  ];

  for (const { re, quality } of scriptStreamPatterns) {
    while ((m = re.exec(html)) !== null && videos.length < 15) {
      addVideo(m[1], quality, poster);
    }
  }

  // 4. Known platform embed fallback if page itself matches a supported host
  const knownEmbed = deriveKnownEmbedUrl(baseUrl);
  if (knownEmbed) {
    addEmbed(knownEmbed.embedUrl, `${knownEmbed.platform} Embed`);
  }

  // 5. Image gallery extraction (<img ...>, <video poster=...>, <source srcset=...>, JSON thumbnailUrl)
  const extractAttr = (attrs: string, name: string): string | null => {
    const attrRe = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
    const match = attrs.match(attrRe);
    return match ? (match[1] ?? match[2] ?? '').trim() : null;
  };

  const imgTagRe = /<img\b([^>]*)>/gi;
  while ((m = imgTagRe.exec(html)) !== null && images.length < 28) {
    const attrs = m[1];
    const altText = extractAttr(attrs, 'alt') || title;
    const srcsetRaw = extractAttr(attrs, 'data-srcset') || extractAttr(attrs, 'srcset');
    const firstSrcset = srcsetRaw ? srcsetRaw.split(',')[0].trim().split(/\s+/)[0] : null;
    const candidate =
      extractAttr(attrs, 'data-original') ||
      extractAttr(attrs, 'data-src') ||
      extractAttr(attrs, 'data-thumb_url') ||
      extractAttr(attrs, 'data-thumb') ||
      extractAttr(attrs, 'data-lazy-src') ||
      extractAttr(attrs, 'data-lazy') ||
      extractAttr(attrs, 'data-image') ||
      extractAttr(attrs, 'data-medium-image') ||
      firstSrcset ||
      extractAttr(attrs, 'src');
    if (candidate) {
      addImage(candidate, altText);
    }
  }

  const posterRe = /<video\b[^>]*\bposter=["']([^"']+)["'][^>]*>/gi;
  while ((m = posterRe.exec(html)) !== null && images.length < 30) {
    addImage(m[1], `${title} Poster`);
  }

  const thumbJsonRe = /"(?:thumbnailUrl|thumbnail|thumb_url|image_url|poster)"\s*:\s*"(https?:\\?\/\\?\/[^"]+)"/gi;
  while ((m = thumbJsonRe.exec(html)) !== null && images.length < 32) {
    addImage(m[1], title);
  }

  // Rank direct streams cleanly: HLS/1080p/720p first, then MP4, then low quality
  videos.sort((a, b) => {
    const score = (item: ResolvedMediaItem) => {
      if (item.quality === '4K') return 5;
      if (item.quality === '1080p') return 4;
      if (item.quality === '720p HD') return 3;
      if (item.quality === 'HLS') return 2;
      return 1;
    };
    return score(b) - score(a);
  });

  return { title, summary, videos, images, audios, embeds };
}

export function rewriteHlsManifest(
  manifestText: string,
  manifestUrl: string,
  token?: string,
  referer?: string
): string {
  const lines = manifestText.split(/\r?\n/);
  const effectiveReferer = referer || manifestUrl;
  return lines
    .map((line) => {
      const trimmed = line.trim();
      if (!trimmed) return line;
      if (trimmed.startsWith('#')) {
        // Rewrite URI="..." inside #EXT-X-KEY or #EXT-X-MEDIA or #EXT-X-MAP
        return line.replace(/URI="([^"]+)"/gi, (_full, uri) => {
          const abs = resolveAbsoluteUrl(uri, manifestUrl);
          if (!abs) return `URI="${uri}"`;
          return `URI="${buildMediaProxyPath(abs, token, effectiveReferer)}"`;
        });
      }
      const abs = resolveAbsoluteUrl(trimmed, manifestUrl);
      return abs ? buildMediaProxyPath(abs, token, effectiveReferer) : line;
    })
    .join('\n');
}

export async function verifyPublicHostname(hostname: string): Promise<boolean> {
  if (isPrivateOrReservedIp(hostname)) return false;
  try {
    const records = await dns.lookup(hostname, { all: true });
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return false;
      }
    }
  } catch {
    // Allow if DNS lookup is temporarily unavailable in test environments; fetch will still fail cleanly
  }
  return true;
}

export async function resolveRemoteMedia(rawInput: string, token?: string): Promise<ResolvedMediaPayload> {
  const normalized = normalizeMediaInputUrl(rawInput);
  const verdict = validateDestinationUrl(normalized, 'normal');
  if (!verdict.allowed || verdict.isInternalRoute) {
    return {
      inputUrl: rawInput,
      finalUrl: normalized,
      kind: 'page',
      title: 'Blocked Destination',
      contentType: 'text/plain',
      primaryUrl: normalized,
      videos: [],
      images: [],
      audios: [],
      embeds: [],
      blockedReason: verdict.reason || 'Destination URL is blocked by SSRF isolation policy.',
      error: verdict.reason || 'Destination URL is blocked by SSRF isolation policy.',
    };
  }

  const publicOk = await verifyPublicHostname(verdict.hostname);
  if (!publicOk) {
    return {
      inputUrl: rawInput,
      finalUrl: verdict.normalizedUrl,
      kind: 'page',
      title: 'Private Network Blocked',
      contentType: 'text/plain',
      primaryUrl: verdict.normalizedUrl,
      videos: [],
      images: [],
      audios: [],
      embeds: [],
      blockedReason: `Resolved IP for "${verdict.hostname}" is in a private or reserved range.`,
      error: `Resolved IP for "${verdict.hostname}" is in a private or reserved range.`,
    };
  }

  // Fast path for YouTube links (supports watch, shorts, live, youtu.be)
  const ytId = extractYouTubeVideoId(verdict.normalizedUrl);
  if (ytId) {
    const embedUrl = buildYouTubeEmbedUrl(ytId);
    let title = `YouTube Stream (${ytId})`;
    try {
      const oembedRes = await fetch(
        `https://www.youtube.com/oembed?url=${encodeURIComponent(`https://www.youtube.com/watch?v=${ytId}`)}&format=json`,
        { signal: AbortSignal.timeout(3000) }
      );
      if (oembedRes.ok) {
        const meta = (await oembedRes.json()) as { title?: string; author_name?: string };
        if (meta.title) title = meta.author_name ? `${meta.title} · ${meta.author_name}` : meta.title;
      }
    } catch {
      // Non-blocking metadata enhancement
    }

    return {
      inputUrl: rawInput,
      finalUrl: verdict.normalizedUrl,
      kind: 'youtube',
      title,
      contentType: 'text/html',
      primaryUrl: embedUrl,
      embedUrl,
      youtubeVideoId: ytId,
      videos: [],
      images: [
        {
          url: `https://i.ytimg.com/vi/${ytId}/hqdefault.jpg`,
          proxyUrl: buildMediaProxyPath(`https://i.ytimg.com/vi/${ytId}/hqdefault.jpg`, token),
          kind: 'image',
          title,
        },
      ],
      audios: [],
      embeds: [{ url: embedUrl, kind: 'embed', title }],
    };
  }

  const knownEmbed = deriveKnownEmbedUrl(verdict.normalizedUrl);

  try {
    let currentUrl = verdict.normalizedUrl;
    let response: Response | null = null;

    for (let hops = 0; hops < 5; hops += 1) {
      response = await fetch(currentUrl, {
        redirect: 'manual',
        signal: AbortSignal.timeout(7000),
        headers: {
          'User-Agent': BROWSER_USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,video/*,audio/*,image/*,*/*;q=0.8',
          'Accept-Language': 'en-US,en;q=0.9',
          Referer: `${new URL(currentUrl).origin}/`,
          Cookie: 'age_verified=1; accessAgeDisclaimerPH=1; over18=1; ageGate=1; cookie_warning=1; age_check=1; iagree=1',
          'Upgrade-Insecure-Requests': '1',
        },
      });

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get('location');
        if (!location) break;
        const nextUrl = new URL(location, currentUrl).toString();
        const hopCheck = validateDestinationUrl(nextUrl, 'normal');
        if (!hopCheck.allowed || !(await verifyPublicHostname(hopCheck.hostname))) {
          return {
            inputUrl: rawInput,
            finalUrl: nextUrl,
            kind: 'page',
            title: 'Redirect Blocked',
            contentType: 'text/plain',
            primaryUrl: nextUrl,
            videos: [],
            images: [],
            audios: [],
            embeds: [],
            blockedReason: hopCheck.reason || 'Unsafe redirect target blocked.',
            error: hopCheck.reason || 'Unsafe redirect target blocked.',
          };
        }
        currentUrl = hopCheck.normalizedUrl;
        continue;
      }
      break;
    }

    if (!response) {
      throw new Error('No response from upstream host.');
    }

    const contentType = (response.headers.get('content-type') || 'application/octet-stream').toLowerCase();
    const cleanContentType = contentType.split(';')[0].trim();

    // Direct video / HLS / DASH stream
    if (
      cleanContentType.startsWith('video/') ||
      cleanContentType === 'application/vnd.apple.mpegurl' ||
      cleanContentType === 'application/x-mpegurl' ||
      cleanContentType === 'application/dash+xml' ||
      // Host share links like streamtape.com/v/ID/name.mp4 are HTML pages, not media files.
      (!knownEmbed &&
        !cleanContentType.includes('html') &&
        /\.(?:mp4|webm|m3u8|mpd|mov|m4v|ogv)(?:[?#]|$)/i.test(currentUrl))
    ) {
      const proxyUrl = buildMediaProxyPath(currentUrl, token);
      return {
        inputUrl: rawInput,
        finalUrl: currentUrl,
        kind: 'video',
        title: decodeURIComponent(new URL(currentUrl).pathname.split('/').pop() || new URL(currentUrl).hostname),
        contentType: cleanContentType,
        primaryUrl: currentUrl,
        proxyUrl,
        videos: [{ url: currentUrl, proxyUrl, kind: 'video', mimeType: cleanContentType, quality: guessQuality(currentUrl) }],
        images: [],
        audios: [],
        embeds: [],
      };
    }

    // Direct audio stream
    if (
      cleanContentType.startsWith('audio/') ||
      /\.(?:mp3|wav|aac|ogg|flac|m4a|opus)(?:[?#]|$)/i.test(currentUrl)
    ) {
      const proxyUrl = buildMediaProxyPath(currentUrl, token);
      return {
        inputUrl: rawInput,
        finalUrl: currentUrl,
        kind: 'audio',
        title: decodeURIComponent(new URL(currentUrl).pathname.split('/').pop() || new URL(currentUrl).hostname),
        contentType: cleanContentType,
        primaryUrl: currentUrl,
        proxyUrl,
        videos: [],
        images: [],
        audios: [{ url: currentUrl, proxyUrl, kind: 'audio', mimeType: cleanContentType }],
        embeds: [],
      };
    }

    // Direct image asset
    if (
      cleanContentType.startsWith('image/') ||
      /\.(?:jpg|jpeg|png|webp|gif|avif|svg|bmp)(?:[?#]|$)/i.test(currentUrl)
    ) {
      const proxyUrl = buildMediaProxyPath(currentUrl, token);
      return {
        inputUrl: rawInput,
        finalUrl: currentUrl,
        kind: 'image',
        title: decodeURIComponent(new URL(currentUrl).pathname.split('/').pop() || new URL(currentUrl).hostname),
        contentType: cleanContentType,
        primaryUrl: currentUrl,
        proxyUrl,
        videos: [],
        images: [{ url: currentUrl, proxyUrl, kind: 'image', mimeType: cleanContentType }],
        audios: [],
        embeds: [],
      };
    }

    // If HTML page returned 403/429/etc. but we have a known platform embed URL, use it cleanly!
    if (!response.ok && knownEmbed) {
      return {
        inputUrl: rawInput,
        finalUrl: currentUrl,
        kind: 'embed',
        title: `${knownEmbed.platform} — Inline Player`,
        contentType: cleanContentType,
        primaryUrl: knownEmbed.embedUrl,
        embedUrl: knownEmbed.embedUrl,
        videos: [],
        images: [],
        audios: [],
        embeds: [{ url: knownEmbed.embedUrl, kind: 'embed', title: `${knownEmbed.platform} Embed` }],
      };
    }

    const html = (await response.text()).slice(0, 900_000);
    const extracted = extractEmbeddedMediaFromHtml(html, currentUrl);

    const proxiedVideos = extracted.videos.map((v) => ({
      ...v,
      proxyUrl: buildMediaProxyPath(v.url, token, currentUrl),
      posterUrl: v.posterUrl ? buildMediaProxyPath(v.posterUrl, token, currentUrl) : undefined,
    }));
    const proxiedImages = extracted.images.map((img) => ({
      ...img,
      proxyUrl: buildMediaProxyPath(img.url, token, currentUrl),
    }));
    const proxiedAudios = extracted.audios.map((aud) => ({
      ...aud,
      proxyUrl: buildMediaProxyPath(aud.url, token, currentUrl),
    }));
    const embeds = extracted.embeds;

    const primaryVideo = proxiedVideos[0];
    const primaryEmbed =
      (knownEmbed ? { url: knownEmbed.embedUrl, kind: 'embed' as const, title: extracted.title } : undefined) ||
      embeds[0];
    const primaryAudio = proxiedAudios[0];
    const primaryImage = proxiedImages[0];

    let kind: ResolvedMediaPayload['kind'] = 'page';
    let primaryUrl = currentUrl;
    let proxyUrl: string | undefined;
    let embedUrl: string | undefined = primaryEmbed?.url;

    // If high-confidence embed exists and videos are empty or only loose regex matches, prefer embed
    const isLooseVideo = primaryVideo?.quality === 'Detected Media';
    if (primaryEmbed && (knownEmbed || isLooseVideo || proxiedVideos.length === 0)) {
      kind = 'embed';
      primaryUrl = primaryEmbed.url;
      embedUrl = primaryEmbed.url;
    } else if (primaryVideo) {
      kind = 'video';
      primaryUrl = primaryVideo.url;
      proxyUrl = primaryVideo.proxyUrl;
      embedUrl = primaryEmbed?.url;
    } else if (primaryEmbed) {
      kind = 'embed';
      primaryUrl = primaryEmbed.url;
      embedUrl = primaryEmbed.url;
    } else if (primaryAudio) {
      kind = 'audio';
      primaryUrl = primaryAudio.url;
      proxyUrl = primaryAudio.proxyUrl;
    } else if (primaryImage) {
      kind = 'image';
      primaryUrl = primaryImage.url;
      proxyUrl = primaryImage.proxyUrl;
    }

    return {
      inputUrl: rawInput,
      finalUrl: currentUrl,
      kind,
      title: extracted.title,
      summary: extracted.summary,
      contentType: cleanContentType,
      primaryUrl,
      proxyUrl,
      embedUrl,
      videos: proxiedVideos,
      images: proxiedImages,
      audios: proxiedAudios,
      embeds,
    };
  } catch (err) {
    if (knownEmbed) {
      return {
        inputUrl: rawInput,
        finalUrl: verdict.normalizedUrl,
        kind: 'embed',
        title: `${knownEmbed.platform} — Inline Player`,
        contentType: 'text/html',
        primaryUrl: knownEmbed.embedUrl,
        embedUrl: knownEmbed.embedUrl,
        videos: [],
        images: [],
        audios: [],
        embeds: [{ url: knownEmbed.embedUrl, kind: 'embed', title: `${knownEmbed.platform} Embed` }],
      };
    }

    return {
      inputUrl: rawInput,
      finalUrl: verdict.normalizedUrl,
      kind: 'page',
      title: verdict.hostname,
      contentType: 'text/plain',
      primaryUrl: verdict.normalizedUrl,
      videos: [],
      images: [],
      audios: [],
      embeds: [],
      error: err instanceof Error ? err.message : 'Unable to resolve media from this URL.',
    };
  }
}
