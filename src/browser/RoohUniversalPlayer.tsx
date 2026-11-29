import React, { useEffect, useRef, useState } from 'react';
import Hls from 'hls.js';
import * as dashjs from 'dashjs';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  ExternalLink,
  FileKey2,
  Film,
  Globe,
  Image as ImageIcon,
  KeyRound,
  Loader2,
  Lock,
  Maximize2,
  MonitorPlay,
  Music,
  Play,
  RectangleHorizontal,
  RectangleVertical,
  ShieldCheck,
  Unlock,
  Upload,
  Video,
  Volume2,
  Youtube,
  Zap,
} from 'lucide-react';
import type { ResolvedMediaItem, ResolvedMediaPayload } from '../../shared/types/index.ts';
import {
  openSealedMediaOffline,
  sealMediaWithRoohKey,
  type RoohSealedMediaResult,
} from '../crypto/roohOfflineMediaCrypto';
import { apiClient, withProxyToken } from '../services/apiClient';
import {
  classifyPlaybackFailure,
  inspectVideoAudioState,
  type VideoAudioTelemetry,
} from './mediaPlaybackDiagnostics';

interface RoohUniversalPlayerProps {
  token: string;
  pendingMediaUrl?: string | null;
  onClearPendingMediaUrl?: () => void;
  onOpenInRemoteBrowser?: (url: string) => void;
}

type ActiveRenderMode = 'youtube' | 'video' | 'audio' | 'image' | 'embed';

function triggerBlobDownload(bytes: Uint8Array, filename: string, mimeType: string) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const blob = new Blob([copy.buffer], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function inferFilenameFromUrl(url: string, mode: ActiveRenderMode): string {
  try {
    const clean = url.includes('/api/v1/media/proxy')
      ? new URLSearchParams(url.split('?')[1] || '').get('url') || url
      : url;
    const parsed = new URL(clean, window.location.origin);
    const segment = parsed.pathname.split('/').filter(Boolean).pop();
    if (segment && /\.[a-z0-9]{2,5}$/i.test(segment)) {
      return decodeURIComponent(segment).slice(0, 80);
    }
  } catch {
    // Fallback below
  }
  if (mode === 'image') return 'rooh-image.jpg';
  if (mode === 'audio') return 'rooh-audio.mp3';
  return 'rooh-video.mp4';
}

export const RoohUniversalPlayer: React.FC<RoohUniversalPlayerProps> = ({
  token,
  pendingMediaUrl,
  onClearPendingMediaUrl,
  onOpenInRemoteBrowser,
}) => {
  const [inputUrl, setInputUrl] = useState('');
  const [resolving, setResolving] = useState(false);
  const [resolveError, setResolveError] = useState<string | null>(null);
  const [playbackError, setPlaybackError] = useState<string | null>(null);
  const [resolvedPayload, setResolvedPayload] = useState<ResolvedMediaPayload | null>(null);

  const [activeMediaUrl, setActiveMediaUrl] = useState<string>(
    'https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ?autoplay=0&rel=0'
  );
  const [activeMediaType, setActiveMediaType] = useState<ActiveRenderMode>('youtube');
  const [mediaTitle, setMediaTitle] = useState('Sample Inline Stream (Paste Any Link Above)');

  // Encrypted Download + ROOH Key State
  const [optionalSealPassphrase, setOptionalSealPassphrase] = useState('');
  const [encryptingDownload, setEncryptingDownload] = useState(false);
  const [encryptDownloadError, setEncryptDownloadError] = useState<string | null>(null);
  const [lastSealedPackage, setLastSealedPackage] = useState<RoohSealedMediaResult | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);

  const [videoMuted, setVideoMuted] = useState(true);
  const [aspectMode, setAspectMode] = useState<'auto' | 'landscape' | 'portrait'>('auto');
  const [detectedOrientation, setDetectedOrientation] = useState<'landscape' | 'portrait'>('landscape');
  const [streamTransport, setStreamTransport] = useState<'proxy' | 'direct'>('proxy');
  const [rawDirectUrl, setRawDirectUrl] = useState<string | null>(null);
  const [videoCandidateIdx, setVideoCandidateIdx] = useState(0);
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(null);
  const [liveVideoStats, setLiveVideoStats] = useState<{
    resolution: string | null;
    bufferedSec: number;
    startupMs: number | null;
  }>({ resolution: null, bufferedSec: 0, startupMs: null });
  const [audioTelemetry, setAudioTelemetry] = useState<VideoAudioTelemetry>({
    hasAudioTrack: true,
    isAudible: false,
    statusLabel: 'Muted (Tap to Unmute)',
  });
  const playerContainerRef = useRef<HTMLDivElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const hlsRef = useRef<Hls | null>(null);
  const dashRef = useRef<dashjs.MediaPlayerClass | null>(null);
  const loadStartRef = useRef<number>(Date.now());

  // Offline Decrypted Player State (100% Zero-Network Local Decryption)
  const [decryptionCredential, setDecryptionCredential] = useState('');
  const [encryptedFileInput, setEncryptedFileInput] = useState<File | null>(null);
  const [decryptedBlobUrl, setDecryptedBlobUrl] = useState<string | null>(null);
  const [decryptedMeta, setDecryptedMeta] = useState<{
    name: string;
    mime: string;
    size: number;
    sha256: string;
    unlockMethod: 'rooh-key' | 'passphrase';
  } | null>(null);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [decrypting, setDecrypting] = useState(false);

  const isHlsUrl = (url: string) => {
    try {
      const dec = decodeURIComponent(url).toLowerCase();
      return dec.includes('.m3u8');
    } catch {
      return url.toLowerCase().includes('.m3u8');
    }
  };

  const isDashUrl = (url: string) => {
    try {
      const dec = decodeURIComponent(url).toLowerCase();
      return dec.includes('.mpd');
    } catch {
      return url.toLowerCase().includes('.mpd');
    }
  };

  const refreshVideoStats = (vid: HTMLVideoElement | null) => {
    if (!vid) return;
    setAudioTelemetry(inspectVideoAudioState(vid));
    let bufferedSec = 0;
    if (vid.buffered && vid.buffered.length > 0) {
      try {
        bufferedSec = Math.max(
          0,
          Math.round((vid.buffered.end(vid.buffered.length - 1) - vid.currentTime) * 10) / 10
        );
      } catch {
        // Ignore buffer bounds
      }
    }
    setLiveVideoStats((prev) => ({
      ...prev,
      resolution: vid.videoWidth && vid.videoHeight ? `${vid.videoWidth}x${vid.videoHeight}` : prev.resolution,
      bufferedSec,
    }));
  };

  useEffect(() => {
    const el = playerContainerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const obs = new ResizeObserver(() => refreshVideoStats(videoRef.current));
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  // Multi-stage self-healing fallback: Proxy -> Direct -> Alternate candidate -> Embed player
  const advanceVideoFallback = (opts?: { httpStatus?: number; isDrmEncrypted?: boolean; reason?: string }) => {
    if (opts?.isDrmEncrypted || opts?.httpStatus === 422) {
      const diag = classifyPlaybackFailure({ isDrmEncrypted: true, httpStatus: opts?.httpStatus });
      setPlaybackError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
      return;
    }

    // 1. Fall back immediately to inline embed player if available (Streamtape, LuluStream, DoodStream, etc.)
    const embedFallback = resolvedPayload?.embedUrl || resolvedPayload?.embeds[0]?.url;
    if (embedFallback && activeMediaType === 'video') {
      setActiveMediaType('embed');
      setActiveMediaUrl(embedFallback);
      setPlaybackError(null);
      setFallbackNotice('Switched automatically to External Embed Player (Streamtape / LuluStream).');
      return;
    }

    // 2. Try direct browser stream bypassing proxy (beats IP-bound CDN tokens & datacenter 403s)
    if (
      streamTransport === 'proxy' &&
      rawDirectUrl &&
      (rawDirectUrl.startsWith('http://') || rawDirectUrl.startsWith('https://'))
    ) {
      setStreamTransport('direct');
      setActiveMediaUrl(rawDirectUrl);
      setPlaybackError(null);
      setFallbackNotice('Switched automatically to Direct Stream (bypassed server proxy).');
      return;
    }

    // 3. Try next extracted video stream candidate if any
    if (resolvedPayload && resolvedPayload.videos.length > videoCandidateIdx + 1) {
      const nextIdx = videoCandidateIdx + 1;
      const nextItem = resolvedPayload.videos[nextIdx];
      setVideoCandidateIdx(nextIdx);
      setStreamTransport('proxy');
      setRawDirectUrl(nextItem.url);
      setActiveMediaUrl(withProxyToken(nextItem.proxyUrl || nextItem.url, token));
      setPlaybackError(null);
      setFallbackNotice(`Tried alternate stream candidate (${nextItem.quality || `#${nextIdx + 1}`}).`);
      return;
    }

    const diag = classifyPlaybackFailure({
      httpStatus: opts?.httpStatus,
      reason: opts?.reason,
      mediaErrorCode: videoRef.current?.error?.code ?? undefined,
    });
    setPlaybackError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
  };

  // Attach HLS.js / DASH.js automatically whenever playing .m3u8 or .mpd streams in <video>
  useEffect(() => {
    if (hlsRef.current) {
      hlsRef.current.destroy();
      hlsRef.current = null;
    }
    if (dashRef.current) {
      dashRef.current.reset();
      dashRef.current = null;
    }

    const videoEl = videoRef.current;
    if (activeMediaType !== 'video' || !videoEl || !activeMediaUrl) return;

    const srcUrl = withProxyToken(activeMediaUrl, token);
    let networkRetries = 0;
    loadStartRef.current = Date.now();
    setLiveVideoStats({ resolution: null, bufferedSec: 0, startupMs: null });

    const watchdog = window.setTimeout(() => {
      if (videoEl.readyState < 2) {
        const diag = classifyPlaybackFailure({
          mediaErrorCode: 2,
          reason: 'Timed out waiting for stream buffer.',
        });
        setPlaybackError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
      }
    }, 12000);

    if (isDashUrl(srcUrl) && typeof MediaSource !== 'undefined') {
      try {
        const dash = dashjs.MediaPlayer().create();
        dash.updateSettings({
          streaming: { abr: { autoSwitchBitrate: { video: true, audio: true } } },
        });
        dash.on(dashjs.MediaPlayer.events.ERROR, (e: unknown) => {
          window.clearTimeout(watchdog);
          const errObj = e as { error?: { message?: string } };
          advanceVideoFallback({ reason: errObj?.error?.message || 'DASH playback failed' });
        });
        dash.initialize(videoEl, srcUrl, true);
        dashRef.current = dash;
      } catch (err) {
        window.clearTimeout(watchdog);
        advanceVideoFallback({ reason: err instanceof Error ? err.message : 'DASH init failed' });
      }
    } else if (isHlsUrl(srcUrl) && Hls.isSupported()) {
      const hls = new Hls({
        enableWorker: true,
        lowLatencyMode: true,
      });
      hls.loadSource(srcUrl);
      hls.attachMedia(videoEl);
      hls.on(Hls.Events.MANIFEST_PARSED, () => {
        videoEl.muted = videoMuted;
        videoEl.play().catch(() => {});
      });
      hls.on(Hls.Events.ERROR, (_event, data) => {
        if (!data.fatal) return;
        const httpStatus = (data.response as { code?: number } | undefined)?.code;
        if (
          data.type === Hls.ErrorTypes.NETWORK_ERROR &&
          networkRetries < 1 &&
          httpStatus !== 422 &&
          httpStatus !== 401 &&
          httpStatus !== 403 &&
          httpStatus !== 404
        ) {
          networkRetries += 1;
          hls.startLoad();
          return;
        }
        window.clearTimeout(watchdog);
        hls.destroy();
        hlsRef.current = null;
        advanceVideoFallback({
          httpStatus,
          isDrmEncrypted: httpStatus === 422 || /drm|sample-aes/i.test(String(data.details || '')),
          reason: data.details,
        });
      });
      hlsRef.current = hls;
    } else {
      videoEl.src = srcUrl;
      videoEl.muted = videoMuted;
      videoEl.load();
      videoEl.play().catch(() => {});
    }

    return () => {
      window.clearTimeout(watchdog);
      if (hlsRef.current) {
        hlsRef.current.destroy();
        hlsRef.current = null;
      }
      if (dashRef.current) {
        dashRef.current.reset();
        dashRef.current = null;
      }
    };
  }, [activeMediaType, activeMediaUrl, streamTransport, token, resolvedPayload, videoCandidateIdx]);

  // Clean up object URL when unmounting or replacing decrypted blob
  useEffect(() => {
    return () => {
      if (decryptedBlobUrl) {
        URL.revokeObjectURL(decryptedBlobUrl);
      }
    };
  }, [decryptedBlobUrl]);

  const resolveAndPlayUrl = async (rawUrl: string) => {
    const trimmed = rawUrl.trim();
    if (!trimmed) return;

    setResolving(true);
    setResolveError(null);
    setPlaybackError(null);
    setFallbackNotice(null);
    setEncryptDownloadError(null);
    setVideoCandidateIdx(0);
    setStreamTransport('proxy');

    try {
      const data = await apiClient.resolveMedia(token, trimmed);
      setResolvedPayload(data);

      if (data.blockedReason) {
        setResolveError(data.blockedReason);
        return;
      }

      if (data.kind === 'youtube' && data.embedUrl) {
        setRawDirectUrl(null);
        setActiveMediaType('youtube');
        setActiveMediaUrl(data.embedUrl);
        setMediaTitle(data.title);
        setDetectedOrientation(trimmed.toLowerCase().includes('/shorts/') ? 'portrait' : 'landscape');
      } else if (data.kind === 'video' && (data.proxyUrl || data.primaryUrl)) {
        setRawDirectUrl(data.videos[0]?.url || data.primaryUrl);
        setActiveMediaType('video');
        setActiveMediaUrl(withProxyToken(data.proxyUrl || data.primaryUrl, token));
        setMediaTitle(data.title);
      } else if (data.kind === 'embed' && data.embedUrl) {
        setRawDirectUrl(null);
        setActiveMediaType('embed');
        setActiveMediaUrl(data.embedUrl);
        setMediaTitle(data.title);
      } else if (data.kind === 'audio' && (data.proxyUrl || data.primaryUrl)) {
        setRawDirectUrl(data.primaryUrl);
        setActiveMediaType('audio');
        setActiveMediaUrl(withProxyToken(data.proxyUrl || data.primaryUrl, token));
        setMediaTitle(data.title);
      } else if (data.kind === 'image' && (data.proxyUrl || data.primaryUrl)) {
        setRawDirectUrl(data.primaryUrl);
        setActiveMediaType('image');
        setActiveMediaUrl(withProxyToken(data.proxyUrl || data.primaryUrl, token));
        setMediaTitle(data.title);
      } else if (data.embedUrl) {
        setRawDirectUrl(null);
        setActiveMediaType('embed');
        setActiveMediaUrl(data.embedUrl);
        setMediaTitle(data.title);
      } else if (data.images.length > 0) {
        setRawDirectUrl(data.images[0].url);
        setActiveMediaType('image');
        setActiveMediaUrl(withProxyToken(data.images[0].proxyUrl || data.images[0].url, token));
        setMediaTitle(data.title);
      } else {
        setRawDirectUrl(null);
        setActiveMediaType('embed');
        setActiveMediaUrl(data.finalUrl);
        setMediaTitle(data.title);
        if (data.error) {
          setResolveError(data.error);
        }
      }
    } catch (err) {
      setResolveError(err instanceof Error ? err.message : 'Unable to resolve media URL.');
    } finally {
      setResolving(false);
    }
  };

  useEffect(() => {
    if (pendingMediaUrl) {
      setInputUrl(pendingMediaUrl);
      resolveAndPlayUrl(pendingMediaUrl);
      onClearPendingMediaUrl?.();
    }
  }, [pendingMediaUrl]);

  const handleUrlSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    resolveAndPlayUrl(inputUrl);
  };

  const selectExtractedItem = (item: ResolvedMediaItem, index = 0) => {
    setPlaybackError(null);
    setFallbackNotice(null);
    setEncryptDownloadError(null);
    setStreamTransport('proxy');
    setRawDirectUrl(item.url);
    if (item.kind === 'video') {
      setVideoCandidateIdx(index);
      setActiveMediaType('video');
      setActiveMediaUrl(withProxyToken(item.proxyUrl || item.url, token));
      setMediaTitle(item.title || resolvedPayload?.title || 'Inline Video Stream');
    } else if (item.kind === 'audio') {
      setActiveMediaType('audio');
      setActiveMediaUrl(withProxyToken(item.proxyUrl || item.url, token));
      setMediaTitle(item.title || resolvedPayload?.title || 'Inline Audio Stream');
    } else if (item.kind === 'image') {
      setActiveMediaType('image');
      setActiveMediaUrl(withProxyToken(item.proxyUrl || item.url, token));
      setMediaTitle(item.title || resolvedPayload?.title || 'Inline Image');
    } else {
      setActiveMediaType('embed');
      setActiveMediaUrl(item.url);
      setMediaTitle(item.title || resolvedPayload?.title || 'Inline Embed Player');
    }
  };

  const handleEncryptedDownloadFromActiveMedia = async () => {
    if (!activeMediaUrl || activeMediaType === 'youtube' || activeMediaType === 'embed') {
      setEncryptDownloadError(
        'Select a direct Video Stream, Image, or Audio item (or paste a direct file URL) to download & encrypt offline.'
      );
      return;
    }

    if (isHlsUrl(activeMediaUrl)) {
      setEncryptDownloadError(
        'Adaptive HLS (.m3u8) playlists contain segmented chunks. Select a direct MP4 stream or image item above to encrypt into a single offline .rooh.enc file.'
      );
      return;
    }

    setEncryptingDownload(true);
    setEncryptDownloadError(null);
    try {
      const fetchTarget = withProxyToken(activeMediaUrl, token);
      const res = await fetch(fetchTarget);
      if (!res.ok) {
        throw new Error(`Media download failed with HTTP ${res.status}.`);
      }

      const contentType = res.headers.get('content-type') || (
        activeMediaType === 'image' ? 'image/jpeg' : activeMediaType === 'audio' ? 'audio/mpeg' : 'video/mp4'
      );
      const buffer = await res.arrayBuffer();
      const rawBytes = new Uint8Array(buffer);
      if (rawBytes.length === 0) {
        throw new Error('Upstream returned 0 bytes.');
      }

      const filename = inferFilenameFromUrl(activeMediaUrl, activeMediaType);
      const sealed = sealMediaWithRoohKey({
        bytes: rawBytes,
        filename,
        mimeType: contentType.split(';')[0].trim(),
        passphrase: optionalSealPassphrase.trim() || undefined,
      });

      setLastSealedPackage(sealed);
      setCopiedKey(false);
      // Download opaque encrypted package (.rooh.enc) + keyfile (.roohkey)
      triggerBlobDownload(sealed.encryptedBytes, sealed.opaqueFilename, 'application/octet-stream');
    } catch (err) {
      setEncryptDownloadError(
        err instanceof Error ? err.message : 'Unable to download and encrypt media with ROOH Key.'
      );
    } finally {
      setEncryptingDownload(false);
    }
  };

  const handleSealLocalFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    setEncryptingDownload(true);
    setEncryptDownloadError(null);
    try {
      const rawBytes = new Uint8Array(await file.arrayBuffer());
      const sealed = sealMediaWithRoohKey({
        bytes: rawBytes,
        filename: file.name,
        mimeType: file.type || 'application/octet-stream',
        passphrase: optionalSealPassphrase.trim() || undefined,
      });
      setLastSealedPackage(sealed);
      setCopiedKey(false);
      triggerBlobDownload(sealed.encryptedBytes, sealed.opaqueFilename, 'application/octet-stream');
    } catch (err) {
      setEncryptDownloadError(err instanceof Error ? err.message : 'Unable to seal local file.');
    } finally {
      setEncryptingDownload(false);
    }
  };

  const handleLoadSealedIntoOfflineViewer = (sealed: RoohSealedMediaResult) => {
    const copy = new Uint8Array(sealed.encryptedBytes.byteLength);
    copy.set(sealed.encryptedBytes);
    const sealedFile = new File([copy.buffer], sealed.opaqueFilename, { type: 'application/octet-stream' });
    setEncryptedFileInput(sealedFile);
    setDecryptionCredential(sealed.roohKeyString);
    setDecryptError(null);
    const opened = openSealedMediaOffline({
      encryptedBytes: sealed.encryptedBytes,
      roohKeyOrPassphrase: sealed.roohKeyString,
    });
    const outCopy = new Uint8Array(opened.bytes.byteLength);
    outCopy.set(opened.bytes);
    const blob = new Blob([outCopy.buffer], { type: opened.mimeType });
    if (decryptedBlobUrl) URL.revokeObjectURL(decryptedBlobUrl);
    setDecryptedBlobUrl(URL.createObjectURL(blob));
    setDecryptedMeta({
      name: opened.filename,
      mime: opened.mimeType,
      size: opened.size,
      sha256: opened.sha256,
      unlockMethod: opened.unlockMethod,
    });
  };

  const handleKeyFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      setDecryptionCredential(text.trim());
      setDecryptError(null);
    } catch {
      setDecryptError('Could not read .roohkey file.');
    }
  };

  const handleOfflineDecryptAndPlay = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!encryptedFileInput || !decryptionCredential.trim()) {
      setDecryptError('Select a .rooh.enc file and enter your ROOH Crypto Key (or passphrase).');
      return;
    }

    setDecrypting(true);
    setDecryptError(null);
    try {
      const fileBytes = new Uint8Array(await encryptedFileInput.arrayBuffer());
      const opened = openSealedMediaOffline({
        encryptedBytes: fileBytes,
        roohKeyOrPassphrase: decryptionCredential.trim(),
      });

      const outCopy = new Uint8Array(opened.bytes.byteLength);
      outCopy.set(opened.bytes);
      const blob = new Blob([outCopy.buffer], { type: opened.mimeType });
      if (decryptedBlobUrl) URL.revokeObjectURL(decryptedBlobUrl);
      setDecryptedBlobUrl(URL.createObjectURL(blob));
      setDecryptedMeta({
        name: opened.filename,
        mime: opened.mimeType,
        size: opened.size,
        sha256: opened.sha256,
        unlockMethod: opened.unlockMethod,
      });
    } catch (err) {
      setDecryptError(
        err instanceof Error ? err.message : 'Offline decryption failed. Invalid ROOH Key or passphrase.'
      );
    } finally {
      setDecrypting(false);
    }
  };

  const canDirectDownloadActive =
    (activeMediaType === 'video' || activeMediaType === 'audio' || activeMediaType === 'image') &&
    Boolean(activeMediaUrl) &&
    !isHlsUrl(activeMediaUrl);

  return (
    <div className="max-w-6xl mx-auto py-6 px-4 space-y-8">
      {/* Header */}
      <div className="p-6 rounded-2xl border border-zinc-800 bg-[#111115] flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-1">
            <Zap className="w-4 h-4" />
            <span>UNIVERSAL INLINE PLAYER &amp; OFFLINE ROOH KEY CRYPTO</span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            Play Any Link Inline · Seal Downloads with ROOH Key
          </h1>
          <p className="mt-1 text-sm text-zinc-400 max-w-2xl">
            Paste any webpage, YouTube, Vimeo, adult/video streaming link, HLS (.m3u8), MP4, audio, or image URL to play inline. Download anything sealed with a 256-bit ROOH Key (XChaCha20-Poly1305) to unlock offline.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <span className="px-3 py-1 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-xs font-mono text-emerald-300 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>XChaCha20 · Argon2id · Offline</span>
          </span>
        </div>
      </div>

      {/* SECTION 1: INLINE ONLINE EVERYTHING PLAYER */}
      <div className="rounded-2xl border border-zinc-800 bg-[#111115] p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
              <Film className="w-4 h-4" />
              <span>Universal Inline Player</span>
            </div>
            <h2 className="font-display text-lg font-bold text-white mt-0.5">
              Paste Any Website, Video, or Image Link
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => {
                const url = 'https://www.youtube.com/watch?v=dQw4w9WgXcQ';
                setInputUrl(url);
                resolveAndPlayUrl(url);
              }}
              className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5 hover:border-emerald-500"
            >
              <Youtube className="w-3.5 h-3.5 text-red-500" />
              <span>Sample YouTube</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setResolvedPayload(null);
                setResolveError(null);
                setPlaybackError(null);
                setFallbackNotice(null);
                setRawDirectUrl('/media/youtube-stream-1.mp4');
                setStreamTransport('direct');
                setActiveMediaType('video');
                setActiveMediaUrl('/media/youtube-stream-1.mp4');
                setMediaTitle('ROOH HD Security Stream 1');
              }}
              className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5 hover:border-emerald-500"
            >
              <Video className="w-3.5 h-3.5 text-emerald-400" />
              <span>Sample MP4 Video</span>
            </button>
            <button
              type="button"
              onClick={() => {
                const url = 'https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8';
                setInputUrl(url);
                resolveAndPlayUrl(url);
              }}
              className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5 hover:border-emerald-500"
            >
              <Film className="w-3.5 h-3.5 text-amber-400" />
              <span>Sample HLS .m3u8</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setResolvedPayload(null);
                setResolveError(null);
                setPlaybackError(null);
                setFallbackNotice(null);
                setRawDirectUrl('/assets/aistudio/Screenshot_20261128_225019_a624b94d.jpg');
                setStreamTransport('direct');
                setActiveMediaType('image');
                setActiveMediaUrl('/assets/aistudio/Screenshot_20261128_225019_a624b94d.jpg');
                setMediaTitle('ROOH Gateway Visual Preview');
              }}
              className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5 hover:border-emerald-500"
            >
              <ImageIcon className="w-3.5 h-3.5 text-cyan-400" />
              <span>Sample Image URL</span>
            </button>
          </div>
        </div>

        {/* URL Input Form */}
        <form onSubmit={handleUrlSubmit} className="flex flex-col sm:flex-row gap-2">
          <div className="relative flex-1">
            <Globe className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-zinc-500" />
            <input
              type="text"
              aria-label="Universal media or website URL"
              value={inputUrl}
              onChange={(e) => setInputUrl(e.target.value)}
              placeholder="Paste any website URL, video page link, YouTube, XVideos/Pornhub, .mp4, .m3u8, or image URL..."
              className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500 font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={resolving || !inputUrl.trim()}
            className="px-6 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors flex items-center justify-center gap-2 whitespace-nowrap disabled:opacity-60"
          >
            {resolving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-current" />}
            <span>{resolving ? 'Resolving...' : 'Play / View Inline'}</span>
          </button>
        </form>

        {resolveError && (
          <div className="p-3.5 rounded-xl border border-amber-500/40 bg-amber-500/10 text-xs text-amber-200 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0 text-amber-400" />
            <span>{resolveError}</span>
          </div>
        )}

        {fallbackNotice && !playbackError && (
          <div className="p-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-xs text-emerald-200 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>{fallbackNotice}</span>
          </div>
        )}

        {playbackError && (
          <div className="p-3.5 rounded-xl border border-red-500/40 bg-red-500/10 text-xs text-red-200 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 text-red-400" />
              <span>{playbackError}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {rawDirectUrl && streamTransport !== 'direct' && (
                <button
                  type="button"
                  onClick={() => {
                    setPlaybackError(null);
                    setStreamTransport('direct');
                    setActiveMediaUrl(rawDirectUrl);
                  }}
                  className="px-3 py-1 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-white font-semibold"
                >
                  Retry Direct (No Proxy)
                </button>
              )}
              {resolvedPayload?.embedUrl && (
                <button
                  type="button"
                  onClick={() => {
                    setPlaybackError(null);
                    setActiveMediaType('embed');
                    setActiveMediaUrl(resolvedPayload.embedUrl!);
                  }}
                  className="px-3 py-1 rounded-lg bg-emerald-500 text-zinc-950 font-semibold"
                >
                  Switch to Embed Player
                </button>
              )}
              {onOpenInRemoteBrowser && resolvedPayload?.finalUrl && (
                <button
                  type="button"
                  onClick={() => onOpenInRemoteBrowser(resolvedPayload.finalUrl)}
                  className="px-3 py-1 rounded-lg border border-zinc-700 bg-zinc-900 text-zinc-200 font-semibold"
                >
                  Open in Remote Browser
                </button>
              )}
            </div>
          </div>
        )}

        {/* Mode Switcher + Stream Transport + Portrait/Landscape/Fullscreen Controls */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            {resolvedPayload?.videos.length ? (
              <button
                type="button"
                onClick={() => selectExtractedItem(resolvedPayload.videos[videoCandidateIdx] || resolvedPayload.videos[0], videoCandidateIdx)}
                className={`px-3 py-1.5 rounded-lg border font-medium flex items-center gap-1.5 ${
                  activeMediaType === 'video'
                    ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                    : 'border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700'
                }`}
              >
                <Video className="w-3.5 h-3.5" />
                <span>Direct Stream ({resolvedPayload.videos.length})</span>
              </button>
            ) : null}
            {(resolvedPayload?.embedUrl || (resolvedPayload?.embeds.length ?? 0) > 0) && resolvedPayload ? (
              <button
                type="button"
                onClick={() => {
                  setPlaybackError(null);
                  setFallbackNotice(null);
                  setActiveMediaType(resolvedPayload.kind === 'youtube' ? 'youtube' : 'embed');
                  setActiveMediaUrl(resolvedPayload.embedUrl || resolvedPayload.embeds[0].url);
                }}
                className={`px-3 py-1.5 rounded-lg border font-medium flex items-center gap-1.5 ${
                  activeMediaType === 'embed' || activeMediaType === 'youtube'
                    ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                    : 'border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700'
                }`}
              >
                <MonitorPlay className="w-3.5 h-3.5" />
                <span>Inline Embed Player</span>
              </button>
            ) : null}
            {resolvedPayload?.images.length ? (
              <button
                type="button"
                onClick={() => selectExtractedItem(resolvedPayload.images[0])}
                className={`px-3 py-1.5 rounded-lg border font-medium flex items-center gap-1.5 ${
                  activeMediaType === 'image'
                    ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                    : 'border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700'
                }`}
              >
                <ImageIcon className="w-3.5 h-3.5" />
                <span>Images ({resolvedPayload.images.length})</span>
              </button>
            ) : null}
            {activeMediaType === 'video' && rawDirectUrl && rawDirectUrl.startsWith('http') && (
              <button
                type="button"
                onClick={() => {
                  setPlaybackError(null);
                  if (streamTransport === 'proxy') {
                    setStreamTransport('direct');
                    setActiveMediaUrl(rawDirectUrl);
                  } else {
                    const proxyCandidate =
                      resolvedPayload?.videos[videoCandidateIdx]?.proxyUrl ||
                      `/api/v1/media/proxy?url=${encodeURIComponent(rawDirectUrl)}`;
                    setStreamTransport('proxy');
                    setActiveMediaUrl(withProxyToken(proxyCandidate, token));
                  }
                }}
                className="px-2.5 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:border-emerald-500 font-mono text-zinc-300"
              >
                Route: {streamTransport === 'proxy' ? 'Proxy' : 'Direct'}
              </button>
            )}
            {onOpenInRemoteBrowser && resolvedPayload?.finalUrl && (
              <button
                type="button"
                onClick={() => onOpenInRemoteBrowser(resolvedPayload.finalUrl)}
                className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:border-zinc-700 text-zinc-300 flex items-center gap-1.5"
              >
                <ExternalLink className="w-3.5 h-3.5 text-emerald-400" />
                <span>Open in Browser</span>
              </button>
            )}
          </div>

          {/* Portrait / Landscape / Auto Orientation Bar */}
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setAspectMode('auto')}
              className={`px-2.5 py-1.5 rounded-lg border font-mono ${
                aspectMode === 'auto'
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                  : 'border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-white'
              }`}
            >
              Auto ({detectedOrientation === 'portrait' ? '9:16' : '16:9'})
            </button>
            <button
              type="button"
              onClick={() => setAspectMode('landscape')}
              aria-label="Landscape 16:9 mode"
              className={`px-2.5 py-1.5 rounded-lg border flex items-center gap-1 ${
                aspectMode === 'landscape'
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                  : 'border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-white'
              }`}
            >
              <RectangleHorizontal className="w-3.5 h-3.5" />
              <span>Landscape</span>
            </button>
            <button
              type="button"
              onClick={() => setAspectMode('portrait')}
              aria-label="Portrait 9:16 mode"
              className={`px-2.5 py-1.5 rounded-lg border flex items-center gap-1 ${
                aspectMode === 'portrait'
                  ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                  : 'border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-white'
              }`}
            >
              <RectangleVertical className="w-3.5 h-3.5" />
              <span>Portrait</span>
            </button>
            <button
              type="button"
              onClick={() => {
                const el = playerContainerRef.current;
                if (!el) return;
                if (document.fullscreenElement) {
                  document.exitFullscreen().catch(() => {});
                } else {
                  el.requestFullscreen().catch(() => {});
                }
              }}
              aria-label="Toggle Fullscreen Player"
              className="px-2.5 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:border-emerald-500 text-zinc-300 flex items-center gap-1"
            >
              <Maximize2 className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Fullscreen</span>
            </button>
          </div>
        </div>

        {/* Streaming Servers & External Players Switcher (Streamtape, LuluStream, Bigwarp, Direct HTML5) */}
        {resolvedPayload && (resolvedPayload.embeds.length > 0 || resolvedPayload.videos.length > 0) && (
          <div className="p-3 rounded-xl border border-zinc-800 bg-zinc-950/80 flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <span className="font-mono text-zinc-400 font-medium mr-1 flex items-center gap-1">
                <Video className="w-3.5 h-3.5 text-emerald-400" />
                <span>Servers:</span>
              </span>

              {/* Embed Players (Streamtape, LuluStream, DoodStream, etc.) */}
              {resolvedPayload.embeds.map((emb, idx) => {
                const isActive = activeMediaType === 'embed' && activeMediaUrl === emb.url;
                return (
                  <button
                    key={`emb-${idx}`}
                    type="button"
                    onClick={() => {
                      setActiveMediaType('embed');
                      setActiveMediaUrl(emb.url);
                      setPlaybackError(null);
                      setFallbackNotice(`Streaming via ${emb.title || `Server #${idx + 1}`}`);
                    }}
                    className={`px-3 py-1 rounded-lg border text-xs font-mono font-medium transition-colors flex items-center gap-1.5 ${
                      isActive
                        ? 'border-emerald-500 bg-emerald-500/20 text-emerald-300 shadow'
                        : 'border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700 hover:text-white'
                    }`}
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${isActive ? 'bg-emerald-400 animate-pulse' : 'bg-zinc-600'}`} />
                    <span>{emb.title || `Server ${idx + 1}`}</span>
                  </button>
                );
              })}

              {/* Direct HTML5 Option if present */}
              {resolvedPayload.videos.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setActiveMediaType('video');
                    setVideoCandidateIdx(0);
                    const v = resolvedPayload.videos[0];
                    setRawDirectUrl(v.url);
                    setActiveMediaUrl(withProxyToken(v.proxyUrl || v.url, token));
                    setPlaybackError(null);
                    setFallbackNotice('Streaming via Direct HTML5 pipeline');
                  }}
                  className={`px-3 py-1 rounded-lg border text-xs font-mono font-medium transition-colors flex items-center gap-1.5 ${
                    activeMediaType === 'video'
                      ? 'border-emerald-500 bg-emerald-500/20 text-emerald-300 shadow'
                      : 'border-zinc-800 bg-zinc-900 text-zinc-300 hover:border-zinc-700 hover:text-white'
                  }`}
                >
                  <Film className="w-3 h-3 text-emerald-400" />
                  <span>Direct HTML5</span>
                </button>
              )}
            </div>

            {/* Quick in-container Firefox launch if 3rd party host blocks iframes */}
            {onOpenInRemoteBrowser && (
              <button
                type="button"
                onClick={() => onOpenInRemoteBrowser(resolvedPayload.inputUrl || inputUrl)}
                title="Open directly inside isolated Firefox container"
                className="px-3 py-1 rounded-lg border border-emerald-500/40 bg-emerald-950/40 hover:bg-emerald-900/50 text-xs font-mono text-emerald-300 flex items-center gap-1.5 transition-colors shrink-0"
              >
                <Globe className="w-3.5 h-3.5" />
                <span>Open in Cloud Firefox</span>
              </button>
            )}
          </div>
        )}

        {/* Inline Media Render Container (Adapts cleanly between Portrait 9:16 & Landscape 16:9) */}
        {(() => {
          const effectiveOrientation = aspectMode === 'auto' ? detectedOrientation : aspectMode;
          const isPortraitFrame = effectiveOrientation === 'portrait';
          return (
            <div
              ref={playerContainerRef}
              tabIndex={0}
              onKeyDown={(e) => {
                const vid = videoRef.current;
                if (activeMediaType !== 'video' || !vid) return;
                if ([' ', 'k', 'K'].includes(e.key)) {
                  e.preventDefault();
                  if (vid.paused) vid.play().catch(() => {});
                  else vid.pause();
                } else if (['m', 'M'].includes(e.key)) {
                  e.preventDefault();
                  vid.muted = !vid.muted;
                  setVideoMuted(vid.muted);
                } else if (['f', 'F'].includes(e.key)) {
                  e.preventDefault();
                  const el = playerContainerRef.current;
                  if (el) {
                    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
                    else el.requestFullscreen().catch(() => {});
                  }
                } else if (e.key === 'ArrowLeft' || e.key === 'j') {
                  e.preventDefault();
                  vid.currentTime = Math.max(0, vid.currentTime - 5);
                } else if (e.key === 'ArrowRight' || e.key === 'l') {
                  e.preventDefault();
                  vid.currentTime = Math.min(vid.duration || vid.currentTime + 5, vid.currentTime + 5);
                }
              }}
              data-testid="universal-player-stage"
              data-orientation={effectiveOrientation}
              className={`relative rounded-xl bg-black border border-zinc-800 overflow-hidden flex items-center justify-center shadow-2xl transition-all focus:outline-none focus:ring-2 focus:ring-emerald-500/50 touch-manipulation ${
                isPortraitFrame
                  ? 'aspect-[9/16] w-full max-w-[380px] max-h-[75vh] mx-auto'
                  : 'aspect-video w-full'
              }`}
            >
          {resolving ? (
            <div className="flex flex-col items-center gap-3 text-zinc-400 text-sm">
              <Loader2 className="w-8 h-8 animate-spin text-emerald-400" />
              <span>Extracting &amp; proxying inline media stream...</span>
            </div>
          ) : activeMediaType === 'youtube' || activeMediaType === 'embed' ? (
            <iframe
              key={activeMediaUrl}
              src={activeMediaUrl}
              title={mediaTitle}
              referrerPolicy="strict-origin-when-cross-origin"
              allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; fullscreen; web-share"
              allowFullScreen
              className="w-full h-full border-0"
            />
          ) : activeMediaType === 'video' ? (
            <div className="relative w-full h-full flex items-center justify-center bg-black">
              <video
                ref={videoRef}
                controls
                autoPlay
                muted={videoMuted}
                playsInline
                onEncrypted={() => {
                  advanceVideoFallback({ isDrmEncrypted: true });
                }}
                onLoadedMetadata={(e) => {
                  const vid = e.currentTarget;
                  setPlaybackError(null);
                  const startupMs = Date.now() - loadStartRef.current;
                  if (vid.videoWidth && vid.videoHeight) {
                    setDetectedOrientation(vid.videoHeight > vid.videoWidth ? 'portrait' : 'landscape');
                  }
                  setLiveVideoStats((prev) => ({
                    ...prev,
                    startupMs,
                    resolution: vid.videoWidth && vid.videoHeight ? `${vid.videoWidth}x${vid.videoHeight}` : prev.resolution,
                  }));
                  refreshVideoStats(vid);
                  vid.play().catch(() => {});
                }}
                onTimeUpdate={(e) => refreshVideoStats(e.currentTarget)}
                onVolumeChange={(e) => {
                  setVideoMuted(e.currentTarget.muted);
                  refreshVideoStats(e.currentTarget);
                }}
                onError={() => {
                  advanceVideoFallback();
                }}
                className="w-full h-full object-contain touch-manipulation"
              />
              {audioTelemetry.statusLabel === 'Remote audio unavailable' ? (
                <div className="absolute top-3 right-3 px-3 py-1.5 rounded-full bg-amber-500/20 border border-amber-500/40 text-amber-200 font-mono text-xs flex items-center gap-1.5 z-10">
                  <AlertCircle className="w-3.5 h-3.5" />
                  <span>Remote audio unavailable</span>
                </div>
              ) : videoMuted ? (
                <button
                  type="button"
                  onClick={() => {
                    setVideoMuted(false);
                    if (videoRef.current) {
                      videoRef.current.muted = false;
                      videoRef.current.play().catch(() => {});
                    }
                  }}
                  className="absolute top-3 right-3 px-3 py-1.5 rounded-full bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center gap-1.5 shadow-lg z-10 touch-manipulation"
                >
                  <Volume2 className="w-3.5 h-3.5" />
                  <span>Unmute Audio</span>
                </button>
              ) : null}
            </div>
          ) : activeMediaType === 'audio' ? (
            <div className="flex flex-col items-center justify-center gap-4 p-8 text-center">
              <div className="w-16 h-16 rounded-full bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400 animate-pulse">
                <Music className="w-8 h-8" />
              </div>
              <div className="text-sm font-medium text-white">{mediaTitle}</div>
              <audio
                src={withProxyToken(activeMediaUrl, token)}
                controls
                autoPlay
                className="w-full max-w-md accent-emerald-500"
              />
            </div>
          ) : (
            <img
              src={withProxyToken(activeMediaUrl, token)}
              alt={mediaTitle}
              className="w-full h-full object-contain"
              referrerPolicy="no-referrer"
              onLoad={(e) => {
                const img = e.currentTarget;
                if (img.naturalWidth && img.naturalHeight) {
                  setDetectedOrientation(img.naturalHeight > img.naturalWidth ? 'portrait' : 'landscape');
                }
              }}
              onError={() => setPlaybackError('Image could not be loaded from upstream host.')}
            />
          )}
            </div>
          );
        })()}

        {/* Status + Encrypted Offline Download Bar */}
        <div className="p-4 rounded-xl border border-zinc-800/90 bg-zinc-950/70 space-y-3">
          <div className="text-xs font-mono text-zinc-400 flex flex-wrap items-center justify-between gap-2">
            <span className="truncate">
              Playing: <strong className="text-white">{mediaTitle}</strong>
            </span>
            <div className="flex flex-wrap items-center gap-3">
              {activeMediaType === 'video' && (
                <span className="text-zinc-400">
                  {liveVideoStats.resolution || '—'} · +{liveVideoStats.bufferedSec}s buf
                  {liveVideoStats.startupMs !== null ? ` · ${liveVideoStats.startupMs}ms` : ''} · {audioTelemetry.statusLabel}
                </span>
              )}
              <span className="text-emerald-400">Mode: {activeMediaType.toUpperCase()}</span>
            </div>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pt-2 border-t border-zinc-800/80">
            <div className="flex-1 flex flex-col sm:flex-row sm:items-center gap-2">
              <input
                type="password"
                aria-label="Optional offline passphrase backup"
                value={optionalSealPassphrase}
                onChange={(e) => setOptionalSealPassphrase(e.target.value)}
                placeholder="Optional offline passphrase backup (min 6 chars, or use ROOH Key only)"
                className="flex-1 px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-800 text-xs text-white focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleEncryptedDownloadFromActiveMedia}
                disabled={encryptingDownload || !canDirectDownloadActive}
                title={
                  canDirectDownloadActive
                    ? 'Download media encrypted with a 256-bit ROOH Key (.rooh.enc)'
                    : 'Select a direct video stream, image, or audio item first'
                }
                className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center gap-1.5 transition-colors disabled:opacity-45"
              >
                {encryptingDownload ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                <span>Download Encrypted (.rooh.enc + ROOH Key)</span>
              </button>

              {canDirectDownloadActive && (
                <a
                  href={withProxyToken(activeMediaUrl, token)}
                  download={inferFilenameFromUrl(activeMediaUrl, activeMediaType)}
                  className="px-3 py-2 rounded-lg border border-zinc-700 hover:border-zinc-500 bg-zinc-900 text-zinc-200 text-xs font-medium flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Save Plaintext</span>
                </a>
              )}

              <label className="px-3 py-2 rounded-lg border border-zinc-700 hover:border-amber-500/60 bg-zinc-900 text-amber-300 text-xs font-medium flex items-center gap-1.5 cursor-pointer">
                <FileKey2 className="w-3.5 h-3.5" />
                <span>Encrypt Local File</span>
                <input type="file" onChange={handleSealLocalFile} className="hidden" />
              </label>
            </div>
          </div>

          {encryptDownloadError && (
            <div className="p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-200 flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 text-amber-400" />
              <span>{encryptDownloadError}</span>
            </div>
          )}

          {/* One-Time High-Security ROOH Crypto Key Card */}
          {lastSealedPackage && (
            <div className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-mono text-emerald-300">
                  <KeyRound className="w-4 h-4" />
                  <span>SEALED OFFLINE · XChaCha20-Poly1305 + 4KB Padding</span>
                </div>
                <span className="text-[11px] font-mono text-zinc-300">
                  Package: {lastSealedPackage.opaqueFilename} ({lastSealedPackage.originalSize} B)
                </span>
              </div>

              <div className="p-2.5 rounded-lg bg-zinc-950 border border-emerald-500/30 font-mono text-xs text-emerald-200 break-all select-all">
                {lastSealedPackage.roohKeyString}
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard?.writeText(lastSealedPackage.roohKeyString).catch(() => {});
                    setCopiedKey(true);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 hover:border-emerald-500 text-zinc-200 flex items-center gap-1.5"
                >
                  {copiedKey ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedKey ? 'ROOH Key Copied' : 'Copy ROOH Key'}</span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    triggerBlobDownload(
                      new TextEncoder().encode(lastSealedPackage.roohKeyFileJson),
                      lastSealedPackage.keyFilename,
                      'application/json'
                    )
                  }
                  className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 hover:border-emerald-500 text-emerald-300 flex items-center gap-1.5"
                >
                  <FileKey2 className="w-3.5 h-3.5" />
                  <span>Save .roohkey Keyfile</span>
                </button>

                <button
                  type="button"
                  onClick={() =>
                    triggerBlobDownload(
                      lastSealedPackage.encryptedBytes,
                      lastSealedPackage.opaqueFilename,
                      'application/octet-stream'
                    )
                  }
                  className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 hover:border-zinc-500 text-zinc-200 flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Re-download .rooh.enc</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleLoadSealedIntoOfflineViewer(lastSealedPackage)}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold flex items-center gap-1.5"
                >
                  <Unlock className="w-3.5 h-3.5" />
                  <span>Test Offline Unlock Now</span>
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Extracted Stream Qualities & Gallery from Resolved Webpage */}
        {resolvedPayload && (resolvedPayload.videos.length > 0 || resolvedPayload.images.length > 0) && (
          <div className="pt-4 border-t border-zinc-800/80 space-y-4">
            {resolvedPayload.videos.length > 0 && (
              <div>
                <div className="text-xs font-mono text-zinc-400 mb-2">
                  Detected Video Streams ({resolvedPayload.videos.length}) — Click to Play Inline
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {resolvedPayload.videos.map((v, i) => (
                    <button
                      key={`${v.url}_${i}`}
                      type="button"
                      onClick={() => selectExtractedItem(v, i)}
                      className="p-3 rounded-xl border border-zinc-800 bg-zinc-950 hover:border-emerald-500/60 text-left transition-colors"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs font-medium text-white">
                        <span className="truncate">{v.quality || `Stream #${i + 1}`}</span>
                        <span className="text-[10px] font-mono text-emerald-400 shrink-0">PLAY</span>
                      </div>
                      <div className="mt-1 text-[11px] font-mono text-zinc-500 truncate">{v.url}</div>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {resolvedPayload.images.length > 0 && (
              <div>
                <div className="text-xs font-mono text-zinc-400 mb-2">
                  Extracted Images ({resolvedPayload.images.length}) — Click to View &amp; Encrypt Offline
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5">
                  {resolvedPayload.images.slice(0, 12).map((img, i) => (
                    <button
                      key={`${img.url}_${i}`}
                      type="button"
                      onClick={() => selectExtractedItem(img)}
                      className="group relative aspect-video rounded-lg overflow-hidden border border-zinc-800 hover:border-emerald-500 bg-zinc-950"
                    >
                      <img
                        src={withProxyToken(img.proxyUrl || img.url, token)}
                        alt={img.title || `Image ${i + 1}`}
                        className="w-full h-full object-cover group-hover:scale-105 transition-transform"
                        referrerPolicy="no-referrer"
                      />
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* SECTION 2: OFFLINE ENCRYPTED VIEWER & DECRYPTOR (ZERO NETWORK) */}
      <div className="rounded-2xl border border-zinc-800 bg-[#111115] p-6 space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono text-amber-400">
              <Lock className="w-4 h-4" />
              <span>OFFLINE ROOH KEY DECRYPTED VIEWER · ZERO SERVER CALLS</span>
            </div>
            <h2 className="font-display text-lg font-bold text-white mt-0.5">
              Open Sealed .rooh.enc Pics, Videos &amp; Files Offline
            </h2>
            <p className="mt-1 text-xs text-zinc-400">
              Drop any .rooh.enc encrypted download along with your ROOH-KEY-V1-... key, .roohkey file, or Argon2id passphrase. Authenticated decryption (XChaCha20-Poly1305 + SHA-256) executes 100% locally in memory.
            </p>
          </div>
        </div>

        <form onSubmit={handleOfflineDecryptAndPlay} className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-zinc-300 mb-1">
                Select Encrypted Package (.rooh.enc)
              </label>
              <label className="flex items-center justify-center gap-2 p-4 rounded-xl border border-dashed border-zinc-700 hover:border-emerald-500 bg-zinc-950 text-xs text-zinc-300 cursor-pointer">
                <Upload className="w-4 h-4 text-emerald-400" />
                <span className="truncate">
                  {encryptedFileInput ? encryptedFileInput.name : 'Choose .rooh.enc encrypted file...'}
                </span>
                <input
                  type="file"
                  accept=".enc,.rooh,.rooh.enc,.bin"
                  onChange={(e) => setEncryptedFileInput(e.target.files?.[0] || null)}
                  className="hidden"
                />
              </label>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="block text-xs font-medium text-zinc-300">
                  ROOH Crypto Key (ROOH-KEY-V1-...) or Offline Passphrase
                </label>
                <label className="text-[11px] font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer flex items-center gap-1">
                  <FileKey2 className="w-3 h-3" />
                  <span>Load .roohkey file</span>
                  <input
                    type="file"
                    accept=".roohkey,.json,.txt"
                    onChange={handleKeyFileUpload}
                    className="hidden"
                  />
                </label>
              </div>
              <div className="relative">
                <KeyRound className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-zinc-500" />
                <input
                  type="password"
                  value={decryptionCredential}
                  onChange={(e) => setDecryptionCredential(e.target.value)}
                  placeholder="Paste ROOH-KEY-V1-... key or enter passphrase"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-zinc-950 border border-zinc-800 text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
                />
              </div>
            </div>

            {decryptError && (
              <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
                {decryptError}
              </div>
            )}

            <button
              type="submit"
              disabled={decrypting}
              className="w-full py-2.5 px-4 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs transition-colors flex items-center justify-center gap-2 disabled:opacity-60"
            >
              <Unlock className="w-4 h-4" />
              <span>{decrypting ? 'Verifying Tag & Decrypting...' : 'Decrypt & Open Offline'}</span>
            </button>
          </div>

          {/* Decrypted Output Preview / Player */}
          <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-4 flex flex-col items-center justify-center text-center">
            {decryptedBlobUrl && decryptedMeta ? (
              <div className="w-full space-y-3">
                <div className="text-xs font-mono text-emerald-400 flex items-center justify-center gap-1.5">
                  <ShieldCheck className="w-4 h-4" />
                  <span>
                    Verified Offline ({decryptedMeta.unlockMethod === 'rooh-key' ? '256-bit ROOH Key' : 'Argon2id Passphrase'})
                  </span>
                </div>
                <div className="text-xs text-white font-medium truncate">{decryptedMeta.name}</div>
                <div className="text-[11px] font-mono text-zinc-400">
                  {decryptedMeta.mime} · {decryptedMeta.size} B · SHA256 {decryptedMeta.sha256.slice(0, 12)}…
                </div>

                <div className="aspect-video w-full rounded-lg bg-black overflow-hidden border border-zinc-800 flex items-center justify-center">
                  {decryptedMeta.mime.startsWith('video/') ? (
                    <video src={decryptedBlobUrl} controls autoPlay className="w-full h-full object-contain" />
                  ) : decryptedMeta.mime.startsWith('audio/') ? (
                    <audio src={decryptedBlobUrl} controls autoPlay className="w-full" />
                  ) : decryptedMeta.mime.startsWith('image/') ? (
                    <img src={decryptedBlobUrl} alt={decryptedMeta.name} className="w-full h-full object-contain" />
                  ) : (
                    <div className="p-4 text-xs text-zinc-300 space-y-2">
                      <p>Decrypted file verified cleanly in offline RAM.</p>
                    </div>
                  )}
                </div>

                <a
                  href={decryptedBlobUrl}
                  download={decryptedMeta.name}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-zinc-900 border border-zinc-700 hover:border-emerald-500 text-xs text-emerald-300 font-medium"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Save Decrypted Copy ({decryptedMeta.name})</span>
                </a>
              </div>
            ) : (
              <div className="py-12 space-y-2">
                <Lock className="w-8 h-8 text-zinc-600 mx-auto" />
                <div className="text-xs font-medium text-zinc-400">No file unlocked yet</div>
                <p className="text-[11px] text-zinc-500 max-w-xs mx-auto">
                  Select any .rooh.enc file and unlock with your 256-bit ROOH Crypto Key or passphrase offline.
                </p>
              </div>
            )}
          </div>
        </form>
      </div>
    </div>
  );
};
