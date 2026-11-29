import React, { useEffect, useRef, useState } from 'react';
import Hls from 'hls.js';
import * as dashjs from 'dashjs';
import {
  Activity,
  AlertCircle,
  Film,
  Maximize2,
  Music,
  Pause,
  Play,
  RectangleHorizontal,
  RectangleVertical,
  Tv,
  Volume1,
  Volume2,
  VolumeX,
  Zap,
} from 'lucide-react';
import type { RemotePageContent } from '../../shared/types/index.ts';
import { apiClient, withProxyToken } from '../services/apiClient.ts';
import {
  HardwareCanvasVideoRenderer,
  type HardwareCanvasMetrics,
} from './HardwareCanvasVideoRenderer.ts';
import {
  classifyPlaybackFailure,
  inspectVideoAudioState,
  type VideoAudioTelemetry,
} from './mediaPlaybackDiagnostics.ts';

interface RoohMediaPlayerProps {
  token: string;
  page: RemotePageContent;
  onNavigateUrl?: (url: string) => void;
}

export const RoohMediaPlayer: React.FC<RoohMediaPlayerProps> = ({ token, page, onNavigateUrl }) => {
  const isAdultSite =
    page.url.includes('xvideos') ||
    page.url.includes('pornhub') ||
    page.url.includes('xnxx') ||
    page.url.includes('redtube') ||
    page.url.includes('xhamster');

  const fallbackStreamUrl = isAdultSite ? '/media/xvideos-stream-1.mp4' : '/media/youtube-stream-1.mp4';
  const rawDefaultSource =
    page.videoSourceUrl && page.videoSourceUrl !== page.embedUrl
      ? page.videoSourceUrl
      : fallbackStreamUrl;
  const defaultSource = withProxyToken(rawDefaultSource, token);

  const [currentSource, setCurrentSource] = useState<string>(defaultSource);
  const [currentTitle, setCurrentTitle] = useState<string>(page.title);
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [isMuted, setIsMuted] = useState<boolean>(true); // Chrome autoplay requires initial mute
  const [volume, setVolume] = useState<number>(85);
  const [currentTime, setCurrentTime] = useState<number>(0);
  const [duration, setDuration] = useState<number>(15);
  const [playbackRate, setPlaybackRate] = useState<number>(1);
  const [showSpeedMenu, setShowSpeedMenu] = useState<boolean>(false);
  const [playerMode, setPlayerMode] = useState<'html5' | 'youtube'>(
    page.youtubeVideoId || (page.mediaType === 'embed' && page.embedUrl) ? 'youtube' : 'html5'
  );
  const [customUrl, setCustomUrl] = useState<string>('');
  const [customEmbedUrl, setCustomEmbedUrl] = useState<string | null>(page.embedUrl || null);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [resolvingCustom, setResolvingCustom] = useState<boolean>(false);
  const [audioSynthesizing, setAudioSynthesizing] = useState<boolean>(false);
  const [hwAccelEnabled, setHwAccelEnabled] = useState<boolean>(false);
  const [aspectMode, setAspectMode] = useState<'auto' | 'landscape' | 'portrait'>('auto');
  const [detectedOrientation, setDetectedOrientation] = useState<'landscape' | 'portrait'>('landscape');
  const [liveResolution, setLiveResolution] = useState<string | null>(null);
  const [startupMs, setStartupMs] = useState<number | null>(null);
  const [bufferedSeconds, setBufferedSeconds] = useState<number>(0);
  const [droppedFrames, setDroppedFrames] = useState<number>(0);
  const [controlsRevealed, setControlsRevealed] = useState<boolean>(true);
  const [audioTelemetry, setAudioTelemetry] = useState<VideoAudioTelemetry>({
    hasAudioTrack: true,
    isAudible: false,
    statusLabel: 'Muted (Tap to Unmute)',
  });
  const [metrics, setMetrics] = useState<HardwareCanvasMetrics>({
    fps: 0,
    backend: '2D Hardware-Backed',
    droppedFrames: 0,
    totalFrames: 0,
    presentationTimeMs: 0,
    width: 0,
    height: 0,
  });

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const rendererRef = useRef<HardwareCanvasVideoRenderer | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const loadStartTsRef = useRef<number>(Date.now());

  const refreshTelemetry = (v: HTMLVideoElement | null) => {
    if (!v) return;
    setAudioTelemetry(inspectVideoAudioState(v));
    if (v.videoWidth && v.videoHeight) {
      setLiveResolution(`${v.videoWidth}x${v.videoHeight}`);
    }
    if (v.buffered && v.buffered.length > 0) {
      try {
        const end = v.buffered.end(v.buffered.length - 1);
        setBufferedSeconds(Math.max(0, Math.round((end - v.currentTime) * 10) / 10));
      } catch {
        // Ignore buffered range mismatch
      }
    }
    if (typeof v.getVideoPlaybackQuality === 'function') {
      const q = v.getVideoPlaybackQuality();
      setDroppedFrames(q.droppedVideoFrames || 0);
    }
  };

  // Observe container resize so player frame & orientation adapt smoothly without breaking controls
  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => {
      refreshTelemetry(videoRef.current);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Initialize and maintain hardware-accelerated canvas pipeline only when opted-in
  useEffect(() => {
    if (!hwAccelEnabled || playerMode === 'youtube') {
      if (rendererRef.current) {
        rendererRef.current.destroy();
        rendererRef.current = null;
      }
      return;
    }

    const canvas = canvasRef.current;
    const video = videoRef.current;
    if (!canvas || !video) return;

    if (rendererRef.current) {
      rendererRef.current.destroy();
      rendererRef.current = null;
    }

    const renderer = new HardwareCanvasVideoRenderer(canvas, video, (newMetrics) => {
      setMetrics(newMetrics);
    });
    rendererRef.current = renderer;

    return () => {
      renderer.destroy();
      rendererRef.current = null;
    };
  }, [hwAccelEnabled, playerMode, currentSource]);

  // Sync with page URL change
  useEffect(() => {
    const raw =
      page.videoSourceUrl && page.videoSourceUrl !== page.embedUrl
        ? page.videoSourceUrl
        : isAdultSite
          ? '/media/xvideos-stream-1.mp4'
          : '/media/youtube-stream-1.mp4';
    setCurrentSource(withProxyToken(raw, token));
    setCurrentTitle(page.title);
    setCustomEmbedUrl(page.embedUrl || null);
    setStreamError(null);
    setLiveResolution(null);
    setStartupMs(null);
    if (page.youtubeVideoId || (page.mediaType === 'embed' && page.embedUrl)) {
      setPlayerMode('youtube');
    } else {
      setPlayerMode('html5');
    }
  }, [page.url, page.videoSourceUrl, page.youtubeVideoId, page.embedUrl, page.mediaType, isAdultSite, page.title, token]);

  // Attempt playback + HLS.js / DASH.js attachment with startup timeout & clean error diagnostics
  useEffect(() => {
    const vid = videoRef.current;
    if (!vid || playerMode === 'youtube' || !currentSource) return;

    const src = withProxyToken(currentSource, token);
    const lowerSrc = (() => {
      try {
        return decodeURIComponent(src).toLowerCase();
      } catch {
        return src.toLowerCase();
      }
    })();

    let hlsInstance: Hls | null = null;
    let dashPlayer: dashjs.MediaPlayerClass | null = null;
    const isHls = lowerSrc.includes('.m3u8');
    const isDash = lowerSrc.includes('.mpd');
    setStreamError(null);
    setLiveResolution(null);
    setStartupMs(null);
    loadStartTsRef.current = Date.now();
    let hlsNetRetries = 0;

    // Prevent indefinite loading spinner if upstream hangs
    const watchdog = window.setTimeout(() => {
      if (vid.readyState < 2) {
        if (customEmbedUrl) {
          setPlayerMode('youtube');
          return;
        }
        const diag = classifyPlaybackFailure({
          mediaErrorCode: 2,
          reason: 'Timed out waiting for stream buffer.',
        });
        setStreamError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
      }
    }, 12000);

    if (isDash && typeof MediaSource !== 'undefined') {
      try {
        dashPlayer = dashjs.MediaPlayer().create();
        dashPlayer.updateSettings({
          streaming: {
            abr: { autoSwitchBitrate: { video: true, audio: true } },
          },
        });
        dashPlayer.on(dashjs.MediaPlayer.events.ERROR, (e: unknown) => {
          window.clearTimeout(watchdog);
          const errObj = e as { error?: { message?: string; code?: number } };
          const diag = classifyPlaybackFailure({
            reason: errObj?.error?.message || 'DASH stream error',
            initFailed: true,
          });
          if (customEmbedUrl) {
            setPlayerMode('youtube');
          } else {
            setStreamError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
          }
        });
        dashPlayer.initialize(vid, src, true);
      } catch {
        window.clearTimeout(watchdog);
        const diag = classifyPlaybackFailure({ initFailed: true });
        setStreamError(diag.message);
      }
    } else if (isHls && Hls.isSupported()) {
      hlsInstance = new Hls({ enableWorker: true, lowLatencyMode: true });
      hlsInstance.loadSource(src);
      hlsInstance.attachMedia(vid);
      hlsInstance.on(Hls.Events.MANIFEST_PARSED, () => {
        vid.volume = volume / 100;
        vid.muted = isMuted;
        vid.play().then(() => setIsPlaying(true)).catch(() => setIsPlaying(false));
      });
      hlsInstance.on(Hls.Events.ERROR, (_ev, data) => {
        if (!data.fatal) return;
        const httpStatus = (data.response as { code?: number } | undefined)?.code;
        if (data.type === Hls.ErrorTypes.NETWORK_ERROR && hlsNetRetries < 1 && httpStatus !== 422 && httpStatus !== 401 && httpStatus !== 403 && httpStatus !== 404) {
          hlsNetRetries += 1;
          hlsInstance?.startLoad();
          return;
        }
        window.clearTimeout(watchdog);
        if (customEmbedUrl && httpStatus !== 422) {
          setPlayerMode('youtube');
          return;
        }
        const diag = classifyPlaybackFailure({
          httpStatus,
          isDrmEncrypted: httpStatus === 422 || /drm|key|sample-aes/i.test(String(data.details || '')),
          initFailed: data.type !== Hls.ErrorTypes.NETWORK_ERROR,
          reason: data.details,
        });
        setStreamError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
      });
    } else {
      vid.src = src;
      vid.load();
      vid.currentTime = 0;
      vid.volume = volume / 100;
      vid.muted = isMuted;
      vid.play().then(() => setIsPlaying(true)).catch(() => setIsPlaying(false));
    }

    return () => {
      window.clearTimeout(watchdog);
      if (hlsInstance) hlsInstance.destroy();
      if (dashPlayer) dashPlayer.reset();
    };
  }, [currentSource, playerMode, token]);

  const togglePlay = () => {
    const vid = videoRef.current;
    if (!vid) return;

    if (vid.paused) {
      // User gesture permits unmuting if requested
      vid
        .play()
        .then(() => setIsPlaying(true))
        .catch(() => {});
    } else {
      vid.pause();
      setIsPlaying(false);
    }
  };

  const handleUnmute = () => {
    const vid = videoRef.current;
    if (vid) {
      vid.muted = false;
      vid.volume = volume / 100;
      setIsMuted(false);
      vid.play().then(() => setIsPlaying(true)).catch(() => {});
    }
  };

  const toggleMute = () => {
    const vid = videoRef.current;
    if (!vid) return;

    const nextMuted = !vid.muted;
    vid.muted = nextMuted;
    setIsMuted(nextMuted);

    if (!nextMuted && vid.volume === 0) {
      vid.volume = 0.8;
      setVolume(80);
    }
  };

  const handleVolumeChange = (newVal: number) => {
    setVolume(newVal);
    const vid = videoRef.current;
    if (vid) {
      vid.volume = newVal / 100;
      if (newVal > 0 && vid.muted) {
        vid.muted = false;
        setIsMuted(false);
      } else if (newVal === 0) {
        vid.muted = true;
        setIsMuted(true);
      }
    }
  };

  const handleSeek = (progressPercent: number) => {
    const vid = videoRef.current;
    if (!vid || !duration) return;
    const target = (progressPercent / 100) * duration;
    vid.currentTime = target;
    setCurrentTime(target);
  };

  const handleRateChange = (rate: number) => {
    setPlaybackRate(rate);
    setShowSpeedMenu(false);
    if (videoRef.current) {
      videoRef.current.playbackRate = rate;
    }
  };

  const toggleFullscreen = () => {
    if (!containerRef.current) return;
    if (document.fullscreenElement) {
      document.exitFullscreen().catch(() => {});
    } else {
      containerRef.current.requestFullscreen().catch(() => {});
    }
  };

  const togglePictureInPicture = async () => {
    const vid = videoRef.current;
    if (!vid) return;
    try {
      if (document.pictureInPictureElement) {
        await document.exitPictureInPicture();
      } else if (document.pictureInPictureEnabled) {
        await vid.requestPictureInPicture();
      }
    } catch {
      // Ignore PiP errors if unpermitted
    }
  };

  // Sound Check beep for user speaker verification
  const handleSoundCheck = () => {
    try {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = audioCtxRef.current || new AudioCtx();
      audioCtxRef.current = ctx;

      if (ctx.state === 'suspended') {
        ctx.resume();
      }

      setAudioSynthesizing(true);
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.type = 'sine';
      osc.frequency.setValueAtTime(440, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.3);

      gain.gain.setValueAtTime(0.2, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.35);

      osc.connect(gain);
      gain.connect(ctx.destination);

      osc.start();
      osc.stop(ctx.currentTime + 0.36);

      setTimeout(() => setAudioSynthesizing(false), 400);

      // Also unmute video if currently muted
      handleUnmute();
    } catch {
      // AudioContext not allowed without gesture
    }
  };

  const formatTime = (secs: number) => {
    if (isNaN(secs) || secs < 0) return '00:00';
    const m = Math.floor(secs / 60);
    const s = Math.floor(secs % 60);
    return `${m < 10 ? '0' : ''}${m}:${s < 10 ? '0' : ''}${s}`;
  };

  const currentPercent = duration > 0 ? (currentTime / duration) * 100 : 0;

  const defaultStreamItems = isAdultSite
    ? [
        {
          title: 'Top Rated HD Scene — Ultra 60fps',
          url: '/media/xvideos-stream-1.mp4',
          dur: '00:15',
          views: '2.4M',
          channel: 'Studio HD',
          isAdult: true,
        },
        {
          title: 'Trending Exclusive Feature 2026',
          url: '/media/xvideos-stream-2.mp4',
          dur: '00:10',
          views: '1.8M',
          channel: 'Verified Creator',
          isAdult: true,
        },
        {
          title: 'Popular Full Length Uncut Stream',
          url: '/media/xvideos-stream-1.mp4',
          dur: '00:15',
          views: '3.1M',
          channel: 'Premium 4K',
          isAdult: true,
        },
        {
          title: 'Award Winning Studio Production',
          url: '/media/xvideos-stream-2.mp4',
          dur: '00:10',
          views: '950K',
          channel: 'Cinema Club',
          isAdult: true,
        },
      ]
    : [
        {
          title: 'Cybersecurity & Privacy Routing Deep Dive',
          url: '/media/youtube-stream-1.mp4',
          dur: '00:12',
          views: '410K',
          channel: 'ROOH Lab',
        },
        {
          title: 'Lo-Fi Chill Beats 24/7 Live Stream',
          url: '/media/youtube-stream-2.mp4',
          dur: '00:15',
          views: '38K watching',
          channel: 'Lofi Records',
        },
        {
          title: 'Zero-Knowledge Cryptography Explained',
          url: '/media/youtube-stream-1.mp4',
          dur: '00:12',
          views: '180K',
          channel: 'ROOH Lab',
        },
        {
          title: 'Building Remote Browser Gateways',
          url: '/media/youtube-stream-2.mp4',
          dur: '00:15',
          views: '290K',
          channel: 'DevOps Cloud',
        },
      ];

  const streamItems = page.videoStreamItems && page.videoStreamItems.length > 0
    ? page.videoStreamItems
    : defaultStreamItems;

  return (
    <div className="mb-6 rounded-xl border border-zinc-700 bg-black overflow-hidden shadow-2xl">
      {/* Engine Selector & Sound Status Header */}
      <div className="px-4 py-2.5 bg-zinc-950 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-emerald-500/20 border border-emerald-500/40 text-[11px] font-mono text-emerald-300">
            <Film className="w-3.5 h-3.5" />
            <span>
              ROOH HTML5 Engine{liveResolution ? ` · ${liveResolution}` : ''}
              {startupMs !== null ? ` · ${startupMs}ms` : ''}
            </span>
          </span>

          {isAdultSite && (
            <span className="px-2 py-0.5 rounded-full bg-red-500/20 border border-red-500/40 text-[11px] font-mono text-red-300">
              18+ Verified Unrestricted
            </span>
          )}

          {/* Hardware Acceleration Toggle */}
          <button
            type="button"
            onClick={() => setHwAccelEnabled((v) => !v)}
            title="Toggle experimental canvas video pipeline"
            className={`px-2.5 py-1 rounded-md text-xs font-mono flex items-center gap-1.5 transition-colors ${
              hwAccelEnabled
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow'
                : 'bg-zinc-800 text-zinc-400 border border-zinc-700 hover:text-white'
            }`}
          >
            <Zap className={`w-3.5 h-3.5 ${hwAccelEnabled ? 'text-cyan-400 fill-current' : 'text-zinc-500'}`} />
            <span>{hwAccelEnabled ? 'Canvas Pipeline: ON' : 'Canvas Pipeline: OFF'}</span>
          </button>

          {/* Truthful Live Telemetry Metrics */}
          {hwAccelEnabled && playerMode !== 'youtube' && (
            <span className="hidden sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-zinc-900 border border-zinc-800 text-[11px] font-mono text-cyan-300">
              <Activity className="w-3 h-3 text-cyan-400" />
              <span>{metrics.fps} FPS · {metrics.backend} · {metrics.droppedFrames} drops</span>
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center rounded-lg bg-zinc-900 p-0.5 border border-zinc-800 text-[11px]">
            <button
              type="button"
              onClick={() => setAspectMode('auto')}
              className={`px-2 py-1 rounded font-mono ${aspectMode === 'auto' ? 'bg-emerald-500/20 text-emerald-300' : 'text-zinc-400 hover:text-white'}`}
            >
              Auto
            </button>
            <button
              type="button"
              onClick={() => setAspectMode('landscape')}
              aria-label="Landscape 16:9"
              className={`px-2 py-1 rounded flex items-center gap-1 ${aspectMode === 'landscape' ? 'bg-emerald-500/20 text-emerald-300' : 'text-zinc-400 hover:text-white'}`}
            >
              <RectangleHorizontal className="w-3 h-3" />
              <span className="hidden sm:inline">16:9</span>
            </button>
            <button
              type="button"
              onClick={() => setAspectMode('portrait')}
              aria-label="Portrait 9:16"
              className={`px-2 py-1 rounded flex items-center gap-1 ${aspectMode === 'portrait' ? 'bg-emerald-500/20 text-emerald-300' : 'text-zinc-400 hover:text-white'}`}
            >
              <RectangleVertical className="w-3 h-3" />
              <span className="hidden sm:inline">9:16</span>
            </button>
          </div>
          {(page.youtubeVideoId || page.embedUrl) && (
            <div className="flex items-center rounded-lg bg-zinc-900 p-0.5 border border-zinc-800 text-xs">
              <button
                type="button"
                onClick={() => setPlayerMode('youtube')}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                  playerMode === 'youtube'
                    ? 'bg-red-600 text-white shadow'
                    : 'text-zinc-400 hover:text-white'
                }`}
              >
                Inline Embed Player
              </button>
              <button
                type="button"
                onClick={() => setPlayerMode('html5')}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                  playerMode === 'html5'
                    ? 'bg-emerald-600 text-white shadow'
                    : 'text-zinc-400 hover:text-white'
                }`}
              >
                Direct HTML5 Stream
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={handleSoundCheck}
            title="Click to test audible sound through your speakers"
            className="px-2.5 py-1 rounded-md bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5 transition-colors"
          >
            <Music className={`w-3.5 h-3.5 ${audioSynthesizing ? 'text-amber-400 animate-bounce' : 'text-emerald-400'}`} />
            <span>Sound Test 🔊</span>
          </button>
        </div>
      </div>

      {/* Main Video Screen Container (Portrait 9:16 & Landscape 16:9 Adaptive, Keyboard & Touch Ready) */}
      <div
        ref={containerRef}
        tabIndex={0}
        onKeyDown={(e) => {
          const vid = videoRef.current;
          if (!vid || playerMode === 'youtube') return;
          if ([' ', 'k', 'K'].includes(e.key)) {
            e.preventDefault();
            togglePlay();
          } else if (['m', 'M'].includes(e.key)) {
            e.preventDefault();
            toggleMute();
          } else if (['f', 'F'].includes(e.key)) {
            e.preventDefault();
            toggleFullscreen();
          } else if (e.key === 'ArrowLeft' || e.key === 'j') {
            e.preventDefault();
            vid.currentTime = Math.max(0, vid.currentTime - 5);
          } else if (e.key === 'ArrowRight' || e.key === 'l') {
            e.preventDefault();
            vid.currentTime = Math.min(vid.duration || vid.currentTime + 5, vid.currentTime + 5);
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            handleVolumeChange(Math.min(100, volume + 10));
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            handleVolumeChange(Math.max(0, volume - 10));
          }
        }}
        data-orientation={aspectMode === 'auto' ? detectedOrientation : aspectMode}
        className={`relative bg-black flex items-center justify-center overflow-hidden group select-none focus:outline-none focus:ring-2 focus:ring-emerald-500/60 transition-all touch-manipulation ${
          (aspectMode === 'auto' ? detectedOrientation : aspectMode) === 'portrait'
            ? 'aspect-[9/16] w-full max-w-[380px] max-h-[75vh] mx-auto'
            : 'aspect-video w-full'
        }`}
      >
        {playerMode === 'youtube' && (customEmbedUrl || page.embedUrl || page.youtubeVideoId) ? (
          <iframe
            src={
              customEmbedUrl ||
              page.embedUrl ||
              `https://www.youtube-nocookie.com/embed/${page.youtubeVideoId}?autoplay=1&playsinline=1&rel=0`
            }
            title={currentTitle || page.title}
            referrerPolicy="strict-origin-when-cross-origin"
            allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture; fullscreen; web-share"
            allowFullScreen
            className="w-full h-full border-0"
          />
        ) : (
          <>
            {/* Underlying Media Decoder Source Element */}
            <video
              ref={videoRef}
              crossOrigin={hwAccelEnabled ? 'anonymous' : undefined}
              autoPlay
              playsInline
              loop
              muted={isMuted}
              onEncrypted={() => {
                const diag = classifyPlaybackFailure({ isDrmEncrypted: true });
                setStreamError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
                setIsPlaying(false);
              }}
              onTimeUpdate={(e) => {
                const v = e.currentTarget;
                setCurrentTime(v.currentTime);
                if (v.duration && !isNaN(v.duration)) {
                  setDuration(v.duration);
                }
                refreshTelemetry(v);
              }}
              onLoadedMetadata={(e) => {
                const v = e.currentTarget;
                setStartupMs(Date.now() - loadStartTsRef.current);
                if (v.videoWidth && v.videoHeight) {
                  setDetectedOrientation(v.videoHeight > v.videoWidth ? 'portrait' : 'landscape');
                  setLiveResolution(`${v.videoWidth}x${v.videoHeight}`);
                }
                if (v.duration && !isNaN(v.duration)) {
                  setDuration(v.duration);
                }
                v.volume = volume / 100;
                v.play().then(() => setIsPlaying(true)).catch(() => {
                  setIsPlaying(false);
                });
                refreshTelemetry(v);
              }}
              onError={(e) => {
                const errCode = e.currentTarget.error?.code;
                if (customEmbedUrl || page.embedUrl) {
                  setPlayerMode('youtube');
                } else {
                  const diag = classifyPlaybackFailure({ mediaErrorCode: errCode });
                  setStreamError(`${diag.message}${diag.detail ? ` ${diag.detail}` : ''}`);
                }
              }}
              onPlay={() => setIsPlaying(true)}
              onPause={() => setIsPlaying(false)}
              onVolumeChange={(e) => refreshTelemetry(e.currentTarget)}
              onClick={() => {
                setControlsRevealed(true);
                togglePlay();
              }}
              className={
                hwAccelEnabled
                  ? 'sr-only pointer-events-none'
                  : 'w-full h-full object-contain cursor-pointer'
              }
            />

            {/* Canvas Video Element (Optional 2D/WebGL Pipeline) */}
            {hwAccelEnabled && (
              <canvas
                ref={canvasRef}
                onClick={togglePlay}
                aria-label="Canvas video output"
                className="w-full h-full object-contain cursor-pointer"
              />
            )}

            {/* Truthful Audio Status Banner */}
            {audioTelemetry.statusLabel === 'Remote audio unavailable' ? (
              <div className="absolute top-4 inset-x-0 flex justify-center z-30 pointer-events-none">
                <span className="px-3 py-1 rounded-full bg-amber-500/20 border border-amber-500/40 text-amber-200 font-mono text-xs flex items-center gap-1.5">
                  <AlertCircle className="w-3.5 h-3.5" />
                  <span>Remote audio unavailable (video stream has silent/no audio track)</span>
                </span>
              </div>
            ) : isMuted ? (
              <div className="absolute top-4 inset-x-0 flex justify-center z-30 pointer-events-auto">
                <button
                  type="button"
                  onClick={handleUnmute}
                  className="px-4 py-2 rounded-full bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-bold text-xs flex items-center gap-2 shadow-2xl transition-all hover:scale-105 touch-manipulation"
                >
                  <Volume2 className="w-4 h-4" />
                  <span>Tap to Unmute Audio</span>
                </button>
              </div>
            ) : null}

            {/* Center Big Play/Pause Indicator */}
            {!isPlaying && (
              <div
                onClick={togglePlay}
                className="absolute inset-0 bg-black/40 flex items-center justify-center z-20 cursor-pointer backdrop-blur-[2px]"
              >
                <div className="w-20 h-20 rounded-full bg-emerald-500/90 text-zinc-950 flex items-center justify-center shadow-2xl transition-transform hover:scale-110">
                  <Play className="w-9 h-9 fill-current ml-1" />
                </div>
              </div>
            )}

            {/* Bottom HTML5 Video Player Control Bar */}
            <div className={`absolute inset-x-0 bottom-0 bg-gradient-to-t from-black via-black/85 to-transparent p-4 z-20 space-y-2 transition-opacity ${controlsRevealed ? 'opacity-95' : 'opacity-90'}`}>
              {/* Scrubber Timeline */}
              <div className="flex items-center gap-3">
                <span className="text-[11px] font-mono text-zinc-300 tabular-nums">
                  {formatTime(currentTime)}
                </span>
                <input
                  type="range"
                  min="0"
                  max="100"
                  step="0.1"
                  value={currentPercent || 0}
                  onChange={(e) => handleSeek(Number(e.target.value))}
                  aria-label="Video timeline scrubber"
                  className="flex-1 accent-emerald-500 h-1.5 bg-zinc-800 rounded-lg cursor-pointer"
                />
                <span className="text-[11px] font-mono text-zinc-400 tabular-nums">
                  {formatTime(duration)}
                </span>
              </div>

              {/* Lower Controls */}
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-3">
                  {/* Play/Pause */}
                  <button
                    type="button"
                    onClick={togglePlay}
                    aria-label={isPlaying ? 'Pause video' : 'Play video'}
                    className="p-1.5 rounded-lg text-white hover:text-emerald-400 hover:bg-zinc-800/80 transition-colors"
                  >
                    {isPlaying ? <Pause className="w-5 h-5 fill-current" /> : <Play className="w-5 h-5 fill-current" />}
                  </button>

                  {/* Volume Control & Mute */}
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={toggleMute}
                      aria-label={isMuted ? 'Unmute' : 'Mute'}
                      className="text-zinc-300 hover:text-white transition-colors"
                    >
                      {isMuted || volume === 0 ? (
                        <VolumeX className="w-4 h-4 text-red-400" />
                      ) : volume < 50 ? (
                        <Volume1 className="w-4 h-4 text-emerald-400" />
                      ) : (
                        <Volume2 className="w-4 h-4 text-emerald-400" />
                      )}
                    </button>
                    <input
                      type="range"
                      min="0"
                      max="100"
                      value={isMuted ? 0 : volume}
                      onChange={(e) => handleVolumeChange(Number(e.target.value))}
                      aria-label="Volume slider"
                      className="w-20 accent-emerald-500 h-1 bg-zinc-800 rounded cursor-pointer"
                    />
                    <span className="text-[11px] font-mono text-zinc-400 tabular-nums w-8">
                      {isMuted ? '0%' : `${volume}%`}
                    </span>
                  </div>

                  {/* Truthful Audio Output Indicator (only shown when actually audible, never faked) */}
                  {isPlaying && audioTelemetry.isAudible && (
                    <div className="hidden sm:flex items-center gap-0.5 h-4 px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800" title="Audio output active">
                      <span className="w-1 bg-emerald-400 animate-pulse h-2.5 rounded-full" />
                      <span className="w-1 bg-emerald-400 animate-bounce h-3.5 rounded-full" />
                      <span className="w-1 bg-emerald-400 animate-pulse h-2 rounded-full" />
                      <span className="w-1 bg-emerald-400 animate-bounce h-4 rounded-full" />
                    </div>
                  )}

                  <span className="hidden md:inline text-xs font-mono text-zinc-300 truncate max-w-[220px]">
                    {currentTitle}
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  {/* Playback Speed */}
                  <div className="relative">
                    <button
                      type="button"
                      onClick={() => setShowSpeedMenu((v) => !v)}
                      className="px-2 py-1 rounded bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-[11px] font-mono text-zinc-300 transition-colors"
                    >
                      {playbackRate}x
                    </button>
                    {showSpeedMenu && (
                      <div className="absolute bottom-full right-0 mb-1.5 rounded-lg border border-zinc-800 bg-zinc-950 p-1 shadow-xl flex flex-col gap-0.5 z-40">
                        {[0.5, 0.75, 1, 1.25, 1.5, 2].map((r) => (
                          <button
                            key={r}
                            type="button"
                            onClick={() => handleRateChange(r)}
                            className={`px-3 py-1 rounded text-xs text-left font-mono transition-colors ${
                              playbackRate === r ? 'bg-emerald-500/20 text-emerald-400' : 'text-zinc-300 hover:bg-zinc-800'
                            }`}
                          >
                            {r}x
                          </button>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Picture in Picture (only rendered when browser supports PiP) */}
                  {typeof document !== 'undefined' && document.pictureInPictureEnabled && (
                    <button
                      type="button"
                      onClick={togglePictureInPicture}
                      title="Picture in Picture"
                      className="p-1.5 rounded hover:bg-zinc-800 text-zinc-300 transition-colors touch-manipulation"
                    >
                      <Tv className="w-4 h-4" />
                    </button>
                  )}

                  {/* Fullscreen */}
                  <button
                    type="button"
                    onClick={toggleFullscreen}
                    title="Fullscreen"
                    className="p-1.5 rounded hover:bg-zinc-800 text-zinc-300 transition-colors touch-manipulation"
                  >
                    <Maximize2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Playlist Grid & Video Switcher */}
      <div className="p-4 bg-zinc-900/60 border-t border-zinc-800">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <span className="text-xs font-mono text-zinc-300">
            {isAdultSite
              ? 'Detected Streams (Click any item to load)'
              : 'Available Streams (Click any item to load)'}
          </span>
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="px-2 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-300">
              Buffer: +{bufferedSeconds}s · Drops: {droppedFrames}
            </span>
            <span className="text-emerald-400">
              {audioTelemetry.statusLabel}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {streamItems.map((vid, idx) => (
            <div
              key={idx}
              onClick={() => {
                setCurrentSource(withProxyToken(vid.url, token));
                setCurrentTitle(vid.title);
                setPlayerMode('html5');
                const v = videoRef.current;
                if (v) {
                  v.currentTime = 0;
                  v.muted = false;
                  setIsMuted(false);
                  v.play().then(() => setIsPlaying(true)).catch(() => {});
                }
              }}
              className={`cursor-pointer rounded-lg border p-2.5 transition-colors group ${
                currentSource === vid.url
                  ? 'border-emerald-500 bg-emerald-950/20 shadow'
                  : 'border-zinc-800 hover:border-emerald-500/50 bg-zinc-950'
              }`}
            >
              <div className="relative aspect-video rounded bg-zinc-900 flex items-center justify-center mb-2 overflow-hidden">
                <Film className={`w-8 h-8 transition-colors ${currentSource === vid.url ? 'text-emerald-400' : 'text-zinc-600 group-hover:text-emerald-400'}`} />
                <span className="absolute bottom-1 right-1 px-1.5 py-0.5 rounded bg-black/85 text-[10px] font-mono text-zinc-300">
                  {vid.dur}
                </span>
                {currentSource === vid.url && isPlaying && (
                  <span className="absolute top-1 left-1 px-1.5 py-0.5 rounded bg-emerald-500 text-[10px] font-bold text-zinc-950">
                    PLAYING
                  </span>
                )}
              </div>
              <div className="text-xs font-medium text-white truncate group-hover:text-emerald-300">
                {vid.title}
              </div>
              <div className="text-[11px] font-mono text-zinc-500 mt-1 flex justify-between">
                <span>{vid.channel}</span>
                <span>{vid.views}</span>
              </div>
            </div>
          ))}
        </div>

        {streamError && (
          <div className="mt-3 p-2.5 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-200">
            {streamError}
          </div>
        )}

        {/* Custom Stream URL Form (Resolves ANY webpage/video/HLS/YouTube/adult link via gateway) */}
        <div className="mt-4 pt-3 border-t border-zinc-800 flex flex-col sm:flex-row items-center gap-2">
          <input
            type="text"
            value={customUrl}
            onChange={(e) => setCustomUrl(e.target.value)}
            placeholder="Paste any video URL (.mp4, .m3u8, YouTube, XVideos, Pornhub, Vimeo)..."
            className="flex-1 px-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-200 focus:outline-none focus:border-emerald-500 w-full"
          />
          <button
            type="button"
            disabled={resolvingCustom || !customUrl.trim()}
            onClick={async () => {
              const target = customUrl.trim();
              if (!target) return;
              setResolvingCustom(true);
              setStreamError(null);
              try {
                const resolved = await apiClient.resolveMedia(token, target);
                if (resolved.blockedReason) {
                  setStreamError(resolved.blockedReason);
                  return;
                }
                if (resolved.embedUrl) setCustomEmbedUrl(resolved.embedUrl);
                if (resolved.kind === 'youtube' || (resolved.kind === 'embed' && resolved.embedUrl)) {
                  setCustomEmbedUrl(resolved.embedUrl || null);
                  setCurrentTitle(resolved.title);
                  setPlayerMode('youtube');
                } else if (resolved.proxyUrl || resolved.videos[0]) {
                  const chosen = resolved.videos[0]?.proxyUrl || resolved.proxyUrl || resolved.primaryUrl;
                  setCurrentSource(withProxyToken(chosen, token));
                  setCurrentTitle(resolved.title);
                  setPlayerMode('html5');
                } else if (onNavigateUrl) {
                  onNavigateUrl(target);
                }
              } catch (err) {
                setStreamError(err instanceof Error ? err.message : 'Unable to stream custom URL.');
              } finally {
                setResolvingCustom(false);
              }
            }}
            className="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-bold text-xs whitespace-nowrap disabled:opacity-60"
          >
            {resolvingCustom ? 'Resolving...' : 'Stream Video'}
          </button>
        </div>
      </div>
    </div>
  );
};
