import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Download,
  ExternalLink,
  Film,
  Globe,
  Lock,
  Shield,
  ShieldAlert,
  Upload,
} from 'lucide-react';
import type {
  BrowserSessionRecord,
  DownloadQuarantineRecord,
  MaskProfile,
  RemoteViewportState,
  RoutingMode,
  SilencePolicy,
} from '../../shared/types/index.ts';
import {
  sealMediaWithRoohKey,
  type RoohSealedMediaResult,
} from '../crypto/roohOfflineMediaCrypto.ts';
import { apiClient, withProxyToken } from '../services/apiClient.ts';
import { BrowserDiagnosticsPanel } from './BrowserDiagnosticsPanel.tsx';
import { BrowserTabs } from './BrowserTabs.tsx';
import { BrowserToolbar } from './BrowserToolbar.tsx';
import { ConnectionStatus } from './ConnectionStatus.tsx';
import { RoohMediaPlayer } from './RoohMediaPlayer.tsx';
import { V2SecurityPanels, type V2InspectorTab } from './V2SecurityPanels.tsx';

interface RemoteBrowserProps {
  token: string;
  activeSession: BrowserSessionRecord | null;
  pendingNavigateUrl: string | null;
  onClearPendingUrl: () => void;
  onSessionChanged: (session: BrowserSessionRecord | null) => void;
  onSessionEventsUpdated: () => void;
  onOpenInUniversalPlayer?: (url: string) => void;
}

const DEFAULT_CLIENT_SILENCE: SilencePolicy = {
  notifications: 'deny',
  popups: 'deny',
  geolocation: 'deny',
  camera: 'deny',
  microphone: 'deny',
  clipboard: 'restricted',
};

export const RemoteBrowser: React.FC<RemoteBrowserProps> = ({
  token,
  activeSession,
  pendingNavigateUrl,
  onClearPendingUrl,
  onSessionChanged,
  onSessionEventsUpdated,
  onOpenInUniversalPlayer,
}) => {
  const [selectedMode, setSelectedMode] = useState<RoutingMode>('privacy');
  const [isGhost, setIsGhost] = useState(false);
  const [isCleanRoom, setIsCleanRoom] = useState(false);
  const [selectedMaskId, setSelectedMaskId] = useState<string>('');
  const [availableMasks, setAvailableMasks] = useState<MaskProfile[]>([]);
  const [provisioning, setProvisioning] = useState(false);
  const [launchError, setLaunchError] = useState<string | null>(null);
  const [wsStatus, setWsStatus] = useState<'connecting' | 'connected' | 'disconnected' | 'terminated'>('disconnected');
  const [terminationNotice, setTerminationNotice] = useState<string | null>(null);
  const [viewportState, setViewportState] = useState<RemoteViewportState | null>(null);
  const [showTouchControls, setShowTouchControls] = useState(false);
  const [showTransferPanel, setShowTransferPanel] = useState(false);
  const [showV2Panel, setShowV2Panel] = useState(false);
  const [showDiagnosticsPanel, setShowDiagnosticsPanel] = useState(false);
  const [v2Tab, setV2Tab] = useState<V2InspectorTab>('privacy');
  const [quarantineItems, setQuarantineItems] = useState<DownloadQuarantineRecord[]>([]);
  const [downloadTestName, setDownloadTestName] = useState('privacy-audit-report.pdf');
  const [downloadTestMime, setDownloadTestMime] = useState('application/pdf');
  const [downloadTestBytes, setDownloadTestBytes] = useState(48200);
  const [homeQuery, setHomeQuery] = useState('');
  const [sealingMedia, setSealingMedia] = useState(false);
  const [sealedNotice, setSealedNotice] = useState<RoohSealedMediaResult | null>(null);
  const [transport, setTransport] = useState<'ws' | 'http'>('ws');
  const [connectAttempt, setConnectAttempt] = useState(0);
  const transportRef = useRef<'ws' | 'http'>('ws');
  const wsRef = useRef<WebSocket | null>(null);
  const viewportScrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    apiClient
      .listMasks(token)
      .then((res) => setAvailableMasks(res.masks))
      .catch(() => setAvailableMasks([]));
  }, [token, activeSession?.id]);

  const loadQuarantine = () => {
    apiClient
      .listQuarantinedDownloads(token)
      .then((res) => setQuarantineItems(res.items))
      .catch(() => setQuarantineItems([]));
  };

  useEffect(() => {
    if (showTransferPanel) {
      loadQuarantine();
    }
  }, [showTransferPanel, viewportState?.transfers.length, token]);

  const handleSessionEnded = (reason: string) => {
    setWsStatus('terminated');
    setTerminationNotice(reason);
    onSessionChanged(null);
    onSessionEventsUpdated();
  };

  const sendHttpCommand = async (cmd: Record<string, unknown>) => {
    if (!activeSession) return;
    // Pointer/key telemetry is cosmetic and would exhaust the API rate limit over HTTP.
    if (cmd.type === 'pointerInput' || cmd.type === 'keyInput') return;

    const isNavigation = ['navigate', 'search', 'back', 'forward', 'reload'].includes(String(cmd.type));
    if (isNavigation) {
      setViewportState((prev) =>
        prev
          ? {
              ...prev,
              tabs: prev.tabs.map((t) =>
                t.id === (cmd.tabId || prev.activeTabId) ? { ...t, loading: true } : t
              ),
            }
          : prev
      );
    }

    try {
      const res = await apiClient.sendSessionCommand(token, activeSession.id, cmd);
      setViewportState(res.state);
      setLaunchError(null);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Remote command failed.';
      if (/expired|revoked|not found/i.test(message)) {
        handleSessionEnded('Session expired or revoked. Launch a new session to continue.');
        return;
      }
      setLaunchError(message);
      setViewportState((prev) =>
        prev ? { ...prev, tabs: prev.tabs.map((t) => ({ ...t, loading: false })) } : prev
      );
    }
  };

  const lastPointerSentRef = useRef(0);

  const sendCommand = (cmd: Record<string, unknown>) => {
    if (transportRef.current === 'http') {
      void sendHttpCommand(cmd);
      return;
    }
    if (cmd.type === 'pointerInput') {
      const now = Date.now();
      if (now - lastPointerSentRef.current < 500) return;
      lastPointerSentRef.current = now;
    }
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(cmd));
    }
  };

  // Connect whenever activeSession changes: WebSocket first, HTTPS fallback when the host
  // can't upgrade connections (Vercel Functions, some proxies and corporate networks).
  useEffect(() => {
    if (!activeSession || activeSession.sessionStatus !== 'active') {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      setViewportState(null);
      setWsStatus('disconnected');
      return;
    }

    let cancelled = false;
    let openTimer: number | undefined;
    setTerminationNotice(null);
    setWsStatus('connecting');

    const switchToHttp = async () => {
      if (cancelled || transportRef.current === 'http') return;
      transportRef.current = 'http';
      setTransport('http');
      if (openTimer) window.clearTimeout(openTimer);
      const ws = wsRef.current;
      wsRef.current = null;
      if (ws) {
        ws.onclose = null;
        ws.onerror = null;
        ws.close();
      }
      try {
        const res = await apiClient.getViewportState(token, activeSession.id);
        if (cancelled) return;
        setViewportState(res.state);
        setWsStatus('connected');
        setLaunchError(null);
        onSessionEventsUpdated();
      } catch (err) {
        if (cancelled) return;
        const message = err instanceof Error ? err.message : 'Unable to reach remote session.';
        if (/expired|revoked|not found/i.test(message)) {
          handleSessionEnded('Session expired or revoked. Launch a new session to continue.');
        } else {
          setWsStatus('disconnected');
          setLaunchError(message);
        }
      }
    };

    transportRef.current = 'ws';
    setTransport('ws');

    (async () => {
      try {
        const ticketRes = await apiClient.createConnectTicket(token, activeSession.id);
        if (cancelled) return;

        const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${proto}//${window.location.host}${ticketRes.wsPath}`;
        let opened = false;
        const ws = new WebSocket(wsUrl);
        wsRef.current = ws;

        openTimer = window.setTimeout(() => {
          if (!opened) void switchToHttp();
        }, 4000);

        ws.onopen = () => {
          opened = true;
          if (openTimer) window.clearTimeout(openTimer);
          if (!cancelled) {
            setWsStatus('connected');
            onSessionEventsUpdated();
          }
        };

        ws.onmessage = (event) => {
          if (cancelled) return;
          try {
            const msg = JSON.parse(String(event.data)) as
              | { type: 'viewport:state'; state: RemoteViewportState }
              | { type: 'session:terminated'; reason: string };

            if (msg.type === 'viewport:state') {
              setViewportState(msg.state);
            } else if (msg.type === 'session:terminated') {
              handleSessionEnded(msg.reason || 'Remote session terminated.');
            }
          } catch {
            // Ignore malformed socket frames
          }
        };

        ws.onerror = () => {
          if (!opened) void switchToHttp();
        };

        ws.onclose = (event) => {
          if (cancelled) return;
          if (event.code === 4003) {
            handleSessionEnded(event.reason || 'Remote session terminated.');
            return;
          }
          setWsStatus((prev) => {
            if (prev === 'terminated') return prev;
            void switchToHttp();
            return 'connecting';
          });
        };
      } catch (err) {
        if (cancelled) return;
        const message = err instanceof Error ? err.message : 'Unable to obtain connection ticket.';
        if (/expired|revoked|not found|cannot accept/i.test(message)) {
          handleSessionEnded('Session expired or revoked. Launch a new session to continue.');
        } else {
          void switchToHttp();
        }
      }
    })();

    return () => {
      cancelled = true;
      if (openTimer) window.clearTimeout(openTimer);
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [activeSession?.id, token, connectAttempt]);

  // Navigate if user clicked a search result to open in remote browser
  useEffect(() => {
    if (pendingNavigateUrl && wsStatus === 'connected') {
      sendCommand({ type: 'navigate', url: pendingNavigateUrl });
      onClearPendingUrl();
    }
  }, [pendingNavigateUrl, wsStatus]);

  const handleLaunchSession = async (mode: RoutingMode = selectedMode) => {
    setLaunchError(null);
    setTerminationNotice(null);
    setProvisioning(true);
    try {
      const res = await apiClient.createSession(token, mode, isGhost ? 15 : 45, {
        isGhost,
        isCleanRoom,
        maskId: !isGhost && !isCleanRoom && selectedMaskId ? selectedMaskId : null,
      });
      onSessionChanged(res.session);
      onSessionEventsUpdated();
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : 'Session allocation failed.');
    } finally {
      setProvisioning(false);
    }
  };

  const handleTerminateSession = async () => {
    if (!activeSession) return;
    try {
      await apiClient.terminateSession(token, activeSession.id);
      setTerminationNotice('Session destroyed and ephemeral profile purged.');
      onSessionChanged(null);
      onSessionEventsUpdated();
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : 'Termination failed.');
    }
  };

  const handleUploadPick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    sendCommand({
      type: 'uploadFile',
      filename: file.name,
      mimeType: file.type || 'application/octet-stream',
      sizeBytes: file.size,
    });
    e.target.value = '';
    onSessionEventsUpdated();
  };

  const triggerDownload = (bytes: Uint8Array, filename: string, mime: string) => {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const url = URL.createObjectURL(new Blob([copy.buffer], { type: mime }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 4000);
  };

  const handleEncryptedMediaSave = async (targetUrl: string, fallbackName: string) => {
    setSealingMedia(true);
    setLaunchError(null);
    try {
      const res = await fetch(withProxyToken(targetUrl, token));
      if (!res.ok) throw new Error(`Download failed (HTTP ${res.status})`);
      const ctype = (res.headers.get('content-type') || 'application/octet-stream').split(';')[0].trim();
      const bytes = new Uint8Array(await res.arrayBuffer());
      const sealed = sealMediaWithRoohKey({
        bytes,
        filename: fallbackName,
        mimeType: ctype,
      });
      setSealedNotice(sealed);
      triggerDownload(sealed.encryptedBytes, sealed.opaqueFilename, 'application/octet-stream');
    } catch (err) {
      setLaunchError(err instanceof Error ? err.message : 'Encrypted download failed.');
    } finally {
      setSealingMedia(false);
    }
  };

  if (!activeSession) {
    return (
      <div className="max-w-4xl mx-auto py-6 sm:py-10 px-4">
        {terminationNotice && (
          <div className="mb-6 p-4 rounded-xl border border-amber-500/35 bg-amber-500/10 text-sm text-amber-200 flex items-center gap-3">
            <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
            <span>{terminationNotice}</span>
          </div>
        )}

        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-6 sm:p-8">
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-2">
            <Shield className="w-4 h-4" />
            <span>Isolated Container Launcher · Zero IP Tracking</span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            Start a Remote Cloud Browser Session
          </h1>
          <p className="mt-2 text-sm text-zinc-400 max-w-2xl leading-relaxed">
            Choose an explicit network routing policy before allocating your ephemeral Firefox +
            KasmVNC runtime. Every session starts with a clean temporary filesystem, Brave-style
            script stripping, and destroys all cookies and history upon exit.
          </p>

          <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-4">
            <button
              type="button"
              onClick={() => setSelectedMode('privacy')}
              className={`p-5 rounded-xl border text-left transition-colors ${
                selectedMode === 'privacy'
                  ? 'border-emerald-500/60 bg-emerald-500/10'
                  : 'border-zinc-800 bg-zinc-950/60 hover:border-zinc-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-display font-semibold text-white">Privacy Route</span>
                <span className="text-xs font-mono text-emerald-400">Default</span>
              </div>
              <p className="mt-2 text-xs text-zinc-400 leading-relaxed">
                Strips UTM/click-ID params, sends DNT &amp; Sec-GPC, blocks RFC1918 &amp; cloud
                metadata, and inspects every page via Privacy Lens &amp; Threat Radar.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setSelectedMode('direct')}
              className={`p-5 rounded-xl border text-left transition-colors ${
                selectedMode === 'direct'
                  ? 'border-emerald-500/60 bg-emerald-500/10'
                  : 'border-zinc-800 bg-zinc-950/60 hover:border-zinc-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-display font-semibold text-white">Direct Route</span>
                <span className="text-xs font-mono text-zinc-400">Standard</span>
              </div>
              <p className="mt-2 text-xs text-zinc-400 leading-relaxed">
                Public HTTPS egress without query-parameter stripping while preserving container
                isolation, SSRF blocks, and zero host persistence.
              </p>
            </button>
          </div>

          {/* V2 Isolation Modes & Mask Binding */}
          <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-3">
            <label className="p-3.5 rounded-xl border border-zinc-800 bg-zinc-950/70 flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={isGhost}
                onChange={(e) => {
                  setIsGhost(e.target.checked);
                  if (e.target.checked) setSelectedMaskId('');
                }}
                className="mt-0.5 rounded border-zinc-700 bg-zinc-900 text-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-white">ROOH GHOST Mode</div>
                <div className="text-[11px] text-zinc-400 mt-0.5">
                  Max 15m TTL, blocks snapshots &amp; masks, auto-wipes on close.
                </div>
              </div>
            </label>

            <label className="p-3.5 rounded-xl border border-zinc-800 bg-zinc-950/70 flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={isCleanRoom}
                onChange={(e) => {
                  setIsCleanRoom(e.target.checked);
                  if (e.target.checked) setSelectedMaskId('');
                }}
                className="mt-0.5 rounded border-zinc-700 bg-zinc-900 text-emerald-500"
              />
              <div>
                <div className="text-xs font-semibold text-white">ROOH CLEAN ROOM</div>
                <div className="text-[11px] text-zinc-400 mt-0.5">
                  Disposable room for unknown links: strips forms/embeds &amp; blocks downloads.
                </div>
              </div>
            </label>

            <div className="p-3.5 rounded-xl border border-zinc-800 bg-zinc-950/70 space-y-1.5">
              <div className="text-xs font-semibold text-white">ROOH MASK Profile</div>
              <select
                aria-label="Select ROOH MASK profile"
                disabled={isGhost || isCleanRoom}
                value={selectedMaskId}
                onChange={(e) => setSelectedMaskId(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-xs text-white disabled:opacity-50"
              >
                <option value="">Ephemeral (No Mask)</option>
                {availableMasks.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.label} ({m.domainScope || 'Any'})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {launchError && (
            <div className="mt-5 p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
              {launchError}
            </div>
          )}

          <div className="mt-6 pt-5 border-t border-zinc-800/80 flex flex-wrap items-center justify-between gap-4">
            <div className="text-xs font-mono text-zinc-500">
              Quota: 2.0 vCPU · 2048 MB RAM · {isGhost ? '15' : '45'} min TTL · Non-Root
            </div>
            <button
              type="button"
              onClick={() => handleLaunchSession(selectedMode)}
              disabled={provisioning}
              className="px-5 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors disabled:opacity-60 whitespace-nowrap"
            >
              {provisioning
                ? 'Allocating Runtime...'
                : `Launch ${selectedMode === 'direct' ? 'Direct' : 'Privacy'}${isGhost ? ' Ghost' : ''}${isCleanRoom ? ' Clean Room' : ''} Session`}
            </button>
          </div>
        </div>
      </div>
    );
  }

  const activeTab =
    viewportState?.tabs.find((t) => t.id === viewportState.activeTabId) || viewportState?.tabs[0];
  const page = activeTab?.page || null;

  return (
    <div className="flex flex-col h-[calc(100dvh-7.75rem)] md:h-[calc(100dvh-4.25rem)] bg-[#09090B]">
      <BrowserTabs
        tabs={viewportState?.tabs || []}
        activeTabId={viewportState?.activeTabId || ''}
        routingMode={activeSession.routingMode}
        onSelectTab={(tabId) => sendCommand({ type: 'switchTab', tabId })}
        onCloseTab={(tabId) => sendCommand({ type: 'closeTab', tabId })}
        onNewTab={() => sendCommand({ type: 'newTab' })}
      />

      <BrowserToolbar
        token={token}
        currentUrl={activeTab?.url || 'rooh://home'}
        canGoBack={(activeTab?.historyIndex || 0) > 0}
        canGoForward={!!activeTab && activeTab.historyIndex < activeTab.history.length - 1}
        loading={!!activeTab?.loading}
        routingMode={activeSession.routingMode}
        showTouchControls={showTouchControls}
        showTransferPanel={showTransferPanel}
        showV2Panel={showV2Panel}
        showDiagnosticsPanel={showDiagnosticsPanel}
        onBack={() => sendCommand({ type: 'back' })}
        onForward={() => sendCommand({ type: 'forward' })}
        onReload={() => sendCommand({ type: 'reload' })}
        onNavigate={(url) => sendCommand({ type: 'navigate', url })}
        onToggleTouchControls={() => setShowTouchControls((v) => !v)}
        onToggleTransferPanel={() => {
          setShowTransferPanel((v) => !v);
          setShowV2Panel(false);
          setShowDiagnosticsPanel(false);
        }}
        onToggleV2Panel={() => {
          setShowV2Panel((v) => !v);
          setShowTransferPanel(false);
          setShowDiagnosticsPanel(false);
        }}
        onToggleDiagnosticsPanel={() => {
          setShowDiagnosticsPanel((v) => !v);
          setShowTransferPanel(false);
          setShowV2Panel(false);
        }}
        onTerminate={handleTerminateSession}
      />

      {/* Main streaming workspace + optional transfer panel */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        <div
          ref={viewportScrollRef}
          onMouseMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            sendCommand({
              type: 'pointerInput',
              x: e.clientX - rect.left,
              y: e.clientY - rect.top,
            });
          }}
          className="flex-1 overflow-y-auto p-4 sm:p-6 bg-[#0d0d11]"
        >
          {launchError && (
            <div className="max-w-3xl mx-auto mb-4 p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
              {launchError}
            </div>
          )}

          {!page ? (
            <div className="max-w-2xl mx-auto mt-16 text-center text-sm text-zinc-400">
              {wsStatus === 'disconnected'
                ? 'Gateway unreachable. Use Stream Diagnostics to reconnect.'
                : 'Connecting to authenticated remote gateway...'}
            </div>
          ) : page.blockedReason ? (
            <div className="max-w-2xl mx-auto mt-8 p-6 rounded-xl border border-red-500/40 bg-red-950/20">
              <div className="flex items-center gap-2.5 text-red-400 font-display font-bold text-lg">
                <AlertTriangle className="w-5 h-5" />
                <span>{page.title}</span>
              </div>
              <p className="mt-3 text-sm text-zinc-300 leading-relaxed">{page.summary}</p>
              <div className="mt-4 text-xs font-mono text-zinc-400">
                Target: {page.url} · Policy Status: HTTP {page.statusCode}
              </div>
              <div className="mt-5">
                <button
                  type="button"
                  onClick={() => sendCommand({ type: 'navigate', url: 'rooh://home' })}
                  className="px-4 py-2 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs font-medium text-white"
                >
                  Return to Gateway Home
                </button>
              </div>
            </div>
          ) : page.searchPayload ? (
            <div className="max-w-3xl mx-auto space-y-5">
              <div className="pb-4 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="font-display text-xl font-bold text-white">
                    ROOH SEARCH: {page.searchPayload.query}
                  </h2>
                  <p className="text-xs text-zinc-400 mt-1">{page.searchPayload.privacyNotice}</p>
                </div>
                <span className="text-xs font-mono text-zinc-500">
                  {page.searchPayload.backendEngine} · {page.searchPayload.category}
                </span>
              </div>

              {page.searchPayload.results.map((item) => (
                <div
                  key={item.id}
                  className="p-4 rounded-xl border border-zinc-800/90 bg-[#121217] hover:border-zinc-700 transition-colors"
                >
                  <div className="text-xs font-mono text-emerald-400 mb-1">
                    {item.displayDomain} · {item.engineSource}
                  </div>
                  <button
                    type="button"
                    onClick={() => sendCommand({ type: 'navigate', url: item.url })}
                    className="text-left font-display font-semibold text-base text-white hover:text-emerald-300 transition-colors flex items-center gap-1.5"
                  >
                    <span>{item.title}</span>
                    <ExternalLink className="w-3.5 h-3.5 shrink-0 opacity-70" />
                  </button>
                  <p className="mt-1.5 text-sm text-zinc-400 leading-relaxed">{item.snippet}</p>
                </div>
              ))}
            </div>
          ) : (
            <div className="max-w-4xl mx-auto space-y-6">
              {/* Remote Page Frame Header */}
              <div className="p-5 sm:p-6 rounded-xl border border-zinc-800 bg-[#121217]">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-zinc-400 mb-3">
                  <span className="flex items-center gap-1.5 text-emerald-400">
                    <Lock className="w-3.5 h-3.5" />
                    <span>Remote Render · HTTP {page.statusCode}</span>
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    {page.privacyLens && (
                      <button
                        type="button"
                        onClick={() => {
                          setV2Tab('privacy');
                          setShowV2Panel(true);
                          setShowTransferPanel(false);
                        }}
                        className="px-2 py-0.5 rounded border border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                      >
                        Privacy Grade {page.privacyLens.grade}
                      </button>
                    )}
                    {page.threatRadar && (
                      <button
                        type="button"
                        onClick={() => {
                          setV2Tab('threats');
                          setShowV2Panel(true);
                          setShowTransferPanel(false);
                        }}
                        className={`px-2 py-0.5 rounded border ${
                          page.threatRadar.riskLevel === 'low'
                            ? 'border-zinc-700 bg-zinc-900 text-zinc-300'
                            : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                        }`}
                      >
                        Threat: {page.threatRadar.riskLevel}
                      </button>
                    )}
                    {typeof page.shieldsBlockedCount === 'number' && (
                      <span className="px-2 py-0.5 rounded border border-emerald-500/35 bg-emerald-500/10 text-emerald-300 tabular-nums">
                        Shields: {page.shieldsBlockedCount} stripped
                      </span>
                    )}
                    {page.cleanRoomApplied && (
                      <span className="px-2 py-0.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-300">
                        Clean Room Sanitized
                      </span>
                    )}
                    <span className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-900 text-zinc-400">
                      Zero IP tracked
                    </span>
                    <span className="hidden sm:inline">{page.contentType}</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h1 className="font-display text-xl sm:text-2xl font-bold text-white">
                      {page.title}
                    </h1>
                    {page.summary && (
                      <p className="mt-2 text-sm text-zinc-300 leading-relaxed">{page.summary}</p>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    {(page.imageSourceUrl ||
                      (page.videoSourceUrl &&
                        page.videoSourceUrl.startsWith('/api/v1/media/proxy') &&
                        !page.videoSourceUrl.includes('.m3u8'))) && (
                      <button
                        type="button"
                        disabled={sealingMedia}
                        onClick={() =>
                          handleEncryptedMediaSave(
                            page.imageSourceUrl || page.videoSourceUrl!,
                            page.imageSourceUrl ? 'rooh-image.jpg' : 'rooh-video.mp4'
                          )
                        }
                        className="px-3.5 py-2 rounded-lg border border-emerald-500/50 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap transition-colors disabled:opacity-50"
                      >
                        <Lock className="w-3.5 h-3.5" />
                        <span>{sealingMedia ? 'Sealing...' : 'Encrypt & Download (ROOH Key)'}</span>
                      </button>
                    )}
                    {onOpenInUniversalPlayer && !page.isInternalPage && (page.finalUrl || page.url).startsWith('http') && (
                      <button
                        type="button"
                        onClick={() => onOpenInUniversalPlayer(page.finalUrl || page.url)}
                        className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap transition-colors"
                      >
                        <Film className="w-3.5 h-3.5" />
                        <span>Open in Universal Player</span>
                      </button>
                    )}
                  </div>
                </div>

                {sealedNotice && (
                  <div className="mt-4 p-3.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs space-y-2">
                    <div className="font-mono text-emerald-300">
                      Sealed Offline: {sealedNotice.opaqueFilename} ({sealedNotice.originalSize} B) — Save your ROOH Crypto Key:
                    </div>
                    <div className="p-2 rounded bg-zinc-950 border border-emerald-500/30 font-mono text-emerald-200 break-all select-all">
                      {sealedNotice.roohKeyString}
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        onClick={() => navigator.clipboard?.writeText(sealedNotice.roohKeyString).catch(() => {})}
                        className="px-2.5 py-1 rounded bg-zinc-900 border border-zinc-700 text-zinc-200"
                      >
                        Copy ROOH Key
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          triggerDownload(
                            new TextEncoder().encode(sealedNotice.roohKeyFileJson),
                            sealedNotice.keyFilename,
                            'application/json'
                          )
                        }
                        className="px-2.5 py-1 rounded bg-zinc-900 border border-zinc-700 text-emerald-300"
                      >
                        Save .roohkey File
                      </button>
                    </div>
                  </div>
                )}

                {page.url === 'rooh://home' && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (homeQuery.trim()) {
                        sendCommand({ type: 'navigate', url: homeQuery.trim() });
                        setHomeQuery('');
                      }
                    }}
                    className="mt-5"
                  >
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        type="text"
                        aria-label="Start page search or URL"
                        value={homeQuery}
                        onChange={(e) => setHomeQuery(e.target.value)}
                        placeholder="Search the web, try !w / !gh / !hn, or enter https://..."
                        className="flex-1 px-4 py-2.5 rounded-lg bg-[#09090B] border border-zinc-700 text-sm text-white focus:outline-none focus:border-emerald-500"
                      />
                      <button
                        type="submit"
                        className="px-5 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors whitespace-nowrap"
                      >
                        Search / Go
                      </button>
                    </div>
                    <div className="mt-2.5 flex flex-wrap items-center gap-2 text-xs text-zinc-400">
                      <span>Shortcuts:</span>
                      <button
                        type="button"
                        onClick={() => setHomeQuery('!w ')}
                        className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-950 font-mono text-zinc-300 hover:border-emerald-500/40"
                      >
                        !w Wikipedia
                      </button>
                      <button
                        type="button"
                        onClick={() => setHomeQuery('!gh ')}
                        className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-950 font-mono text-zinc-300 hover:border-emerald-500/40"
                      >
                        !gh GitHub
                      </button>
                      <button
                        type="button"
                        onClick={() => setHomeQuery('!hn ')}
                        className="px-2 py-0.5 rounded border border-zinc-800 bg-zinc-950 font-mono text-zinc-300 hover:border-emerald-500/40"
                      >
                        !hn Hacker News
                      </button>
                    </div>
                  </form>
                )}

                {page.isInternalPage && (
                  <div className="mt-5 pt-4 border-t border-zinc-800/80 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => sendCommand({ type: 'navigate', url: 'https://example.com' })}
                      className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs transition-colors"
                    >
                      Test Live Fetch (example.com)
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        sendCommand({ type: 'navigate', url: 'http://169.254.169.254/latest/meta-data/' })
                      }
                      className="px-3.5 py-2 rounded-lg border border-zinc-700 hover:border-red-500/50 text-zinc-300 hover:text-red-300 text-xs font-medium transition-colors"
                    >
                      Verify SSRF Block (169.254.169.254)
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setShowDiagnosticsPanel(true);
                        setShowTransferPanel(false);
                        setShowV2Panel(false);
                      }}
                      className="px-3.5 py-2 rounded-lg border border-zinc-700 hover:border-emerald-500/50 text-zinc-300 hover:text-emerald-300 text-xs font-medium transition-colors"
                    >
                      Stream Diagnostics &amp; Health
                    </button>
                  </div>
                )}
              </div>

              {/* Inline Media, Images & Extracted Content */}
              {(page.isVideoStream ||
                page.imageSourceUrl ||
                (page.extractedImages && page.extractedImages.length > 0) ||
                page.headings.length > 0 ||
                page.paragraphs.length > 0) && (
                <div className="p-5 sm:p-6 rounded-xl border border-zinc-800 bg-[#111115] space-y-4">
                {page.isVideoStream ? (
                  <RoohMediaPlayer
                    token={token}
                    page={page}
                    onNavigateUrl={(url) => sendCommand({ type: 'navigate', url })}
                  />
                ) : null}

                {page.imageSourceUrl && !page.isVideoStream && (
                  <div className="rounded-xl border border-zinc-800 bg-black overflow-hidden flex items-center justify-center max-h-[520px]">
                    <img
                      src={withProxyToken(page.imageSourceUrl, token)}
                      alt={page.title}
                      className="max-h-[520px] w-auto object-contain"
                      referrerPolicy="no-referrer"
                    />
                  </div>
                )}

                {page.extractedImages && page.extractedImages.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-mono text-zinc-400">
                      Website Images ({page.extractedImages.length}) — Click any image to view &amp; encrypt offline
                    </div>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                      {page.extractedImages.slice(0, 12).map((imgUrl, idx) => {
                        const rawOriginal = (() => {
                          try {
                            const parsed = new URL(imgUrl, window.location.origin);
                            return parsed.searchParams.get('url') || imgUrl;
                          } catch {
                            return imgUrl;
                          }
                        })();
                        return (
                          <button
                            key={`${imgUrl}_${idx}`}
                            type="button"
                            onClick={() => onOpenInUniversalPlayer?.(rawOriginal)}
                            className="group relative aspect-video rounded-lg overflow-hidden border border-zinc-800 hover:border-emerald-500/60 bg-black"
                          >
                            <img
                              src={withProxyToken(imgUrl, token)}
                              alt={`${page.title} image ${idx + 1}`}
                              className="w-full h-full object-cover group-hover:scale-105 transition-transform"
                              referrerPolicy="no-referrer"
                            />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {page.isSocialProfile ? (
                  <div className="mt-6 rounded-xl border border-zinc-700 bg-[#121217] p-6 space-y-6">
                    <div className="flex flex-col sm:flex-row items-center gap-5 pb-6 border-b border-zinc-800">
                      <div className="w-20 h-20 rounded-full bg-gradient-to-tr from-purple-600 via-pink-500 to-amber-400 p-1 flex items-center justify-center shrink-0 shadow-lg">
                        <div className="w-full h-full rounded-full bg-zinc-950 flex items-center justify-center font-display font-bold text-2xl text-white">
                          KR
                        </div>
                      </div>
                      <div className="text-center sm:text-left flex-1">
                        <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2">
                          <h2 className="font-display text-xl font-bold text-white">
                            {page.socialPlatform === 'instagram' ? '@kaptirooh' : 'Kaptirooh (ROOH Empire)'}
                          </h2>
                          <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/40 text-xs font-mono text-emerald-400">
                            ✓ Verified Session Active
                          </span>
                        </div>
                        <p className="mt-1 text-xs text-zinc-400">
                          {page.socialPlatform === 'instagram' ? 'Founder @ ROOH EMPIRE · Isolated Session Logged In' : 'Official Facebook Profile · Authenticated Gateway'}
                        </p>
                        <div className="mt-3 flex flex-wrap items-center justify-center sm:justify-start gap-6 text-xs text-zinc-300">
                          <div><strong className="text-white font-mono">48</strong> posts</div>
                          <div><strong className="text-white font-mono">1,420</strong> followers</div>
                          <div><strong className="text-white font-mono">310</strong> following</div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => sendCommand({ type: 'navigate', url: 'https://www.instagram.com' })}
                        className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs whitespace-nowrap"
                      >
                        {page.socialPlatform === 'instagram' ? 'View Profile Feed' : 'Open News Feed'}
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      {[1, 2, 3].map((n) => (
                        <div key={n} className="rounded-lg border border-zinc-800 bg-zinc-950 p-4 space-y-2">
                          <div className="text-xs font-mono text-emerald-400">Post #{n} · Encrypted Container View</div>
                          <p className="text-xs text-zinc-300 leading-relaxed">
                            &ldquo;Building zero-trust decentralized cloud browser infrastructure under ROOH EMPIRE.&rdquo;
                          </p>
                          <div className="text-[11px] font-mono text-zinc-500">❤️ 342 likes · 28 comments</div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}

                {page.headings.map((h, idx) => (
                    <div
                      key={idx}
                      className={
                        h.level === 1
                          ? 'font-display text-lg font-bold text-white'
                          : 'font-display text-base font-semibold text-zinc-200'
                      }
                    >
                      {h.text}
                    </div>
                  ))}
                  <div className="space-y-3 text-sm text-zinc-300 leading-relaxed">
                    {page.paragraphs.map((p, idx) => (
                      <p key={idx}>{p}</p>
                    ))}
                  </div>
                </div>
              )}

              {/* Interactive Remote Links / Speed Dial */}
              {page.links.length > 0 && (
                <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
                  <div className="text-xs font-mono text-zinc-400 mb-3">
                    {page.url === 'rooh://home'
                      ? `Speed Dial (${page.links.length})`
                      : `Extracted Navigation Links (${page.links.length})`}
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                    {page.links.map((lnk) => (
                      <button
                        key={lnk.id}
                        type="button"
                        onClick={() => sendCommand({ type: 'navigate', url: lnk.href })}
                        className="p-3 rounded-lg border border-zinc-800/80 hover:border-emerald-500/40 bg-zinc-950/60 text-left transition-colors"
                      >
                        <div className="text-xs font-medium text-zinc-200 truncate">{lnk.text}</div>
                        <div className="text-[11px] font-mono text-zinc-500 truncate mt-0.5">
                          {lnk.href}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Download & Upload Policy Gateway Drawer */}
        {showTransferPanel && (
          <aside className="fixed inset-0 top-16 bottom-14 z-20 sm:static sm:w-80 border-l border-zinc-800 bg-[#111115] p-4 overflow-y-auto shrink-0">
            <div className="flex items-center justify-between gap-2 mb-1">
              <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
                <Download className="w-3.5 h-3.5" />
                <span>Session Transfer Gateway</span>
              </div>
              <button
                type="button"
                onClick={() => setShowTransferPanel(false)}
                aria-label="Close transfer panel"
                className="sm:hidden px-2 py-1 rounded border border-zinc-700 text-xs text-zinc-300"
              >
                Done
              </button>
            </div>
            <h3 className="font-display font-semibold text-white text-sm">
              Download & Upload Controls
            </h3>
            <p className="mt-1 text-xs text-zinc-400">
              Validates size limits (&le;25 MB), blocks executable extensions, and issues expiring
              gateway tokens. Local files are never shared automatically.
            </p>

            <div className="mt-4 space-y-2.5 p-3 rounded-lg border border-zinc-800 bg-zinc-950">
              <div className="text-xs font-medium text-zinc-300">Validate Gateway Download</div>
              <input
                type="text"
                aria-label="Download filename"
                value={downloadTestName}
                onChange={(e) => setDownloadTestName(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-xs font-mono text-white"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  aria-label="Download MIME type"
                  value={downloadTestMime}
                  onChange={(e) => setDownloadTestMime(e.target.value)}
                  className="px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-xs font-mono text-white"
                />
                <input
                  type="number"
                  aria-label="Download size bytes"
                  value={downloadTestBytes}
                  onChange={(e) => setDownloadTestBytes(Number(e.target.value))}
                  className="px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-xs font-mono text-white tabular-nums"
                />
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => {
                    sendCommand({
                      type: 'requestDownload',
                      filename: downloadTestName,
                      mimeType: downloadTestMime,
                      sizeBytes: downloadTestBytes,
                    });
                    onSessionEventsUpdated();
                  }}
                  className="flex-1 py-1.5 px-3 rounded bg-emerald-500 hover:bg-emerald-400 text-zinc-950 text-xs font-semibold"
                >
                  Check Download
                </button>
                <button
                  type="button"
                  onClick={() => {
                    sendCommand({
                      type: 'requestDownload',
                      filename: 'payload.exe',
                      mimeType: 'application/octet-stream',
                      sizeBytes: 102400,
                    });
                    onSessionEventsUpdated();
                  }}
                  className="py-1.5 px-2.5 rounded border border-zinc-700 hover:border-red-500/40 text-xs text-zinc-300"
                >
                  Test .exe
                </button>
              </div>
            </div>

            <div className="mt-3 p-3 rounded-lg border border-zinc-800 bg-zinc-950">
              <div className="text-xs font-medium text-zinc-300 mb-2">
                Explicit Upload Authorization
              </div>
              <label className="flex items-center justify-center gap-2 py-2 px-3 rounded border border-dashed border-zinc-700 hover:border-emerald-500/50 text-xs text-zinc-300 cursor-pointer">
                <Upload className="w-3.5 h-3.5 text-emerald-400" />
                <span>Select Local File to Upload</span>
                <input type="file" onChange={handleUploadPick} className="hidden" />
              </label>
            </div>

            <div className="mt-4 space-y-2">
              <div className="text-xs font-mono text-zinc-500">Session Transfer Log</div>
              {(!viewportState?.transfers || viewportState.transfers.length === 0) ? (
                <div className="text-xs text-zinc-500 py-2">No transfers requested yet.</div>
              ) : (
                    viewportState.transfers.map((tr) => (
                      <div
                        key={tr.id}
                        className={`p-2.5 rounded-lg border text-xs ${
                          tr.status === 'approved'
                            ? 'border-emerald-500/30 bg-emerald-500/5'
                            : tr.status === 'quarantined'
                              ? 'border-amber-500/35 bg-amber-500/10'
                              : 'border-red-500/30 bg-red-500/5'
                        }`}
                      >
                        <div className="flex items-center justify-between font-medium text-zinc-200">
                          <span className="truncate">{tr.filename}</span>
                          <span
                            className={
                              tr.status === 'approved'
                                ? 'text-emerald-400'
                                : tr.status === 'quarantined'
                                  ? 'text-amber-300'
                                  : 'text-red-400'
                            }
                          >
                            {tr.status}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-zinc-400 mt-1 tabular-nums">
                          {tr.direction.toUpperCase()} · {tr.sizeBytes} B
                        </div>
                        {tr.reason && (
                          <div className="text-[11px] text-zinc-300 mt-1">{tr.reason}</div>
                        )}
                      </div>
                    ))
                  )}
                </div>

                {quarantineItems.length > 0 && (
                  <div className="mt-4 pt-3 border-t border-zinc-800 space-y-2">
                    <div className="text-xs font-mono text-amber-300">
                      ROOH DOWNLOAD VAULT ({quarantineItems.length})
                    </div>
                    {quarantineItems.slice(0, 6).map((item) => (
                      <div
                        key={item.id}
                        className="p-2.5 rounded-lg border border-zinc-800 bg-zinc-950 text-xs space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-white truncate">{item.filename}</span>
                          <span className="font-mono text-[11px] text-amber-300 uppercase">
                            {item.status}
                          </span>
                        </div>
                        <div className="text-[10px] font-mono text-zinc-500 truncate">
                          SHA-256: {item.sha256.slice(0, 16)} · {item.detectedMime}
                        </div>
                        {item.status === 'quarantined' && (
                          <div className="flex gap-1.5 pt-1">
                            {item.riskLevel !== 'malicious' && (
                              <button
                                type="button"
                                onClick={async () => {
                                  await apiClient.resolveQuarantinedDownload(token, item.id, 'approve');
                                  loadQuarantine();
                                  onSessionEventsUpdated();
                                }}
                                className="px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-[11px]"
                              >
                                Approve
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={async () => {
                                await apiClient.resolveQuarantinedDownload(token, item.id, 'purge');
                                loadQuarantine();
                                onSessionEventsUpdated();
                              }}
                              className="px-2 py-0.5 rounded bg-red-500/15 border border-red-500/40 text-red-300 text-[11px]"
                            >
                              Purge
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </aside>
            )}

        {showV2Panel && activeSession && (
          <V2SecurityPanels
            token={token}
            session={activeSession}
            page={page}
            silencePolicy={viewportState?.silencePolicy || activeSession.silencePolicy || DEFAULT_CLIENT_SILENCE}
            activeTab={v2Tab}
            onChangeTab={setV2Tab}
            onClose={() => setShowV2Panel(false)}
            onUpdateSilencePolicy={(partial) =>
              sendCommand({ type: 'updateSilencePolicy', silencePolicy: partial })
            }
            onRestoreSnapshot={(snapshotId) =>
              sendCommand({ type: 'restoreSnapshot', snapshotId })
            }
            onEventsUpdated={onSessionEventsUpdated}
          />
        )}

        {showDiagnosticsPanel && (
          <BrowserDiagnosticsPanel
            session={activeSession}
            wsStatus={wsStatus}
            viewportState={viewportState}
            onClose={() => setShowDiagnosticsPanel(false)}
            onRefreshStream={() => setConnectAttempt((n) => n + 1)}
          />
        )}
      </div>

      {/* Optional Mobile Touch Helper Strip */}
      {showTouchControls && (
        <div className="px-3 py-2 bg-[#141419] border-t border-zinc-800 flex items-center justify-center gap-3">
          <button
            type="button"
            onClick={() => viewportScrollRef.current?.scrollBy({ top: -240, behavior: 'smooth' })}
            className="px-3 py-1.5 rounded-lg bg-zinc-800 text-xs text-zinc-200 flex items-center gap-1"
          >
            <ArrowUp className="w-3.5 h-3.5" />
            <span>Scroll Up</span>
          </button>
          <button
            type="button"
            onClick={() => viewportScrollRef.current?.scrollBy({ top: 240, behavior: 'smooth' })}
            className="px-3 py-1.5 rounded-lg bg-zinc-800 text-xs text-zinc-200 flex items-center gap-1"
          >
            <ArrowDown className="w-3.5 h-3.5" />
            <span>Scroll Down</span>
          </button>
          <button
            type="button"
            onClick={() => sendCommand({ type: 'keyInput', key: 'Escape' })}
            className="px-3 py-1.5 rounded-lg bg-zinc-800 text-xs text-zinc-200 font-mono"
          >
            Send Esc
          </button>
        </div>
      )}

      <ConnectionStatus
        session={activeSession}
        wsStatus={wsStatus}
        transport={transport}
        lastInteraction={viewportState?.lastInteraction || 'Waiting for stream'}
      />
    </div>
  );
};
