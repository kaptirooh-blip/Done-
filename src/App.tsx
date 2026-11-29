import React, { useEffect, useState } from 'react';
import { Archive, BookOpen, Command, Compass, Film, Globe, Lock, LogOut, Search, Shield } from 'lucide-react';
import type { BrowserSessionRecord, DeviceRecord, UserAccount } from '../shared/types/index.ts';
import { AuthModal } from './auth/AuthModal.tsx';
import { RemoteBrowser } from './browser/RemoteBrowser.tsx';
import { RoohExplorerHub } from './browser/RoohExplorerHub.tsx';
import { RoohUniversalPlayer } from './browser/RoohUniversalPlayer.tsx';
import { RoohVaultView } from './cloud/RoohVaultView.tsx';
import { RoohZipView } from './cloud/RoohZipView.tsx';
import { RoohGuardView } from './guard/RoohGuardView.tsx';
import { LandingPage } from './pages/LandingPage.tsx';
import { PoliciesView } from './pages/PoliciesView.tsx';
import { RoohSearchView } from './search/RoohSearchView.tsx';
import { apiClient, type AuthResponse } from './services/apiClient.ts';
import { CommandPalette, type WorkspaceTab } from './components/CommandPalette.tsx';

const INACTIVITY_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes idle lock per privacy spec

export default function App() {
  // Access token & decrypted Vault Master Key are kept strictly in React memory (never localStorage)
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<UserAccount | null>(null);
  const [device, setDevice] = useState<DeviceRecord | null>(null);
  const [vaultMasterKey, setVaultMasterKey] = useState<Uint8Array | null>(null);
  const [activeSession, setActiveSession] = useState<BrowserSessionRecord | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('vault');
  const [pendingNavigateUrl, setPendingNavigateUrl] = useState<string | null>(null);
  const [pendingMediaUrl, setPendingMediaUrl] = useState<string | null>(null);
  const [authModalMode, setAuthModalMode] = useState<'login' | 'register' | null>(null);
  const [postAuthTab, setPostAuthTab] = useState<WorkspaceTab>('vault');
  const [guestBusy, setGuestBusy] = useState(false);
  const [guardRefreshSignal, setGuardRefreshSignal] = useState(0);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [idleLockedNotice, setIdleLockedNotice] = useState<string | null>(null);

  const lockVaultInMemory = () => {
    setVaultMasterKey((prev) => {
      if (prev) prev.fill(0);
      return null;
    });
  };

  const handleLogout = async () => {
    if (token) {
      try {
        await apiClient.logout(token);
      } catch {
        // Ignore network errors on sign out
      }
    }
    lockVaultInMemory();
    setToken(null);
    setUser(null);
    setDevice(null);
    setActiveSession(null);
    setActiveTab('vault');
  };

  // 30-minute idle inactivity timeout to purge memory and lock session
  useEffect(() => {
    if (!token) return;
    let timer: number;
    const resetTimer = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        setIdleLockedNotice('Session locked automatically after 30 minutes of inactivity (zero-trace privacy policy).');
        handleLogout();
      }, INACTIVITY_TIMEOUT_MS);
    };

    const events = ['mousemove', 'keydown', 'touchstart', 'click', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer));
    resetTimer();

    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [token]);

  // Global Cmd+K / Ctrl+K keyboard shortcut
  useEffect(() => {
    const handleGlobalKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', handleGlobalKeyDown);
    return () => window.removeEventListener('keydown', handleGlobalKeyDown);
  }, []);

  const applyAuthenticatedState = async (auth: AuthResponse, targetTab: WorkspaceTab = postAuthTab) => {
    setToken(auth.accessToken);
    setUser(auth.user);
    setDevice(auth.device);
    setAuthModalMode(null);
    setActiveTab(targetTab);
    try {
      const current = await apiClient.getCurrentSession(auth.accessToken);
      setActiveSession(current.session);
    } catch {
      setActiveSession(null);
    }
  };

  const handleGuestSession = async (targetTab: 'vault' | 'browser' = 'vault') => {
    setGuestBusy(true);
    try {
      const res = await apiClient.guestSession({
        deviceLabel:
          typeof navigator !== 'undefined' && /Android|iPhone|iPad/i.test(navigator.userAgent)
            ? 'Mobile Web Client'
            : 'Guest Web Session',
        platform: typeof navigator !== 'undefined' ? navigator.platform : 'Web',
      });
      await applyAuthenticatedState(res, targetTab);
    } finally {
      setGuestBusy(false);
    }
  };

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('autostart') === '1' && !token) {
      const requestedTab = params.get('tab') === 'browser' ? 'browser' : 'vault';
      handleGuestSession(requestedTab);
    }
  }, []);

  const handleOpenFromSearch = async (url: string) => {
    if (!token) return;
    setPendingNavigateUrl(url);
    if (!activeSession || activeSession.sessionStatus !== 'active') {
      const created = await apiClient.createSession(token, 'privacy', 45);
      setActiveSession(created.session);
      setGuardRefreshSignal((n) => n + 1);
    }
    setActiveTab('browser');
  };

  if (!token || !user) {
    return (
      <>
        {idleLockedNotice && (
          <div className="fixed top-4 inset-x-4 z-50 max-w-md mx-auto p-4 rounded-xl border border-amber-500/40 bg-amber-500/15 text-xs text-amber-200 text-center shadow-2xl">
            {idleLockedNotice}
          </div>
        )}
        <LandingPage
          onOpenAuth={(mode = 'login', target = 'vault') => {
            setPostAuthTab(target);
            setAuthModalMode(mode);
          }}
          onGuestSession={handleGuestSession}
          guestBusy={guestBusy}
        />
        {authModalMode && (
          <AuthModal
            initialMode={authModalMode}
            onClose={() => setAuthModalMode(null)}
            onAuthenticated={(auth) => applyAuthenticatedState(auth, postAuthTab)}
          />
        )}
      </>
    );
  }

  return (
    <div className="min-h-screen bg-[#09090B] text-zinc-100 flex flex-col overflow-x-hidden">
      {/* Unified ROOH EMPIRE Workspace Header */}
      <header className="w-full border-b border-zinc-800/90 bg-[#09090B] sticky top-0 z-30 pt-[max(0.25rem,env(safe-area-inset-top))]">
        <div className="px-3 sm:px-6 h-16 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 shrink-0">
            <span className="w-7 h-7 rounded-md bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400 shrink-0">
              <Shield className="w-4 h-4" />
            </span>
            <span className="font-display font-bold tracking-tight text-white text-sm sm:text-base whitespace-nowrap">
              {activeTab === 'browser' || activeTab === 'search' ? 'ROOH BROWSER' : 'ROOH CLOUD'}
            </span>
          </div>

          <nav className="hidden md:flex items-center gap-1" aria-label="Workspace sections">
            <button
              type="button"
              onClick={() => setActiveTab('player')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'player'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Film className="w-3.5 h-3.5" />
              <span>Universal Player</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('vault')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'vault'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Cloud Vault</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('zip-engine')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'zip-engine'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Archive className="w-3.5 h-3.5" />
              <span>ROOH ZIP</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('browser')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'browser'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
              <span>Remote Browser</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('lab')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'lab'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Compass className="w-3.5 h-3.5" />
              <span>Explorer Lab</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('search')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'search'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Search className="w-3.5 h-3.5" />
              <span>ROOH SEARCH</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('guard')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'guard'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <Shield className="w-3.5 h-3.5" />
              <span>ROOH GUARD</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('policies')}
              className={`px-3 py-2 rounded-lg text-xs font-medium flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                activeTab === 'policies'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'text-zinc-400 hover:text-white hover:bg-zinc-900'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" />
              <span>Policies</span>
            </button>
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setCommandPaletteOpen(true)}
              aria-label="Open command palette (Cmd+K)"
              className="px-2.5 py-1.5 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-xs font-mono text-zinc-300 flex items-center gap-1.5"
            >
              <Command className="w-3.5 h-3.5 text-emerald-400" />
              <span className="hidden sm:inline">⌘K</span>
            </button>
            <span className="hidden xl:inline text-xs font-mono text-zinc-400 whitespace-nowrap max-w-[165px] truncate">
              {user.username}
            </span>
            <button
              type="button"
              onClick={() => setActiveTab('policies')}
              aria-label="Open Security Policies"
              className="md:hidden p-2 rounded-lg border border-zinc-800 bg-zinc-900 text-zinc-300"
            >
              <BookOpen className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleLogout}
              className="px-3 py-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-xs font-medium text-zinc-200 flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 pb-14 md:pb-0">
        {activeTab === 'player' && (
          <RoohUniversalPlayer
            token={token}
            pendingMediaUrl={pendingMediaUrl}
            onClearPendingMediaUrl={() => setPendingMediaUrl(null)}
            onOpenInRemoteBrowser={handleOpenFromSearch}
          />
        )}

        {activeTab === 'vault' && (
          <RoohVaultView
            token={token}
            username={user.username}
            masterKey={vaultMasterKey}
            onUnlockMasterKey={(key) => setVaultMasterKey(key)}
            onLockVault={lockVaultInMemory}
            onOpenZipEngine={() => setActiveTab('zip-engine')}
          />
        )}

        {activeTab === 'zip-engine' && (
          <RoohZipView
            token={token}
            masterKey={vaultMasterKey}
            onUnlockMasterKey={(key) => setVaultMasterKey(key)}
            onGoToVault={() => setActiveTab('vault')}
          />
        )}

        {activeTab === 'browser' && (
          <RemoteBrowser
            token={token}
            activeSession={activeSession}
            pendingNavigateUrl={pendingNavigateUrl}
            onClearPendingUrl={() => setPendingNavigateUrl(null)}
            onSessionChanged={(s) => setActiveSession(s)}
            onSessionEventsUpdated={() => setGuardRefreshSignal((n) => n + 1)}
            onOpenInUniversalPlayer={(url) => {
              setPendingMediaUrl(url);
              setActiveTab('player');
            }}
          />
        )}

        {activeTab === 'search' && (
          <RoohSearchView
            token={token}
            onOpenInRemoteBrowser={handleOpenFromSearch}
            onPlayInline={(url) => {
              setPendingMediaUrl(url);
              setActiveTab('player');
            }}
          />
        )}

        {activeTab === 'guard' && (
          <RoohGuardView
            token={token}
            refreshSignal={guardRefreshSignal}
            onSessionTerminated={() => setActiveSession(null)}
            onForceLogout={handleLogout}
          />
        )}

        {activeTab === 'lab' && (
          <RoohExplorerHub
            token={token}
            onOpenInRemoteBrowser={handleOpenFromSearch}
          />
        )}

        {activeTab === 'policies' && <PoliciesView />}
      </main>

      {/* Compact Mobile Bottom Nav (<= 56px) unifying Cloud + Browser */}
      <nav
        aria-label="Mobile workspace navigation"
        className="md:hidden fixed bottom-0 inset-x-0 z-30 h-14 bg-[#09090B]/95 backdrop-blur border-t border-zinc-800 grid grid-cols-6"
      >
        <button
          type="button"
          onClick={() => setActiveTab('player')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[10px] ${
            activeTab === 'player' ? 'text-emerald-400' : 'text-zinc-400'
          }`}
        >
          <Film className="w-4 h-4" />
          <span>Player</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('vault')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[10px] ${
            activeTab === 'vault' ? 'text-emerald-400' : 'text-zinc-400'
          }`}
        >
          <Lock className="w-4 h-4" />
          <span>Vault</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('zip-engine')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[10px] ${
            activeTab === 'zip-engine' ? 'text-emerald-400' : 'text-zinc-400'
          }`}
        >
          <Archive className="w-4 h-4" />
          <span>ZIP</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('browser')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[10px] ${
            activeTab === 'browser' ? 'text-emerald-400' : 'text-zinc-400'
          }`}
        >
          <Globe className="w-4 h-4" />
          <span>Browser</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('search')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[10px] ${
            activeTab === 'search' ? 'text-emerald-400' : 'text-zinc-400'
          }`}
        >
          <Search className="w-4 h-4" />
          <span>Search</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('guard')}
          className={`flex flex-col items-center justify-center gap-0.5 text-[10px] ${
            activeTab === 'guard' ? 'text-emerald-400' : 'text-zinc-400'
          }`}
        >
          <Shield className="w-4 h-4" />
          <span>Guard</span>
        </button>
      </nav>

      <CommandPalette
        isOpen={commandPaletteOpen}
        onClose={() => setCommandPaletteOpen(false)}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          setCommandPaletteOpen(false);
        }}
      />
    </div>
  );
}
