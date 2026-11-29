import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Download,
  Lock,
  Power,
  RotateCw,
  Search,
  ShieldAlert,
  Smartphone,
} from 'lucide-react';
import type { RoutingMode } from '../../shared/types/index.ts';
import { apiClient } from '../services/apiClient.ts';

interface BrowserToolbarProps {
  token: string;
  currentUrl: string;
  canGoBack: boolean;
  canGoForward: boolean;
  loading: boolean;
  routingMode: RoutingMode;
  showTouchControls: boolean;
  showTransferPanel: boolean;
  showV2Panel?: boolean;
  showDiagnosticsPanel?: boolean;
  onBack: () => void;
  onForward: () => void;
  onReload: () => void;
  onNavigate: (input: string) => void;
  onToggleTouchControls: () => void;
  onToggleTransferPanel: () => void;
  onToggleV2Panel?: () => void;
  onToggleDiagnosticsPanel?: () => void;
  onTerminate: () => void;
}

export const BrowserToolbar: React.FC<BrowserToolbarProps> = ({
  token,
  currentUrl,
  canGoBack,
  canGoForward,
  loading,
  routingMode,
  showTouchControls,
  showTransferPanel,
  showV2Panel,
  showDiagnosticsPanel = false,
  onBack,
  onForward,
  onReload,
  onNavigate,
  onToggleTouchControls,
  onToggleTransferPanel,
  onToggleV2Panel,
  onToggleDiagnosticsPanel,
  onTerminate,
}) => {
  const [addressValue, setAddressValue] = useState(currentUrl);
  const [focused, setFocused] = useState(false);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const containerRef = useRef<HTMLFormElement | null>(null);

  useEffect(() => {
    setAddressValue(currentUrl);
  }, [currentUrl]);

  useEffect(() => {
    if (!focused) {
      setSuggestions([]);
      return;
    }

    const trimmed = addressValue.trim();
    const looksLikeUrl =
      trimmed.startsWith('http://') ||
      trimmed.startsWith('https://') ||
      trimmed.startsWith('rooh://') ||
      (trimmed.includes('.') && !trimmed.includes(' '));

    if (trimmed.length < 2 || looksLikeUrl) {
      setSuggestions([]);
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(async () => {
      try {
        const res = await apiClient.searchSuggest(token, trimmed);
        if (!cancelled) {
          setSuggestions(res.suggestions);
        }
      } catch {
        if (!cancelled) setSuggestions([]);
      }
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [addressValue, focused, token]);

  useEffect(() => {
    const onOutsideClick = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setFocused(false);
      }
    };
    document.addEventListener('mousedown', onOutsideClick);
    return () => document.removeEventListener('mousedown', onOutsideClick);
  }, []);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (addressValue.trim()) {
      setFocused(false);
      setSuggestions([]);
      onNavigate(addressValue.trim());
    }
  };

  return (
    <div className="px-3 py-2.5 bg-[#121216] border-b border-zinc-800/90 flex flex-wrap items-center gap-2">
      <div className="flex items-center gap-1 shrink-0">
        <button
          type="button"
          onClick={onBack}
          disabled={!canGoBack}
          aria-label="Back"
          className="p-2 rounded-lg text-zinc-300 hover:bg-zinc-800 disabled:opacity-35 disabled:hover:bg-transparent transition-colors"
        >
          <ArrowLeft className="w-4 h-4" />
        </button>
        <button
          type="button"
          onClick={onForward}
          disabled={!canGoForward}
          aria-label="Forward"
          className="p-2 rounded-lg text-zinc-300 hover:bg-zinc-800 disabled:opacity-35 disabled:hover:bg-transparent transition-colors"
        >
          <ArrowRight className="w-4 h-4" />
        </button>
        <button
          type="button"
          onClick={onReload}
          aria-label="Reload page"
          className="p-2 rounded-lg text-zinc-300 hover:bg-zinc-800 transition-colors"
        >
          <RotateCw className={`w-4 h-4 ${loading ? 'animate-spin text-emerald-400' : ''}`} />
        </button>
      </div>

      <form ref={containerRef} onSubmit={handleSubmit} className="relative flex-1 min-w-[200px] flex items-center">
        <div className="relative w-full flex items-center">
          <Lock className="w-3.5 h-3.5 absolute left-3 pointer-events-none text-emerald-400" />
          <input
            type="text"
            aria-label="Remote browser address bar"
            value={addressValue}
            onFocus={(e) => {
              setFocused(true);
              e.currentTarget.select();
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                setFocused(false);
                setSuggestions([]);
              }
            }}
            onChange={(e) => setAddressValue(e.target.value)}
            placeholder="Search, type !w / !gh / !hn, or enter URL"
            className="w-full pl-9 pr-20 py-2 rounded-lg bg-[#09090B] border border-zinc-800 text-xs sm:text-sm font-mono text-zinc-100 focus:outline-none focus:border-emerald-500"
          />
          <button
            type="submit"
            className="absolute right-1.5 px-2.5 py-1 rounded-md bg-zinc-800 hover:bg-zinc-700 text-xs font-medium text-zinc-200 transition-colors whitespace-nowrap"
          >
            Go
          </button>
        </div>

        {focused && suggestions.length > 0 && (
          <div
            role="listbox"
            aria-label="Omnibox suggestions"
            className="absolute left-0 right-0 top-full mt-1.5 z-40 rounded-xl border border-zinc-800 bg-[#111115] shadow-2xl overflow-hidden divide-y divide-zinc-800/70"
          >
            {suggestions.map((suggestion) => (
              <button
                key={suggestion}
                type="button"
                onMouseDown={(e) => {
                  e.preventDefault();
                  setAddressValue(suggestion);
                  setFocused(false);
                  setSuggestions([]);
                  onNavigate(suggestion);
                }}
                className="w-full px-3.5 py-2.5 text-left text-xs sm:text-sm text-zinc-200 hover:bg-zinc-900 flex items-center gap-2.5"
              >
                <Search className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span className="truncate">{suggestion}</span>
              </button>
            ))}
          </div>
        )}
      </form>

      <div className="flex items-center gap-1.5 shrink-0">
        <button
          type="button"
          onClick={() => onNavigate('rooh://search?q=privacy&category=privacy')}
          aria-label="Open ROOH SEARCH in tab"
          className="px-2.5 py-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-xs font-medium text-zinc-200 flex items-center gap-1.5 whitespace-nowrap"
        >
          <Search className="w-3.5 h-3.5 text-emerald-400" />
          <span className="hidden sm:inline">Search</span>
        </button>

        {onToggleV2Panel && (
          <button
            type="button"
            onClick={onToggleV2Panel}
            aria-label="Toggle V2 Security and Intelligence inspector"
            className={`px-2.5 py-2 rounded-lg border text-xs font-medium flex items-center gap-1.5 whitespace-nowrap transition-colors ${
              showV2Panel
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-zinc-200'
            }`}
          >
            <ShieldAlert className="w-3.5 h-3.5 text-emerald-400" />
            <span className="hidden sm:inline">Inspector</span>
          </button>
        )}

        <button
          type="button"
          onClick={onToggleTransferPanel}
          aria-label="Toggle download and upload gateway"
          className={`px-2.5 py-2 rounded-lg border text-xs font-medium flex items-center gap-1.5 whitespace-nowrap transition-colors ${
            showTransferPanel
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-zinc-200'
          }`}
        >
          <Download className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Vault</span>
        </button>

        {onToggleDiagnosticsPanel && (
          <button
            type="button"
            onClick={onToggleDiagnosticsPanel}
            aria-label="Toggle browser diagnostics panel"
            className={`px-2.5 py-2 rounded-lg border text-xs font-medium flex items-center gap-1.5 whitespace-nowrap transition-colors ${
              showDiagnosticsPanel
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-zinc-200'
            }`}
          >
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
            <span className="hidden sm:inline">Diagnostics</span>
          </button>
        )}

        <button
          type="button"
          onClick={onToggleTouchControls}
          aria-label="Toggle mobile touch pad"
          className={`p-2 rounded-lg border text-xs transition-colors ${
            showTouchControls
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-zinc-300'
          }`}
        >
          <Smartphone className="w-4 h-4" />
        </button>

        <button
          type="button"
          onClick={onTerminate}
          aria-label="Terminate remote session"
          className="px-3 py-2 rounded-lg bg-red-500/15 border border-red-500/35 hover:bg-red-500/25 text-red-300 text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
        >
          <Power className="w-3.5 h-3.5" />
          <span>Terminate</span>
        </button>
      </div>
    </div>
  );
};
