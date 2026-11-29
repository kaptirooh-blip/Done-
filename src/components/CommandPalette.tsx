import React, { useEffect, useState } from 'react';
import { Archive, BookOpen, Compass, Film, Globe, Lock, Search, Shield, X } from 'lucide-react';

export type WorkspaceTab = 'vault' | 'zip-engine' | 'browser' | 'search' | 'guard' | 'policies' | 'player' | 'lab';

interface CommandPaletteProps {
  isOpen: boolean;
  onClose: () => void;
  onSelectTab: (tab: WorkspaceTab) => void;
}

const ITEMS: Array<{ id: WorkspaceTab; title: string; subtitle: string; icon: React.ReactNode }> = [
  { id: 'player', title: 'Universal Streamer & Offline Player', subtitle: 'Inline YouTube, media player & offline encrypted viewer', icon: <Film className="w-4 h-4 text-emerald-400" /> },
  { id: 'vault', title: 'Cloud Vault', subtitle: 'Zero-knowledge encrypted storage (XChaCha20 + Argon2id)', icon: <Lock className="w-4 h-4 text-emerald-400" /> },
  { id: 'zip-engine', title: 'ROOH ZIP Engine', subtitle: 'Safe archive extraction & individual file encryption', icon: <Archive className="w-4 h-4 text-emerald-400" /> },
  { id: 'browser', title: 'Remote Cloud Browser', subtitle: 'Isolated Firefox container with Privacy, Direct, Ghost, Clean Room & Diagnostics', icon: <Globe className="w-4 h-4 text-emerald-400" /> },
  { id: 'lab', title: 'ROOH Explorer Lab', subtitle: 'ATLAS domain explorer, Signal monitor, Archive, Compare, Capsule, Offline & Drop', icon: <Compass className="w-4 h-4 text-emerald-400" /> },
  { id: 'search', title: 'ROOH SEARCH', subtitle: 'Zero-IP Deep Search with site:/filetype:/!bangs & SearXNG', icon: <Search className="w-4 h-4 text-emerald-400" /> },
  { id: 'guard', title: 'ROOH GUARD', subtitle: 'Watchtower telemetry, Mask, Bridge, Session Vault & ROOH PANIC', icon: <Shield className="w-4 h-4 text-emerald-400" /> },
  { id: 'policies', title: 'Security Policies & Governance', subtitle: 'V2.0 architecture, data retention & zero-trace boundaries', icon: <BookOpen className="w-4 h-4 text-emerald-400" /> },
];

export const CommandPalette: React.FC<CommandPaletteProps> = ({ isOpen, onClose, onSelectTab }) => {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);

  useEffect(() => {
    if (!isOpen) {
      setQuery('');
      setSelectedIndex(0);
    }
  }, [isOpen]);

  const filtered = ITEMS.filter(
    (item) =>
      item.title.toLowerCase().includes(query.toLowerCase()) ||
      item.subtitle.toLowerCase().includes(query.toLowerCase())
  );

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIndex((prev) => (prev + 1) % Math.max(1, filtered.length));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIndex((prev) => (prev - 1 + filtered.length) % Math.max(1, filtered.length));
      } else if (e.key === 'Enter' && filtered.length > 0) {
        e.preventDefault();
        onSelectTab(filtered[selectedIndex].id);
        onClose();
      } else if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, filtered, selectedIndex, onSelectTab, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-start justify-center pt-20 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onClick={onClose}
    >
      <div
        className="w-full max-w-xl rounded-xl border border-zinc-800 bg-[#111115] shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-4 py-3 border-b border-zinc-800 flex items-center gap-3">
          <Search className="w-4 h-4 text-zinc-400 shrink-0" />
          <input
            type="text"
            autoFocus
            aria-label="Type a command or search workspace"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Type a command or jump to workspace section (Cmd+K)..."
            className="w-full bg-transparent text-sm text-white focus:outline-none font-mono"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="text-zinc-400 hover:text-white p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-80 overflow-y-auto p-2 divide-y divide-zinc-800/50">
          {filtered.length === 0 ? (
            <div className="p-6 text-center text-xs text-zinc-500">No matching workspace command found.</div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectTab(item.id);
                  onClose();
                }}
                className={`w-full p-3 rounded-lg text-left flex items-center justify-between gap-3 transition-colors ${
                  idx === selectedIndex ? 'bg-zinc-800 text-white' : 'text-zinc-300 hover:bg-zinc-900'
                }`}
              >
                <div className="flex items-center gap-3 min-w-0">
                  <span className="p-2 rounded-lg bg-zinc-900 border border-zinc-800 shrink-0">
                    {item.icon}
                  </span>
                  <div className="min-w-0">
                    <div className="font-display font-semibold text-sm text-white truncate">{item.title}</div>
                    <div className="text-xs text-zinc-400 truncate mt-0.5">{item.subtitle}</div>
                  </div>
                </div>
                <span className="text-[10px] font-mono text-zinc-500 shrink-0">Jump</span>
              </button>
            ))
          )}
        </div>

        <div className="px-4 py-2.5 border-t border-zinc-800 bg-zinc-950/80 flex items-center justify-between text-[11px] text-zinc-500 font-mono">
          <span>Use ↑↓ to navigate, Enter to select</span>
          <span>ROOH BROWSER V2.0 · Zero-Trace</span>
        </div>
      </div>
    </div>
  );
};
