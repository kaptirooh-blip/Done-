import React, { useEffect, useState } from 'react';
import { Cpu, Globe, Radio, ShieldCheck, Timer } from 'lucide-react';
import type { BrowserSessionRecord } from '../../shared/types/index.ts';

interface ConnectionStatusProps {
  session: BrowserSessionRecord;
  wsStatus: 'connecting' | 'connected' | 'disconnected' | 'terminated';
  lastInteraction: string;
  transport?: 'ws' | 'http';
}

export const ConnectionStatus: React.FC<ConnectionStatusProps> = ({
  session,
  wsStatus,
  lastInteraction,
  transport = 'ws',
}) => {
  const [remainingText, setRemainingText] = useState('--:--');

  useEffect(() => {
    const updateTimer = () => {
      const diffMs = Math.max(0, new Date(session.expiresAt).getTime() - Date.now());
      const mins = Math.floor(diffMs / 60_000);
      const secs = Math.floor((diffMs % 60_000) / 1000);
      setRemainingText(`${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`);
    };
    updateTimer();
    const id = window.setInterval(updateTimer, 1000);
    return () => window.clearInterval(id);
  }, [session.expiresAt]);

  return (
    <div className="px-4 py-2 bg-[#0b0b0e] border-t border-zinc-800/90 flex flex-wrap items-center justify-between gap-3 text-xs text-zinc-400">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono tabular-nums">
        <span className="flex items-center gap-1.5 text-zinc-200">
          <Radio
            className={`w-3.5 h-3.5 ${
              wsStatus === 'connected'
                ? 'text-emerald-400'
                : wsStatus === 'connecting'
                  ? 'text-amber-400'
                  : 'text-red-400'
            }`}
          />
          <span>
            {transport === 'http' ? 'HTTPS' : 'WSS'}{' '}
            {wsStatus === 'connected'
              ? transport === 'http'
                ? 'Live (Fallback)'
                : 'Connected'
              : wsStatus === 'connecting'
                ? 'Connecting'
                : wsStatus === 'terminated'
                  ? 'Terminated'
                  : 'Reconnecting'}
          </span>
        </span>

        <span className="flex items-center gap-1.5">
          <Globe className="w-3.5 h-3.5 text-zinc-500" />
          <span className="text-emerald-300">
            {session.routingMode === 'privacy'
              ? 'Privacy Route (Tracker-Stripped)'
              : session.routingMode === 'direct'
                ? 'Direct Route'
                : 'Normal Mode'}
          </span>
        </span>

        {session.isGhost && (
          <span className="px-1.5 py-0.5 rounded border border-purple-500/40 bg-purple-500/10 text-purple-300">
            ROOH GHOST
          </span>
        )}
        {session.isCleanRoom && (
          <span className="px-1.5 py-0.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-300">
            CLEAN ROOM
          </span>
        )}

        <span className="flex items-center gap-1.5">
          <Cpu className="w-3.5 h-3.5 text-zinc-500" />
          <span>{session.containerReference}</span>
        </span>

        <span className="flex items-center gap-1.5">
          <Timer className="w-3.5 h-3.5 text-zinc-500" />
          <span>TTL {remainingText}</span>
        </span>
      </div>

      <div className="flex items-center gap-2 text-zinc-500 truncate max-w-sm">
        <ShieldCheck className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
        <span className="truncate">{lastInteraction}</span>
      </div>
    </div>
  );
};
