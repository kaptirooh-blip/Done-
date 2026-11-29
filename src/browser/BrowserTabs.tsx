import React from 'react';
import { Globe, Plus, X } from 'lucide-react';
import type { RemoteTab, RoutingMode } from '../../shared/types/index.ts';

interface BrowserTabsProps {
  tabs: RemoteTab[];
  activeTabId: string;
  routingMode: RoutingMode;
  onSelectTab: (tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onNewTab: () => void;
}

export const BrowserTabs: React.FC<BrowserTabsProps> = ({
  tabs,
  activeTabId,
  routingMode,
  onSelectTab,
  onCloseTab,
  onNewTab,
}) => {
  return (
    <div className="flex items-center gap-1.5 px-3 py-2 bg-[#0d0d10] border-b border-zinc-800/90 overflow-x-auto">
      {tabs.map((tab) => {
        const isActive = tab.id === activeTabId;
        return (
          <div
            key={tab.id}
            className={`group flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs transition-colors max-w-[210px] shrink-0 ${
              isActive
                ? 'bg-[#16161b] border-zinc-700 text-white'
                : 'bg-transparent border-transparent text-zinc-400 hover:bg-zinc-900/70 hover:text-zinc-200'
            }`}
          >
            <button
              type="button"
              onClick={() => onSelectTab(tab.id)}
              className="flex items-center gap-2 min-w-0 flex-1 text-left"
            >
              <Globe className="w-3.5 h-3.5 shrink-0 text-emerald-400" />
              <span className="truncate">{tab.loading ? 'Loading...' : tab.title || 'New Tab'}</span>
            </button>
            {tabs.length > 1 && (
              <button
                type="button"
                onClick={() => onCloseTab(tab.id)}
                aria-label={`Close tab ${tab.title}`}
                className="text-zinc-500 hover:text-white p-0.5 shrink-0"
              >
                <X className="w-3 h-3" />
              </button>
            )}
          </div>
        );
      })}

      <button
        type="button"
        onClick={onNewTab}
        aria-label="Open new remote browser tab"
        className="p-1.5 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-800/70 transition-colors shrink-0"
      >
        <Plus className="w-4 h-4" />
      </button>
    </div>
  );
};
