import React, { useEffect, useRef, useState } from 'react';
import { ExternalLink, Globe, Play, Search, ShieldCheck } from 'lucide-react';
import type {
  SearchCategory,
  SearchResponsePayload,
  SearchSafeMode,
} from '../../shared/types/index.ts';
import { apiClient } from '../services/apiClient.ts';

interface RoohSearchViewProps {
  token: string;
  onOpenInRemoteBrowser: (url: string) => void;
  onPlayInline?: (url: string) => void;
}

const CATEGORIES: Array<{ id: SearchCategory; label: string }> = [
  { id: 'general', label: 'General Web' },
  { id: 'images', label: 'Images' },
  { id: 'news', label: 'News' },
  { id: 'science', label: 'Science' },
  { id: 'technology', label: 'Technology' },
  { id: 'research', label: 'Research' },
  { id: 'privacy', label: 'Privacy Resources' },
];

export const RoohSearchView: React.FC<RoohSearchViewProps> = ({
  token,
  onOpenInRemoteBrowser,
  onPlayInline,
}) => {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<SearchCategory>('general');
  const [safeMode, setSafeMode] = useState<SearchSafeMode>('off');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [payload, setPayload] = useState<SearchResponsePayload | null>(null);
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [focused, setFocused] = useState(false);
  const formRef = useRef<HTMLFormElement | null>(null);

  useEffect(() => {
    if (!focused || query.trim().length < 2) {
      setSuggestions([]);
      return;
    }

    let cancelled = false;
    const timer = window.setTimeout(async () => {
      try {
        const res = await apiClient.searchSuggest(token, query.trim());
        if (!cancelled) setSuggestions(res.suggestions);
      } catch {
        if (!cancelled) setSuggestions([]);
      }
    }, 220);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [query, focused, token]);

  useEffect(() => {
    const onOutsideClick = (e: MouseEvent) => {
      if (formRef.current && !formRef.current.contains(e.target as Node)) {
        setFocused(false);
      }
    };
    document.addEventListener('mousedown', onOutsideClick);
    return () => document.removeEventListener('mousedown', onOutsideClick);
  }, []);

  const runSearch = async (targetQuery = query, targetCat = category, targetSafe = safeMode) => {
    if (!targetQuery.trim()) return;
    setFocused(false);
    setSuggestions([]);
    setLoading(true);
    setError(null);
    try {
      const res = await apiClient.search(token, targetQuery, targetCat, targetSafe);
      setPayload(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Search gateway failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runSearch();
  };

  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-8">
      <div className="mb-6">
        <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-2">
          <Search className="w-4 h-4" />
          <span>ROOH SEARCH · Multi-Engine Zero-IP Gateway</span>
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
          Privacy-First Metasearch Gateway
        </h1>
        <p className="mt-2 text-sm text-zinc-400 max-w-2xl">
          Queries fan out across Wikipedia, GitHub, Hacker News, Wikidata, DuckDuckGo, and Crossref
          with zero IP tracking, zero personal profiles, and Brave-style !bang shortcuts.
        </p>
      </div>

      <form ref={formRef} onSubmit={handleSubmit} className="space-y-4">
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-zinc-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              aria-label="ROOH SEARCH query"
              value={query}
              onFocus={() => setFocused(true)}
              onKeyDown={(e) => {
                if (e.key === 'Escape') {
                  setFocused(false);
                  setSuggestions([]);
                }
              }}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search general web, try !w / !gh / !hn, research papers, or privacy tools..."
              className="w-full pl-10 pr-4 py-3 rounded-xl bg-[#111115] border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
            />

            {focused && suggestions.length > 0 && (
              <div
                role="listbox"
                aria-label="Search autocomplete suggestions"
                className="absolute left-0 right-0 top-full mt-1.5 z-30 rounded-xl border border-zinc-800 bg-[#111115] shadow-2xl overflow-hidden divide-y divide-zinc-800/70"
              >
                {suggestions.map((suggestion) => (
                  <button
                    key={suggestion}
                    type="button"
                    onMouseDown={(e) => {
                      e.preventDefault();
                      setQuery(suggestion);
                      runSearch(suggestion, category);
                    }}
                    className="w-full px-4 py-2.5 text-left text-sm text-zinc-200 hover:bg-zinc-900 flex items-center gap-2.5"
                  >
                    <Search className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span className="truncate">{suggestion}</span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            type="submit"
            disabled={loading || !query.trim()}
            className="px-6 py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {loading ? 'Searching...' : 'Search'}
          </button>
        </div>

        {/* Category Filter Tabs & SafeSearch Toggle */}
        <div className="flex flex-wrap items-center justify-between gap-2 pb-1">
          <div className="flex items-center gap-1.5 overflow-x-auto">
            {CATEGORIES.map((cat) => (
              <button
                key={cat.id}
                type="button"
                onClick={() => {
                  setCategory(cat.id);
                  if (query.trim()) runSearch(query, cat.id, safeMode);
                }}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  category === cat.id
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                    : 'bg-zinc-900/70 text-zinc-400 border border-zinc-800 hover:text-zinc-200'
                }`}
              >
                {cat.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1.5 text-xs">
            <span className="text-zinc-500 font-mono">Filter:</span>
            <button
              type="button"
              onClick={() => {
                setSafeMode('off');
                if (query.trim()) runSearch(query, category, 'off');
              }}
              className={`px-2.5 py-1 rounded-lg border font-mono transition-colors ${
                safeMode === 'off'
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                  : 'border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Unrestricted
            </button>
            <button
              type="button"
              onClick={() => {
                setSafeMode('moderate');
                if (query.trim()) runSearch(query, category, 'moderate');
              }}
              className={`px-2.5 py-1 rounded-lg border font-mono transition-colors ${
                safeMode === 'moderate'
                  ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                  : 'border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Moderate
            </button>
          </div>
        </div>
      </form>

      {error && (
        <div className="mt-5 p-3.5 rounded-xl border border-red-500/40 bg-red-500/10 text-xs text-red-300">
          {error}
        </div>
      )}

      {!payload ? (
        <div className="mt-8 p-6 rounded-xl border border-zinc-800 bg-[#111115] space-y-4">
          <div>
            <div className="text-sm font-medium text-white mb-2">ROOH DEEP SEARCH Operators</div>
            <div className="flex flex-wrap gap-2">
              {[
                { label: 'site:', snippet: 'site:github.com ' },
                { label: '"exact phrase"', snippet: '"zero trust" ' },
                { label: '-exclude', snippet: '-tracker ' },
                { label: 'filetype:', snippet: 'filetype:pdf ' },
                { label: 'intitle:', snippet: 'intitle:security ' },
              ].map((op) => (
                <button
                  key={op.label}
                  type="button"
                  onClick={() => {
                    setQuery((prev) => `${prev ? `${prev.trim()} ` : ''}${op.snippet}`);
                    setFocused(true);
                  }}
                  className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-950 hover:border-emerald-500/40 text-xs font-mono text-emerald-300"
                >
                  {op.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="text-sm font-medium text-white mb-2">Quick Bang Shortcuts</div>
            <div className="flex flex-wrap gap-2">
              {[
                { label: '!w Wikipedia', preset: '!w ' },
                { label: '!gh GitHub Repos', preset: '!gh ' },
                { label: '!hn Hacker News', preset: '!hn ' },
              ].map((bang) => (
                <button
                  key={bang.label}
                  type="button"
                  onClick={() => {
                    setQuery(bang.preset);
                    setFocused(true);
                  }}
                  className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-950 hover:border-emerald-500/40 text-xs font-mono text-emerald-300"
                >
                  {bang.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <div className="text-sm font-medium text-white mb-2">Suggested Queries</div>
            <div className="flex flex-wrap gap-2">
              {['WebAuthn specification', 'Privacy sandbox', 'kbcnmu', '!gh brave browser'].map(
                (sample) => (
                  <button
                    key={sample}
                    type="button"
                    onClick={() => {
                      setQuery(sample);
                      runSearch(sample, category);
                    }}
                    className="px-3 py-1.5 rounded-lg border border-zinc-800 bg-zinc-950 hover:border-emerald-500/40 text-xs text-zinc-300"
                  >
                    {sample}
                  </button>
                )
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="mt-6 space-y-4">
          <div className="p-3.5 rounded-xl border border-zinc-800 bg-zinc-950/80 flex flex-col gap-2 text-xs text-zinc-400">
            <div className="flex items-start gap-3">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <div>
                <span className="text-zinc-200 font-medium">Zero-IP Privacy Disclosure: </span>
                {payload.privacyNotice} ({payload.results.length} results via {payload.backendEngine}).
              </div>
            </div>
            {payload.parsedOperators &&
              (payload.parsedOperators.site ||
                payload.parsedOperators.filetype ||
                payload.parsedOperators.intitle ||
                payload.parsedOperators.exactPhrases.length > 0 ||
                payload.parsedOperators.excludedTerms.length > 0) && (
                <div className="flex flex-wrap gap-1.5 font-mono text-[11px] pl-7">
                  <span className="text-zinc-500">Deep Search Filters:</span>
                  {payload.parsedOperators.site && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                      site:{payload.parsedOperators.site}
                    </span>
                  )}
                  {payload.parsedOperators.filetype && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                      filetype:{payload.parsedOperators.filetype}
                    </span>
                  )}
                  {payload.parsedOperators.intitle && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-emerald-300">
                      intitle:{payload.parsedOperators.intitle}
                    </span>
                  )}
                  {payload.parsedOperators.exactPhrases.map((p) => (
                    <span key={p} className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700 text-zinc-200">
                      &ldquo;{p}&rdquo;
                    </span>
                  ))}
                  {payload.parsedOperators.excludedTerms.map((ex) => (
                    <span key={ex} className="px-2 py-0.5 rounded bg-red-500/10 border border-red-500/30 text-red-300">
                      -{ex}
                    </span>
                  ))}
                </div>
              )}
          </div>

          {payload.results.length === 0 ? (
            <div className="p-8 rounded-xl border border-zinc-800 bg-[#111115] text-center text-sm text-zinc-400">
              No results returned for &ldquo;{payload.query}&rdquo;.
            </div>
          ) : (
            <div className="space-y-3">
              {payload.results.map((item) => (
                <div
                  key={item.id}
                  className="p-4 sm:p-5 rounded-xl border border-zinc-800 bg-[#111115] flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="min-w-0">
                    <div className="text-xs font-mono text-emerald-400 flex items-center gap-2">
                      <Globe className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">{item.displayDomain}</span>
                      <span aria-hidden="true">·</span>
                      <span className="text-zinc-500 shrink-0">{item.engineSource}</span>
                    </div>
                    <h3 className="mt-1 font-display font-semibold text-base text-white">
                      {item.title}
                    </h3>
                    <p className="mt-1 text-sm text-zinc-400 leading-relaxed">{item.snippet}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-center">
                    {onPlayInline && (
                      <button
                        type="button"
                        onClick={() => onPlayInline(item.url)}
                        className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-xs font-semibold text-zinc-950 flex items-center gap-1.5 whitespace-nowrap transition-colors"
                      >
                        <Play className="w-3.5 h-3.5 fill-current" />
                        <span>Play Inline</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onOpenInRemoteBrowser(item.url)}
                      className="px-3.5 py-2 rounded-lg border border-zinc-700 hover:border-emerald-500/50 bg-zinc-900 text-xs font-medium text-zinc-200 hover:text-emerald-300 flex items-center gap-1.5 whitespace-nowrap transition-colors"
                    >
                      <span>Open Isolated</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
