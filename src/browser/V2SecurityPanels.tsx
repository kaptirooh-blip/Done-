import React, { useEffect, useState } from 'react';
import {
  BellOff,
  BookmarkPlus,
  Brain,
  Clock,
  Eye,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import type {
  BrowserSessionRecord,
  IntelligenceSummaryResult,
  RemotePageContent,
  SilencePolicy,
  TimeMachineSnapshot,
} from '../../shared/types/index.ts';
import { apiClient } from '../services/apiClient.ts';

export type V2InspectorTab = 'privacy' | 'threats' | 'intelligence' | 'silence' | 'timemachine';

interface V2SecurityPanelsProps {
  token: string;
  session: BrowserSessionRecord;
  page: RemotePageContent | null;
  silencePolicy: SilencePolicy;
  activeTab: V2InspectorTab;
  onChangeTab: (tab: V2InspectorTab) => void;
  onClose: () => void;
  onUpdateSilencePolicy: (partial: Partial<SilencePolicy>) => void;
  onRestoreSnapshot: (snapshotId: string) => void;
  onEventsUpdated: () => void;
}

export const V2SecurityPanels: React.FC<V2SecurityPanelsProps> = ({
  token,
  session,
  page,
  silencePolicy,
  activeTab,
  onChangeTab,
  onClose,
  onUpdateSilencePolicy,
  onRestoreSnapshot,
  onEventsUpdated,
}) => {
  const [explicitConsent, setExplicitConsent] = useState(false);
  const [question, setQuestion] = useState('');
  const [aiBusy, setAiBusy] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiResult, setAiResult] = useState<IntelligenceSummaryResult | null>(null);

  const [snapshots, setSnapshots] = useState<TimeMachineSnapshot[]>([]);
  const [tmBusy, setTmBusy] = useState(false);
  const [tmError, setTmError] = useState<string | null>(null);
  const [tmNotice, setTmNotice] = useState<string | null>(null);

  const [memTitle, setMemTitle] = useState('');
  const [memBody, setMemBody] = useState('');
  const [memSavedNotice, setMemSavedNotice] = useState<string | null>(null);

  useEffect(() => {
    setAiResult(null);
    setAiError(null);
    if (page && !page.isInternalPage) {
      setMemTitle(page.title.slice(0, 100));
      setMemBody(page.summary || page.paragraphs[0] || '');
    }
  }, [page?.url]);

  const loadSnapshots = async () => {
    try {
      const res = await apiClient.listTimeMachine(token);
      setSnapshots(res.snapshots);
    } catch {
      setSnapshots([]);
    }
  };

  useEffect(() => {
    if (activeTab === 'timemachine') {
      loadSnapshots();
    }
  }, [activeTab, token]);

  const handleAnalyzePage = async () => {
    if (!page) return;
    setAiBusy(true);
    setAiError(null);
    try {
      const textContent = [page.summary, ...page.headings.map((h) => h.text), ...page.paragraphs]
        .filter(Boolean)
        .join('\n\n');
      const res = await apiClient.analyzeIntelligence(token, {
        explicitConsent,
        sessionId: session.id,
        url: page.finalUrl || page.url,
        title: page.title,
        textContent,
        question: question.trim() || undefined,
      });
      setAiResult(res.analysis);
      onEventsUpdated();
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'ROOH Intelligence request failed.');
    } finally {
      setAiBusy(false);
    }
  };

  const handleSaveSnapshot = async () => {
    if (!page) return;
    setTmBusy(true);
    setTmError(null);
    setTmNotice(null);
    try {
      const res = await apiClient.saveTimeMachineSnapshot(token, {
        sessionId: session.id,
        page,
        ttlMinutes: 120,
      });
      setTmNotice(`Snapshot "${res.snapshot.title}" saved (expires ${new Date(res.snapshot.expiresAt).toLocaleTimeString()}).`);
      await loadSnapshots();
      onEventsUpdated();
    } catch (err) {
      setTmError(err instanceof Error ? err.message : 'Unable to save snapshot.');
    } finally {
      setTmBusy(false);
    }
  };

  const handleSaveMemoryNote = async () => {
    if (!memTitle.trim() || !memBody.trim()) return;
    setTmBusy(true);
    setMemSavedNotice(null);
    setTmError(null);
    try {
      await apiClient.createMemoryNote(token, {
        title: memTitle.trim(),
        sourceUrl: page?.finalUrl || page?.url || '',
        tags: ['browser-capture'],
        contentText: memBody.trim(),
      });
      setMemSavedNotice('Saved note to ROOH MEMORY.');
      onEventsUpdated();
    } catch (err) {
      setTmError(err instanceof Error ? err.message : 'Failed to save Memory note.');
    } finally {
      setTmBusy(false);
    }
  };

  const grade = page?.privacyLens?.grade || 'A';
  const gradeTone =
    grade === 'A' || grade === 'B'
      ? 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10'
      : grade === 'C'
        ? 'text-amber-300 border-amber-500/40 bg-amber-500/10'
        : 'text-red-300 border-red-500/40 bg-red-500/10';

  const riskLevel = page?.threatRadar?.riskLevel || 'low';
  const riskTone =
    riskLevel === 'low'
      ? 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10'
      : riskLevel === 'medium'
        ? 'text-amber-300 border-amber-500/40 bg-amber-500/10'
        : 'text-red-300 border-red-500/40 bg-red-500/10';

  return (
    <aside className="fixed inset-0 top-16 bottom-14 z-20 sm:static sm:w-96 border-l border-zinc-800 bg-[#111115] flex flex-col shrink-0 overflow-hidden">
      <div className="px-4 py-3 border-b border-zinc-800 flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
          <ShieldCheck className="w-4 h-4" />
          <span>ROOH V2 INSPECTOR</span>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close V2 inspector"
          className="p-1 rounded hover:bg-zinc-800 text-zinc-400 hover:text-white"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Inspector Tabs */}
      <div className="px-3 py-2 border-b border-zinc-800/80 grid grid-cols-5 gap-1 bg-zinc-950/60">
        {(
          [
            { id: 'privacy', label: 'Lens', icon: Eye },
            { id: 'threats', label: 'Radar', icon: ShieldAlert },
            { id: 'intelligence', label: 'AI', icon: Brain },
            { id: 'silence', label: 'Silence', icon: BellOff },
            { id: 'timemachine', label: 'Time', icon: Clock },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => onChangeTab(tab.id)}
              className={`py-1.5 px-1 rounded text-[11px] font-medium flex flex-col items-center gap-0.5 transition-colors ${
                activeTab === tab.id
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                  : 'text-zinc-400 hover:text-zinc-200 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {activeTab === 'privacy' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-display font-semibold text-sm text-white">ROOH PRIVACY LENS</h3>
              <span className={`px-2 py-0.5 rounded border text-xs font-mono ${gradeTone}`}>
                Grade {grade}
              </span>
            </div>

            {!page?.privacyLens ? (
              <p className="text-xs text-zinc-400">
                Navigate to an external HTTP/HTTPS webpage to inspect trackers, third-party scripts,
                and fingerprinting surface.
              </p>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="p-2.5 rounded-lg border border-zinc-800 bg-zinc-950">
                    <div className="text-zinc-500">3rd-Party Scripts</div>
                    <div className="mt-1 font-mono text-white text-sm tabular-nums">
                      {page.privacyLens.trackerScriptsCount}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg border border-zinc-800 bg-zinc-950">
                    <div className="text-zinc-500">Tracking Pixels</div>
                    <div className="mt-1 font-mono text-white text-sm tabular-nums">
                      {page.privacyLens.trackingPixelsCount}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg border border-zinc-800 bg-zinc-950">
                    <div className="text-zinc-500">3rd-Party Frames</div>
                    <div className="mt-1 font-mono text-white text-sm tabular-nums">
                      {page.privacyLens.thirdPartyFramesCount}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg border border-zinc-800 bg-zinc-950">
                    <div className="text-zinc-500">Set-Cookie Header</div>
                    <div className="mt-1 font-mono text-white text-sm">
                      {page.privacyLens.cookiesHeaderDetected ? 'Detected' : 'None'}
                    </div>
                  </div>
                </div>

                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 space-y-1.5">
                  <div className="text-xs font-medium text-zinc-300">
                    Detected Trackers ({page.privacyLens.trackersDetected.length})
                  </div>
                  {page.privacyLens.trackersDetected.length === 0 ? (
                    <div className="text-xs text-emerald-400">No known tracker signatures found.</div>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {page.privacyLens.trackersDetected.map((t) => (
                        <span
                          key={t}
                          className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-300"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 space-y-1.5">
                  <div className="text-xs font-medium text-zinc-300">
                    Fingerprinting Probes ({page.privacyLens.fingerprintingApis.length})
                  </div>
                  {page.privacyLens.fingerprintingApis.length === 0 ? (
                    <div className="text-xs text-emerald-400">No Canvas/WebAudio/WebRTC probes matched.</div>
                  ) : (
                    <ul className="text-xs text-amber-300 space-y-1 list-disc pl-4">
                      {page.privacyLens.fingerprintingApis.map((fp) => (
                        <li key={fp}>{fp}</li>
                      ))}
                    </ul>
                  )}
                </div>

                {page.privacyLens.thirdPartyDomains.length > 0 && (
                  <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 space-y-1">
                    <div className="text-xs font-medium text-zinc-300">3rd-Party Hosts Referenced</div>
                    <div className="text-[11px] font-mono text-zinc-400 space-y-0.5 break-all">
                      {page.privacyLens.thirdPartyDomains.map((d) => (
                        <div key={d}>{d}</div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {activeTab === 'threats' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-display font-semibold text-sm text-white">ROOH THREAT RADAR</h3>
              <span className={`px-2 py-0.5 rounded border text-xs font-mono uppercase ${riskTone}`}>
                {riskLevel} ({page?.threatRadar?.score ?? 0}/100)
              </span>
            </div>

            {!page?.threatRadar ? (
              <p className="text-xs text-zinc-400">
                Inspects loaded webpages for IDN homoglyphs, HTTP credential harvesting, obfuscated
                script loaders, and executable payload links.
              </p>
            ) : (
              <div className="space-y-2">
                {page.threatRadar.findings.map((f, i) => (
                  <div
                    key={`${f.category}_${i}`}
                    className={`p-3 rounded-lg border text-xs ${
                      f.severity === 'critical' || f.severity === 'high'
                        ? 'border-red-500/40 bg-red-500/10 text-red-200'
                        : f.severity === 'warn'
                          ? 'border-amber-500/40 bg-amber-500/10 text-amber-200'
                          : 'border-emerald-500/30 bg-emerald-500/5 text-emerald-200'
                    }`}
                  >
                    <div className="font-mono font-semibold">{f.category}</div>
                    <div className="mt-1 opacity-90">{f.message}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === 'intelligence' && (
          <div className="space-y-3">
            <div>
              <h3 className="font-display font-semibold text-sm text-white">ROOH INTELLIGENCE</h3>
              <p className="mt-1 text-xs text-zinc-400">
                Strict opt-in webpage summarization. No page content is ever sent to AI without
                checking explicit consent below.
              </p>
            </div>

            {!page || page.isInternalPage ? (
              <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 text-xs text-zinc-400">
                Load an external public webpage first to summarize its extracted text.
              </div>
            ) : (
              <>
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-zinc-800 bg-zinc-950 text-xs text-zinc-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={explicitConsent}
                    onChange={(e) => setExplicitConsent(e.target.checked)}
                    className="mt-0.5 rounded border-zinc-700 bg-zinc-900 text-emerald-500"
                  />
                  <span>
                    I explicitly consent to sending extracted text from{' '}
                    <span className="font-mono text-emerald-300 break-all">{page.finalUrl}</span> to
                    ROOH Intelligence (Gemini).
                  </span>
                </label>

                <input
                  type="text"
                  aria-label="Optional question about current webpage"
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder="Optional question (e.g., What data practices are stated?)"
                  className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white focus:outline-none focus:border-emerald-500"
                />

                <button
                  type="button"
                  disabled={aiBusy || !explicitConsent}
                  onClick={handleAnalyzePage}
                  className="w-full py-2 px-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs disabled:opacity-50"
                >
                  {aiBusy ? 'Analyzing with Gemini...' : 'Analyze Current Page'}
                </button>

                {aiError && (
                  <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
                    {aiError}
                  </div>
                )}

                {aiResult && (
                  <div className="p-3.5 rounded-lg border border-emerald-500/30 bg-emerald-500/5 space-y-2.5 text-xs">
                    <div className="font-mono text-[11px] text-emerald-400">
                      Model: {aiResult.model}
                    </div>
                    <p className="text-zinc-200 leading-relaxed">{aiResult.summary}</p>
                    {aiResult.keyPoints.length > 0 && (
                      <div>
                        <div className="font-semibold text-zinc-300 mb-1">Key Takeaways</div>
                        <ul className="list-disc pl-4 space-y-1 text-zinc-300">
                          {aiResult.keyPoints.map((kp, i) => (
                            <li key={i}>{kp}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {aiResult.safetyNotes.length > 0 && (
                      <div>
                        <div className="font-semibold text-amber-300 mb-1">Safety Notes</div>
                        <ul className="list-disc pl-4 space-y-1 text-amber-200">
                          {aiResult.safetyNotes.map((sn, i) => (
                            <li key={i}>{sn}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        )}

        {activeTab === 'silence' && (
          <div className="space-y-3">
            <div>
              <h3 className="font-display font-semibold text-sm text-white">ROOH SILENCE</h3>
              <p className="mt-1 text-xs text-zinc-400">
                Remote permission & popup surface controls enforced per active container session.
              </p>
            </div>

            {typeof page?.silencedPermissionsCount === 'number' && (
              <div className="p-3 rounded-lg border border-emerald-500/30 bg-emerald-500/5 text-xs text-emerald-300 font-mono">
                Blocked permission/popup calls on page: {page.silencedPermissionsCount}
              </div>
            )}

            <div className="space-y-2 text-xs">
              <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 flex items-center justify-between">
                <div>
                  <div className="text-zinc-200 font-medium">Web Notifications</div>
                  <div className="text-zinc-500 text-[11px]">Strip Notification.requestPermission()</div>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onUpdateSilencePolicy({
                      notifications: silencePolicy.notifications === 'deny' ? 'ask' : 'deny',
                    })
                  }
                  className={`px-2.5 py-1 rounded font-mono ${
                    silencePolicy.notifications === 'deny'
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                      : 'bg-zinc-800 text-zinc-300'
                  }`}
                >
                  {silencePolicy.notifications === 'deny' ? 'Silenced' : 'Ask'}
                </button>
              </div>

              <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 flex items-center justify-between">
                <div>
                  <div className="text-zinc-200 font-medium">Popup Windows</div>
                  <div className="text-zinc-500 text-[11px]">Suppress window.open() lures</div>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onUpdateSilencePolicy({
                      popups: silencePolicy.popups === 'deny' ? 'allow' : 'deny',
                    })
                  }
                  className={`px-2.5 py-1 rounded font-mono ${
                    silencePolicy.popups === 'deny'
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                      : 'bg-amber-500/15 text-amber-300 border border-amber-500/40'
                  }`}
                >
                  {silencePolicy.popups === 'deny' ? 'Blocked' : 'Allow'}
                </button>
              </div>

              {(['Camera', 'Microphone', 'Geolocation', 'Clipboard'] as const).map((perm) => (
                <div
                  key={perm}
                  className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 flex items-center justify-between"
                >
                  <span className="text-zinc-300">{perm} Access</span>
                  <span className="px-2 py-0.5 rounded bg-zinc-900 border border-zinc-700 font-mono text-[11px] text-emerald-400">
                    Locked Deny
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === 'timemachine' && (
          <div className="space-y-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="font-display font-semibold text-sm text-white">ROOH TIME MACHINE</h3>
                <span className="text-[11px] font-mono text-zinc-500">Auto-expiring</span>
              </div>
              <p className="text-xs text-zinc-400">
                Save explicit user-approved webpage snapshots (never auto-recorded; disabled in Ghost
                & Clean Room sessions).
              </p>

              <button
                type="button"
                disabled={tmBusy || !page || page.isInternalPage || session.isGhost || session.isCleanRoom}
                onClick={handleSaveSnapshot}
                className="w-full py-2 px-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs disabled:opacity-50"
              >
                {session.isGhost || session.isCleanRoom
                  ? 'Disabled in Ghost / Clean Room Mode'
                  : tmBusy
                    ? 'Saving Snapshot...'
                    : 'Save Approved Page Snapshot'}
              </button>

              {tmNotice && (
                <div className="p-2.5 rounded border border-emerald-500/40 bg-emerald-500/10 text-xs text-emerald-200">
                  {tmNotice}
                </div>
              )}
              {tmError && (
                <div className="p-2.5 rounded border border-red-500/40 bg-red-500/10 text-xs text-red-300">
                  {tmError}
                </div>
              )}
            </div>

            <div className="space-y-2">
              <div className="text-xs font-mono text-zinc-400">
                Saved Snapshots ({snapshots.length})
              </div>
              {snapshots.length === 0 ? (
                <div className="text-xs text-zinc-500">No active snapshots saved.</div>
              ) : (
                snapshots.map((snap) => (
                  <div
                    key={snap.id}
                    className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 space-y-2 text-xs"
                  >
                    <div className="font-medium text-white truncate">{snap.title}</div>
                    <div className="text-[11px] font-mono text-zinc-500 truncate">{snap.url}</div>
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => onRestoreSnapshot(snap.id)}
                        className="px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 font-medium"
                      >
                        Restore to Tab
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await apiClient.deleteTimeMachineSnapshot(token, snap.id);
                          await loadSnapshots();
                        }}
                        aria-label={`Delete snapshot ${snap.title}`}
                        className="p-1 text-zinc-500 hover:text-red-400"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>

            <div className="pt-3 border-t border-zinc-800 space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-white">
                <BookmarkPlus className="w-3.5 h-3.5 text-emerald-400" />
                <span>Quick Save to ROOH MEMORY</span>
              </div>
              <input
                type="text"
                value={memTitle}
                onChange={(e) => setMemTitle(e.target.value)}
                placeholder="Note title"
                className="w-full px-2.5 py-1.5 rounded bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <textarea
                rows={3}
                value={memBody}
                onChange={(e) => setMemBody(e.target.value)}
                placeholder="Research takeaway..."
                className="w-full px-2.5 py-1.5 rounded bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <button
                type="button"
                disabled={tmBusy || !memTitle.trim() || !memBody.trim()}
                onClick={handleSaveMemoryNote}
                className="w-full py-1.5 px-3 rounded border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 text-xs font-semibold disabled:opacity-50"
              >
                Save Research Note
              </button>
              {memSavedNotice && (
                <div className="text-xs text-emerald-400">{memSavedNotice}</div>
              )}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
};
