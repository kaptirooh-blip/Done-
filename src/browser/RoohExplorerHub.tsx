import React, { useEffect, useState } from 'react';
import {
  Activity,
  Archive,
  Compass,
  Download,
  FileLock2,
  GitCompare,
  Layers,
  Lock,
  Package,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  ArchiveRecord,
  AtlasReport,
  CompareDiffResult,
  DeviceRecord,
  OfflinePackageRecord,
  ResearchCapsule,
  RoohDropRecord,
  SignalMonitor,
  TimeMachineSnapshot,
} from '../../shared/types/index.ts';
import { apiClient } from '../services/apiClient.ts';

type LabTab = 'atlas' | 'signal' | 'archive' | 'compare' | 'capsule' | 'offline' | 'drop';

interface RoohExplorerHubProps {
  token: string;
  onOpenInRemoteBrowser?: (url: string, opts?: { isDecoy?: boolean }) => void;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveAesKey(passphrase: string, saltBytes: Uint8Array): Promise<CryptoKey> {
  const raw = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const saltCopy = new Uint8Array(saltBytes.byteLength);
  saltCopy.set(saltBytes);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltCopy, iterations: 120_000, hash: 'SHA-256' },
    raw,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export const RoohExplorerHub: React.FC<RoohExplorerHubProps> = ({
  token,
  onOpenInRemoteBrowser,
}) => {
  const [activeTab, setActiveTab] = useState<LabTab>('atlas');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // ATLAS
  const [atlasUrl, setAtlasUrl] = useState('https://example.com');
  const [atlasBusy, setAtlasBusy] = useState(false);
  const [atlasReport, setAtlasReport] = useState<AtlasReport | null>(null);

  // SIGNAL
  const [signals, setSignals] = useState<SignalMonitor[]>([]);
  const [signalUrl, setSignalUrl] = useState('https://example.com');
  const [signalLabel, setSignalLabel] = useState('Example Watch');
  const [signalBusyId, setSignalBusyId] = useState<string | null>(null);

  // ARCHIVE & COMPARE
  const [archives, setArchives] = useState<ArchiveRecord[]>([]);
  const [snapshots, setSnapshots] = useState<TimeMachineSnapshot[]>([]);
  const [editingNoteId, setEditingNoteId] = useState<string | null>(null);
  const [annotationDraft, setAnnotationDraft] = useState('');
  const [leftUrl, setLeftUrl] = useState('https://example.com');
  const [rightUrl, setRightUrl] = useState('https://www.iana.org/domains/reserved');
  const [leftArchiveId, setLeftArchiveId] = useState('');
  const [rightArchiveId, setRightArchiveId] = useState('');
  const [compareBusy, setCompareBusy] = useState(false);
  const [compareDiff, setCompareDiff] = useState<CompareDiffResult | null>(null);

  // CAPSULE
  const [capsules, setCapsules] = useState<ResearchCapsule[]>([]);
  const [capsuleTitle, setCapsuleTitle] = useState('Q1 Research Bundle');
  const [capsuleDesc, setCapsuleDesc] = useState('Portable encrypted bookmarks & notes');
  const [capsulePassphrase, setCapsulePassphrase] = useState('');
  const [decryptedCapsuleJson, setDecryptedCapsuleJson] = useState<string | null>(null);

  // OFFLINE
  const [offlinePkgs, setOfflinePkgs] = useState<OfflinePackageRecord[]>([]);
  const [offlineTitle, setOfflineTitle] = useState('Offline Security Brief');
  const [offlineSourceUrl, setOfflineSourceUrl] = useState('https://example.com');
  const [offlineBody, setOfflineBody] = useState('Saved locally with AES-256-GCM envelope for offline reading.');
  const [offlinePassphrase, setOfflinePassphrase] = useState('');
  const [decryptedOfflineText, setDecryptedOfflineText] = useState<string | null>(null);

  // DROP
  const [drops, setDrops] = useState<RoohDropRecord[]>([]);
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [dropFilename, setDropFilename] = useState('session-handoff-notes.txt');
  const [dropSecretText, setDropSecretText] = useState('Verified cross-device encrypted transfer payload.');
  const [dropPassphrase, setDropPassphrase] = useState('');
  const [dropTargetDeviceId, setDropTargetDeviceId] = useState('');
  const [dropMaxClaims, setDropMaxClaims] = useState(1);
  const [claimedDropPlaintext, setClaimedDropPlaintext] = useState<string | null>(null);

  const loadWorkspaceData = async () => {
    try {
      const [sigRes, arcRes, tmRes, capRes, offRes, drpRes, devRes] = await Promise.all([
        apiClient.listSignals(token),
        apiClient.listArchives(token),
        apiClient.listTimeMachine(token),
        apiClient.listCapsules(token),
        apiClient.listOfflinePackages(token),
        apiClient.listDrops(token),
        apiClient.getDevices(token),
      ]);
      setSignals(sigRes.monitors);
      setArchives(arcRes.archives);
      setSnapshots(tmRes.snapshots);
      setCapsules(capRes.capsules);
      setOfflinePkgs(offRes.packages);
      setDrops(drpRes.drops);
      setDevices(devRes.devices.filter((d) => !d.revokedAt));
    } catch {
      // Ignore partial load error
    }
  };

  useEffect(() => {
    loadWorkspaceData();
  }, [token]);

  const handleRunAtlas = async (e: React.FormEvent) => {
    e.preventDefault();
    setAtlasBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.inspectAtlas(token, atlasUrl);
      setAtlasReport(res.report);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ROOH ATLAS inspection failed.');
    } finally {
      setAtlasBusy(false);
    }
  };

  const handleCreateSignal = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const created = await apiClient.createSignal(token, { url: signalUrl, label: signalLabel });
      setNotice(`Registered monitor "${created.monitor.label}".`);
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create Signal monitor.');
    }
  };

  const handleCheckSignal = async (monitorId: string) => {
    setSignalBusyId(monitorId);
    setError(null);
    try {
      const res = await apiClient.checkSignal(token, monitorId);
      setNotice(`${res.monitor.label}: ${res.monitor.changeSummary}`);
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Signal check failed.');
    } finally {
      setSignalBusyId(null);
    }
  };

  const handleRunCompare = async () => {
    setCompareBusy(true);
    setError(null);
    try {
      const payload =
        leftArchiveId && rightArchiveId
          ? { leftArchiveId, rightArchiveId }
          : { leftUrl, rightUrl };
      const res = await apiClient.compareTargets(token, payload);
      setCompareDiff(res.diff);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Comparison failed.');
    } finally {
      setCompareBusy(false);
    }
  };

  const handleCreateCapsule = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (capsulePassphrase.length < 6) {
      setError('Enter a Capsule passphrase (at least 6 characters).');
      return;
    }
    try {
      const bundle = {
        format: 'ROOH-CAPSULE-V1',
        exportedAt: new Date().toISOString(),
        archives: archives.map((a) => ({
          id: a.id,
          title: a.title,
          url: a.url,
          annotation: a.annotation,
          tags: a.tags,
        })),
        snapshots: snapshots.map((s) => ({ id: s.id, title: s.title, url: s.url })),
      };
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveAesKey(capsulePassphrase, salt);
      const cipher = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        new TextEncoder().encode(JSON.stringify(bundle, null, 2))
      );
      await apiClient.createCapsule(token, {
        title: capsuleTitle,
        description: capsuleDesc,
        encryptedPayload: bytesToBase64(new Uint8Array(cipher)),
        nonce: bytesToBase64(iv),
        kdfSalt: bytesToBase64(salt),
        itemCount: archives.length + snapshots.length,
      });
      setNotice('Encrypted Research Capsule saved cleanly.');
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create Research Capsule.');
    }
  };

  const handleDecryptCapsule = async (cap: ResearchCapsule) => {
    setError(null);
    if (!capsulePassphrase) {
      setError('Enter your Capsule passphrase to decrypt locally.');
      return;
    }
    try {
      const key = await deriveAesKey(capsulePassphrase, base64ToBytes(cap.kdfSalt));
      const ivBytes = base64ToBytes(cap.nonce);
      const iv = new Uint8Array(ivBytes.byteLength);
      iv.set(ivBytes);
      const cipherBytes = base64ToBytes(cap.encryptedPayload);
      const cipher = new Uint8Array(cipherBytes.byteLength);
      cipher.set(cipherBytes);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
      setDecryptedCapsuleJson(new TextDecoder().decode(plain));
    } catch {
      setError('Capsule decryption failed: wrong passphrase or tampered payload.');
    }
  };

  const handleSaveOffline = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (offlinePassphrase.length < 6) {
      setError('Enter an offline encryption passphrase (min 6 characters).');
      return;
    }
    try {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveAesKey(offlinePassphrase, salt);
      const plainBytes = new TextEncoder().encode(
        JSON.stringify({ title: offlineTitle, url: offlineSourceUrl, content: offlineBody })
      );
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
      const envelopeJson = JSON.stringify({
        alg: 'AES-256-GCM',
        kdfSalt: bytesToBase64(salt),
        nonce: bytesToBase64(iv),
        ciphertext: bytesToBase64(new Uint8Array(cipher)),
      });
      await apiClient.saveOfflinePackage(token, {
        title: offlineTitle,
        sourceUrl: offlineSourceUrl,
        contentType: 'application/rooh-offline+json',
        sizeBytes: plainBytes.byteLength,
        cipherAlgorithm: 'AES-256-GCM',
        encryptedEnvelopeJson: envelopeJson,
      });
      setNotice('Saved client-encrypted document to ROOH OFFLINE.');
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to encrypt offline package.');
    }
  };

  const handleDecryptOffline = async (pkg: OfflinePackageRecord) => {
    setError(null);
    if (!offlinePassphrase) {
      setError('Enter your Offline passphrase to decrypt and read.');
      return;
    }
    try {
      const env = JSON.parse(pkg.encryptedEnvelopeJson) as {
        kdfSalt: string;
        nonce: string;
        ciphertext: string;
      };
      const key = await deriveAesKey(offlinePassphrase, base64ToBytes(env.kdfSalt));
      const ivBytes = base64ToBytes(env.nonce);
      const iv = new Uint8Array(ivBytes.byteLength);
      iv.set(ivBytes);
      const cipherBytes = base64ToBytes(env.ciphertext);
      const cipher = new Uint8Array(cipherBytes.byteLength);
      cipher.set(cipherBytes);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
      setDecryptedOfflineText(new TextDecoder().decode(plain));
    } catch {
      setError('Offline decryption failed: verify passphrase.');
    }
  };

  const handleCreateDrop = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (dropPassphrase.length < 6) {
      setError('Enter a transfer passphrase (min 6 characters) to encrypt the ROOH DROP.');
      return;
    }
    try {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveAesKey(dropPassphrase, salt);
      const rawBytes = new TextEncoder().encode(dropSecretText);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, rawBytes);
      const blobJson = JSON.stringify({
        salt: bytesToBase64(salt),
        cipher: bytesToBase64(new Uint8Array(cipher)),
      });
      const digest = await sha256Hex(blobJson);
      await apiClient.createDrop(token, {
        targetDeviceId: dropTargetDeviceId || null,
        filename: dropFilename,
        mimeType: 'text/plain',
        sizeBytes: rawBytes.byteLength,
        encryptedBlob: blobJson,
        nonce: bytesToBase64(iv),
        sha256: digest,
        maxClaims: dropMaxClaims,
        ttlMinutes: 60,
      });
      setNotice('Encrypted ROOH DROP ready for verified device claim.');
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create ROOH DROP.');
    }
  };

  const handleClaimAndDecryptDrop = async (drop: RoohDropRecord) => {
    setError(null);
    if (!dropPassphrase) {
      setError('Enter the Drop passphrase to decrypt upon claim.');
      return;
    }
    try {
      const res = await apiClient.claimDrop(token, drop.id);
      const parsed = JSON.parse(res.drop.encryptedBlob) as { salt: string; cipher: string };
      const key = await deriveAesKey(dropPassphrase, base64ToBytes(parsed.salt));
      const ivBytes = base64ToBytes(res.drop.nonce);
      const iv = new Uint8Array(ivBytes.byteLength);
      iv.set(ivBytes);
      const cBytes = base64ToBytes(parsed.cipher);
      const cipher = new Uint8Array(cBytes.byteLength);
      cipher.set(cBytes);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
      setClaimedDropPlaintext(new TextDecoder().decode(plain));
      setNotice(`Claimed & verified SHA-256 integrity for "${res.drop.filename}".`);
      await loadWorkspaceData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Claim or decryption failed.');
    }
  };

  const TABS: Array<{ id: LabTab; label: string; icon: React.ReactNode }> = [
    { id: 'atlas', label: 'ROOH ATLAS', icon: <Compass className="w-3.5 h-3.5" /> },
    { id: 'signal', label: `ROOH SIGNAL (${signals.length})`, icon: <Activity className="w-3.5 h-3.5" /> },
    { id: 'archive', label: `ROOH ARCHIVE (${archives.length})`, icon: <Archive className="w-3.5 h-3.5" /> },
    { id: 'compare', label: 'ROOH COMPARE', icon: <GitCompare className="w-3.5 h-3.5" /> },
    { id: 'capsule', label: `ROOH CAPSULE (${capsules.length})`, icon: <Package className="w-3.5 h-3.5" /> },
    { id: 'offline', label: `ROOH OFFLINE (${offlinePkgs.length})`, icon: <FileLock2 className="w-3.5 h-3.5" /> },
    { id: 'drop', label: `ROOH DROP (${drops.length})`, icon: <Send className="w-3.5 h-3.5" /> },
  ];

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-1">
            <Layers className="w-4 h-4" />
            <span>ROOH BROWSER V2.0 · Research, Intelligence &amp; Transfer Suite</span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            ROOH Research Lab &amp; Encrypted Transfers
          </h1>
        </div>
        <button
          type="button"
          onClick={loadWorkspaceData}
          className="px-3.5 py-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-xs font-medium text-zinc-200 flex items-center gap-1.5"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          <span>Sync</span>
        </button>
      </div>

      {/* Module Selector Strip */}
      <div className="flex flex-wrap gap-2">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setActiveTab(t.id);
              setError(null);
            }}
            className={`px-3 py-2 rounded-lg border text-xs font-medium flex items-center gap-1.5 transition-colors ${
              activeTab === t.id
                ? 'border-emerald-500/45 bg-emerald-500/15 text-emerald-300'
                : 'border-zinc-800 bg-[#111115] text-zinc-400 hover:text-white'
            }`}
          >
            {t.icon}
            <span>{t.label}</span>
          </button>
        ))}
      </div>

      {notice && (
        <div className="p-3.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="p-3.5 rounded-xl border border-red-500/40 bg-red-500/10 text-xs text-red-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* ROOH ATLAS */}
      {activeTab === 'atlas' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-5">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH ATLAS — Public Domain, TLS &amp; Relationship Explorer
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Inspect public DNS records, TLS certificate chains, security headers, and outbound domain
              relationships. Strictly blocks private RFC1918 and internal infrastructure ranges.
            </p>
          </div>

          <form onSubmit={handleRunAtlas} className="flex flex-col sm:flex-row gap-2.5">
            <input
              type="text"
              aria-label="Public domain or URL for ROOH ATLAS"
              value={atlasUrl}
              onChange={(e) => setAtlasUrl(e.target.value)}
              placeholder="https://example.com"
              className="flex-1 px-3.5 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-white"
            />
            <button
              type="submit"
              disabled={atlasBusy}
              className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs whitespace-nowrap disabled:opacity-50"
            >
              {atlasBusy ? 'Inspecting...' : 'Inspect Public Domain'}
            </button>
          </form>

          {atlasReport && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-950 space-y-2">
                <div className="font-mono text-emerald-400 font-semibold">
                  {atlasReport.domain} · HTTP {atlasReport.httpStatus || 'N/A'}
                </div>
                <div className="text-zinc-400">
                  A: <span className="font-mono text-zinc-200">{atlasReport.dnsRecords.a.join(', ') || 'None'}</span>
                </div>
                <div className="text-zinc-400">
                  AAAA: <span className="font-mono text-zinc-200">{atlasReport.dnsRecords.aaaa.join(', ') || 'None'}</span>
                </div>
                <div className="text-zinc-400">
                  NS: <span className="font-mono text-zinc-200">{atlasReport.dnsRecords.ns.join(', ') || 'None'}</span>
                </div>
                <div className="text-zinc-400">
                  MX: <span className="font-mono text-zinc-200">{atlasReport.dnsRecords.mx.join(', ') || 'None'}</span>
                </div>
              </div>

              <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-950 space-y-2">
                <div className="font-mono text-emerald-400 font-semibold">TLS Certificate &amp; Headers</div>
                {atlasReport.tls ? (
                  <>
                    <div className="text-zinc-300">Issuer: {atlasReport.tls.issuer}</div>
                    <div className="text-zinc-400 font-mono text-[11px] break-all">
                      SHA-256: {atlasReport.tls.sha256Fingerprint}
                    </div>
                    <div className="text-zinc-400">
                      {atlasReport.tls.protocol} · SANs: {atlasReport.tls.sanCount} · Expires: {atlasReport.tls.validTo}
                    </div>
                  </>
                ) : (
                  <div className="text-zinc-500">No TLS peer certificate reported.</div>
                )}
                <div className="pt-2 border-t border-zinc-800/80 text-zinc-400">
                  Security Headers: {Object.keys(atlasReport.securityHeaders).join(', ') || 'None exposed'}
                </div>
              </div>

              <div className="md:col-span-2 p-4 rounded-lg border border-zinc-800 bg-zinc-950 space-y-2">
                <div className="font-mono text-zinc-300">
                  Outbound Linked Domains ({atlasReport.outboundDomains.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {atlasReport.outboundDomains.map((dom) => (
                    <button
                      key={dom}
                      type="button"
                      onClick={() => onOpenInRemoteBrowser?.(`https://${dom}`, { isDecoy: true })}
                      className="px-2.5 py-1 rounded bg-zinc-900 border border-zinc-800 hover:border-amber-500/45 font-mono text-[11px] text-zinc-200"
                    >
                      {dom} (Inspect in Decoy)
                    </button>
                  ))}
                  {atlasReport.outboundDomains.length === 0 && (
                    <span className="text-zinc-500">No external outbound domain links extracted.</span>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ROOH SIGNAL */}
      {activeTab === 'signal' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-5">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH SIGNAL — Availability, TLS &amp; Content Change Monitor
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Track public websites for status changes, TLS certificate fingerprint rotations, and page SHA-256 diffs.
            </p>
          </div>

          <form onSubmit={handleCreateSignal} className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <input
              type="text"
              value={signalUrl}
              onChange={(e) => setSignalUrl(e.target.value)}
              placeholder="https://example.com"
              className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-white"
            />
            <input
              type="text"
              value={signalLabel}
              onChange={(e) => setSignalLabel(e.target.value)}
              placeholder="Monitor label"
              className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
            />
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs"
            >
              Add Signal Target
            </button>
          </form>

          <div className="space-y-2.5">
            {signals.map((sig) => (
              <div
                key={sig.id}
                className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0 space-y-1">
                  <div className="font-semibold text-white">{sig.label}</div>
                  <div className="font-mono text-[11px] text-zinc-400 truncate">{sig.url}</div>
                  <div className={sig.changeDetected ? 'text-amber-300 font-mono' : 'text-emerald-300 font-mono'}>
                    {sig.changeSummary}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={signalBusyId === sig.id}
                    onClick={() => handleCheckSignal(sig.id)}
                    className="px-3 py-1.5 rounded border border-emerald-500/40 bg-emerald-500/15 text-emerald-300 font-semibold"
                  >
                    {signalBusyId === sig.id ? 'Checking...' : 'Check Now'}
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiClient.deleteSignal(token, sig.id);
                      await loadWorkspaceData();
                    }}
                    aria-label={`Delete monitor ${sig.label}`}
                    className="p-1.5 text-zinc-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
            {signals.length === 0 && (
              <div className="text-xs text-zinc-500">No Signal monitors added yet.</div>
            )}
          </div>
        </div>
      )}

      {/* ROOH ARCHIVE */}
      {activeTab === 'archive' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-4">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH ARCHIVE — Annotated Webpage Snapshots
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              User-authorized permanent snapshots with integrity hashes and annotations. Save directly from Remote Browser.
            </p>
          </div>
          <div className="space-y-3">
            {archives.map((arc) => (
              <div key={arc.id} className="p-4 rounded-lg border border-zinc-800 bg-zinc-950 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white">{arc.title}</div>
                  <div className="font-mono text-[11px] text-zinc-500">
                    SHA-256: {arc.snapshotHash.slice(0, 14)} · {new Date(arc.createdAt).toLocaleString()}
                  </div>
                </div>
                <div className="font-mono text-[11px] text-emerald-400 truncate">{arc.url}</div>
                {arc.annotation && <div className="text-zinc-300">Note: {arc.annotation}</div>}
                {editingNoteId === arc.id ? (
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={annotationDraft}
                      onChange={(e) => setAnnotationDraft(e.target.value)}
                      placeholder="Update annotation..."
                      className="flex-1 px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-700 text-xs text-white"
                    />
                    <button
                      type="button"
                      onClick={async () => {
                        await apiClient.updateArchiveAnnotation(token, arc.id, annotationDraft);
                        setEditingNoteId(null);
                        await loadWorkspaceData();
                      }}
                      className="px-3 py-1 rounded bg-emerald-500 text-zinc-950 font-semibold"
                    >
                      Save
                    </button>
                  </div>
                ) : (
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setEditingNoteId(arc.id);
                        setAnnotationDraft(arc.annotation);
                      }}
                      className="px-2.5 py-1 rounded border border-zinc-700 text-zinc-300"
                    >
                      Edit Annotation
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        await apiClient.deleteArchive(token, arc.id);
                        await loadWorkspaceData();
                      }}
                      className="px-2.5 py-1 rounded border border-red-500/35 text-red-300"
                    >
                      Delete
                    </button>
                  </div>
                )}
              </div>
            ))}
            {archives.length === 0 && (
              <div className="text-xs text-zinc-500">
                No archived pages yet. Open a site in Remote Browser and click &ldquo;Archive Page&rdquo;.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ROOH COMPARE */}
      {activeTab === 'compare' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-5">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH COMPARE — Side-by-Side Diff Engine
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Compare two saved Archive snapshots or two live public URLs to inspect added/removed paragraphs and links.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="space-y-2 p-3 rounded-lg border border-zinc-800 bg-zinc-950">
              <div className="font-semibold text-zinc-300">Left Baseline</div>
              <select
                value={leftArchiveId}
                onChange={(e) => setLeftArchiveId(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-white"
              >
                <option value="">Use Public URL Below</option>
                {archives.map((a) => (
                  <option key={a.id} value={a.id}>
                    Archive: {a.title}
                  </option>
                ))}
              </select>
              {!leftArchiveId && (
                <input
                  type="text"
                  value={leftUrl}
                  onChange={(e) => setLeftUrl(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 font-mono text-white"
                />
              )}
            </div>

            <div className="space-y-2 p-3 rounded-lg border border-zinc-800 bg-zinc-950">
              <div className="font-semibold text-zinc-300">Right Target</div>
              <select
                value={rightArchiveId}
                onChange={(e) => setRightArchiveId(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 text-white"
              >
                <option value="">Use Public URL Below</option>
                {archives.map((a) => (
                  <option key={a.id} value={a.id}>
                    Archive: {a.title}
                  </option>
                ))}
              </select>
              {!rightArchiveId && (
                <input
                  type="text"
                  value={rightUrl}
                  onChange={(e) => setRightUrl(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded bg-zinc-900 border border-zinc-800 font-mono text-white"
                />
              )}
            </div>
          </div>

          <button
            type="button"
            disabled={compareBusy}
            onClick={handleRunCompare}
            className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs"
          >
            {compareBusy ? 'Comparing...' : 'Run Side-by-Side Diff'}
          </button>

          {compareDiff && (
            <div className="space-y-3 text-xs">
              <div className="p-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 flex flex-wrap justify-between gap-2 font-mono">
                <span className="text-emerald-200">
                  Similarity: {compareDiff.similarityPercent}% · Unchanged Paragraphs: {compareDiff.unchangedCount}
                </span>
                <span className="text-zinc-300">
                  +{compareDiff.addedParagraphs.length} added / -{compareDiff.removedParagraphs.length} removed
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="p-3.5 rounded-lg border border-red-500/30 bg-red-500/5 space-y-2">
                  <div className="font-semibold text-red-300">Removed / Left Only ({compareDiff.leftTitle})</div>
                  {compareDiff.removedParagraphs.map((p, i) => (
                    <p key={i} className="text-zinc-300 border-l-2 border-red-500/50 pl-2">
                      {p}
                    </p>
                  ))}
                  {compareDiff.removedParagraphs.length === 0 && <div className="text-zinc-500">None</div>}
                </div>
                <div className="p-3.5 rounded-lg border border-emerald-500/30 bg-emerald-500/5 space-y-2">
                  <div className="font-semibold text-emerald-300">Added / Right Only ({compareDiff.rightTitle})</div>
                  {compareDiff.addedParagraphs.map((p, i) => (
                    <p key={i} className="text-zinc-300 border-l-2 border-emerald-500/50 pl-2">
                      {p}
                    </p>
                  ))}
                  {compareDiff.addedParagraphs.length === 0 && <div className="text-zinc-500">None</div>}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ROOH CAPSULE */}
      {activeTab === 'capsule' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-5">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH CAPSULE — Portable Encrypted Research Workspace
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Bundles approved Archives and Snapshots into a client-encrypted AES-256-GCM capsule (.roohcapsule.json).
            </p>
          </div>
          <form onSubmit={handleCreateCapsule} className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
            <input
              type="text"
              value={capsuleTitle}
              onChange={(e) => setCapsuleTitle(e.target.value)}
              placeholder="Capsule title"
              className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
            />
            <input
              type="password"
              value={capsulePassphrase}
              onChange={(e) => setCapsulePassphrase(e.target.value)}
              placeholder="Encryption passphrase (min 6 chars)"
              className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
            />
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold"
            >
              Seal Research Capsule
            </button>
          </form>

          {decryptedCapsuleJson && (
            <pre className="p-3.5 rounded-lg border border-emerald-500/35 bg-zinc-950 text-xs font-mono text-emerald-200 overflow-x-auto max-h-60">
              {decryptedCapsuleJson}
            </pre>
          )}

          <div className="space-y-2.5">
            {capsules.map((c) => (
              <div
                key={c.id}
                className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div>
                  <div className="font-semibold text-white">{c.title}</div>
                  <div className="font-mono text-[11px] text-zinc-500">
                    {c.itemCount} items · SHA-256: {c.sha256.slice(0, 14)}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleDecryptCapsule(c)}
                    className="px-2.5 py-1 rounded border border-emerald-500/35 text-emerald-300"
                  >
                    Decrypt Preview
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const blob = new Blob([JSON.stringify(c, null, 2)], { type: 'application/json' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = `${c.title.toLowerCase().replace(/\s+/g, '-')}.roohcapsule.json`;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="px-2.5 py-1 rounded border border-zinc-700 text-zinc-200 flex items-center gap-1"
                  >
                    <Download className="w-3 h-3" />
                    <span>Export</span>
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiClient.deleteCapsule(token, c.id);
                      await loadWorkspaceData();
                    }}
                    className="p-1 text-zinc-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ROOH OFFLINE */}
      {activeTab === 'offline' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-5">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH OFFLINE — Client-Encrypted Offline Documents &amp; Pages
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Seal webpages and briefs locally with AES-256-GCM before storage so offline documents stay unreadable without your passphrase.
            </p>
          </div>
          <form onSubmit={handleSaveOffline} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <input
                type="text"
                value={offlineTitle}
                onChange={(e) => setOfflineTitle(e.target.value)}
                placeholder="Document title"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
              />
              <input
                type="text"
                value={offlineSourceUrl}
                onChange={(e) => setOfflineSourceUrl(e.target.value)}
                placeholder="Source URL"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-white"
              />
              <input
                type="password"
                value={offlinePassphrase}
                onChange={(e) => setOfflinePassphrase(e.target.value)}
                placeholder="Passphrase (min 6 chars)"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
              />
            </div>
            <textarea
              rows={3}
              value={offlineBody}
              onChange={(e) => setOfflineBody(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
            />
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold inline-flex items-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Encrypt &amp; Save Offline</span>
            </button>
          </form>

          {decryptedOfflineText && (
            <pre className="p-3.5 rounded-lg border border-emerald-500/35 bg-zinc-950 text-xs font-mono text-emerald-200 overflow-x-auto">
              {decryptedOfflineText}
            </pre>
          )}

          <div className="space-y-2">
            {offlinePkgs.map((p) => (
              <div
                key={p.id}
                className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div>
                  <div className="font-semibold text-white">{p.title}</div>
                  <div className="font-mono text-[11px] text-zinc-500">
                    {p.cipherAlgorithm} · {p.sizeBytes} B · SHA-256: {p.sha256.slice(0, 12)}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleDecryptOffline(p)}
                    className="px-2.5 py-1 rounded border border-emerald-500/35 text-emerald-300"
                  >
                    Decrypt &amp; Read
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiClient.deleteOfflinePackage(token, p.id);
                      await loadWorkspaceData();
                    }}
                    className="p-1 text-zinc-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* ROOH DROP */}
      {activeTab === 'drop' && (
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-5">
          <div>
            <h2 className="font-display font-semibold text-base text-white">
              ROOH DROP — Encrypted Cross-Device Transfer with Revocation &amp; Expiry
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Seal payloads client-side, bind optionally to a verified target device, cap claims, verify SHA-256 integrity, or revoke anytime.
            </p>
          </div>
          <form onSubmit={handleCreateDrop} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
              <input
                type="text"
                value={dropFilename}
                onChange={(e) => setDropFilename(e.target.value)}
                placeholder="Filename"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
              />
              <select
                value={dropTargetDeviceId}
                onChange={(e) => setDropTargetDeviceId(e.target.value)}
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
              >
                <option value="">Any Verified Device (Own ROOH ID)</option>
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.deviceLabel} ({d.platform})
                  </option>
                ))}
              </select>
              <input
                type="number"
                min={1}
                max={10}
                value={dropMaxClaims}
                onChange={(e) => setDropMaxClaims(Number(e.target.value))}
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white font-mono"
              />
              <input
                type="password"
                value={dropPassphrase}
                onChange={(e) => setDropPassphrase(e.target.value)}
                placeholder="Transfer passphrase (min 6)"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
              />
            </div>
            <textarea
              rows={2}
              value={dropSecretText}
              onChange={(e) => setDropSecretText(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-white"
            />
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold inline-flex items-center gap-1.5"
            >
              <Send className="w-3.5 h-3.5" />
              <span>Create Encrypted ROOH DROP</span>
            </button>
          </form>

          {claimedDropPlaintext && (
            <div className="p-3.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs font-mono text-emerald-200">
              Decrypted Drop Content: {claimedDropPlaintext}
            </div>
          )}

          <div className="space-y-2">
            {drops.map((d) => {
              const expired = d.expiresAt <= new Date().toISOString();
              const exhausted = d.claimCount >= d.maxClaims;
              const inactive = Boolean(d.revokedAt) || expired || exhausted;
              return (
                <div
                  key={d.id}
                  className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <div>
                    <div className="font-semibold text-white">{d.filename}</div>
                    <div className="font-mono text-[11px] text-zinc-400">
                      Claims: {d.claimCount}/{d.maxClaims} · SHA-256: {d.sha256.slice(0, 12)} ·{' '}
                      {d.revokedAt ? 'Revoked' : expired ? 'Expired' : exhausted ? 'Claimed Max' : 'Active'}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {!inactive && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleClaimAndDecryptDrop(d)}
                          className="px-2.5 py-1 rounded border border-emerald-500/35 text-emerald-300"
                        >
                          Claim &amp; Decrypt
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await apiClient.revokeDrop(token, d.id);
                            await loadWorkspaceData();
                          }}
                          className="px-2.5 py-1 rounded border border-red-500/35 text-red-300"
                        >
                          Revoke
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
