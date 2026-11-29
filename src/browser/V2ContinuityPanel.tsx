import React, { useEffect, useState } from 'react';
import {
  Archive,
  Bookmark,
  Check,
  Copy,
  KeyRound,
  Layers,
  Link2,
  Plus,
  Trash2,
} from 'lucide-react';
import type {
  BridgeHandoffTicket,
  BrowserSessionRecord,
  MaskProfile,
  MemoryNote,
  SessionVaultBackup,
} from '../../shared/types/index.ts';
import { apiClient } from '../services/apiClient.ts';

interface V2ContinuityPanelProps {
  token: string;
  activeSession: BrowserSessionRecord | null;
  onRefreshParent: () => void;
  onClaimBridgeSession?: (ticket: BridgeHandoffTicket) => void;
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

async function deriveVaultBackupAesKey(passphrase: string, saltBytes: Uint8Array): Promise<CryptoKey> {
  const raw = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const saltBuf = new Uint8Array(saltBytes.byteLength);
  saltBuf.set(saltBytes);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBuf, iterations: 120_000, hash: 'SHA-256' },
    raw,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export const V2ContinuityPanel: React.FC<V2ContinuityPanelProps> = ({
  token,
  activeSession,
  onRefreshParent,
  onClaimBridgeSession,
}) => {
  const [subTab, setSubTab] = useState<'mask' | 'bridge' | 'session-vault' | 'memory'>('mask');
  const [masks, setMasks] = useState<MaskProfile[]>([]);
  const [handoffs, setHandoffs] = useState<BridgeHandoffTicket[]>([]);
  const [backups, setBackups] = useState<SessionVaultBackup[]>([]);
  const [notes, setNotes] = useState<MemoryNote[]>([]);

  const [maskLabel, setMaskLabel] = useState('');
  const [maskDomain, setMaskDomain] = useState('');
  const [maskUa, setMaskUa] = useState<MaskProfile['userAgentProfile']>('firefox-linux');

  const [issuedBridgeCode, setIssuedBridgeCode] = useState<string | null>(null);
  const [claimCodeInput, setClaimCodeInput] = useState('');
  const [copiedCode, setCopiedCode] = useState(false);

  const [vaultLabel, setVaultLabel] = useState('Workstation Config');
  const [vaultPassphrase, setVaultPassphrase] = useState('');
  const [decryptedPreview, setDecryptedPreview] = useState<string | null>(null);

  const [noteTitle, setNoteTitle] = useState('');
  const [noteUrl, setNoteUrl] = useState('');
  const [noteBody, setNoteBody] = useState('');

  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [m, h, b, n] = await Promise.all([
        apiClient.listMasks(token),
        apiClient.listBridgeHandoffs(token),
        apiClient.listSessionVaultBackups(token),
        apiClient.listMemoryNotes(token),
      ]);
      setMasks(m.masks);
      setHandoffs(h.handoffs);
      setBackups(b.backups);
      setNotes(n.notes);
    } catch {
      // Ignore partial load failures when panel is unmounted or token revoked
    }
  };

  useEffect(() => {
    loadAll();
  }, [token]);

  const handleCreateMask = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiClient.createMask(token, {
        label: maskLabel,
        domainScope: maskDomain || undefined,
        userAgentProfile: maskUa,
      });
      setMaskLabel('');
      setMaskDomain('');
      setNotice('Isolated ROOH MASK profile created.');
      await loadAll();
      onRefreshParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create mask.');
    }
  };

  const handleCreateBridge = async () => {
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.createBridgeHandoff(token, {
        sessionId: activeSession?.id,
      });
      setIssuedBridgeCode(res.handoffCode);
      setNotice('Issued 5-minute single-use ROOH BRIDGE handoff ticket.');
      await loadAll();
      onRefreshParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to issue Bridge ticket.');
    }
  };

  const handleClaimBridge = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.claimBridgeHandoff(token, claimCodeInput);
      setClaimCodeInput('');
      setNotice(`Bridge ticket claimed cleanly for ${res.ticket.activeUrl}.`);
      onClaimBridgeSession?.(res.ticket);
      await loadAll();
      onRefreshParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Bridge claim failed.');
    }
  };

  const handleEncryptSessionVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (vaultPassphrase.length < 6) {
      setError('Enter an encryption passphrase (at least 6 characters).');
      return;
    }
    try {
      const payload = JSON.stringify({
        exportedAt: new Date().toISOString(),
        masksCount: masks.length,
        masks: masks.map((m) => ({ label: m.label, domainScope: m.domainScope, ua: m.userAgentProfile })),
        activeRouting: activeSession?.routingMode || 'privacy',
        silencePolicy: activeSession?.silencePolicy || null,
      });
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await deriveVaultBackupAesKey(vaultPassphrase, salt);
      const cipher = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        new TextEncoder().encode(payload)
      );
      await apiClient.saveSessionVaultBackup(token, {
        label: vaultLabel,
        encryptedBlob: bytesToBase64(new Uint8Array(cipher)),
        nonce: bytesToBase64(iv),
        kdfSalt: bytesToBase64(salt),
      });
      setNotice('Client-side encrypted configuration saved to ROOH SESSION VAULT.');
      await loadAll();
      onRefreshParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to encrypt session backup.');
    }
  };

  const handleDecryptBackup = async (backup: SessionVaultBackup) => {
    setError(null);
    setDecryptedPreview(null);
    if (!vaultPassphrase) {
      setError('Enter your Session Vault passphrase above to decrypt backups locally.');
      return;
    }
    try {
      const salt = base64ToBytes(backup.kdfSalt);
      const ivBytes = base64ToBytes(backup.nonce);
      const iv = new Uint8Array(ivBytes.byteLength);
      iv.set(ivBytes);
      const cipherBytes = base64ToBytes(backup.encryptedBlob);
      const cipher = new Uint8Array(cipherBytes.byteLength);
      cipher.set(cipherBytes);
      const key = await deriveVaultBackupAesKey(vaultPassphrase, salt);
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
      setDecryptedPreview(new TextDecoder().decode(plain));
    } catch {
      setError('Decryption failed: passphrase mismatch or corrupted ciphertext.');
    }
  };

  const handleCreateNote = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      await apiClient.createMemoryNote(token, {
        title: noteTitle,
        sourceUrl: noteUrl || undefined,
        contentText: noteBody,
      });
      setNoteTitle('');
      setNoteUrl('');
      setNoteBody('');
      setNotice('Research note saved in ROOH MEMORY.');
      await loadAll();
      onRefreshParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save Memory note.');
    }
  };

  return (
    <div className="rounded-xl border border-zinc-800 bg-[#111115] overflow-hidden">
      <div className="px-5 py-3.5 border-b border-zinc-800 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display font-semibold text-sm text-white">
            V2 Continuity & Identity Controls
          </h2>
          <p className="text-xs text-zinc-400">
            Manage isolated cookie Masks, Bridge cross-device handoffs, encrypted Session Vaults, and Memory.
          </p>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(
            [
              { id: 'mask', label: `Mask (${masks.length})`, icon: Layers },
              { id: 'bridge', label: 'Bridge', icon: Link2 },
              { id: 'session-vault', label: 'Session Vault', icon: Archive },
              { id: 'memory', label: `Memory (${notes.length})`, icon: Bookmark },
            ] as const
          ).map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setSubTab(t.id)}
                className={`px-3 py-1.5 rounded-lg border text-xs font-medium flex items-center gap-1.5 ${
                  subTab === t.id
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                    : 'border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-white'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="p-5 space-y-4">
        {notice && (
          <div className="p-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-xs text-emerald-200">
            {notice}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
            {error}
          </div>
        )}

        {subTab === 'mask' && (
          <div className="space-y-4">
            <form onSubmit={handleCreateMask} className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
              <input
                type="text"
                value={maskLabel}
                onChange={(e) => setMaskLabel(e.target.value)}
                placeholder="Mask label (e.g., Research Persona)"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <input
                type="text"
                value={maskDomain}
                onChange={(e) => setMaskDomain(e.target.value)}
                placeholder="Domain scope (optional, e.g. github.com)"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <select
                value={maskUa}
                onChange={(e) => setMaskUa(e.target.value as MaskProfile['userAgentProfile'])}
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
              >
                <option value="firefox-linux">Firefox Linux Profile</option>
                <option value="firefox-windows">Firefox Windows Profile</option>
                <option value="firefox-android">Firefox Android Profile</option>
              </select>
              <button
                type="submit"
                disabled={!maskLabel.trim()}
                className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center justify-center gap-1.5 disabled:opacity-50"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Create Mask</span>
              </button>
            </form>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {masks.map((m) => (
                <div
                  key={m.id}
                  className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-white truncate">{m.label}</div>
                    <div className="text-zinc-400 font-mono mt-0.5 truncate">
                      {m.domainScope || 'Any Domain'} · {m.userAgentProfile} · {m.cookieCount} cookies
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      await apiClient.deleteMask(token, m.id);
                      await loadAll();
                      onRefreshParent();
                    }}
                    aria-label={`Delete mask ${m.label}`}
                    className="p-1.5 text-zinc-500 hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
              {masks.length === 0 && (
                <div className="text-xs text-zinc-500">No isolated Mask profiles created yet.</div>
              )}
            </div>
          </div>
        )}

        {subTab === 'bridge' && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-950 space-y-3">
                <div className="text-xs font-semibold text-white">Issue Cross-Device Handoff</div>
                <p className="text-xs text-zinc-400">
                  Generates a 5-minute single-use ROOH BRIDGE ticket from your active standard cloud
                  browser session. Disabled on Ghost &amp; Clean Room sessions.
                </p>
                <button
                  type="button"
                  disabled={!activeSession || activeSession.isGhost || activeSession.isCleanRoom}
                  onClick={handleCreateBridge}
                  className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs disabled:opacity-50"
                >
                  Generate Bridge Handoff Code
                </button>
                {issuedBridgeCode && (
                  <div className="p-2.5 rounded border border-emerald-500/40 bg-emerald-500/10 flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-emerald-200 select-all">
                      {issuedBridgeCode}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(issuedBridgeCode).catch(() => {});
                        setCopiedCode(true);
                        window.setTimeout(() => setCopiedCode(false), 1500);
                      }}
                      className="text-emerald-300 hover:text-white p-1"
                    >
                      {copiedCode ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                )}
              </div>

              <form onSubmit={handleClaimBridge} className="p-4 rounded-lg border border-zinc-800 bg-zinc-950 space-y-3">
                <div className="text-xs font-semibold text-white">Claim Handoff on Verified Device</div>
                <input
                  type="text"
                  value={claimCodeInput}
                  onChange={(e) => setClaimCodeInput(e.target.value)}
                  placeholder="ROOH-BRIDGE-XXXX-XXXX"
                  className="w-full px-3 py-2 rounded bg-zinc-900 border border-zinc-800 text-xs font-mono text-white"
                />
                <button
                  type="submit"
                  disabled={!claimCodeInput.trim()}
                  className="px-4 py-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 font-semibold text-xs disabled:opacity-50"
                >
                  Claim &amp; Continue Session
                </button>
              </form>
            </div>

            {handoffs.length > 0 && (
              <div className="space-y-2">
                {handoffs.map((h) => (
                  <div
                    key={h.id}
                    className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-zinc-200">{h.activeUrl}</span>
                      <span className="ml-2 text-zinc-500 font-mono">
                        ({h.revokedAt ? 'Revoked' : h.claimedAt ? 'Claimed' : 'Pending'})
                      </span>
                    </div>
                    {!h.revokedAt && !h.claimedAt && (
                      <button
                        type="button"
                        onClick={async () => {
                          await apiClient.revokeBridgeHandoff(token, h.id);
                          await loadAll();
                          onRefreshParent();
                        }}
                        className="px-2.5 py-1 rounded border border-red-500/35 text-red-300 hover:bg-red-500/10"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {subTab === 'session-vault' && (
          <div className="space-y-4">
            <form onSubmit={handleEncryptSessionVault} className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <input
                type="text"
                value={vaultLabel}
                onChange={(e) => setVaultLabel(e.target.value)}
                placeholder="Backup label"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <input
                type="password"
                value={vaultPassphrase}
                onChange={(e) => setVaultPassphrase(e.target.value)}
                placeholder="Local encryption passphrase (min 6 chars)"
                className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center justify-center gap-1.5"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Encrypt &amp; Backup Config</span>
              </button>
            </form>

            {decryptedPreview && (
              <pre className="p-3 rounded-lg border border-emerald-500/35 bg-zinc-950 text-xs font-mono text-emerald-200 overflow-x-auto">
                {decryptedPreview}
              </pre>
            )}

            <div className="space-y-2">
              {backups.map((b) => (
                <div
                  key={b.id}
                  className="p-3 rounded-lg border border-zinc-800 bg-zinc-950 flex flex-wrap items-center justify-between gap-2 text-xs"
                >
                  <div>
                    <div className="font-semibold text-white">{b.label}</div>
                    <div className="font-mono text-[11px] text-zinc-500">
                      SHA-256: {b.sha256.slice(0, 16)}...
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleDecryptBackup(b)}
                      className="px-2.5 py-1 rounded border border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/10"
                    >
                      Decrypt
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        await apiClient.deleteSessionVaultBackup(token, b.id);
                        await loadAll();
                      }}
                      aria-label={`Delete backup ${b.label}`}
                      className="p-1 text-zinc-500 hover:text-red-400"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
              {backups.length === 0 && (
                <div className="text-xs text-zinc-500">No encrypted Session Vault backups stored.</div>
              )}
            </div>
          </div>
        )}

        {subTab === 'memory' && (
          <div className="space-y-4">
            <form onSubmit={handleCreateNote} className="space-y-2.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <input
                  type="text"
                  value={noteTitle}
                  onChange={(e) => setNoteTitle(e.target.value)}
                  placeholder="Research note title"
                  className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
                />
                <input
                  type="text"
                  value={noteUrl}
                  onChange={(e) => setNoteUrl(e.target.value)}
                  placeholder="Source URL (optional)"
                  className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
                />
              </div>
              <textarea
                rows={3}
                value={noteBody}
                onChange={(e) => setNoteBody(e.target.value)}
                placeholder="Write private research findings..."
                className="w-full px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
              />
              <button
                type="submit"
                disabled={!noteTitle.trim() || !noteBody.trim()}
                className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs disabled:opacity-50"
              >
                Save to ROOH MEMORY
              </button>
            </form>

            <div className="space-y-2">
              {notes.map((n) => (
                <div
                  key={n.id}
                  className="p-3.5 rounded-lg border border-zinc-800 bg-zinc-950 space-y-1.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-semibold text-white">{n.title}</div>
                    <button
                      type="button"
                      onClick={async () => {
                        await apiClient.deleteMemoryNote(token, n.id);
                        await loadAll();
                        onRefreshParent();
                      }}
                      aria-label={`Delete note ${n.title}`}
                      className="p-1 text-zinc-500 hover:text-red-400"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  {n.sourceUrl && <div className="font-mono text-[11px] text-emerald-400 truncate">{n.sourceUrl}</div>}
                  <p className="text-zinc-300 leading-relaxed whitespace-pre-wrap">{n.contentText}</p>
                </div>
              ))}
              {notes.length === 0 && (
                <div className="text-xs text-zinc-500">No private research notes saved yet.</div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
