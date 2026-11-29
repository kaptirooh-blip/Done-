import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Archive,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileLock2,
  FilePlus2,
  FolderLock,
  KeyRound,
  Lock,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  Star,
  Trash2,
  Unlock,
  Upload,
} from 'lucide-react';
import type { VaultFile } from '../types.ts';
import { apiClient, type VaultConfigDto, type VaultObjectSummaryDto } from '../services/apiClient.ts';
import {
  createNewVaultIdentity,
  decryptVaultMetadata,
  decryptVaultPayload,
  encryptVaultEntry,
  unlockVaultWithPassphrase,
  unlockVaultWithRecoveryPhrase,
} from '../crypto/roohVaultCrypto.ts';

interface RoohVaultViewProps {
  token: string;
  username: string;
  masterKey: Uint8Array | null;
  onUnlockMasterKey: (key: Uint8Array) => void;
  onLockVault: () => void;
  onOpenZipEngine: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const RoohVaultView: React.FC<RoohVaultViewProps> = ({
  token,
  username,
  masterKey,
  onUnlockMasterKey,
  onLockVault,
  onOpenZipEngine,
}) => {
  const [config, setConfig] = useState<VaultConfigDto | null>(null);
  const [configLoaded, setConfigLoaded] = useState(false);
  const [unlockMode, setUnlockMode] = useState<'passphrase' | 'recovery'>('passphrase');
  const [passphraseInput, setPassphraseInput] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [recoveryInput, setRecoveryInput] = useState('');
  const [generatedRecovery, setGeneratedRecovery] = useState<string | null>(null);
  const [copiedRecovery, setCopiedRecovery] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [busyAuth, setBusyAuth] = useState(false);

  const [rawObjects, setRawObjects] = useState<VaultObjectSummaryDto[]>([]);
  const [loadingObjects, setLoadingObjects] = useState(false);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [filterMode, setFilterMode] = useState<'all' | 'starred' | 'trash'>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [showOpaqueView, setShowOpaqueView] = useState(false);
  const [showNoteComposer, setShowNoteComposer] = useState(false);
  const [noteTitle, setNoteTitle] = useState('vault-note.txt');
  const [noteFolder, setNoteFolder] = useState('/personal');
  const [noteBody, setNoteBody] = useState('');
  const [previewedText, setPreviewedText] = useState<{ name: string; content: string; sha256: string } | null>(
    null
  );
  const [uploading, setUploading] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const refreshVaultState = async () => {
    setLoadingObjects(true);
    setVaultError(null);
    try {
      const [cfgRes, objRes] = await Promise.all([
        apiClient.getVaultConfig(token),
        apiClient.listVaultObjects(token),
      ]);
      setConfig(cfgRes.config);
      setRawObjects(objRes.objects);
      setConfigLoaded(true);
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Unable to reach ROOH CLOUD Vault.');
      setConfigLoaded(true);
    } finally {
      setLoadingObjects(false);
    }
  };

  useEffect(() => {
    refreshVaultState();
  }, [token]);

  const decryptedFiles: VaultFile[] = useMemo(() => {
    if (!masterKey) return [];
    return rawObjects.map((obj) => {
      const base: VaultFile = {
        id: obj.id,
        userId: obj.userId,
        opaqueObjectId: obj.opaqueObjectId,
        storageKey: `rooh-r2://${obj.opaqueObjectId}`,
        encryptedSize: obj.encryptedSize,
        paddedSize: obj.paddedSize,
        chunkCount: obj.chunkCount,
        keyVersion: obj.keyVersion,
        containerVersion: obj.containerVersion,
        encryptedMetadataBlob: obj.encryptedMetadataBlob,
        encryptedMetadataNonce: obj.encryptedMetadataNonce,
        wrappedDek: obj.wrappedDek,
        wrappedDekNonce: obj.wrappedDekNonce,
        isFolder: obj.isFolder,
        isFavorite: obj.isFavorite,
        isDeleted: obj.isDeleted,
        deletedAt: obj.isDeleted ? obj.updatedAt : null,
        retentionExpiresAt: null,
        version: 1,
        createdAt: obj.createdAt,
        updatedAt: obj.updatedAt,
      };
      try {
        base.decryptedMeta = decryptVaultMetadata(masterKey, base);
      } catch {
        // Key mismatch leaves metadata unreadable on client too
      }
      return base;
    });
  }, [rawObjects, masterKey]);

  const visibleFiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return decryptedFiles.filter((file) => {
      if (filterMode === 'trash' && !file.isDeleted) return false;
      if (filterMode !== 'trash' && file.isDeleted) return false;
      if (filterMode === 'starred' && !file.isFavorite) return false;
      if (!q) return true;
      const name = (file.decryptedMeta?.originalName || file.opaqueObjectId).toLowerCase();
      const folder = (file.decryptedMeta?.folderPath || '').toLowerCase();
      return name.includes(q) || folder.includes(q) || file.opaqueObjectId.toLowerCase().includes(q);
    });
  }, [decryptedFiles, filterMode, searchQuery]);

  const totalPaddedBytes = useMemo(
    () => rawObjects.reduce((acc, item) => acc + item.paddedSize, 0),
    [rawObjects]
  );

  const handleInitializeVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (passphraseInput.trim().length < 6) {
      setAuthError('Vault encryption passphrase must be at least 6 characters.');
      return;
    }
    if (passphraseInput !== confirmPassphrase) {
      setAuthError('Passphrase confirmation does not match.');
      return;
    }

    setBusyAuth(true);
    try {
      const setup = createNewVaultIdentity(passphraseInput);
      const saved = await apiClient.saveVaultConfig(token, setup.configPayload);
      setConfig(saved.config);
      setGeneratedRecovery(setup.recoveryPhrase);
      onUnlockMasterKey(setup.masterKey);
      setPassphraseInput('');
      setConfirmPassphrase('');
      setStatusNotice('Zero-knowledge Master Key initialized locally via Argon2id.');
      await refreshVaultState();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Vault initialization failed.');
    } finally {
      setBusyAuth(false);
    }
  };

  const handleUnlockVault = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!config) return;
    setAuthError(null);
    setBusyAuth(true);
    try {
      const key =
        unlockMode === 'passphrase'
          ? unlockVaultWithPassphrase(passphraseInput, config)
          : unlockVaultWithRecoveryPhrase(recoveryInput, config);
      onUnlockMasterKey(key);
      setPassphraseInput('');
      setRecoveryInput('');
      setStatusNotice('Vault unlocked locally in browser memory.');
      await refreshVaultState();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Unable to unlock Vault.');
    } finally {
      setBusyAuth(false);
    }
  };

  const handleUploadFiles = async (fileList: FileList | null) => {
    if (!masterKey || !fileList || fileList.length === 0) return;
    setUploading(true);
    setVaultError(null);
    setStatusNotice(null);
    try {
      for (const file of Array.from(fileList)) {
        if (file.size > 15 * 1024 * 1024) {
          throw new Error(`"${file.name}" exceeds the 15 MB per-object preview vault cap.`);
        }
        const buf = new Uint8Array(await file.arrayBuffer());
        const encrypted = encryptVaultEntry({
          masterKey,
          plainBytes: buf,
          originalName: file.name,
          mimeType: file.type || 'application/octet-stream',
          folderPath: '/',
          keyVersion: config?.keyVersion || 1,
          padBlockSize: 4096,
        });
        await apiClient.createVaultObject(token, encrypted);
      }
      setStatusNotice(`Encrypted & uploaded ${fileList.length} file(s) with unique per-file DEKs.`);
      await refreshVaultState();
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Encryption upload failed.');
    } finally {
      setUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleCreateEncryptedNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!masterKey) return;
    const cleanName = noteTitle.trim() || 'untitled.txt';
    const cleanFolder = noteFolder.trim().startsWith('/') ? noteFolder.trim() : `/${noteFolder.trim()}`;
    setUploading(true);
    setVaultError(null);
    try {
      const plainBytes = new TextEncoder().encode(noteBody || 'Empty encrypted note');
      const encrypted = encryptVaultEntry({
        masterKey,
        plainBytes,
        originalName: cleanName,
        mimeType: 'text/plain',
        folderPath: cleanFolder || '/',
        keyVersion: config?.keyVersion || 1,
        padBlockSize: 4096,
      });
      await apiClient.createVaultObject(token, encrypted);
      setShowNoteComposer(false);
      setNoteBody('');
      setStatusNotice(`Stored encrypted object "${cleanName}" (server received opaque ID only).`);
      await refreshVaultState();
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Unable to store encrypted note.');
    } finally {
      setUploading(false);
    }
  };

  const handleDownloadOrPreview = async (file: VaultFile, mode: 'download' | 'preview') => {
    if (!masterKey) return;
    setVaultError(null);
    try {
      const { object } = await apiClient.getVaultObject(token, file.id);
      const plainBytes = decryptVaultPayload({
        masterKey,
        wrappedDek: object.wrappedDek,
        wrappedDekNonce: object.wrappedDekNonce,
        ciphertextB64: object.ciphertextB64,
        expectedSha256: file.decryptedMeta?.sha256,
      });

      const fileName = file.decryptedMeta?.originalName || `${object.opaqueObjectId}.bin`;
      if (mode === 'preview') {
        const text = new TextDecoder().decode(plainBytes.slice(0, 64_000));
        setPreviewedText({
          name: fileName,
          content: text,
          sha256: file.decryptedMeta?.sha256 || 'verified',
        });
        return;
      }

      const blobBytes = new Uint8Array(plainBytes.byteLength);
      blobBytes.set(plainBytes);
      const blob = new Blob([blobBytes], {
        type: file.decryptedMeta?.mimeType || 'application/octet-stream',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setStatusNotice(`Decrypted & verified SHA-256 integrity for "${fileName}".`);
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : 'Decryption failed.');
    }
  };

  if (!configLoaded) {
    return (
      <div className="max-w-3xl mx-auto py-14 px-4 text-center text-sm text-zinc-400">
        Loading zero-knowledge vault envelope metadata...
      </div>
    );
  }

  // Strictly enforce MODULE 01: ROOH ID sign-in NEVER auto-decrypts the vault
  if (!masterKey) {
    return (
      <div className="max-w-xl mx-auto py-6 sm:py-10 px-4">
        <div className="rounded-xl border border-zinc-800 bg-[#111115] p-6 sm:p-7">
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-2">
            <Lock className="w-4 h-4" />
            <span>MODULE 01 · INDEPENDENT ENCRYPTION IDENTITY</span>
          </div>
          <h1 className="font-display text-2xl font-bold text-white">
            {config ? 'Unlock Your ROOH CLOUD Vault' : 'Initialize Your ROOH Encryption Key'}
          </h1>
          <p className="mt-2 text-sm text-zinc-400 leading-relaxed">
            Signed in as <span className="text-zinc-200 font-medium">{username}</span>. Your ROOH ID
            authentication never decrypts cloud storage—derive your Master Key locally via
            Argon2id + XChaCha20-Poly1305.
          </p>

          {!config ? (
            <form onSubmit={handleInitializeVault} className="mt-5 space-y-4">
              <div>
                <label htmlFor="vault-init-pass" className="block text-xs font-medium text-zinc-300 mb-1.5">
                  Vault Encryption Passphrase (Never Sent to Server)
                </label>
                <input
                  id="vault-init-pass"
                  type="password"
                  required
                  minLength={6}
                  value={passphraseInput}
                  onChange={(e) => setPassphraseInput(e.target.value)}
                  placeholder="Enter strong encryption passphrase"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div>
                <label htmlFor="vault-init-confirm" className="block text-xs font-medium text-zinc-300 mb-1.5">
                  Confirm Vault Passphrase
                </label>
                <input
                  id="vault-init-confirm"
                  type="password"
                  required
                  minLength={6}
                  value={confirmPassphrase}
                  onChange={(e) => setConfirmPassphrase(e.target.value)}
                  placeholder="Repeat passphrase"
                  className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                />
              </div>

              {authError && (
                <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
                  {authError}
                </div>
              )}

              <button
                type="submit"
                disabled={busyAuth}
                className="w-full py-2.5 px-4 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors disabled:opacity-60"
              >
                {busyAuth ? 'Deriving Argon2id Keys...' : 'Generate Master Key & Open Vault'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleUnlockVault} className="mt-5 space-y-4">
              <div className="grid grid-cols-2 gap-1 p-1 rounded-lg bg-zinc-900 border border-zinc-800 text-xs font-medium">
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMode('passphrase');
                    setAuthError(null);
                  }}
                  className={`py-2 rounded-md ${
                    unlockMode === 'passphrase' ? 'bg-zinc-800 text-white' : 'text-zinc-400'
                  }`}
                >
                  Vault Passphrase
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setUnlockMode('recovery');
                    setAuthError(null);
                  }}
                  className={`py-2 rounded-md ${
                    unlockMode === 'recovery' ? 'bg-zinc-800 text-white' : 'text-zinc-400'
                  }`}
                >
                  Recovery Phrase
                </button>
              </div>

              {unlockMode === 'passphrase' ? (
                <div>
                  <label htmlFor="vault-unlock-pass" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    Encryption Passphrase
                  </label>
                  <input
                    id="vault-unlock-pass"
                    type="password"
                    required
                    value={passphraseInput}
                    onChange={(e) => setPassphraseInput(e.target.value)}
                    placeholder="Enter vault encryption passphrase"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-sm text-white focus:outline-none focus:border-emerald-500"
                  />
                </div>
              ) : (
                <div>
                  <label htmlFor="vault-unlock-rec" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    12-Word ROOH Recovery Phrase
                  </label>
                  <textarea
                    id="vault-unlock-rec"
                    rows={2}
                    required
                    value={recoveryInput}
                    onChange={(e) => setRecoveryInput(e.target.value)}
                    placeholder="anchor aurora bastion..."
                    className="w-full px-3.5 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-white focus:outline-none focus:border-emerald-500"
                  />
                </div>
              )}

              {authError && (
                <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
                  {authError}
                </div>
              )}

              <button
                type="submit"
                disabled={busyAuth}
                className="w-full py-2.5 px-4 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm flex items-center justify-center gap-2 transition-colors disabled:opacity-60"
              >
                <Unlock className="w-4 h-4" />
                <span>{busyAuth ? 'Unwrapping Master Key...' : 'Decrypt Vault Locally'}</span>
              </button>
            </form>
          )}

          <div className="mt-5 pt-4 border-t border-zinc-800/80 flex items-center justify-between gap-2 text-xs text-zinc-500">
            <span>Have an offline .rooh.zip backup?</span>
            <button
              type="button"
              onClick={onOpenZipEngine}
              className="text-emerald-400 hover:text-emerald-300 font-medium"
            >
              Open ROOH ZIP Engine →
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="max-w-6xl mx-auto py-5 sm:py-8 px-4 space-y-5">
      {generatedRecovery && (
        <div className="p-4 sm:p-5 rounded-xl border border-amber-500/40 bg-amber-500/10">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-mono text-amber-300">
                <KeyRound className="w-4 h-4" />
                <span>SAVE YOUR RECOVERY CREDENTIAL — SHOWN ONCE</span>
              </div>
              <p className="mt-1 text-xs text-zinc-300">
                ROOH EMPIRE cannot reset your Vault Encryption Key. Store these 12 words offline:
              </p>
              <div className="mt-2 p-2.5 rounded-lg bg-zinc-950 border border-zinc-800 font-mono text-xs text-amber-200 select-all">
                {generatedRecovery}
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText(generatedRecovery);
                  setCopiedRecovery(true);
                  setTimeout(() => setCopiedRecovery(false), 1800);
                }}
                className="px-3 py-1.5 rounded-lg bg-zinc-900 border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1.5"
              >
                {copiedRecovery ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedRecovery ? 'Copied' : 'Copy'}</span>
              </button>
              <button
                type="button"
                onClick={() => setGeneratedRecovery(null)}
                className="px-3 py-1.5 rounded-lg bg-amber-500 text-zinc-950 text-xs font-semibold"
              >
                Saved Offline
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Vault Header & Primary Controls */}
      <div className="p-5 sm:p-6 rounded-xl border border-zinc-800 bg-[#111115] flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
            <ShieldCheck className="w-4 h-4" />
            <span>ROOH CLOUD V1.0 · ZERO-KNOWLEDGE VAULT UNLOCKED</span>
          </div>
          <h1 className="mt-1 font-display text-xl sm:text-2xl font-bold text-white">
            Encrypted Digital Vault
          </h1>
          <p className="mt-1 text-xs text-zinc-400">
            XChaCha20-Poly1305 · Per-file wrapped DEKs · 4 KB padded ciphertext · Filenames &amp; MIME types concealed from server
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            ref={fileInputRef}
            type="file"
            multiple
            onChange={(e) => handleUploadFiles(e.target.files)}
            className="hidden"
          />
          <button
            type="button"
            disabled={uploading}
            onClick={() => fileInputRef.current?.click()}
            className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center gap-1.5 disabled:opacity-60"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>{uploading ? 'Encrypting...' : 'Encrypt & Upload'}</span>
          </button>

          <button
            type="button"
            onClick={() => setShowNoteComposer((v) => !v)}
            className="px-3.5 py-2 rounded-lg border border-zinc-700 hover:border-zinc-500 bg-zinc-900 text-zinc-200 text-xs font-medium flex items-center gap-1.5"
          >
            <FilePlus2 className="w-3.5 h-3.5 text-emerald-400" />
            <span>New Encrypted Note</span>
          </button>

          <button
            type="button"
            onClick={onOpenZipEngine}
            className="px-3.5 py-2 rounded-lg border border-zinc-700 hover:border-zinc-500 bg-zinc-900 text-zinc-200 text-xs font-medium flex items-center gap-1.5"
          >
            <Archive className="w-3.5 h-3.5 text-emerald-400" />
            <span>ZIP Engine</span>
          </button>

          <button
            type="button"
            onClick={onLockVault}
            className="px-3 py-2 rounded-lg border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-red-200 text-xs font-medium flex items-center gap-1.5"
          >
            <Lock className="w-3.5 h-3.5" />
            <span>Lock</span>
          </button>
        </div>
      </div>

      {/* Metrics Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="p-4 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="text-[11px] font-mono text-zinc-500">Stored Encrypted Objects</div>
          <div className="mt-1 font-display text-lg font-bold text-white tabular-nums">
            {rawObjects.filter((o) => !o.isDeleted).length}
          </div>
        </div>
        <div className="p-4 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="text-[11px] font-mono text-zinc-500">Padded Ciphertext Footprint</div>
          <div className="mt-1 font-display text-lg font-bold text-white tabular-nums">
            {formatBytes(totalPaddedBytes)}
          </div>
        </div>
        <div className="p-4 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="text-[11px] font-mono text-zinc-500">Metadata Exposure</div>
          <div className="mt-1 font-display text-sm font-semibold text-emerald-400">
            Opaque IDs Only
          </div>
        </div>
        <div className="p-4 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="text-[11px] font-mono text-zinc-500">Key Version</div>
          <div className="mt-1 font-display text-lg font-bold text-white font-mono">
            v{config?.keyVersion || 1}
          </div>
        </div>
      </div>

      {vaultError && (
        <div className="p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
          {vaultError}
        </div>
      )}
      {statusNotice && (
        <div className="p-3.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 text-xs text-emerald-200">
          {statusNotice}
        </div>
      )}

      {/* Optional Encrypted Note Composer */}
      {showNoteComposer && (
        <form
          onSubmit={handleCreateEncryptedNote}
          className="p-5 rounded-xl border border-emerald-500/40 bg-[#121217] space-y-3"
        >
          <div className="text-xs font-mono text-emerald-400">Client-Side Encrypted File Builder</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              value={noteTitle}
              onChange={(e) => setNoteTitle(e.target.value)}
              placeholder="Filename (e.g. recovery-notes.txt)"
              className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white"
            />
            <input
              type="text"
              value={noteFolder}
              onChange={(e) => setNoteFolder(e.target.value)}
              placeholder="Encrypted folder path (e.g. /personal)"
              className="px-3 py-2 rounded-lg bg-zinc-950 border border-zinc-800 text-xs font-mono text-white"
            />
          </div>
          <textarea
            rows={4}
            value={noteBody}
            onChange={(e) => setNoteBody(e.target.value)}
            placeholder="Plaintext stays strictly inside your browser until encrypted with a unique random DEK..."
            className="w-full px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white focus:outline-none focus:border-emerald-500"
          />
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowNoteComposer(false)}
              className="px-3 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={uploading}
              className="px-4 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 text-xs font-semibold"
            >
              Encrypt &amp; Store
            </button>
          </div>
        </form>
      )}

      {/* Local Decrypted Text Preview Drawer */}
      {previewedText && (
        <div className="p-5 rounded-xl border border-zinc-700 bg-[#121217] space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-sm font-semibold text-white">{previewedText.name}</div>
            <button
              type="button"
              onClick={() => setPreviewedText(null)}
              className="text-xs text-zinc-400 hover:text-white"
            >
              Close Preview
            </button>
          </div>
          <div className="text-[11px] font-mono text-emerald-400 break-all">
            SHA-256 Verified: {previewedText.sha256}
          </div>
          <pre className="p-3 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-zinc-200 whitespace-pre-wrap max-h-60 overflow-y-auto">
            {previewedText.content}
          </pre>
        </div>
      )}

      {/* Toolbar: Filters, Local Search, Opaque Server View Toggle */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-1.5">
          {(['all', 'starred', 'trash'] as const).map((tab) => (
            <button
              key={tab}
              type="button"
              onClick={() => setFilterMode(tab)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize transition-colors ${
                filterMode === tab
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/35'
                  : 'bg-zinc-900 text-zinc-400 border border-zinc-800 hover:text-white'
              }`}
            >
              {tab}
            </button>
          ))}

          <button
            type="button"
            onClick={() => setShowOpaqueView((v) => !v)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono border flex items-center gap-1.5 ${
              showOpaqueView
                ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                : 'border-zinc-800 bg-zinc-900 text-zinc-400 hover:text-white'
            }`}
          >
            {showOpaqueView ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
            <span>{showOpaqueView ? 'Server Opaque View' : 'Decrypted Local View'}</span>
          </button>
        </div>

        <div className="relative sm:w-64">
          <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter local decrypted names..."
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-zinc-950 border border-zinc-800 text-xs text-white focus:outline-none focus:border-emerald-500"
          />
        </div>
      </div>

      {/* Vault Object List */}
      <div className="rounded-xl border border-zinc-800 bg-[#111115] overflow-hidden">
        {loadingObjects ? (
          <div className="p-8 text-center text-xs text-zinc-400">Syncing encrypted manifests...</div>
        ) : visibleFiles.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <FolderLock className="w-8 h-8 text-zinc-600 mx-auto" />
            <div className="text-sm font-medium text-zinc-300">
              {filterMode === 'trash' ? 'Trash is empty' : 'No encrypted files stored yet'}
            </div>
            <p className="text-xs text-zinc-500 max-w-md mx-auto">
              Upload any local file, compose an encrypted note, or import a ZIP archive inside the
              ROOH ZIP Engine. Plaintext stays strictly on your device.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-zinc-800/80">
            {visibleFiles.map((file) => {
              const meta = file.decryptedMeta;
              const displayTitle = showOpaqueView
                ? file.opaqueObjectId
                : meta?.originalName || file.opaqueObjectId;
              const displaySub = showOpaqueView
                ? `Ciphertext Blob · ${file.paddedSize} padded B · Nonce ${file.wrappedDekNonce.slice(0, 10)}...`
                : `${meta?.folderPath || '/'} · ${meta?.mimeType || 'encrypted'} · ${formatBytes(
                    meta?.size || file.encryptedSize
                  )} (padded ${formatBytes(file.paddedSize)})`;

              return (
                <div
                  key={file.id}
                  className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-zinc-900/40"
                >
                  <div className="flex items-start gap-3 min-w-0">
                    <div className="w-9 h-9 rounded-lg bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0">
                      <FileLock2 className="w-4 h-4" />
                    </div>
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-white truncate flex items-center gap-2">
                        <span>{displayTitle}</span>
                        {file.isFavorite && <Star className="w-3.5 h-3.5 text-amber-400 shrink-0" />}
                      </div>
                      <div className="text-xs font-mono text-zinc-500 truncate mt-0.5">
                        {displaySub}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                    {!file.isDeleted ? (
                      <>
                        {meta?.mimeType.startsWith('text/') && (
                          <button
                            type="button"
                            onClick={() => handleDownloadOrPreview(file, 'preview')}
                            className="px-2.5 py-1.5 rounded-lg border border-zinc-700 hover:border-zinc-500 text-xs text-zinc-200"
                          >
                            Preview
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => handleDownloadOrPreview(file, 'download')}
                          className="px-2.5 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs text-white flex items-center gap-1"
                        >
                          <Download className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Decrypt</span>
                        </button>
                        <button
                          type="button"
                          aria-label={`Favorite ${displayTitle}`}
                          onClick={async () => {
                            await apiClient.updateVaultObjectFlags(token, file.id, {
                              isFavorite: !file.isFavorite,
                            });
                            await refreshVaultState();
                          }}
                          className="p-1.5 rounded-lg border border-zinc-800 hover:border-amber-500/40 text-zinc-400 hover:text-amber-300"
                        >
                          <Star className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          aria-label={`Move ${displayTitle} to trash`}
                          onClick={async () => {
                            await apiClient.updateVaultObjectFlags(token, file.id, { isDeleted: true });
                            await refreshVaultState();
                          }}
                          className="p-1.5 rounded-lg border border-zinc-800 hover:border-red-500/40 text-zinc-400 hover:text-red-300"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          onClick={async () => {
                            await apiClient.updateVaultObjectFlags(token, file.id, { isDeleted: false });
                            await refreshVaultState();
                          }}
                          className="px-2.5 py-1.5 rounded-lg border border-zinc-700 text-xs text-zinc-200 flex items-center gap-1"
                        >
                          <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Restore</span>
                        </button>
                        <button
                          type="button"
                          onClick={async () => {
                            await apiClient.deleteVaultObject(token, file.id);
                            await refreshVaultState();
                          }}
                          className="px-2.5 py-1.5 rounded-lg bg-red-500/20 border border-red-500/40 text-xs text-red-200"
                        >
                          Purge
                        </button>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="p-4 rounded-xl border border-zinc-800/80 bg-zinc-950/60 flex items-center gap-3 text-xs text-zinc-400">
        <Shield className="w-4 h-4 text-emerald-400 shrink-0" />
        <span>
          Zero-Knowledge Guarantee: Toggle &ldquo;Server Opaque View&rdquo; to inspect exact server
          records—only random opaque IDs, wrapped DEKs, and padded ciphertext exist in SQLite/R2.
        </span>
      </div>
    </div>
  );
};
