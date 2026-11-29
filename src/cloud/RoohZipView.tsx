import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Download,
  FileArchive,
  FolderTree,
  KeyRound,
  Lock,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { apiClient, type VaultConfigDto, type VaultObjectSummaryDto } from '../services/apiClient.ts';
import {
  decryptVaultMetadata,
  decryptVaultPayload,
  unlockVaultWithPassphrase,
} from '../crypto/roohVaultCrypto.ts';
import {
  buildDemoMaliciousTraversalZipBytes,
  buildDemoSafeZipBytes,
  createEncryptedRoohZipBackup,
  encryptExtractedEntriesIndividually,
  inspectAndExtractZipSafely,
  inspectEncryptedRoohZipPackage,
  restoreEncryptedRoohZipOffline,
  type ExtractedZipEntry,
  type RestoredBackupFile,
} from '../crypto/roohZipEngine.ts';

interface RoohZipViewProps {
  token: string;
  masterKey: Uint8Array | null;
  onUnlockMasterKey: (key: Uint8Array) => void;
  onGoToVault: () => void;
}

type ZipStage = 'ingest' | 'backup' | 'restore';

export const RoohZipView: React.FC<RoohZipViewProps> = ({
  token,
  masterKey,
  onUnlockMasterKey,
  onGoToVault,
}) => {
  const [stage, setStage] = useState<ZipStage>('ingest');
  const [dragActive, setDragActive] = useState(false);

  // Ingest (Upload -> Safe Extract -> Encrypt & Store)
  const [zipFileName, setZipFileName] = useState<string | null>(null);
  const [extractedEntries, setExtractedEntries] = useState<ExtractedZipEntry[]>([]);
  const [extractWarnings, setExtractWarnings] = useState<string[]>([]);
  const [extractError, setExtractError] = useState<string | null>(null);
  const [encryptProgress, setEncryptProgress] = useState<string | null>(null);
  const [ingesting, setIngesting] = useState(false);

  // Backup Export (Create ZIP Backup -> Download Encrypted Archive)
  const [vaultObjects, setVaultObjects] = useState<VaultObjectSummaryDto[]>([]);
  const [vaultConfig, setVaultConfig] = useState<VaultConfigDto | null>(null);
  const [compressBeforeEncrypt, setCompressBeforeEncrypt] = useState(true);
  const [backupBundle, setBackupBundle] = useState<{
    zipBytes: Uint8Array;
    manifestHash: string;
    itemsCount: number;
  } | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [buildingBackup, setBuildingBackup] = useState(false);

  // Offline Restoration
  const [restoreZipBytes, setRestoreZipBytes] = useState<Uint8Array | null>(null);
  const [restorePackageInfo, setRestorePackageInfo] = useState<{
    itemsCount: number;
    opaqueCount: number;
    createdAt: string;
  } | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoredFiles, setRestoredFiles] = useState<RestoredBackupFile[]>([]);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [restoring, setRestoring] = useState(false);

  const loadVaultSummary = async () => {
    try {
      const [cfg, objs] = await Promise.all([
        apiClient.getVaultConfig(token),
        apiClient.listVaultObjects(token),
      ]);
      setVaultConfig(cfg.config);
      setVaultObjects(objs.objects.filter((o) => !o.isDeleted));
    } catch {
      // Ignore silent preload error
    }
  };

  useEffect(() => {
    loadVaultSummary();
  }, [token]);

  const handleZipBytesUpload = async (bytes: Uint8Array, name: string) => {
    setExtractError(null);
    setExtractWarnings([]);
    setEncryptProgress(null);
    setExtractedEntries([]);
    setZipFileName(name);
    try {
      const result = await inspectAndExtractZipSafely(bytes);
      setExtractedEntries(result.entries);
      setExtractWarnings(result.warnings);
    } catch (err) {
      setExtractError(err instanceof Error ? err.message : 'Archive rejected by ZIP security filter.');
    }
  };

  const handleEncryptAndStoreAll = async () => {
    if (!masterKey) {
      setExtractError('Unlock your ROOH Encryption Key in Cloud Vault first before uploading.');
      return;
    }
    if (extractedEntries.length === 0) return;
    setIngesting(true);
    setExtractError(null);
    try {
      const payloads = encryptExtractedEntriesIndividually({
        masterKey,
        entries: extractedEntries,
        keyVersion: vaultConfig?.keyVersion || 1,
      });
      for (let i = 0; i < payloads.length; i += 1) {
        setEncryptProgress(`Encrypting & uploading ${i + 1} / ${payloads.length}...`);
        await apiClient.createVaultObject(token, payloads[i]);
      }
      setEncryptProgress(
        `Completed: ${payloads.length} files individually encrypted locally & stored as opaque objects.`
      );
      await loadVaultSummary();
    } catch (err) {
      setExtractError(err instanceof Error ? err.message : 'Failed storing encrypted entries.');
    } finally {
      setIngesting(false);
    }
  };

  const handleCreateEncryptedBackup = async () => {
    if (!masterKey) {
      setBackupError('Unlock your ROOH Vault Encryption Key first.');
      return;
    }
    setBuildingBackup(true);
    setBackupError(null);
    try {
      const items = [];
      for (const obj of vaultObjects) {
        const { object } = await apiClient.getVaultObject(token, obj.id);
        const meta = decryptVaultMetadata(masterKey, {
          wrappedDek: object.wrappedDek,
          wrappedDekNonce: object.wrappedDekNonce,
          encryptedMetadataBlob: object.encryptedMetadataBlob,
          encryptedMetadataNonce: object.encryptedMetadataNonce,
        });
        const plain = decryptVaultPayload({
          masterKey,
          wrappedDek: object.wrappedDek,
          wrappedDekNonce: object.wrappedDekNonce,
          ciphertextB64: object.ciphertextB64,
          expectedSha256: meta.sha256,
        });
        const prefix = meta.folderPath === '/' ? '' : `${meta.folderPath.replace(/^\/+/, '')}/`;
        items.push({
          opaqueObjectId: object.opaqueObjectId,
          relativePath: `${prefix}${meta.originalName}`,
          mimeType: meta.mimeType,
          bytes: plain,
        });
      }

      const pkg = await createEncryptedRoohZipBackup({
        masterKey,
        items,
        compressBeforeEncrypt,
      });
      setBackupBundle(pkg);
      // Pre-stage encrypted bytes for one-click Offline Restoration verification
      setRestoreZipBytes(pkg.zipBytes);
      const inspected = await inspectEncryptedRoohZipPackage(pkg.zipBytes);
      setRestorePackageInfo({
        itemsCount: inspected.header.itemsCount,
        opaqueCount: inspected.opaqueObjectFiles.length,
        createdAt: inspected.header.createdAt,
      });
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : 'Could not build encrypted backup ZIP.');
    } finally {
      setBuildingBackup(false);
    }
  };

  const downloadBytes = (bytes: Uint8Array, filename: string, mime = 'application/zip') => {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const blob = new Blob([copy], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleLoadBackupForRestore = async (bytes: Uint8Array) => {
    setRestoreError(null);
    setRestoredFiles([]);
    try {
      const inspected = await inspectEncryptedRoohZipPackage(bytes);
      setRestoreZipBytes(bytes);
      setRestorePackageInfo({
        itemsCount: inspected.header.itemsCount,
        opaqueCount: inspected.opaqueObjectFiles.length,
        createdAt: inspected.header.createdAt,
      });
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : 'Invalid .rooh.zip backup.');
    }
  };

  const handleOfflineRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!restoreZipBytes) return;
    setRestoreError(null);
    setRestoring(true);
    try {
      let keyToUse = masterKey;
      if (!keyToUse) {
        if (!vaultConfig) {
          throw new Error('No Vault key config found to derive decryption key from passphrase.');
        }
        keyToUse = unlockVaultWithPassphrase(restorePassphrase, vaultConfig);
        onUnlockMasterKey(keyToUse);
      }
      const restored = await restoreEncryptedRoohZipOffline({
        zipBytes: restoreZipBytes,
        masterKey: keyToUse,
      });
      setRestoredFiles(restored.files);
    } catch (err) {
      setRestoreError(err instanceof Error ? err.message : 'Offline restoration failed.');
    } finally {
      setRestoring(false);
    }
  };

  return (
    <div className="max-w-6xl mx-auto py-5 sm:py-8 px-4 space-y-5">
      <div className="p-5 sm:p-6 rounded-xl border border-zinc-800 bg-[#111115] flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
            <Archive className="w-4 h-4" />
            <span>ROOH ZIP ENGINE · BIDIRECTIONAL ARCHIVE PIPELINE</span>
          </div>
          <h1 className="mt-1 font-display text-xl sm:text-2xl font-bold text-white">
            Zero-Knowledge ZIP Extraction, Encryption &amp; Offline Restoration
          </h1>
          <p className="mt-1 text-xs text-zinc-400">
            Extract locally with ZIP-bomb &amp; traversal defense → Encrypt every entry individually
            → Export encrypted .rooh.zip → Restore offline without plaintext server exposure.
          </p>
        </div>

        <button
          type="button"
          onClick={onGoToVault}
          className="px-3.5 py-2 rounded-lg border border-zinc-700 hover:border-zinc-500 text-xs text-zinc-200 whitespace-nowrap self-start md:self-auto"
        >
          Back to Cloud Vault
        </button>
      </div>

      {/* Pipeline Navigation */}
      <div className="grid grid-cols-3 gap-2 p-1.5 rounded-xl border border-zinc-800 bg-[#111115] text-xs font-medium">
        <button
          type="button"
          onClick={() => setStage('ingest')}
          className={`py-2.5 px-3 rounded-lg transition-colors ${
            stage === 'ingest' ? 'bg-emerald-500 text-zinc-950 font-semibold' : 'text-zinc-400 hover:text-white'
          }`}
        >
          1. Upload &amp; Encrypt ZIP
        </button>
        <button
          type="button"
          onClick={() => setStage('backup')}
          className={`py-2.5 px-3 rounded-lg transition-colors ${
            stage === 'backup' ? 'bg-emerald-500 text-zinc-950 font-semibold' : 'text-zinc-400 hover:text-white'
          }`}
        >
          2. Create Encrypted Backup
        </button>
        <button
          type="button"
          onClick={() => setStage('restore')}
          className={`py-2.5 px-3 rounded-lg transition-colors ${
            stage === 'restore' ? 'bg-emerald-500 text-zinc-950 font-semibold' : 'text-zinc-400 hover:text-white'
          }`}
        >
          3. Offline Restoration
        </button>
      </div>

      {stage === 'ingest' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 p-5 rounded-xl border border-zinc-800 bg-[#111115] space-y-4">
            <h2 className="font-display font-semibold text-white text-base">
              Upload &amp; Validate Local ZIP Archive
            </h2>

            <label
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={async (e) => {
                e.preventDefault();
                setDragActive(false);
                const f = e.dataTransfer.files?.[0];
                if (f) {
                  await handleZipBytesUpload(new Uint8Array(await f.arrayBuffer()), f.name);
                }
              }}
              className={`block p-6 rounded-xl border-2 border-dashed text-center cursor-pointer transition-colors ${
                dragActive
                  ? 'border-emerald-400 bg-emerald-500/10'
                  : 'border-zinc-700 hover:border-emerald-500/50 bg-zinc-950/60'
              }`}
            >
              <Upload className="w-7 h-7 text-emerald-400 mx-auto mb-2" />
              <div className="text-sm font-medium text-white">Drop .zip archive or tap to browse</div>
              <div className="text-xs text-zinc-500 mt-1">
                Checks CRC32, path traversal (../), symlinks, and decompression ratio caps locally
              </div>
              <input
                type="file"
                accept=".zip,application/zip"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) await handleZipBytesUpload(new Uint8Array(await f.arrayBuffer()), f.name);
                  e.target.value = '';
                }}
                className="hidden"
              />
            </label>

            <div className="pt-2 border-t border-zinc-800 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={async () =>
                  handleZipBytesUpload(await buildDemoSafeZipBytes(), 'rooh-sample-archive.zip')
                }
                className="px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 text-xs text-zinc-200"
              >
                Load Safe Sample ZIP
              </button>
              <button
                type="button"
                onClick={async () =>
                  handleZipBytesUpload(
                    await buildDemoMaliciousTraversalZipBytes(),
                    'malicious-traversal-test.zip'
                  )
                }
                className="px-3 py-1.5 rounded-lg border border-red-500/40 bg-red-500/10 hover:bg-red-500/20 text-xs text-red-200"
              >
                Test Path Traversal Defense
              </button>
            </div>

            {extractError && (
              <div className="p-3.5 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{extractError}</span>
              </div>
            )}

            {extractWarnings.map((w, i) => (
              <div
                key={i}
                className="p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-200"
              >
                {w}
              </div>
            ))}
          </div>

          <div className="lg:col-span-7 p-5 rounded-xl border border-zinc-800 bg-[#111115] space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="font-display font-semibold text-white text-base">
                  Local Extraction Preview {zipFileName ? `· ${zipFileName}` : ''}
                </h2>
                <p className="text-xs text-zinc-400">
                  Each extracted file receives an independent 256-bit DEK before encrypted upload.
                </p>
              </div>
              {extractedEntries.length > 0 && (
                <button
                  type="button"
                  disabled={ingesting || !masterKey}
                  onClick={handleEncryptAndStoreAll}
                  className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs disabled:opacity-50"
                >
                  {ingesting
                    ? 'Encrypting...'
                    : masterKey
                      ? `Encrypt & Store ${extractedEntries.length} Files`
                      : 'Unlock Vault First'}
                </button>
              )}
            </div>

            {!masterKey && extractedEntries.length > 0 && (
              <div className="p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-200 flex items-center justify-between gap-2">
                <span>Vault is locked—unlock your Encryption Passphrase in Cloud Vault to store objects.</span>
                <button
                  type="button"
                  onClick={onGoToVault}
                  className="px-2.5 py-1 rounded bg-amber-400 text-zinc-950 font-semibold shrink-0"
                >
                  Unlock Vault
                </button>
              </div>
            )}

            {encryptProgress && (
              <div className="p-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 text-xs text-emerald-200">
                {encryptProgress}
              </div>
            )}

            {extractedEntries.length === 0 ? (
              <div className="py-10 text-center text-xs text-zinc-500">
                <FolderTree className="w-7 h-7 mx-auto mb-2 text-zinc-600" />
                Upload or load a sample ZIP archive to inspect validated local files.
              </div>
            ) : (
              <div className="divide-y divide-zinc-800/80 border border-zinc-800 rounded-lg overflow-hidden">
                {extractedEntries.map((entry) => (
                  <div key={entry.relativePath} className="p-3 flex items-center justify-between gap-3 bg-zinc-950/60">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-white truncate">{entry.relativePath}</div>
                      <div className="text-[11px] font-mono text-zinc-500 truncate">
                        {entry.mimeType} · {entry.sizeBytes} B · SHA-256 {entry.sha256.slice(0, 14)}...
                      </div>
                    </div>
                    <span className="text-[11px] font-mono text-emerald-400 shrink-0">Safe</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {stage === 'backup' && (
        <div className="p-5 sm:p-6 rounded-xl border border-zinc-800 bg-[#111115] space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-lg font-bold text-white">
                Create Encrypted ROOH ZIP Backup (.rooh.zip)
              </h2>
              <p className="text-xs text-zinc-400 mt-1">
                Packages {vaultObjects.length} vault item(s) as opaque objects/*.roohbin plus an encrypted
                manifest. Plaintext master keys are never embedded.
              </p>
            </div>
            <label className="flex items-center gap-2 text-xs text-zinc-300">
              <input
                type="checkbox"
                checked={compressBeforeEncrypt}
                onChange={(e) => setCompressBeforeEncrypt(e.target.checked)}
                className="accent-emerald-500"
              />
              <span>Compress before encryption</span>
            </label>
          </div>

          {backupError && (
            <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
              {backupError}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              disabled={buildingBackup || !masterKey || vaultObjects.length === 0}
              onClick={handleCreateEncryptedBackup}
              className="px-4 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center gap-2 disabled:opacity-50"
            >
              <FileArchive className="w-4 h-4" />
              <span>
                {buildingBackup ? 'Packaging Encrypted Backup...' : 'Generate Encrypted ROOH ZIP'}
              </span>
            </button>

            {backupBundle && (
              <>
                <button
                  type="button"
                  onClick={() => downloadBytes(backupBundle.zipBytes, 'rooh-vault-backup.rooh.zip')}
                  className="px-4 py-2.5 rounded-lg border border-emerald-500/50 bg-emerald-500/15 text-emerald-200 font-semibold text-xs flex items-center gap-2"
                >
                  <Download className="w-4 h-4" />
                  <span>Download Encrypted Archive ({backupBundle.zipBytes.length} B)</span>
                </button>
                <button
                  type="button"
                  onClick={() => setStage('restore')}
                  className="px-3.5 py-2.5 rounded-lg border border-zinc-700 text-xs text-zinc-200"
                >
                  Verify Offline Restoration →
                </button>
              </>
            )}
          </div>

          {backupBundle && (
            <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-950 text-xs font-mono text-zinc-300 space-y-1">
              <div className="text-emerald-400">Encrypted Backup Manifest Hash (SHA-256):</div>
              <div className="break-all text-zinc-400">{backupBundle.manifestHash}</div>
              <div>Contained Opaque Objects: {backupBundle.itemsCount} · Plaintext Master Key Included: NO</div>
            </div>
          )}
        </div>
      )}

      {stage === 'restore' && (
        <div className="p-5 sm:p-6 rounded-xl border border-zinc-800 bg-[#111115] space-y-5">
          <div>
            <h2 className="font-display text-lg font-bold text-white">
              Offline Encrypted Backup Restoration
            </h2>
            <p className="text-xs text-zinc-400 mt-1">
              Inspect any exported .rooh.zip without decrypting payloads, then enter your ROOH
              Encryption Key locally to verify checksums and restore original folder structure.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <label className="px-4 py-2 rounded-lg border border-zinc-700 hover:border-emerald-500/50 bg-zinc-950 text-xs text-zinc-200 cursor-pointer flex items-center gap-2">
              <Upload className="w-3.5 h-3.5 text-emerald-400" />
              <span>Select .rooh.zip Encrypted Package</span>
              <input
                type="file"
                accept=".zip,.rooh.zip,application/zip"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) await handleLoadBackupForRestore(new Uint8Array(await f.arrayBuffer()));
                  e.target.value = '';
                }}
                className="hidden"
              />
            </label>

            {restorePackageInfo && (
              <div className="text-xs font-mono text-emerald-400">
                Package ready: {restorePackageInfo.opaqueCount} opaque blobs · {restorePackageInfo.itemsCount} manifest items
              </div>
            )}
          </div>

          {restorePackageInfo && (
            <form onSubmit={handleOfflineRestore} className="p-4 rounded-xl border border-zinc-800 bg-zinc-950 space-y-3">
              {!masterKey ? (
                <div>
                  <label htmlFor="offline-restore-pass" className="block text-xs font-medium text-zinc-300 mb-1.5">
                    Enter ROOH Encryption Passphrase Locally
                  </label>
                  <input
                    id="offline-restore-pass"
                    type="password"
                    required
                    value={restorePassphrase}
                    onChange={(e) => setRestorePassphrase(e.target.value)}
                    placeholder="Never transmitted during offline restore"
                    className="w-full sm:max-w-md px-3 py-2 rounded-lg bg-zinc-900 border border-zinc-800 text-xs text-white"
                  />
                </div>
              ) : (
                <div className="flex items-center gap-2 text-xs text-emerald-300">
                  <KeyRound className="w-4 h-4" />
                  <span>Unlocked local Master Key will decrypt &amp; verify all manifest checksums.</span>
                </div>
              )}

              <button
                type="submit"
                disabled={restoring}
                className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs flex items-center gap-1.5"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>{restoring ? 'Verifying & Decrypting...' : 'Verify Integrity & Restore Files'}</span>
              </button>
            </form>
          )}

          {restoreError && (
            <div className="p-3 rounded-lg border border-red-500/40 bg-red-500/10 text-xs text-red-300">
              {restoreError}
            </div>
          )}

          {restoredFiles.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                <span>Restored {restoredFiles.length} file(s) with verified SHA-256 + Poly1305 integrity</span>
              </div>
              <div className="divide-y divide-zinc-800 border border-zinc-800 rounded-lg overflow-hidden">
                {restoredFiles.map((rf) => (
                  <div key={rf.relativePath} className="p-3 bg-zinc-950 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-white truncate">{rf.relativePath}</div>
                      <div className="text-[11px] font-mono text-zinc-500">
                        {rf.originalSize} B · SHA-256 {rf.integrityVerified ? 'MATCH' : 'FAIL'}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        downloadBytes(
                          rf.bytes,
                          rf.relativePath.split('/').pop() || 'restored-file',
                          rf.mimeType
                        )
                      }
                      className="px-2.5 py-1.5 rounded bg-zinc-800 hover:bg-zinc-700 text-xs text-white shrink-0"
                    >
                      Save Plaintext
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
