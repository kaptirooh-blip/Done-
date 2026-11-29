import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertOctagon,
  CheckCircle2,
  Fingerprint,
  Laptop,
  Power,
  RefreshCw,
  Shield,
  ShieldOff,
} from 'lucide-react';
import type { GuardStatusPayload, SecurityEventRecord } from '../../shared/types/index.ts';
import { apiClient } from '../services/apiClient.ts';
import { enrollDevicePasskey } from '../services/webauthnClient.ts';
import { V2ContinuityPanel } from '../browser/V2ContinuityPanel.tsx';

interface RoohGuardViewProps {
  token: string;
  refreshSignal: number;
  onSessionTerminated: () => void;
  onForceLogout: () => void;
}

export const RoohGuardView: React.FC<RoohGuardViewProps> = ({
  token,
  refreshSignal,
  onSessionTerminated,
  onForceLogout,
}) => {
  const [status, setStatus] = useState<GuardStatusPayload | null>(null);
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionBusy, setActionBusy] = useState(false);
  const [confirmPanic, setConfirmPanic] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadGuardState = async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusRes, eventsRes] = await Promise.all([
        apiClient.getGuardStatus(token),
        apiClient.getGuardEvents(token),
      ]);
      setStatus(statusRes);
      setEvents(eventsRes.events);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to query ROOH GUARD.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadGuardState();
  }, [token, refreshSignal]);

  const handleEnrollPasskey = async () => {
    if (!status) return;
    setActionBusy(true);
    setNotice(null);
    setError(null);
    try {
      const auth = await enrollDevicePasskey(token, status.user.username);
      setNotice(`Enrolled passkey credential ${auth.credentialId.slice(0, 14)}...`);
      await loadGuardState();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Passkey enrollment failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleRevokeSession = async () => {
    if (!status?.activeSession) return;
    setActionBusy(true);
    setNotice(null);
    try {
      await apiClient.revokeSessionViaGuard(token, status.activeSession.id);
      setNotice(`Session ${status.activeSession.containerReference} destroyed.`);
      onSessionTerminated();
      await loadGuardState();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Session revocation failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleRevokeDevice = async (deviceId: string) => {
    setActionBusy(true);
    setNotice(null);
    try {
      await apiClient.revokeDevice(token, deviceId);
      setNotice('Device revoked and bound remote sessions terminated.');
      // Verify if our own session token was invalidated by revoking current device
      try {
        await loadGuardState();
      } catch {
        onForceLogout();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Device revocation failed.');
    } finally {
      setActionBusy(false);
    }
  };

  const handleExecutePanic = async () => {
    setActionBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiClient.triggerPanic(token, {
        purgeSavedData: false,
        revokeAllTokens: true,
        revokeAllDevices: true,
      });
      setConfirmPanic(false);
      onSessionTerminated();
      setNotice(
        `ROOH PANIC executed: ${res.terminatedSessions} sessions killed, ${res.purgedSnapshots} snapshots wiped, ${res.revokedDevicesCount} devices revoked.`
      );
      window.setTimeout(() => {
        onForceLogout();
      }, 900);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'ROOH PANIC execution failed.');
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <div className="max-w-6xl mx-auto px-4 sm:px-6 py-8 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-1">
            <Shield className="w-4 h-4" />
            <span>ROOH GUARD · WATCHTOWER &amp; PANIC CONTROL</span>
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
            Security, Devices &amp; Active Runtime Control
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!confirmPanic ? (
            <button
              type="button"
              onClick={() => setConfirmPanic(true)}
              className="px-3.5 py-2 rounded-lg border border-red-500/50 bg-red-500/15 hover:bg-red-500/25 text-xs font-semibold text-red-300 flex items-center gap-1.5 whitespace-nowrap"
            >
              <AlertOctagon className="w-3.5 h-3.5" />
              <span>ROOH PANIC</span>
            </button>
          ) : (
            <div className="flex items-center gap-2 p-1.5 rounded-lg border border-red-500/60 bg-red-950/60">
              <button
                type="button"
                disabled={actionBusy}
                onClick={handleExecutePanic}
                className="px-3 py-1 rounded bg-red-500 hover:bg-red-400 text-zinc-950 font-bold text-xs whitespace-nowrap"
              >
                {actionBusy ? 'Purging...' : 'Confirm Wipe & Revoke'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmPanic(false)}
                className="px-2 py-1 text-xs text-zinc-300 hover:text-white"
              >
                Cancel
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={loadGuardState}
            disabled={loading}
            className="px-3.5 py-2 rounded-lg border border-zinc-800 bg-zinc-900 hover:bg-zinc-800 text-xs font-medium text-zinc-200 flex items-center gap-1.5 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh State</span>
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 text-xs text-emerald-200">
          {notice}
        </div>
      )}

      {error && (
        <div className="p-3.5 rounded-xl border border-red-500/40 bg-red-500/10 text-xs text-red-300">
          {error}
        </div>
      )}

      {status && (
        <>
          {/* Summary Grid */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
              <div className="text-xs text-zinc-500">ROOH ID Status</div>
              <div className="mt-1.5 font-display font-bold text-lg text-white flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span className="truncate">{status.user.username}</span>
              </div>
              <div className="mt-2 text-xs font-mono text-zinc-400 truncate">
                {status.user.roohId}
              </div>
              <div className="mt-4 pt-3 border-t border-zinc-800/80 flex items-center justify-between">
                <span className="text-xs text-zinc-400">
                  Passkeys: <span className="font-mono text-white">{status.passkeysCount}</span>
                </span>
                <button
                  type="button"
                  onClick={handleEnrollPasskey}
                  disabled={actionBusy}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 hover:text-emerald-300"
                >
                  <Fingerprint className="w-3.5 h-3.5" />
                  <span>Enroll Passkey</span>
                </button>
              </div>
            </div>

            <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
              <div className="text-xs text-zinc-500">Active Cloud Session</div>
              {status.activeSession ? (
                <>
                  <div className="mt-1.5 font-display font-bold text-lg text-white font-mono truncate">
                    {status.activeSession.containerReference}
                  </div>
                  <div className="mt-2 text-xs text-zinc-400 font-mono">
                    {status.activeSession.routingMode.toUpperCase()} · {status.activeSession.sessionStatus} · Stream {status.connectionState === 'connected' ? 'open' : 'standby'}
                  </div>
                  <div className="mt-4 pt-3 border-t border-zinc-800/80 flex items-center justify-between gap-2">
                    <span className="text-[11px] font-mono text-zinc-500 tabular-nums">
                      Exp: {new Date(status.activeSession.expiresAt).toLocaleTimeString()}
                    </span>
                    <button
                      type="button"
                      onClick={handleRevokeSession}
                      disabled={actionBusy}
                      className="px-2.5 py-1 rounded bg-red-500/15 border border-red-500/35 hover:bg-red-500/25 text-red-300 text-xs font-semibold flex items-center gap-1"
                    >
                      <Power className="w-3 h-3" />
                      <span>Terminate</span>
                    </button>
                  </div>
                </>
              ) : (
                <div className="mt-2 text-sm text-zinc-400">
                  No active container running. Ephemeral storage purged.
                </div>
              )}
            </div>

            <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
              <div className="text-xs text-zinc-500">Container Isolation Policy</div>
              <div className="mt-2 space-y-1.5 text-xs text-zinc-300">
                <div className="flex justify-between">
                  <span className="text-zinc-500">Non-Root / Unprivileged</span>
                  <span className="font-mono text-emerald-400">Enforced</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Private IP & Metadata Block</span>
                  <span className="font-mono text-emerald-400">Enforced</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Public IP Isolation</span>
                  <span className="font-mono text-emerald-400">Enforced</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-zinc-500">Persistent History</span>
                  <span className="font-mono text-zinc-300">Off</span>
                </div>
              </div>
            </div>
          </div>

          {/* ROOH WATCHTOWER Live Telemetry */}
          {status.watchtower && (
            <div className="rounded-xl border border-zinc-800 bg-[#111115] p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-mono text-emerald-400">
                  <Activity className="w-4 h-4" />
                  <span>ROOH WATCHTOWER · Live Telemetry</span>
                </div>
                <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                  <span className="px-2 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-300">
                    Network: Privacy Route Sandbox
                  </span>
                  <span className="px-2 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-300">
                    Gemini AI: {status.watchtower.geminiConfigured ? 'Ready (Opt-In)' : 'Key Unset'}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-zinc-950 border border-zinc-800 text-zinc-300">
                    SearXNG: {status.watchtower.searxngConfigured ? 'Connected' : 'Multi-Web'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs">
                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950">
                  <div className="text-zinc-500">Active / Ghost</div>
                  <div className="mt-1 font-mono text-base text-white tabular-nums">
                    {status.watchtower.activeSessionsCount} / {status.watchtower.ghostSessionsCount}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950">
                  <div className="text-zinc-500">Clean Room / Decoy</div>
                  <div className="mt-1 font-mono text-base text-white tabular-nums">
                    {status.watchtower.cleanRoomSessionsCount} / {status.watchtower.decoySessionsCount}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950">
                  <div className="text-zinc-500">Quarantined / Blocked</div>
                  <div className="mt-1 font-mono text-base text-amber-300 tabular-nums">
                    {status.watchtower.quarantinedDownloadsCount} / {status.watchtower.blockedDownloadsCount}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950">
                  <div className="text-zinc-500">Masks</div>
                  <div className="mt-1 font-mono text-base text-white tabular-nums">
                    {status.watchtower.activeMasksCount}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950">
                  <div className="text-zinc-500">Bridge Tickets</div>
                  <div className="mt-1 font-mono text-base text-white tabular-nums">
                    {status.watchtower.activeBridgeHandoffsCount}
                  </div>
                </div>
                <div className="p-3 rounded-lg border border-zinc-800 bg-zinc-950">
                  <div className="text-zinc-500">Snapshots / Notes</div>
                  <div className="mt-1 font-mono text-base text-white tabular-nums">
                    {status.watchtower.snapshotsCount} / {status.watchtower.memoryNotesCount}
                  </div>
                </div>
              </div>
            </div>
          )}

          <V2ContinuityPanel
            token={token}
            activeSession={status.activeSession}
            onRefreshParent={loadGuardState}
          />

          {/* Registered Devices Table */}
          <div className="rounded-xl border border-zinc-800 bg-[#111115] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-zinc-800 flex items-center justify-between">
              <h2 className="font-display font-semibold text-sm text-white">
                Registered Devices ({status.devices.length})
              </h2>
              <span className="text-xs text-zinc-500">Revoking immediately terminates bound sessions</span>
            </div>

            <div className="divide-y divide-zinc-800/80">
              {status.devices.map((dev) => {
                const isRevoked = !!dev.revokedAt;
                return (
                  <div
                    key={dev.id}
                    className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4 text-sm"
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <Laptop className="w-4 h-4 text-zinc-400 shrink-0" />
                      <div className="min-w-0">
                        <div className="font-medium text-zinc-200 truncate">{dev.deviceLabel}</div>
                        <div className="text-xs font-mono text-zinc-500">
                          {dev.platform} · {dev.id}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-3">
                      <span
                        className={`text-xs font-mono ${
                          isRevoked ? 'text-red-400' : 'text-emerald-400'
                        }`}
                      >
                        {isRevoked ? 'Revoked' : 'Approved'}
                      </span>
                      {!isRevoked && (
                        <button
                          type="button"
                          onClick={() => handleRevokeDevice(dev.id)}
                          disabled={actionBusy}
                          className="px-2.5 py-1 rounded border border-red-500/35 text-xs text-red-300 hover:bg-red-500/15 flex items-center gap-1"
                        >
                          <ShieldOff className="w-3 h-3" />
                          <span>Revoke Device</span>
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Minimal Security Events */}
          <div className="rounded-xl border border-zinc-800 bg-[#111115] overflow-hidden">
            <div className="px-5 py-3.5 border-b border-zinc-800 flex items-center justify-between">
              <h2 className="font-display font-semibold text-sm text-white">
                Operational Security Events
              </h2>
              <span className="text-xs text-zinc-500">Zero search queries or browsing URLs logged</span>
            </div>

            <div className="divide-y divide-zinc-800/80 max-h-80 overflow-y-auto">
              {events.map((evt) => (
                <div
                  key={evt.id}
                  className="px-5 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <span
                      className={`font-mono shrink-0 ${
                        evt.outcome === 'success'
                          ? 'text-emerald-400'
                          : evt.outcome === 'denied'
                            ? 'text-amber-400'
                            : 'text-red-400'
                      }`}
                    >
                      {evt.eventType}
                    </span>
                    <span className="text-zinc-300 truncate">{evt.detail}</span>
                  </div>
                  <span className="font-mono text-zinc-500 tabular-nums shrink-0">
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
