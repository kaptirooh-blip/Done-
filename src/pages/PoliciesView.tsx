import React from 'react';
import { AlertCircle, BookOpen, Lock, Server, ShieldAlert } from 'lucide-react';

export const PoliciesView: React.FC = () => {
  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-8 space-y-6">
      <div>
        <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 mb-1">
          <BookOpen className="w-4 h-4" />
          <span>ROOH BROWSER V2.0 · Governance &amp; Security Boundaries</span>
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-white">
          Security Architecture, Data Retention &amp; Explicit Boundaries
        </h1>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="flex items-center gap-2 font-display font-semibold text-white mb-2">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <span>Explicit Architectural Boundaries</span>
          </div>
          <ul className="space-y-2 text-xs text-zinc-400 leading-relaxed list-disc pl-4">
            <li>
              Not zero-knowledge browsing for remote pages: cloud containers process rendered pages,
              and ROOH INTELLIGENCE (Gemini) runs strictly opt-in when you check explicit consent.
            </li>
            <li>
              Privacy Route strips query tracking parameters (utm_*, fbclid, gclid) and enforces
              strict private-IP SSRF isolation with no internal cloud metadata egress.
            </li>
            <li>
              DRM, paywalls, and site access controls are respected; unsupported EME/DRM streams
              report clear errors instead of bypassing protections.
            </li>
            <li>
              ROOH SESSION VAULT &amp; ROOH CLOUD files remain client-encrypted before upload.
            </li>
          </ul>
        </div>

        <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="flex items-center gap-2 font-display font-semibold text-white mb-2">
            <Lock className="w-4 h-4 text-emerald-400" />
            <span>Data Retention &amp; Panic Schedule</span>
          </div>
          <ul className="space-y-2 text-xs text-zinc-400 leading-relaxed list-disc pl-4">
            <li>
              ROOH GHOST &amp; CLEAN ROOM: zero Time Machine snapshots, zero Mask cookies, max 15–30
              min TTL, immediate tab memory purge on close.
            </li>
            <li>
              ROOH TIME MACHINE: snapshots require explicit user save and expire automatically on TTL.
            </li>
            <li>
              ROOH SEARCH &amp; DEEP SEARCH: zero query persistence, zero IP headers forwarded.
            </li>
            <li>
              ROOH PANIC: immediately terminates active containers, revokes Bridge tickets, purges
              quarantine &amp; snapshots, and invalidates access tokens &amp; devices.
            </li>
          </ul>
        </div>

        <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="flex items-center gap-2 font-display font-semibold text-white mb-2">
            <Server className="w-4 h-4 text-emerald-400" />
            <span>Production Runtime Stack (Firefox + KasmVNC + SSRF Shield)</span>
          </div>
          <p className="text-xs text-zinc-400 leading-relaxed">
            This live workspace runs the full Express + WebSocket session gateway, SQLite
            persistence, SSRF isolation, Privacy Lens / Threat Radar analyzers, and WebAuthn P-256
            authenticators. Containerized production adds non-root Mozilla Firefox + PulseAudio +
            KasmVNC, PostgreSQL, and SearXNG via
            <span className="font-mono text-zinc-300"> docker-compose.yml</span>.
          </p>
        </div>

        <div className="p-5 rounded-xl border border-zinc-800 bg-[#111115]">
          <div className="flex items-center gap-2 font-display font-semibold text-white mb-2">
            <AlertCircle className="w-4 h-4 text-zinc-300" />
            <span>ROOH DOWNLOAD VAULT &amp; Mask Isolation</span>
          </div>
          <p className="text-xs text-zinc-400 leading-relaxed">
            Download Vault inspects SHA-256 hashes, PE/ELF/Mach-O/shebang magic bytes, and 25 MB
            limits before quarantine release. ROOH MASK isolates cookie profiles by domain scope.
          </p>
        </div>
      </div>
    </div>
  );
};
