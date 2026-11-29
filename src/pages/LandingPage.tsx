import React, { useState } from 'react';
import {
  Archive,
  ArrowRight,
  Globe,
  KeyRound,
  Lock,
  Search,
  Shield,
  ShieldAlert,
} from 'lucide-react';

interface LandingPageProps {
  onOpenAuth: (mode?: 'login' | 'register', targetTab?: 'vault' | 'browser') => void;
  onGuestSession: (targetTab?: 'vault' | 'browser') => Promise<void>;
  guestBusy: boolean;
}

export const LandingPage: React.FC<LandingPageProps> = ({
  onOpenAuth,
  onGuestSession,
  guestBusy,
}) => {
  const [heroImgFailed, setHeroImgFailed] = useState(false);

  return (
    <div className="min-h-screen bg-[#09090B] text-zinc-100 flex flex-col overflow-x-hidden">
      {/* Strict 3-zone Top Bar with single-line controls & safe-area awareness */}
      <header className="w-full border-b border-zinc-800/80 bg-[#09090B]/95 backdrop-blur-sm sticky top-0 z-30 pt-[max(0.5rem,env(safe-area-inset-top))]">
        <div className="max-w-[1320px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-3 sm:gap-8">
          <a
            href="#top"
            className="flex items-center gap-2.5 text-base sm:text-lg font-display font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            <span className="w-7 h-7 rounded-md bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400 shrink-0">
              <Shield className="w-4 h-4" />
            </span>
            <span>ROOH CLOUD</span>
          </a>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-zinc-400">
            <a href="#cloud-vault" className="hover:text-white transition-colors whitespace-nowrap">
              Cloud Vault
            </a>
            <a href="#zip-engine" className="hover:text-white transition-colors whitespace-nowrap">
              ROOH ZIP
            </a>
            <a href="#remote-browser" className="hover:text-white transition-colors whitespace-nowrap">
              Remote Browser
            </a>
            <a href="#limitations" className="hover:text-white transition-colors whitespace-nowrap">
              Zero-IP Policy
            </a>
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => onOpenAuth('login', 'vault')}
              className="px-3.5 py-2 rounded-lg border border-zinc-800 hover:border-zinc-600 text-xs sm:text-sm font-medium text-zinc-200 whitespace-nowrap"
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => onOpenAuth('register', 'vault')}
              className="px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-xs sm:text-sm transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5"
            >
              <span>Create ROOH ID</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </header>

      <main id="top" className="flex-1">
        {/* Hero Split */}
        <section className="max-w-[1320px] mx-auto px-4 sm:px-6 pt-10 pb-14 lg:pt-16 lg:pb-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center">
              <div className="text-xs font-mono text-zinc-400 mb-4 flex flex-wrap items-center gap-2">
                <span className="text-emerald-400 font-medium">ROOH EMPIRE</span>
                <span aria-hidden="true">·</span>
                <span>ROOH CLOUD V1.0 + BROWSER</span>
                <span aria-hidden="true">·</span>
                <span>Zero IP Tracking</span>
              </div>

              <h1 className="font-display font-bold tracking-tight text-white text-3xl sm:text-5xl leading-[1.1] max-w-2xl [text-wrap:balance]">
                Your digital world belongs to you.
              </h1>

              <p className="mt-5 text-base sm:text-lg text-zinc-400 leading-relaxed max-w-xl">
                Independent zero-knowledge encrypted cloud storage powered by Argon2id &amp;
                XChaCha20-Poly1305, bidirectional ROOH ZIP archive encryption, and an isolated
                remote cloud browser under your own public ROOH ID.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={() => onOpenAuth('register', 'vault')}
                  className="inline-flex items-center gap-2 px-5 py-3 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-zinc-950 font-semibold text-sm transition-colors whitespace-nowrap shrink-0"
                >
                  <Lock className="w-4 h-4" />
                  <span>Create ROOH ID</span>
                  <ArrowRight className="w-4 h-4" />
                </button>

                <button
                  type="button"
                  onClick={() => onOpenAuth('login', 'vault')}
                  className="inline-flex items-center gap-2 px-5 py-3 rounded-lg border border-zinc-700 hover:border-zinc-500 bg-zinc-900/70 text-zinc-200 font-medium text-sm transition-colors whitespace-nowrap shrink-0"
                >
                  <KeyRound className="w-4 h-4 text-emerald-400" />
                  <span>Sign In</span>
                </button>

                <button
                  type="button"
                  onClick={() => onGuestSession('browser')}
                  disabled={guestBusy}
                  className="inline-flex items-center gap-2 px-4 py-3 rounded-lg border border-zinc-800 hover:border-emerald-500/40 text-zinc-300 font-medium text-sm transition-colors whitespace-nowrap shrink-0 disabled:opacity-60"
                >
                  <Globe className="w-4 h-4 text-emerald-400" />
                  <span>{guestBusy ? 'Opening Guest...' : 'Try as Guest'}</span>
                </button>
              </div>

              <div className="mt-8 pt-6 border-t border-zinc-800/80 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
                <div>
                  <div className="text-zinc-500">Vault Cipher</div>
                  <div className="mt-1 font-medium text-zinc-200">XChaCha20 + Argon2id</div>
                </div>
                <div>
                  <div className="text-zinc-500">Telemetry Policy</div>
                  <div className="mt-1 font-medium text-zinc-200">Zero IP &amp; Zero Query Logs</div>
                </div>
                <div>
                  <div className="text-zinc-500">Cloud Browser</div>
                  <div className="mt-1 font-medium text-zinc-200">Shields · Bangs · Privacy Route</div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6 flex">
              <div className="relative w-full rounded-xl overflow-hidden border border-zinc-800 bg-zinc-950 min-h-[260px] lg:min-h-[380px] flex items-center justify-center">
                {!heroImgFailed ? (
                  <img
                    src="/src/assets/images/rooh_browser_gateway_hero_1795885343675.jpg"
                    alt="ROOH CLOUD and Remote Browser isolated cryptographic suite"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="p-8 text-center">
                    <Shield className="w-10 h-10 text-emerald-400 mx-auto mb-3" />
                    <div className="font-display font-semibold text-zinc-200">
                      ROOH CLOUD &amp; Remote Gateway
                    </div>
                  </div>
                )}
                <div className="absolute inset-x-0 bottom-0 p-4 sm:p-5 bg-gradient-to-t from-black/90 via-black/60 to-transparent">
                  <div className="text-xs font-mono text-zinc-300 flex flex-wrap items-center gap-2">
                    <span className="text-emerald-400">Zero-Knowledge Storage</span>
                    <span aria-hidden="true">·</span>
                    <span>ROOH ZIP Engine</span>
                    <span aria-hidden="true">·</span>
                    <span>Remote Isolated Browser</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Architecture Grid */}
        <section id="cloud-vault" className="border-t border-zinc-800/80 py-14 sm:py-16">
          <div className="max-w-[1320px] mx-auto px-4 sm:px-6">
            <div className="max-w-2xl mb-10">
              <h2 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-white">
                01. Unified ROOH CLOUD + ROOH BROWSER Architecture
              </h2>
              <p className="mt-2 text-sm sm:text-base text-zinc-400">
                Your files are encrypted before leaving your device, while untrusted web pages
                execute inside isolated remote containers away from your local OS.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5">
              <div className="p-5 rounded-xl border border-zinc-800 bg-zinc-900/40">
                <Lock className="w-5 h-5 text-emerald-400 mb-3" />
                <h3 className="font-display font-semibold text-white text-base">
                  Zero-Knowledge Vault
                </h3>
                <p className="mt-2 text-sm text-zinc-400 leading-relaxed">
                  Separate ROOH Encryption Identity via Argon2id. Every file uses a unique DEK and
                  4 KB padding—server stores opaque IDs only.
                </p>
              </div>

              <div id="zip-engine" className="p-5 rounded-xl border border-zinc-800 bg-zinc-900/40">
                <Archive className="w-5 h-5 text-emerald-400 mb-3" />
                <h3 className="font-display font-semibold text-white text-base">ROOH ZIP Engine</h3>
                <p className="mt-2 text-sm text-zinc-400 leading-relaxed">
                  Local safe extraction with path-traversal &amp; ZIP-bomb blocks, individual file
                  encryption, .rooh.zip export, and offline restoration.
                </p>
              </div>

              <div id="remote-browser" className="p-5 rounded-xl border border-zinc-800 bg-zinc-900/40">
                <Globe className="w-5 h-5 text-emerald-400 mb-3" />
                <h3 className="font-display font-semibold text-white text-base">
                  Remote Cloud Browser
                </h3>
                <p className="mt-2 text-sm text-zinc-400 leading-relaxed">
                  Identity-gated container browsing with private-IP SSRF isolation, Privacy &amp;
                  Direct routing, real-time diagnostics, and ephemeral sessions.
                </p>
              </div>

              <div className="p-5 rounded-xl border border-zinc-800 bg-zinc-900/40">
                <Search className="w-5 h-5 text-emerald-400 mb-3" />
                <h3 className="font-display font-semibold text-white text-base">
                  ROOH SEARCH &amp; GUARD
                </h3>
                <p className="mt-2 text-sm text-zinc-400 leading-relaxed">
                  No-log privacy search paired with authoritative device management, ECDSA passkeys,
                  and instant session termination.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* Honest Security Boundaries */}
        <section id="limitations" className="border-t border-zinc-800/80 py-14 sm:py-16 bg-zinc-950/60">
          <div className="max-w-[1320px] mx-auto px-4 sm:px-6">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
              <div className="lg:col-span-5">
                <div className="flex items-center gap-2 text-xs font-mono text-amber-400 mb-2">
                  <ShieldAlert className="w-4 h-4" />
                  <span>Independent Identity &amp; Trust Separation</span>
                </div>
                <h2 className="font-display text-2xl font-bold text-white">
                  02. Clear Security Boundaries
                </h2>
                <p className="mt-3 text-sm text-zinc-400 leading-relaxed">
                  ROOH ID authentication opens your workspace session, but never unlocks your Cloud
                  Vault Master Key.
                </p>
              </div>

              <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4 text-sm text-zinc-300">
                <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-900/30">
                  <div className="font-semibold text-white mb-1">Vault Zero-Knowledge Guarantee</div>
                  <p className="text-zinc-400 text-xs leading-relaxed">
                    Filenames, extensions, MIME types, folder trees, and payloads are encrypted on
                    your device before hitting the backend API.
                  </p>
                </div>
                <div className="p-4 rounded-lg border border-zinc-800 bg-zinc-900/30">
                  <div className="font-semibold text-white mb-1">Remote Browser Scope</div>
                  <p className="text-zinc-400 text-xs leading-relaxed">
                    Remote browser containers fetch public URLs server-side by design so untrusted
                    scripts never execute on your own phone or laptop.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-zinc-800/80 py-6 px-4 sm:px-6">
        <div className="max-w-[1320px] mx-auto flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 text-xs text-zinc-500">
          <div>ROOH CLOUD V1.0 &amp; ROOH BROWSER · ROOH EMPIRE · Founder: kaptirooh</div>
          <div>&ldquo;Your files. Your identity. Your keys. Your ROOH.&rdquo;</div>
        </div>
      </footer>
    </div>
  );
};
