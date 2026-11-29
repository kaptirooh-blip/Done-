import React from 'react';

interface RoohLogoProps {
  size?: number;
  showText?: boolean;
  subtitle?: string;
  className?: string;
  onClick?: () => void;
}

export const RoohLogo: React.FC<RoohLogoProps> = ({
  size = 32,
  showText = true,
  subtitle = 'BROWSER',
  className = '',
  onClick,
}) => {
  return (
    <div
      onClick={onClick}
      className={`inline-flex items-center gap-2.5 select-none ${onClick ? 'cursor-pointer' : ''} ${className}`}
    >
      {/* High-Performance Vector Emblem */}
      <div
        style={{ width: size, height: size }}
        className="relative shrink-0 flex items-center justify-center group"
      >
        <svg
          viewBox="0 0 100 100"
          className="w-full h-full drop-shadow-[0_0_12px_rgba(16,185,129,0.35)] transition-transform duration-300 group-hover:scale-105"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <defs>
            <linearGradient id="roohShieldBg" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#14191f" />
              <stop offset="50%" stopColor="#090d10" />
              <stop offset="100%" stopColor="#040608" />
            </linearGradient>

            <linearGradient id="roohEmeraldGlow" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#34d399" />
              <stop offset="50%" stopColor="#10b981" />
              <stop offset="100%" stopColor="#059669" />
            </linearGradient>

            <linearGradient id="roohCyanAccent" x1="0%" y1="100%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#06b6d4" />
              <stop offset="100%" stopColor="#10b981" />
            </linearGradient>

            <filter id="roohNeonGlow" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="3" result="blur" />
              <feComposite in="SourceGraphic" in2="blur" operator="over" />
            </filter>
          </defs>

          {/* Hexagonal Shield Container */}
          <path
            d="M50 4 L88 24 L88 70 L50 96 L12 70 L12 24 Z"
            fill="url(#roohShieldBg)"
            stroke="url(#roohEmeraldGlow)"
            strokeWidth="3.5"
            strokeLinejoin="round"
          />

          {/* Inner Geometric Shield Accent */}
          <path
            d="M50 14 L80 30 L80 65 L50 86 L20 65 L20 30 Z"
            fill="none"
            stroke="#10b981"
            strokeWidth="1.2"
            strokeOpacity="0.3"
            strokeDasharray="4 2"
          />

          {/* Stylized ROOH 'R' Monogram + Orbital Privacy Loop */}
          <g filter="url(#roohNeonGlow)">
            {/* Left Vertical Spine */}
            <path
              d="M36 28 L36 72"
              stroke="url(#roohCyanAccent)"
              strokeWidth="7"
              strokeLinecap="round"
            />

            {/* Upper Loop of 'R' */}
            <path
              d="M36 28 H56 C65 28 71 34 71 42 C71 50 65 55 56 55 H36"
              stroke="url(#roohEmeraldGlow)"
              strokeWidth="7"
              strokeLinecap="round"
              strokeLinejoin="round"
            />

            {/* Dynamic Angled Leg of 'R' */}
            <path
              d="M51 53 L69 72"
              stroke="url(#roohCyanAccent)"
              strokeWidth="7"
              strokeLinecap="round"
            />

            {/* Center Orbital Core Dot */}
            <circle cx="50" cy="42" r="3.5" fill="#6ee7b7" />
          </g>

          {/* Outer Orbital Privacy Ring Indicator */}
          <circle
            cx="50"
            cy="50"
            r="44"
            fill="none"
            stroke="url(#roohEmeraldGlow)"
            strokeWidth="1"
            strokeOpacity="0.4"
            strokeDasharray="8 6"
          />
        </svg>
      </div>

      {/* Brand Typography */}
      {showText && (
        <div className="flex flex-col leading-none">
          <div className="flex items-center gap-1.5">
            <span className="font-display font-extrabold tracking-wider text-white text-base sm:text-lg">
              ROOH
            </span>
            <span className="text-[10px] font-mono font-bold tracking-widest text-emerald-400 bg-emerald-950/80 border border-emerald-500/40 px-1.5 py-0.5 rounded shadow-sm">
              {subtitle}
            </span>
          </div>
          <span className="text-[9px] font-mono tracking-widest text-zinc-500 uppercase mt-0.5">
            Zero-Trace Cloud Engine
          </span>
        </div>
      )}
    </div>
  );
};
