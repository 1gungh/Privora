import React from "react";

export default function PrivoraLogo({ size = 38, showTag = true }) {
  return (
    <span className="logo-lockup">
      <svg
        width={size}
        height={size}
        viewBox="0 0 64 64"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
        className="logo-svg"
      >
        <defs>
          <linearGradient id="pvBg" x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#4F46E5" />
            <stop offset="58%" stopColor="#6366F1" />
            <stop offset="100%" stopColor="#06B6D4" />
          </linearGradient>
        </defs>
        <rect x="4" y="4" width="56" height="56" rx="16" fill="url(#pvBg)" />
        <path
          d="M32 14L47 22.5V39.5L32 48L17 39.5V22.5L32 14Z"
          stroke="rgba(255,255,255,0.5)"
          strokeWidth="2.2"
          fill="rgba(255,255,255,0.12)"
        />
        <circle cx="32" cy="27" r="4.5" fill="#FFFFFF" />
        <path d="M30 30.5H34L35 39H29L30 30.5Z" fill="#FFFFFF" />
        <circle cx="32" cy="14" r="3.4" fill="#34D399" stroke="#FFFFFF" strokeWidth="1.4" />
        <circle cx="47" cy="23" r="3.4" fill="#34D399" stroke="#FFFFFF" strokeWidth="1.4" />
        <circle cx="17" cy="39" r="3.4" fill="#34D399" stroke="#FFFFFF" strokeWidth="1.4" />
        <circle cx="47" cy="39" r="2.7" fill="rgba(255,255,255,0.4)" />
        <circle cx="17" cy="23" r="2.7" fill="rgba(255,255,255,0.4)" />
      </svg>
      <span className="logo-text-wrap">
        <span className="brand-font logo-wordmark">PRIVORA</span>
        {showTag && <span className="logo-sub">Threshold Vault</span>}
      </span>
    </span>
  );
}
