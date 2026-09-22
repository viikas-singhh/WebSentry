"use client";

import React from "react";

interface WebSentryLogoProps {
  size?: number;
  className?: string;
  withText?: boolean;
  textClassName?: string;
}

export function WebSentryLogo({
  size = 32,
  className = "",
  withText = false,
  textClassName = "",
}: WebSentryLogoProps) {
  return (
    <div className={`inline-flex items-center gap-2.5 select-none ${className}`}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 100 100"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="flex-shrink-0 transition-transform duration-200 group-hover:scale-105"
      >
        {/* Top Broadcast Radar Arcs */}
        <path
          d="M 22 38 A 34 34 0 0 1 78 38"
          stroke="#FF0000"
          strokeWidth="4.5"
          strokeLinecap="round"
          className="transition-opacity duration-300 group-hover:opacity-100 opacity-90"
        />
        <path
          d="M 31 38 A 22 22 0 0 1 69 38"
          stroke="#FF0000"
          strokeWidth="4.5"
          strokeLinecap="round"
          className="transition-opacity duration-300 group-hover:opacity-100 opacity-95"
        />
        <path
          d="M 40 38 A 11 11 0 0 1 60 38"
          stroke="#FF0000"
          strokeWidth="4"
          strokeLinecap="round"
        />

        {/* Shield Outer Geometry */}
        <path
          d="M 50 34 L 75 42 C 75 66 50 86 50 86 C 50 86 25 66 25 42 Z"
          fill="#0F0F0F"
          stroke="#0F0F0F"
          strokeWidth="2"
          strokeLinejoin="round"
          strokeLinecap="round"
        />

        {/* Shield Inner Inset */}
        <path
          d="M 50 38 L 71 45 C 71 64 50 80 50 80 C 50 80 29 64 29 45 Z"
          fill="#1A1A1A"
        />

        {/* Center Vertical Divider */}
        <path d="M 50 38 V 80" stroke="#0F0F0F" strokeWidth="2.5" strokeLinecap="round" />

        {/* Stylized Sentry Chevron / W Monogram */}
        <path
          d="M 35 50 L 44 68 L 50 58 L 56 68 L 65 50"
          stroke="#FF0000"
          strokeWidth="4"
          strokeLinecap="round"
          strokeLinejoin="round"
          fill="none"
        />

        {/* Core Sentry Radar Dot */}
        <circle cx="50" cy="22" r="2.5" fill="#FF0000" />
      </svg>

      {withText && (
        <div className="flex items-baseline gap-1.5">
          <span
            className={`font-bold tracking-tight text-[#0F0F0F] leading-none ${
              textClassName || "text-[18px]"
            }`}
          >
            Web<span className="text-[#FF0000]">Sentry</span>
          </span>
          <span className="text-[10px] font-bold tracking-widest uppercase text-[#FF0000] bg-[#FF0000]/10 border border-[#FF0000]/20 px-1.5 py-0.5 rounded-full leading-none">
            20 SEC
          </span>
        </div>
      )}
    </div>
  );
}
