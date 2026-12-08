import React from 'react';

interface WadjetLogoProps {
  size?: number;
  className?: string;
}

export const WadjetLogo: React.FC<WadjetLogoProps> = ({ size = 32, className = '' }) => (
  <svg
    width={size}
    height={size}
    viewBox="0 0 128 128"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    <defs>
      <linearGradient
        id="wadjetShieldBorder"
        x1="64"
        y1="8"
        x2="64"
        y2="120"
        gradientUnits="userSpaceOnUse"
      >
        <stop offset="0%" stopColor="#10B981" />
        <stop offset="100%" stopColor="#0F766E" />
      </linearGradient>
      <linearGradient
        id="wadjetShieldFill"
        x1="64"
        y1="16"
        x2="64"
        y2="112"
        gradientUnits="userSpaceOnUse"
      >
        <stop offset="0%" stopColor="#16284A" />
        <stop offset="100%" stopColor="#0B1221" />
      </linearGradient>
    </defs>
    {/* Outer Shield */}
    <path
      d="M64 8C48 15 30 19 16 20V63C16 91 37 110 64 120C91 110 112 91 112 63V20C98 19 80 15 64 8Z"
      fill="url(#wadjetShieldFill)"
      stroke="url(#wadjetShieldBorder)"
      strokeWidth="7"
      strokeLinejoin="round"
    />
    {/* Eye of Horus (Wedjat) Brow */}
    <path
      d="M32 42C44 33 56 31 66 32C78 33 88 37 96 42"
      stroke="#34D399"
      strokeWidth="4.5"
      strokeLinecap="round"
    />
    {/* Almond Eye */}
    <path
      d="M34 57C43 45 53 40 64 40C75 40 85 45 94 57C85 69 75 74 64 74C53 74 43 69 34 57Z"
      stroke="#34D399"
      strokeWidth="5"
      strokeLinejoin="round"
    />
    {/* Iris & Pupil */}
    <circle cx="64" cy="57" r="9.5" fill="#10B981" />
    <circle cx="64" cy="57" r="4" fill="#ECFEFF" />
    {/* Wedjat Vertical Tear Drop */}
    <path d="M64 74V94" stroke="#34D399" strokeWidth="4.5" strokeLinecap="round" />
    {/* Wedjat Falcon Cheek Spiral */}
    <path
      d="M73 73C78 82 86 88 92 86C96 84 96 79 91 78"
      stroke="#10B981"
      strokeWidth="4.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    {/* Left Tail Accent */}
    <path d="M34 57L26 62" stroke="#34D399" strokeWidth="4" strokeLinecap="round" />
  </svg>
);
