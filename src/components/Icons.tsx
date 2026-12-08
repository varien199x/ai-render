import React from 'react';

interface IconProps {
  size?: number;
}

const baseProps = (size: number): React.SVGProps<SVGSVGElement> => ({
  width: size,
  height: size,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.7,
  strokeLinecap: 'square',
  strokeLinejoin: 'miter',
  'aria-hidden': true,
});

/** 2-tone architectural Chiral brand mark (#eef4fb + #38bdf8) */
export const ChiralBrandMark = ({ size = 18 }: IconProps) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <polygon points="12,2 22,12 12,22 2,12" stroke="#eef4fb" strokeWidth="1.6" />
    <polygon points="12,2 22,12 12,12" fill="#38bdf8" fillOpacity="0.88" />
    <polygon points="2,12 12,12 12,22" fill="#eef4fb" fillOpacity="0.16" />
    <rect x="10.2" y="10.2" width="3.6" height="3.6" fill="#eef4fb" />
  </svg>
);

export const CornerBrackets: React.FC = () => (
  <>
    <span className="bk tl" aria-hidden="true" />
    <span className="bk tr" aria-hidden="true" />
    <span className="bk bl" aria-hidden="true" />
    <span className="bk br" aria-hidden="true" />
  </>
);

export const ShieldIcon = ({ size = 15 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 3l8 3v6.5L12 21l-8-8.5V6l8-3z" />
    <path d="M9 12l2 2 4-4.2" />
  </svg>
);

export const GraphIcon = ({ size = 15 }: IconProps) => (
  <svg {...baseProps(size)}>
    <rect x="3" y="4" width="4" height="4" />
    <rect x="17" y="4" width="4" height="4" />
    <rect x="10" y="16" width="4" height="4" />
    <path d="M7 6h10M6 8l5 8M18 8l-5 8" />
  </svg>
);

export const PlayIcon = ({ size = 14 }: IconProps) => (
  <svg {...baseProps(size)}>
    <polygon points="6,4 20,12 6,20" />
  </svg>
);

export const LogsIcon = ({ size = 15 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M4 6h16M4 12h16M4 18h10" />
  </svg>
);

export const KeyIcon = ({ size = 15 }: IconProps) => (
  <svg {...baseProps(size)}>
    <rect x="4" y="11" width="8" height="8" />
    <path d="M12 13l8-8M16 9l3 3M14 11l2.5 2.5" />
  </svg>
);

export const AlertIcon = ({ size = 15 }: IconProps) => (
  <svg {...baseProps(size)}>
    <polygon points="12,3 22,20 2,20" />
    <path d="M12 9v5M12 17v.5" />
  </svg>
);

export const CheckCircleIcon = ({ size = 15 }: IconProps) => (
  <svg {...baseProps(size)}>
    <rect x="3" y="3" width="18" height="18" />
    <path d="M8 12.2l2.6 2.6L16.2 9" />
  </svg>
);

export const DownloadIcon = ({ size = 14 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 3v12M7 10l5 5 5-5M4 20h16" />
  </svg>
);

export const UserIcon = ({ size = 14 }: IconProps) => (
  <svg {...baseProps(size)}>
    <rect x="8.5" y="4.5" width="7" height="7" />
    <path d="M4.5 20v-3.5L8 14h8l3.5 2.5V20" />
  </svg>
);

export const PlusIcon = ({ size = 14 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 5v14M5 12h14" />
  </svg>
);

export const RefreshIcon = ({ size = 14 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M20 11a8 8 0 1 0 2 5.3" />
    <path d="M20 4v7h-7" />
  </svg>
);
