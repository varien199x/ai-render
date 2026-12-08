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
  strokeWidth: 1.8,
  strokeLinecap: 'round',
  strokeLinejoin: 'round',
  'aria-hidden': true,
});

export const ShieldIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 3l7 3v6c0 4.5-3 7.7-7 9-4-1.3-7-4.5-7-9V6l7-3z" />
    <path d="M9.5 12l1.8 1.8L15 10" />
  </svg>
);

export const GraphIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <circle cx="5" cy="6" r="2.2" />
    <circle cx="19" cy="6" r="2.2" />
    <circle cx="12" cy="18" r="2.2" />
    <path d="M7 7.2l3.8 8.8M17 7.2l-3.8 8.8M7.2 6h9.6" />
  </svg>
);

export const PlayIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <polygon points="6,4 20,12 6,20" />
  </svg>
);

export const LogsIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M4 6h16M4 12h16M4 18h10" />
  </svg>
);

export const KeyIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <circle cx="8" cy="15" r="4" />
    <path d="M10.9 12.1L20 3M16 7l3 3M14 9l2.5 2.5" />
  </svg>
);

export const AlertIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 3L2.5 20h19L12 3z" />
    <path d="M12 9v5M12 17.2h.01" />
  </svg>
);

export const CheckCircleIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <circle cx="12" cy="12" r="9" />
    <path d="M8.5 12.2l2.3 2.3 4.8-5" />
  </svg>
);

export const DownloadIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 3v12M7 10l5 5 5-5M4 20h16" />
  </svg>
);

export const UserIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <circle cx="12" cy="8" r="3.5" />
    <path d="M5 20c1.5-3.5 4.2-5 7-5s5.5 1.5 7 5" />
  </svg>
);

export const PlusIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M12 5v14M5 12h14" />
  </svg>
);

export const RefreshIcon = ({ size = 16 }: IconProps) => (
  <svg {...baseProps(size)}>
    <path d="M20 11a8 8 0 1 0 2 5.3" />
    <path d="M20 4v7h-7" />
  </svg>
);
