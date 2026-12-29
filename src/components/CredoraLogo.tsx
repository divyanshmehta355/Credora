interface CredoraLogoProps {
  size?: number;
  className?: string;
}

/**
 * Credora brandmark: minimal precision vault-dial "C" built from two concentric arcs
 * with an open right aperture and a centered keystone dot.
 */
export function CredoraLogo({ size = 24, className = "" }: CredoraLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M23.07 8.93A10 10 0 1 0 23.07 23.07"
        stroke="currentColor"
        strokeWidth="4.2"
        strokeLinecap="butt"
      />
      <path
        d="M19.89 12.11A5.5 5.5 0 1 0 19.89 19.89"
        stroke="currentColor"
        strokeWidth="2.1"
        strokeLinecap="butt"
        opacity="0.45"
      />
      <circle cx="24" cy="16" r="2.2" fill="currentColor" />
    </svg>
  );
}
