// Authored line icons on a 20px grid, one stroke weight; decorative unless given a label.

const PATHS = {
  runs: "M4 5h12M4 10h12M4 15h7",
  plus: "M10 4v12M4 10h12",
  settings:
    "M10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Zm6.2-1.6.9.7-1.5 2.6-1.1-.4a5.6 5.6 0 0 1-1.6.9l-.2 1.2h-3l-.2-1.2a5.6 5.6 0 0 1-1.6-.9l-1.1.4-1.5-2.6.9-.7a5.7 5.7 0 0 1 0-1.8l-.9-.7 1.5-2.6 1.1.4a5.6 5.6 0 0 1 1.6-.9l.2-1.2h3l.2 1.2c.6.2 1.1.5 1.6.9l1.1-.4 1.5 2.6-.9.7a5.7 5.7 0 0 1 0 1.8Z",
  check: "m4.5 10.5 3.5 3.5 7.5-8",
  cross: "m5.5 5.5 9 9m0-9-9 9",
  alert: "M10 3.5 17.5 16.5h-15L10 3.5Zm0 5v3.5m0 2.2v.3",
  clock: "M10 17a7 7 0 1 0 0-14 7 7 0 0 0 0 14Zm0-10.5V10l2.5 1.5",
  dash: "M5 10h10",
  arrow: "M4 10h11m-4.5-4.5L15 10l-4.5 4.5",
  back: "M16 10H5m4.5-4.5L5 10l4.5 4.5",
  external: "M11 4h5v5m0-5-7 7M14 12v4H4V6h4",
  download: "M10 3.5v9m-4-4 4 4 4-4M4 15.5h12",
  lock: "M6 9V6.5a4 4 0 0 1 8 0V9M5 9h10v8H5V9Z",
  gate: "M4 17V5.5a6 6 0 0 1 12 0V17M4 11h12",
  copy: "M7 7V4h9v9h-3M4 7h9v9H4V7Z",
  search: "M9 15a6 6 0 1 0 0-12 6 6 0 0 0 0 12Zm4.5-1.5L17 17",
  ai: "M10 3v2m0 10v2M3 10h2m10 0h2M6 6l1.4 1.4m5.2 5.2L14 14m0-8-1.4 1.4m-5.2 5.2L6 14m4-6.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5Z",
  file: "M5 3h6.5L15 6.5V17H5V3Zm6 0v4h4",
  branch: "M6 4v12m0-6c5 0 8-1.5 8-6m0 0a1.5 1.5 0 1 0 0 .1M6 16a1.5 1.5 0 1 0 0 .1",
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, label, size = 18 }: { name: IconName; label?: string; size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 20 20"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.7}
      strokeLinecap="round"
      strokeLinejoin="round"
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
      focusable="false"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
