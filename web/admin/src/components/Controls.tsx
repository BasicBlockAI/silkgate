import { useEffect, useId, useLayoutEffect, useRef, useState } from "preact/hooks";
import type { AdminLocaleMessages } from "../i18n/types";

const paths = {
  overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  studio: "M3 7h4m4 0h10M3 17h10m4 0h4 M7 5h4v4H7z M13 15h4v4h-4z",
  sun: "M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5",
  moon: "M20.8 14A9.1 9.1 0 0 1 10 3.2 9 9 0 1 0 20.8 14Z",
  exit: "M10 4H4v16h6m5-13 5 5-5 5m5-5H9",
  refresh: "M20 10a8 8 0 1 0-.7 6M20 4v6h-6",
  pause: "M7 5h3v14H7zM14 5h3v14h-3z",
  play: "M6 4v16l13-8z",
  eye: "M2 12q10-16 20 0-10 16-20 0ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  hidden: "M3 3l18 18M9 5q7-2 13 7l-3 4M5 8l-3 4q6 9 13 7",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2",
  user: "M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21v-1a8 5 0 0 1 16 0v1",
  users: "M13 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0M2 20v-1a7 4 0 0 1 14 0v1 M17 4a4 4 0 0 1 0 8m2 3a5 5 0 0 1 3 5",
  shield: "M12 2 4 5v6q0 7 8 11 8-4 8-11V5zM8.5 11.5l2.5 2.5 5-5",
  terminal: "m4 6 6 6-6 6m9 0h7",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  up: "m6 15 6-6 6 6",
  close: "M6 6l12 12M18 6 6 18",
  copy: "M9 9h11v12H9zM15 6V3H4v12h2",
  check: "m5 12 4 4L19 6",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0m-2 5 6 6",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
  robot: "M5 7h14q2 0 2 2v9q0 2-2 2H5q-2 0-2-2V9q0-2 2-2M12 3v4M9 12v3m6-3v3M1 12v3m22-3v3",
  globe: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3q-8 9 0 18 8-9 0-18Z",
  network: "M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM5 16v-4h14v4m-7-4V8",
  route: "M3 4h18v6H3zM3 14h18v6H3zM7 7h1m-1 10h1",
  file: "M5 2h9l5 5v15H5zM14 2v6h5M9 12h6m-6 4h4",
  plus: "M12 4v16M4 12h16",
  trash: "M3 6h18M9 3h6m3 3-1 15H7L6 6m4 4v7m4-7v7",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5",
  link: "M9 14l6-6m-4-1 2-2a5 5 0 1 1 7 7l-3 3m-6 3-1 1a5 5 0 0 1-7-7l4-4",
  sparkle: "M10 3q0 9 8 9-8 0-8 9 0-9-8-9 8 0 8-9ZM19 2v6m-3-3h6",
  code: "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  layers: "M3 5h18v3.2H3zM5.5 10.4h13v3.2h-13zM8 15.8h8V19H8z",
  ban: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M6 6l12 12",
  mail: "M2 5h20v14H2zM2 6l10 8 10-8",
  flag: "M5 3v18M5 4h13l-2.5 4L18 12H5",
};

export type IconName = keyof typeof paths;

export function Icon({ name, size = 16 }: { name: IconName; size?: number }) {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.8"
      stroke-linecap="round"
      stroke-linejoin="round"
    >
      <path d={paths[name]} />
    </svg>
  );
}

export function Mark({ size = 34 }: { size?: number }) {
  const uid = useId();
  return (
    <svg aria-hidden="true" width={size} height={size} viewBox="0 0 36 36" fill="none">
      <defs>
        <linearGradient id={`${uid}-bg`} x1="18" y1="0" x2="18" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#111C33" />
          <stop offset="1" stop-color="#090E1A" />
        </linearGradient>
        <linearGradient id={`${uid}-arch`} x1="8" y1="5.5" x2="27.5" y2="28" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#93C5FD" />
          <stop offset="0.5" stop-color="#4F7CFF" />
          <stop offset="1" stop-color="#4338CA" />
        </linearGradient>
        <linearGradient id={`${uid}-portal`} x1="18" y1="10" x2="18" y2="27.5" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#38BDF8" stop-opacity="0.24" />
          <stop offset="1" stop-color="#38BDF8" stop-opacity="0.02" />
        </linearGradient>
        <linearGradient id={`${uid}-silk`} x1="13" y1="31" x2="21" y2="12.5" gradientUnits="userSpaceOnUse">
          <stop offset="0" stop-color="#10B981" />
          <stop offset="0.55" stop-color="#34D399" />
          <stop offset="1" stop-color="#7DD3FC" />
        </linearGradient>
      </defs>
      <rect width="36" height="36" rx="9" fill={`url(#${uid}-bg)`} />
      <rect x="0.5" y="0.5" width="35" height="35" rx="8.5" stroke="#94A3B8" stroke-opacity="0.22" stroke-width="1" />
      <path d="M12.3 27.2V16a5.7 5.7 0 0 1 11.4 0v11.2H12.3Z" fill={`url(#${uid}-portal)`} />
      <path
        fill-rule="evenodd"
        clip-rule="evenodd"
        d="M18 5.8C12.31 5.8 7.7 10.41 7.7 16.1V25.6C7.7 26.87 8.73 27.9 10 27.9C11.27 27.9 12.3 26.87 12.3 25.6V16.1C12.3 12.95 14.85 10.4 18 10.4C21.15 10.4 23.7 12.95 23.7 16.1V25.6C23.7 26.87 24.73 27.9 26 27.9C27.27 27.9 28.3 26.87 28.3 25.6V16.1C28.3 10.41 23.69 5.8 18 5.8Z"
        fill={`url(#${uid}-arch)`}
      />
      <path
        d="M12.4 29.8C12.2 27.3 14.3 25.6 17.3 24.3C20.1 23.1 20.7 21.7 18.3 20.2C15.4 18.5 15.4 15.6 19.8 13C20.5 12.6 21.3 13.4 20.6 14C17.9 16.3 18.2 17.7 20.8 19.2C23.8 21 23.2 24.1 19.1 25.9C16.4 27.1 15.2 28.3 15.2 29.9C15.2 30.8 14.5 31.4 13.7 31.4C12.9 31.4 12.4 30.7 12.4 29.8Z"
        fill={`url(#${uid}-silk)`}
      />
    </svg>
  );
}

export function HelpTip({ label, text }: { label: string; text: string }) {
  const id = useId();
  const anchor = useRef<HTMLSpanElement>(null);
  const card = useRef<HTMLSpanElement>(null);
  const [mode, setMode] = useState<"hover" | "focus" | "pinned" | null>(null);
  const open = mode !== null;

  useLayoutEffect(() => {
    const trigger = anchor.current;
    const tip = card.current;
    if (!open || !trigger || !tip) return;

    const position = () => {
      const bounds = trigger.getBoundingClientRect();
      const { clientWidth, clientHeight } = document.documentElement;
      if (bounds.bottom < 0 || bounds.top > clientHeight) {
        setMode(null);
        return;
      }
      const margin = 12;
      const left = bounds.left + (bounds.width - tip.offsetWidth) / 2;
      const above = bounds.top - tip.offsetHeight;
      const belowFits = bounds.bottom + tip.offsetHeight <= clientHeight - margin;
      const top = belowFits || above < margin ? bounds.bottom : above;
      tip.style.left = `${Math.max(margin, Math.min(left, clientWidth - tip.offsetWidth - margin))}px`;
      tip.style.top = `${Math.max(margin, Math.min(top, clientHeight - tip.offsetHeight - margin))}px`;
    };
    const dismissOutside = (event: PointerEvent) => {
      if (!event.composedPath().includes(trigger)) setMode(null);
    };
    const escape = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMode(null);
    };
    position();
    window.addEventListener("resize", position);
    window.addEventListener("scroll", position, true);
    document.addEventListener("pointerdown", dismissOutside, true);
    document.addEventListener("keydown", escape);
    return () => {
      window.removeEventListener("resize", position);
      window.removeEventListener("scroll", position, true);
      document.removeEventListener("pointerdown", dismissOutside, true);
      document.removeEventListener("keydown", escape);
    };
  }, [open, text]);

  return (
    <span
      class="help-tip"
      ref={anchor}
      onPointerEnter={(event) => {
        if (event.pointerType !== "touch") setMode((current) => current ?? "hover");
      }}
      onPointerLeave={() => setMode((current) => current === "hover" ? null : current)}
    >
      <button
        type="button"
        class="help-tip-btn"
        aria-label={label}
        aria-expanded={open}
        aria-describedby={id}
        onFocus={() => setMode("focus")}
        onBlur={() => setMode(null)}
        onClick={() => setMode((current) => current === "pinned" ? null : "pinned")}
      >
        ?
      </button>
      <span ref={card} class="help-tip-card" id={id} role="tooltip" hidden={!open}>
        <span>{text}</span>
      </span>
    </span>
  );
}

interface CopyProps {
  value: string;
  label?: string;
  messages: AdminLocaleMessages;
  compact?: boolean;
}

export function CopyButton({ value, label, messages, compact }: CopyProps) {
  const [state, setState] = useState<"copied" | "copyFailed" | null>(null);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("copyFailed");
    }
  };
  useEffect(() => {
    if (!state) return;
    const timer = setTimeout(() => setState(null), 2400);
    return () => clearTimeout(timer);
  }, [state]);

  const text = state ? messages.ui[state] : label || messages.ui.copy;
  return (
    <button
      type="button"
      class={compact ? "icon-button" : "btn"}
      title={text}
      aria-label={text}
      aria-live="polite"
      onClick={copy}
    >
      <Icon name={state === "copied" ? "check" : "copy"} />
      {(!compact || state === "copyFailed") && text}
    </button>
  );
}
