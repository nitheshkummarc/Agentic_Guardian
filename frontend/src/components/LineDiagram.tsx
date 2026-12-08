// The run line: every step and gate as a station on one track, filled as it finishes; each links to its page.

import { useEffect, useRef } from "react";
import { NavLink, useLocation } from "react-router";
import type { StepLine } from "../api/types";
import { STATIONS, type StationKey, type StationState } from "../lib/flow";
import s from "./LineDiagram.module.css";

const STATE_WORDS: Record<StationState, string> = {
  pending: "not reached",
  running: "running now",
  ok: "done",
  warn: "needs a look",
  failed: "failed",
  skipped: "not run",
  open: "waiting for you",
  cleared: "approved",
  blocked: "waiting on an earlier step",
  off: "off",
};

/** One-line digest under a station: the count that matters most for that step. */
function digest(key: StationKey, line: StepLine | undefined): string {
  const c = line?.counts;
  if (!c) return "";
  const pick: Partial<Record<StationKey, [string, string]>> = {
    s1: ["manifests", "manifests"],
    s2: ["components", "components"],
    s3: ["vulns", "vulns"],
    s4: ["band_high", "high"],
    plans: ["actionable", "plans"],
    s5: ["calls", "AI calls"],
    s8: ["files", "files"],
  };
  const p = pick[key];
  if (!p || c[p[0]] === undefined) return "";
  return `${(c[p[0]] ?? 0).toLocaleString("en")} ${p[1]}`;
}

export function LineDiagram({
  states,
  steps,
  gateNotes,
  compact = false,
}: {
  states: Record<StationKey, StationState>;
  steps: Partial<Record<string, StepLine>>;
  gateNotes: Partial<Record<StationKey, string>>;
  compact?: boolean;
}) {
  // On narrow screens the line scrolls; bring the current page's station into view.
  const wrap = useRef<HTMLElement>(null);
  const { pathname } = useLocation();
  useEffect(() => {
    const box = wrap.current;
    const here = box?.querySelector<HTMLElement>(`.${s.here}`);
    if (!box || !here || box.scrollWidth <= box.clientWidth) return;
    const b = box.getBoundingClientRect();
    const h = here.getBoundingClientRect();
    box.scrollLeft += h.left + h.width / 2 - (b.left + b.width / 2);
  }, [pathname]);
  return (
    <nav ref={wrap} aria-label="Run steps" className={`${s.wrap} ${compact ? s.compact : ""}`}>
      <ol className={s.line}>
        {STATIONS.map((st) => {
          const state = states[st.key];
          const note = st.gate ? gateNotes[st.key] ?? "" : digest(st.key, steps[st.key]);
          return (
            <li key={st.key} className={`${s.station} ${s[state]} ${st.gate ? s.gate : ""}`}>
              <NavLink
                to={st.path}
                className={({ isActive }) => `${s.hit} ${isActive ? s.here : ""}`}
                aria-label={`${st.label}: ${STATE_WORDS[state]}${note ? `, ${note}` : ""}`}
                title={compact ? `${STATE_WORDS[state]}${note ? `, ${note}` : ""}` : undefined}
              >
                <span className={s.node} aria-hidden>
                  {st.gate ? <span className={s.lamp} /> : null}
                </span>
                <span className={s.name}>{st.label}</span>
                {compact ? null : <span className={s.note}>{note || STATE_WORDS[state]}</span>}
              </NavLink>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
