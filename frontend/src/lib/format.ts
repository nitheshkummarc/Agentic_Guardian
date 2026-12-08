// Display helpers: durations, counts, dates, purls, hashes and severity words.

import type { Band, Severity } from "../api/types";

export function seconds(s: number | undefined): string {
  if (s === undefined) return "";
  if (s < 1) return "under 1 s";
  if (s < 60) return `${Math.round(s)} s`;
  const m = Math.floor(s / 60);
  const r = Math.round(s % 60);
  return r ? `${m} min ${r} s` : `${m} min`;
}

export function count(n: number | undefined, one: string, many = `${one}s`): string {
  const v = n ?? 0;
  return `${v.toLocaleString("en")} ${v === 1 ? one : many}`;
}

/** Format a run id or ISO time as a local date and time. */
export function when(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en", { dateStyle: "medium", timeStyle: "short" });
}

/** Split a purl into its package name and version, decoding %40 and friends. */
export function purlParts(purl: string): { type: string; name: string; version: string | null } {
  const m = /^pkg:([^/]+)\/(.+?)(?:@([^?#]+))?(?:[?#].*)?$/.exec(purl);
  if (!m) return { type: "", name: purl, version: null };
  return { type: m[1] ?? "", name: decodeURIComponent(m[2] ?? ""), version: m[3] ? decodeURIComponent(m[3]) : null };
}

export function purlLabel(purl: string): string {
  const p = purlParts(purl);
  return p.version ? `${p.name}@${p.version}` : p.name;
}

export function shortHash(h: string | null | undefined, n = 12): string {
  return h ? h.slice(0, n) : "";
}

const WORDS: Record<Band | Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export function severityWord(s: Band | Severity | null | undefined): string {
  return s ? WORDS[s] : "Unknown";
}

export const BAND_ORDER: Band[] = ["critical", "high", "medium", "low", "info"];

/** Order findings by band, then score, highest first. */
export function byRisk<T extends { band: Band; score: number }>(a: T, b: T): number {
  return BAND_ORDER.indexOf(a.band) - BAND_ORDER.indexOf(b.band) || b.score - a.score;
}
