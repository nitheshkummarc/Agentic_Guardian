// Shared primitives: Button, ButtonLink, Field, StatusMark, SeverityBadge, Sheet, Hash, Notes and view states.

import { useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { Link, type LinkProps } from "react-router";
import type { Band, Severity } from "../api/types";
import { severityWord } from "../lib/format";
import { Icon, type IconName } from "./Icon";
import s from "./ui.module.css";

type Variant = "primary" | "secondary" | "quiet" | "danger";

export function Button({
  variant = "secondary",
  busy = false,
  icon,
  children,
  className,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; busy?: boolean; icon?: IconName }) {
  return (
    <button
      className={`${s.button} ${s[variant]} ${className ?? ""}`}
      aria-busy={busy || undefined}
      {...rest}
      disabled={rest.disabled || busy}
    >
      {busy ? <span className={s.spinner} aria-hidden /> : icon ? <Icon name={icon} /> : null}
      {children}
    </button>
  );
}

export function ButtonLink({ variant = "secondary", icon, children, ...rest }: LinkProps & { variant?: Variant; icon?: IconName }) {
  return (
    <Link className={`${s.button} ${s[variant]}`} {...rest}>
      {children}
      {icon ? <Icon name={icon} /> : null}
    </Link>
  );
}

export function Field({ label, hint, error, children, id }: { label: string; hint?: ReactNode; error?: string; children: ReactNode; id: string }) {
  return (
    <div className={s.field}>
      <label className={s.label} htmlFor={id}>
        {label}
      </label>
      {children}
      {error ? (
        <span className={s.hint} style={{ color: "var(--stop)" }} id={`${id}-error`}>
          {error}
        </span>
      ) : hint ? (
        <span className={s.hint} id={`${id}-hint`}>
          {hint}
        </span>
      ) : null}
    </div>
  );
}

export const inputClass = s.input;

type Tone = "ok" | "warn" | "failed" | "idle" | "running";
const MARKS: Record<string, { tone: Tone; word: string; icon: IconName | "pulse" }> = {
  ok: { tone: "ok", word: "Done", icon: "check" },
  finished: { tone: "ok", word: "Finished", icon: "check" },
  pass: { tone: "ok", word: "Pass", icon: "check" },
  VERIFIED: { tone: "ok", word: "Verified", icon: "check" },
  cleared: { tone: "ok", word: "Approved", icon: "check" },
  failed: { tone: "failed", word: "Failed", icon: "cross" },
  fail: { tone: "failed", word: "Fail", icon: "cross" },
  FAILED: { tone: "failed", word: "Failed", icon: "cross" },
  inconclusive: { tone: "warn", word: "Inconclusive", icon: "alert" },
  warn: { tone: "warn", word: "Warning", icon: "alert" },
  PARTIAL: { tone: "warn", word: "Partial", icon: "alert" },
  interrupted: { tone: "warn", word: "Interrupted", icon: "alert" },
  incomplete: { tone: "warn", word: "Incomplete", icon: "alert" },
  open: { tone: "warn", word: "Needs you", icon: "gate" },
  not_run: { tone: "idle", word: "Not run", icon: "dash" },
  pending: { tone: "idle", word: "Pending", icon: "clock" },
  blocked: { tone: "idle", word: "Waiting", icon: "lock" },
  off: { tone: "idle", word: "Off", icon: "dash" },
  queued: { tone: "idle", word: "Queued", icon: "clock" },
  running: { tone: "running", word: "Running", icon: "pulse" },
};

/** A status as icon plus word; the word can be overridden, the tone cannot. */
export function StatusMark({ status, word }: { status: string; word?: string }) {
  const m = MARKS[status] ?? { tone: "idle" as Tone, word: status, icon: "dash" as IconName };
  return (
    <span className={`${s.mark} ${s[m.tone]}`}>
      {m.icon === "pulse" ? <span className={s.pulse} aria-hidden /> : <Icon name={m.icon} size={16} />}
      {word ?? m.word}
    </span>
  );
}

export function SeverityBadge({ level }: { level: Band | Severity | null | undefined }) {
  return <span className={`${s.sev} ${s[level ?? "unknown"]}`}>{severityWord(level)}</span>;
}

export function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span className={s.tag} title={title}>
      {children}
    </span>
  );
}

export function Sheet({
  title,
  actions,
  children,
  flush = false,
  id,
  level = 2,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  id?: string;
  level?: 2 | 3;
}) {
  const H = level === 2 ? "h2" : "h3";
  return (
    <section className={s.sheet} aria-labelledby={title && id ? `${id}-title` : undefined} id={id}>
      {title || actions ? (
        <div className={s.sheetHead}>
          {title ? <H id={id ? `${id}-title` : undefined}>{title}</H> : <span />}
          {actions}
        </div>
      ) : null}
      <div className={flush ? s.sheetFlush : s.sheetBody}>{children}</div>
    </section>
  );
}

export function Hash({ value, n = 12 }: { value: string | null | undefined; n?: number }) {
  const [copied, setCopied] = useState(false);
  if (!value) return <span className="muted">none</span>;
  return (
    <span className={s.hash}>
      <span title={value}>{value.slice(0, n)}</span>
      <button
        type="button"
        className={s.copy}
        aria-label={copied ? "Copied" : "Copy the full hash"}
        onClick={() => {
          void navigator.clipboard?.writeText(value).then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 1400);
          });
        }}
      >
        <Icon name={copied ? "check" : "copy"} size={15} />
      </button>
    </span>
  );
}

export function Notes({ notes }: { notes: string[] | undefined }) {
  if (!notes?.length) return null;
  return (
    <ul className={s.notes}>
      {notes.map((n) => (
        <li key={n}>{n}</li>
      ))}
    </ul>
  );
}

export function Loading({ lines = 4, label = "Loading" }: { lines?: number; label?: string }) {
  return (
    <div className={s.skeleton} role="status" aria-label={label}>
      {Array.from({ length: lines }, (_, i) => (
        <div key={i} className={s.bone} style={{ width: `${92 - ((i * 17) % 40)}%` }} />
      ))}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className={s.state}>
      <h3>{title}</h3>
      {children}
    </div>
  );
}

export function ErrorState({ error, retry }: { error: Error; retry?: () => void }) {
  return (
    <div className={`${s.state} ${s.stateError}`} role="alert">
      <h3>This could not be loaded</h3>
      <p>{error.message}</p>
      {retry ? (
        <Button variant="secondary" onClick={retry}>
          Try again
        </Button>
      ) : null}
    </div>
  );
}

export const table = { wrap: s.tableWrap, table: s.table, rowLink: s.rowLink, right: s.right };
