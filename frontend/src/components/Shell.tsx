// App frame: the spruce rail with the product mark and navigation, a skip link, and the page outlet.

import { NavLink, Outlet } from "react-router";
import { Icon } from "./Icon";
import s from "./Shell.module.css";

function Mark() {
  // Three stations on one line: the run line the product is built around.
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" aria-hidden focusable="false">
      <rect x="1" y="1" width="26" height="26" rx="6" fill="var(--accent)" />
      <path d="M6 14h16" stroke="var(--accent-ink)" strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="7.5" cy="14" r="2.6" fill="var(--accent-ink)" />
      <circle cx="14" cy="14" r="2.6" fill="var(--accent-ink)" />
      <circle cx="20.5" cy="14" r="2.6" fill="var(--accent)" stroke="var(--accent-ink)" strokeWidth="1.8" />
    </svg>
  );
}

export function Shell() {
  const link = ({ isActive }: { isActive: boolean }) => `${s.link} ${isActive ? s.active : ""}`;
  return (
    <div className={s.frame}>
      <a className={s.skip} href="#main">
        Skip to content
      </a>
      <header className={s.rail}>
        <NavLink to="/" className={s.brand} aria-label="Supply Guardian, all runs">
          <Mark />
          <span>Supply Guardian</span>
        </NavLink>
        <nav aria-label="Main" className={s.nav}>
          <NavLink to="/" end className={link}>
            <Icon name="runs" />
            <span>Runs</span>
          </NavLink>
          <NavLink to="/new" className={link}>
            <Icon name="plus" />
            <span>New run</span>
          </NavLink>
          <NavLink to="/settings" className={link}>
            <Icon name="settings" />
            <span>Settings</span>
          </NavLink>
        </nav>
        <p className={s.foot}>Local only: 127.0.0.1</p>
      </header>
      <main id="main" className={s.main} tabIndex={-1}>
        <Outlet />
      </main>
    </div>
  );
}
