"""Browser check of the web app on one stored run: page overflow, focus rings and 44px targets, read only.

Drives the installed Microsoft Edge through Playwright (D78); needs `guardian ui` running. Nothing is clicked
that changes a run: no decision, no set, no new run.
"""

import argparse
import json
import sys
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

PAGES = [
    "",
    "/intake",
    "/inventory",
    "/risks",
    "/prioritise",
    "/plans",
    "/investigate",
    "/change-set",
    "/sandbox",
    "/report",
]
WIDTHS = {"phone": {"width": 360, "height": 780}, "desktop": {"width": 1440, "height": 900}}
TARGET = 44

# Visible controls under 44px; an invisible ::after hit area counts, inline text links are exempt.
SMALL = """(min) => [...document.querySelectorAll('button, input, select, summary, a')]
  .filter(e => e.offsetParent !== null)
  .filter(e => !(e.tagName === 'A' && e.closest('p, td, dd, li, .data, [class*=crumbs]')))
  .map(e => { const r = e.getBoundingClientRect(); const a = getComputedStyle(e, '::after');
    const grow = a.position === 'absolute' ? Math.max(0, -parseFloat(a.top) || 0) * 2 : 0;
    return [(e.getAttribute('aria-label') || e.innerText || e.tagName).trim().slice(0, 40),
            Math.round(r.width + grow), Math.round(r.height + grow)] })
  .filter(([, w, h]) => w < min || h < min)"""

# Focus that left the page sits on body: nothing to ring.
FOCUS = """() => { const e = document.activeElement; const cs = getComputedStyle(e);
  return [(e.getAttribute('aria-label') || e.innerText || e.tagName).trim().slice(0, 40),
          e === document.body || cs.boxShadow !== 'none' || cs.outlineStyle !== 'none'] }"""


def top_finding(base: str, run: str) -> str | None:
    """Return the highest-scored finding id in the run's s4 file, or None before s4."""
    try:
        with urllib.request.urlopen(f"{base}/api/runs/{run}/steps/s4") as r:  # noqa: S310 - loopback
            prio = json.load(r)["priorities"]
    except OSError:
        return None
    return max(prio, key=lambda x: x["score"])["finding"] if prio else None


def watch(page: Page, out: list[str]) -> None:
    """Record each uncaught page error into out."""
    page.on("pageerror", lambda e: out.append(f"page error: {e}"))


def check_page(page: Page, url: str, shot: Path | None) -> list[str]:
    """Open url and return its problems: page-wide horizontal scroll and controls under 44px."""
    page.goto(url)
    page.wait_for_timeout(1500)
    found = []
    wide = page.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
    if wide > 0:
        found.append(f"page scrolls sideways by {wide}px")
    found += [f"{n!r} is {w}x{h}px" for n, w, h in page.evaluate(SMALL, TARGET)]
    if shot:
        page.screenshot(path=str(shot))
    return found


def tab_walk(page: Page, url: str, stops: int) -> list[str]:
    """Tab through url from the top; return the stops that show no focus ring."""
    page.goto(url)
    page.wait_for_timeout(1500)
    bare = []
    for _ in range(stops):
        page.keyboard.press("Tab")
        name, ring = page.evaluate(FOCUS)
        if not ring:
            bare.append(f"no focus ring on {name!r}")
    return bare


def main(argv: list[str] | None = None) -> int:
    """Check every run page at 360px and 1440px in light and dark; print problems; exit 1 if any."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", required=True, help="run id under runs/")
    ap.add_argument("--base", default="http://127.0.0.1:8765", help="where guardian ui listens")
    ap.add_argument("--shots", type=Path, help="folder to save a screenshot of each page and size")
    ap.add_argument("--tabs", type=int, default=40, help="Tab presses on the run overview")
    a = ap.parse_args(argv)
    paths = [*PAGES, *([f"/findings/{f}"] if (f := top_finding(a.base, a.run)) else [])]
    problems: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        for scheme in ("light", "dark"):
            for size, vp in WIDTHS.items():
                ctx = browser.new_context(viewport=vp, color_scheme=scheme)  # type: ignore[arg-type]
                page = ctx.new_page()
                watch(page, problems)
                for path in paths:
                    name = (path.strip("/").replace("/", "-") or "overview") + f"-{size}-{scheme}.png"
                    shot = a.shots / name if a.shots else None
                    problems += [
                        f"{size} {scheme} {path or '/'}: {x}"
                        for x in check_page(page, f"{a.base}/runs/{a.run}{path}", shot)
                    ]
                ctx.close()
        page = browser.new_page(viewport=WIDTHS["desktop"])  # type: ignore[arg-type]
        problems += tab_walk(page, f"{a.base}/runs/{a.run}", a.tabs)
        browser.close()
    for x in problems:
        print(x)
    print(f"{len(paths)} pages, 4 sizes and themes, {a.tabs} Tab stops: {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
