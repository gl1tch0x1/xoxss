"""Installation self-check (``--doctor``).

Extracted from :mod:`xoxss.scanner` so environment probes stay independent of
the scan coordinator while remaining re-exported for CLI compatibility.
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys
from pathlib import Path
from typing import Optional

from xoxss.tools.external import available_tools
from xoxss.utils.console import APP_NAME, VERSION, Console, bcolors

try:
    from xoxss.utils import ui as _ui
except Exception:  # pragma: no cover - standalone checkout edge case
    _ui = None


class DoctorReport:
    """Collect ``--doctor`` results without threading counters through helpers."""

    def __init__(self, console: Console) -> None:
        self.console = console
        self.problems = 0
        self.warnings = 0

    def report(self, status: str, name: str, detail: str) -> None:
        if status == "fail":
            self.problems += 1
        elif status == "warn":
            self.warnings += 1
        colour = {"ok": bcolors.OKGREEN, "warn": bcolors.WARNING, "fail": bcolors.FAIL}[status]
        if _ui is not None and _ui.enabled():
            gl = _ui.glyphs()
            glyph = {"ok": gl["tick"], "warn": gl["warn"], "fail": gl["cross"]}[status]
            glyph_part = f"{colour}{glyph}{bcolors.ENDC} "
        else:
            glyph_part = ""
        label_style = f"{colour}{status:<4}{bcolors.ENDC}"
        self.console.raw(
            f"  {glyph_part}{label_style} {bcolors.GREY}{name:<20}{bcolors.ENDC} {detail}"
        )


def doctor_modules(report: DoctorReport) -> None:
    for module, required, extra in (
        ("aiohttp", True, "core HTTP engine"),
        ("bs4", True, "HTML parsing"),
        ("cryptography", False, "--interactsh decryption"),
        ("playwright", False, "--browser playwright"),
        ("selenium", False, "default browser backend"),
        ("uvloop", False, "faster event loop (non-Windows)"),
        ("orjson", False, "faster JSON (extra: fast)"),
        ("lxml", False, "hardened XML parsing (extra: fast)"),
        ("selectolax", False, "fast HTML parsing (extra: fast)"),
        ("pydantic", False, "REST request validation (extra: fast)"),
        ("httpx", False, "optional adapter backend, not the default transport"),
    ):
        try:
            __import__(module)
        except Exception:
            report.report("fail" if required else "warn", module, f"missing ({extra})")
        else:
            report.report("ok", module, extra)


def doctor_recon(report: DoctorReport, *, has_recon: bool, recon_error: str = "") -> None:
    if has_recon:
        tools = available_tools()
        present = [name for name, path in tools.items() if path]
    else:
        present = []
        report.report(
            "warn",
            "recon modules",
            recon_error or "not importable",
        )
    report.report(
        "ok" if present else "warn",
        "external tools",
        ", ".join(present)
        if present
        else "none found (optional: subfinder/gau/katana/arjun/x8/dalfox/nuclei)",
    )


def doctor_state_dir(report: DoctorReport, state_dir: Path) -> None:
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        probe = state_dir / ".doctor-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except OSError as exc:
        report.report("fail", "state dir", f"{state_dir} not writable ({exc})")
    else:
        report.report("ok", "state dir", str(state_dir))


def _probe_playwright_browser() -> tuple[bool, str]:
    """Launch Chromium via Playwright to verify the binary is actually installed."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore[reportMissingImports]
    except Exception as exc:
        return False, f"playwright is not installed ({exc})"
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            try:
                context = browser.new_context()
                page = context.new_page()
                page.goto("data:text/html,<p>ok</p>", wait_until="load")
                value = page.evaluate("() => 1 + 1")
            finally:
                browser.close()
        if value != 2:
            return False, f"Playwright launched but JS probe returned {value!r}"
        return True, "playwright/chromium launch probe passed"
    except Exception as exc:
        msg = str(exc)
        if "Executable doesn't exist" in msg or "playwright install" in msg.lower():
            return False, f"Playwright package present but browser binary missing ({exc})"
        return False, f"Playwright launch probe failed ({exc})"


def _probe_selenium_browser(backend: str) -> tuple[bool, str]:
    """Launch the selected Selenium backend to verify driver+binary availability."""
    try:
        from selenium import webdriver  # type: ignore[reportMissingImports]
        from selenium.webdriver.chrome.options import Options as ChromeOptions  # type: ignore[reportMissingImports]
        from selenium.webdriver.firefox.options import Options as FirefoxOptions  # type: ignore[reportMissingImports]
    except Exception as exc:
        return False, f"selenium is not installed ({exc})"

    driver = None
    try:
        kind = (backend or "firefox").lower()
        if kind == "firefox":
            options = FirefoxOptions()
            options.add_argument("-headless")
            driver = webdriver.Firefox(options=options)
        elif kind in ("chrome", "chromium", "edge"):
            options = ChromeOptions()
            options.add_argument("--headless=new")
            options.add_argument("--disable-gpu")
            options.add_argument("--no-sandbox")
            driver = webdriver.Chrome(options=options)
        else:
            return False, f"unsupported browser backend {backend!r}"
        driver.get("data:text/html,<p>ok</p>")
        value = driver.execute_script("return 1+1")
        if value != 2:
            return False, f"{kind} launched but JS probe returned {value!r}"
        return True, f"selenium/{kind} launch probe passed"
    except Exception as exc:
        return False, f"{backend} launch probe failed ({exc})"
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass


def doctor_browser(report: DoctorReport, args: argparse.Namespace) -> None:
    if args.no_browser:
        report.report("ok", "browser", "disabled by --no-browser")
        return
    backend = (args.browser or "firefox").lower()
    probe = str(getattr(args, "doctor_browser_probe", "auto") or "auto").lower()
    do_probe = probe in ("auto", "on", "true", "1", "yes")
    if backend == "playwright":
        try:
            import playwright  # noqa: F401  # type: ignore[reportMissingImports]
        except ImportError:
            report.report(
                "fail", "browser", "--browser playwright but playwright is not installed"
            )
            return
        if not do_probe:
            report.report("ok", "browser", "playwright package present (launch probe skipped)")
            return
        ok, detail = _probe_playwright_browser()
        report.report("ok" if ok else "warn", "browser", detail)
        return
    try:
        import selenium  # noqa: F401  # type: ignore[reportMissingImports]
    except ImportError:
        report.report(
            "warn",
            "browser",
            f"{backend} needs selenium (pip install selenium); "
            "or use --browser playwright",
        )
        return
    if not do_probe:
        report.report("ok", "browser", f"selenium/{backend} package present (launch probe skipped)")
        return
    ok, detail = _probe_selenium_browser(backend)
    report.report("ok" if ok else "warn", "browser", detail)


def doctor_display(report: DoctorReport) -> None:
    if os.name == "nt":
        report.report("ok", "display", "Windows session (headed mode available)")
    elif sys.platform == "darwin":
        report.report("ok", "display", "macOS session (headed mode available)")
    else:
        display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or ""
        if display:
            report.report("ok", "display", f"{display}")
        else:
            report.report(
                "warn",
                "display",
                "no DISPLAY/WAYLAND_DISPLAY; use --headless or `xvfb-run -a xoxss ...`",
            )


def doctor_chromium(report: DoctorReport) -> None:
    try:
        from xoxss.core.browser import chromium_candidates, detect_chromium_binary

        detected = detect_chromium_binary()
    except Exception as exc:  # pragma: no cover - defensive
        report.report("warn", "chromium", f"autodetection unavailable ({exc})")
        return
    if detected:
        report.report("ok", "chromium", detected)
        return
    checked = ", ".join(chromium_candidates()[:4])
    report.report(
        "warn",
        "chromium",
        "no system Chromium found; Selenium Manager/Playwright will download one "
        f"(checked: {checked}, ...)",
    )


def doctor_detectors(report: DoctorReport, package_root: Optional[Path] = None) -> None:
    root = package_root or Path(__file__).resolve().parent
    detector_modules = sorted(
        f"xoxss.{group}.{path.stem}"
        for group in ("analysis", "detection")
        for path in (root / group).glob("*.py")
        if path.stem != "__init__"
    )
    broken = []
    for module in detector_modules:
        try:
            importlib.import_module(module)
        except Exception as exc:
            broken.append((module, f"{type(exc).__name__}: {exc}"))
    if broken:
        report.report(
            "fail",
            "detectors",
            f"{len(broken)} of {len(detector_modules)} failed to import",
        )
        for module, detail in broken:
            report.console.raw(f"      {bcolors.FAIL}{module}{bcolors.ENDC} {detail}")
    elif detector_modules:
        report.report("ok", "detectors", f"{len(detector_modules)} modules import")


def run_doctor(
    console: Console,
    args: argparse.Namespace,
    *,
    has_recon: bool = True,
    recon_error: str = "",
) -> int:
    """Report whether this installation can run the requested features."""
    report = DoctorReport(console)
    console.raw("")
    console.rule("environment check")
    console.raw(f"  {bcolors.DIM}{APP_NAME} {VERSION} - verifying the installation{bcolors.ENDC}")
    console.raw("")

    if sys.version_info >= (3, 9):
        report.report("ok", "python", sys.version.split()[0])
    else:
        report.report("fail", "python", f"{sys.version.split()[0]} (>=3.9 required)")

    doctor_modules(report)
    doctor_recon(report, has_recon=has_recon, recon_error=recon_error)
    doctor_state_dir(report, Path(args.state_dir))
    doctor_browser(report, args)
    doctor_display(report)
    doctor_chromium(report)
    doctor_detectors(report)

    console.raw("")
    if report.problems > 0:
        console.error(
            f"{report.problems} required component(s) missing, "
            f"{report.warnings} warning(s)"
        )
        return 1
    console.ok(f"Ready. {report.warnings} optional warning(s).")
    if _ui is not None and _ui.enabled():
        console.raw(f"  {_ui.rule('')}")
    return 0


# Back-compat aliases matching the previous private names in scanner.py
_DoctorReport = DoctorReport
_doctor_modules = doctor_modules
_doctor_recon = doctor_recon
_doctor_state_dir = doctor_state_dir
_doctor_browser = doctor_browser
_doctor_display = doctor_display
_doctor_chromium = doctor_chromium
_doctor_detectors = doctor_detectors

__all__ = [
    "DoctorReport",
    "doctor_browser",
    "doctor_chromium",
    "doctor_detectors",
    "doctor_display",
    "doctor_modules",
    "doctor_recon",
    "doctor_state_dir",
    "run_doctor",
]
