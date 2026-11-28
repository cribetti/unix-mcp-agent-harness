#!/usr/bin/env python3
"""Automated hygiene, demo smoke-check, PDF freshness & recovery snapshot runner (stdlib only).

Runs in < 15s:
  1. Executes test_redteam.py, test_phase3.py, and test_harness.py and records live counts.
  2. Executes demo_showcase.py --pace 0 smoke check so the client demo never regresses.
  3. Checks SALES_KIT.md vs SALES_KIT.pdf mtime (auto-regenerating SALES_KIT.pdf if stale)
     and scans SALES_KIT.md for unfilled outreach placeholders (Human Action Items).
  4. Refreshes SESSION_HANDOFF.md via recovery_snapshot.py with live telemetry.
"""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import recovery_snapshot


HARNESS_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_ROOT = os.path.dirname(HARNESS_DIR)
CHROME_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "google-chrome",
    "chromium",
)

_SALES_KIT_CSS = """
@page { size: letter; margin: 0.36in 0.46in; }
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #111827; font-size: 8.3pt; line-height: 1.32; margin: 0; }
h1 { font-size: 15pt; font-weight: 700; color: #0f172a; margin: 0 0 2px 0; letter-spacing: -0.01em; }
.subtitle { font-size: 8.8pt; color: #0369a1; margin-bottom: 7px; padding-bottom: 5px; border-bottom: 2px solid #0284c7; }
h2 { font-size: 10.2pt; font-weight: 700; color: #0f172a; margin: 8px 0 4px 0; padding-bottom: 2px; border-bottom: 1px solid #cbd5e1; break-after: avoid; }
h2.page-break-before { break-before: page; margin-top: 0; }
h3 { font-size: 8.8pt; font-weight: 700; color: #1e293b; margin: 6px 0 2px 0; break-after: avoid; }
p { margin: 0 0 4px 0; }
hr { display: none; }
ul, ol { margin: 2px 0 4px 0; padding-left: 16px; }
li { margin-bottom: 1.5px; }
li.sub-li { margin-left: 12px; list-style-type: circle; color: #334155; }
code { font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace; font-size: 7.4pt; background: #f1f5f9; color: #0f172a; padding: 0.5px 3px; border-radius: 3px; border: 1px solid #e2e8f0; }
table { width: 100%; border-collapse: collapse; margin: 4px 0 4px 0; font-size: 7.6pt; line-height: 1.26; }
th, td { border: 1px solid #cbd5e1; padding: 4px 6px; text-align: left; vertical-align: top; }
th { background: #0f172a; color: #f8fafc; font-weight: 600; font-size: 7.8pt; }
tr:nth-child(even) td { background: #f8fafc; }
tr { break-inside: avoid; }
blockquote { margin: 3px 0 6px 0; padding: 5px 9px; background: #f8fafc; border: 1px solid #cbd5e1; border-left: 3.5px solid #0284c7; border-radius: 3px; font-size: 7.8pt; line-height: 1.28; break-inside: avoid; }
blockquote p { margin: 0 0 3px 0; }
blockquote .qbullet { margin: 0 0 1.5px 8px; }
blockquote .qspacer { height: 1px; }
"""


def _inline_fmt(text: str) -> str:
    escaped = html.escape(text, quote=False)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return escaped


def markdown_to_sales_kit_html(md_text: str) -> str:
    """Convert SALES_KIT.md markdown into styled HTML for PDF generation."""
    lines = md_text.splitlines()
    out: list[str] = []
    i = 0
    in_ul = False
    in_ol = False
    in_quote = False

    def close_lists() -> None:
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_ol:
            out.append("</ol>")
            in_ol = False

    def close_quote() -> None:
        nonlocal in_quote
        if in_quote:
            out.append("</blockquote>")
            in_quote = False

    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            close_lists()
            close_quote()
            i += 1
            continue
        if stripped == "---":
            close_lists()
            close_quote()
            out.append("<hr />")
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and lines[i + 1].strip().startswith("|") and "---" in lines[i + 1]:
            close_lists()
            close_quote()
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            out.append("<table><thead><tr>")
            for h in headers:
                out.append(f"<th>{_inline_fmt(h)}</th>")
            out.append("</tr></thead><tbody>")
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                out.append("<tr>")
                for c in cells:
                    out.append(f"<td>{_inline_fmt(c)}</td>")
                out.append("</tr>")
                i += 1
            out.append("</tbody></table>")
            continue
        if stripped.startswith(">"):
            close_lists()
            if not in_quote:
                out.append("<blockquote>")
                in_quote = True
            qtext = stripped[1:].strip()
            if qtext.startswith("- "):
                out.append(f"<div class='qbullet'>• {_inline_fmt(qtext[2:])}</div>")
            elif qtext:
                br = "<br />" if raw.endswith("  ") else ""
                out.append(f"<p>{_inline_fmt(qtext)}{br}</p>")
            else:
                out.append("<div class='qspacer'></div>")
            i += 1
            continue
        close_quote()
        if stripped.startswith("# "):
            close_lists()
            out.append(f"<h1>{_inline_fmt(stripped[2:])}</h1>")
        elif stripped.startswith("## "):
            close_lists()
            cls = " class='page-break-before'" if stripped.startswith("## 3.") else ""
            out.append(f"<h2{cls}>{_inline_fmt(stripped[3:])}</h2>")
        elif stripped.startswith("### "):
            close_lists()
            out.append(f"<h3>{_inline_fmt(stripped[4:])}</h3>")
        elif re.match(r"^\s*[-*]\s+", raw):
            if in_ol:
                out.append("</ol>")
                in_ol = False
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            indent = len(raw) - len(raw.lstrip(" "))
            item_text = re.sub(r"^\s*[-*]\s+", "", raw)
            cls = " class='sub-li'" if indent >= 2 else ""
            out.append(f"<li{cls}>{_inline_fmt(item_text)}</li>")
        elif re.match(r"^\d+\.\s+", stripped):
            if in_ul:
                out.append("</ul>")
                in_ul = False
            if not in_ol:
                out.append("<ol>")
                in_ol = True
            item_text = re.sub(r"^\d+\.\s+", "", stripped)
            out.append(f"<li>{_inline_fmt(item_text)}</li>")
        else:
            close_lists()
            if stripped.startswith("**") and i == 1:
                out.append(f"<div class='subtitle'>{_inline_fmt(stripped)}</div>")
            else:
                out.append(f"<p>{_inline_fmt(stripped)}</p>")
        i += 1

    close_lists()
    close_quote()
    body_html = "\n".join(out)
    return f"<!doctype html><html><head><meta charset='utf-8'><style>{_SALES_KIT_CSS}</style></head><body>{body_html}</body></html>"


def find_chrome_binary() -> str | None:
    for cand in CHROME_CANDIDATES:
        if os.path.isabs(cand) and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
        resolved = shutil.which(cand)
        if resolved:
            return resolved
    return None


def needs_pdf_regen(md_path: str, pdf_path: str) -> bool:
    """Return True if md_path exists and pdf_path is missing or older than md_path."""
    if not os.path.isfile(md_path):
        return False
    if not os.path.isfile(pdf_path):
        return True
    return os.path.getmtime(md_path) > os.path.getmtime(pdf_path)


def regenerate_sales_kit_pdf(md_path: str, pdf_path: str) -> tuple[bool, str]:
    """Regenerate SALES_KIT.pdf from SALES_KIT.md via headless Chrome."""
    chrome = find_chrome_binary()
    if not chrome:
        return False, "Headless Chrome not found; cannot regenerate SALES_KIT.pdf"
    with open(md_path, "r", encoding="utf-8") as f:
        full_html = markdown_to_sales_kit_html(f.read())
    with tempfile.TemporaryDirectory() as td:
        html_path = os.path.join(td, "sales_kit.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(full_html)
        res = subprocess.run(
            [
                chrome,
                "--headless",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--print-to-pdf={pdf_path}",
                f"file://{html_path}",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode != 0 or not os.path.isfile(pdf_path):
            return False, f"Chrome PDF export failed (exit={res.returncode}): {res.stderr.strip()}"
    return True, f"Regenerated {pdf_path} ({os.path.getsize(pdf_path)} bytes)"


def parse_unittest_summary(output: str, returncode: int) -> dict:
    """Extract total, passed, failed/errored counts, and elapsed seconds from unittest output."""
    m = re.search(r"Ran\s+(\d+)\s+tests?\s+in\s+([\d.]+)s", output)
    total = int(m.group(1)) if m else 0
    elapsed_sec = round(float(m.group(2)), 2) if m else 0.0

    failures = 0
    errors = 0
    m_fail = re.search(r"failures=(\d+)", output)
    if m_fail:
        failures = int(m_fail.group(1))
    m_err = re.search(r"errors=(\d+)", output)
    if m_err:
        errors = int(m_err.group(1))

    ok = (returncode == 0) and (failures == 0) and (errors == 0) and (total > 0)
    passed = max(0, total - failures - errors) if total else 0
    return {
        "ok": ok,
        "total": total,
        "passed": passed,
        "failures": failures,
        "errors": errors,
        "elapsed_sec": elapsed_sec,
    }


def run_unittest_suites(harness_dir: str) -> tuple[dict, str]:
    cmd = [
        sys.executable,
        "-m",
        "unittest",
        "test_redteam.py",
        "test_phase3.py",
        "test_harness.py",
        "-v",
    ]
    res = subprocess.run(cmd, cwd=harness_dir, capture_output=True, text=True, timeout=60)
    combined = (res.stdout + "\n" + res.stderr).strip()
    summary = parse_unittest_summary(combined, res.returncode)
    return summary, combined


def run_demo_smoke(harness_dir: str) -> tuple[bool, float, str]:
    demo_script = os.path.join(harness_dir, "demo_showcase.py")
    t0 = time.perf_counter()
    res = subprocess.run(
        [sys.executable, demo_script, "--pace", "0", "--no-color"],
        cwd=harness_dir,
        capture_output=True,
        text=True,
        timeout=60,
    )
    dt = round(time.perf_counter() - t0, 2)
    combined = (res.stdout + "\n" + res.stderr).strip()
    ok = res.returncode == 0 and "DEMO COMPLETE" in combined
    return ok, dt, combined


def run_maintenance(
    *,
    root_dir: str = DEFAULT_ROOT,
    copy_card: bool = False,
    skip_pdf_regen: bool = False,
) -> int:
    t_start = time.perf_counter()
    harness_dir = os.path.join(os.path.abspath(root_dir), "unix-mcp-agent-harness")

    print("=== [Maintenance 1/4] Running Security, Phase 3 & Harness Unit Tests ===", flush=True)
    test_summary, test_output = run_unittest_suites(harness_dir)
    if test_summary["ok"]:
        print(
            f"  [PASS] {test_summary['passed']}/{test_summary['total']} tests passed in {test_summary['elapsed_sec']}s",
            flush=True,
        )
    else:
        print(
            f"  [FAIL] Tests failed ({test_summary['passed']}/{test_summary['total']} passed, "
            f"failures={test_summary['failures']}, errors={test_summary['errors']})",
            file=sys.stderr,
            flush=True,
        )
        print(test_output[-2500:], file=sys.stderr, flush=True)

    print("=== [Maintenance 2/4] Running demo_showcase.py --pace 0 Smoke Check ===", flush=True)
    demo_ok, demo_sec, demo_output = run_demo_smoke(harness_dir)
    if demo_ok:
        print(f"  [PASS] demo_showcase.py completed cleanly in {demo_sec}s", flush=True)
    else:
        print(f"  [FAIL] demo_showcase.py smoke check failed ({demo_sec}s)", file=sys.stderr, flush=True)
        print(demo_output[-2000:], file=sys.stderr, flush=True)

    print("=== [Maintenance 3/4] Checking SALES_KIT.md -> SALES_KIT.pdf & Placeholders ===", flush=True)
    sales_md = os.path.join(harness_dir, "SALES_KIT.md")
    sales_pdf = os.path.join(harness_dir, "SALES_KIT.pdf")
    pdf_status = "up-to-date"
    if needs_pdf_regen(sales_md, sales_pdf):
        if skip_pdf_regen:
            pdf_status = "stale (skipped regen)"
            print("  [WARN] SALES_KIT.md is newer than SALES_KIT.pdf (skipped regeneration)", flush=True)
        else:
            regen_ok, regen_msg = regenerate_sales_kit_pdf(sales_md, sales_pdf)
            pdf_status = "regenerated" if regen_ok else "regen-failed"
            print(f"  [{'PASS' if regen_ok else 'WARN'}] {regen_msg}", flush=True)
    else:
        print("  [PASS] SALES_KIT.pdf is up-to-date with SALES_KIT.md", flush=True)

    placeholders = recovery_snapshot.find_sales_kit_placeholders(sales_md)
    human_items = recovery_snapshot.build_human_action_items(placeholders)
    print(
        f"  [Human Action Items] {len(placeholders)} unfilled SALES_KIT.md placeholder(s): "
        f"{', '.join(placeholders) if placeholders else 'none'}",
        flush=True,
    )
    for idx, item in enumerate(human_items, 1):
        print(f"    {idx}. {item}", flush=True)

    print("=== [Maintenance 4/4] Refreshing SESSION_HANDOFF.md via recovery_snapshot.py ===", flush=True)
    verified_payload = {**test_summary, "demo_ok": demo_ok, "demo_sec": demo_sec}
    snapshot = recovery_snapshot.collect_snapshot(
        root_dir,
        verified_tests=verified_payload,
        pdf_status=pdf_status,
    )
    handoff_path = os.path.join(snapshot["root"], "SESSION_HANDOFF.md")
    recovery_snapshot.update_session_handoff(handoff_path, snapshot)
    print(f"  [PASS] Updated {handoff_path}", flush=True)
    if copy_card:
        card = recovery_snapshot.render_auditor_card(snapshot)
        if recovery_snapshot.copy_to_clipboard(card):
            print("  [PASS] Copied External Auditor Cold-Start Card to clipboard (pbcopy)", flush=True)

    total_dt = round(time.perf_counter() - t_start, 2)
    all_ok = test_summary["ok"] and demo_ok
    print(
        f"\n[Maintenance] {'COMPLETE' if all_ok else 'FAILED'} in {total_dt}s | "
        f"Tests: {test_summary['passed']}/{test_summary['total']} | Demo: {'OK' if demo_ok else 'FAIL'} | "
        f"PDF: {pdf_status}",
        flush=True,
    )
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Automated workspace hygiene, demo smoke check & snapshot refresh")
    parser.add_argument("--root", default=DEFAULT_ROOT, help="Workspace root directory (default: agent-lab/)")
    parser.add_argument("--copy", action="store_true", help="Copy External Auditor Cold-Start Card via pbcopy")
    parser.add_argument("--skip-pdf-regen", action="store_true", help="Check PDF staleness without regenerating")
    args = parser.parse_args()
    return run_maintenance(root_dir=args.root, copy_card=args.copy, skip_pdf_regen=args.skip_pdf_regen)


if __name__ == "__main__":
    sys.exit(main())
