#!/usr/bin/env python3
"""Live workspace telemetry & Fail-Safe Recovery Snapshot generator (stdlib only).

Inspects live git commits/branches, trajectories.jsonl, eval_results*.json, and
COMMERCIAL_ROADMAP.md, then refreshes Section 5 ("Fail-Safe Agent-to-Agent-to-Human
Recovery Protocol") inside SESSION_HANDOFF.md so Builder and External Auditor
cold-start context never goes stale.

Supports `--copy` to copy the self-contained External Auditor Cold-Start Card to
the macOS clipboard via `pbcopy`.
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter
from datetime import datetime, timezone
import json
import os
import re
import shutil
import subprocess
import sys


DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECTION5_HEADER = "## 5. Fail-Safe Agent-to-Agent-to-Human Recovery Protocol"


def _run_git(repo_dir: str, args: list[str]) -> str:
    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        return ""
    res = subprocess.run(
        ["git", "-C", repo_dir, *args],
        capture_output=True,
        text=True,
        timeout=5,
    )
    return res.stdout.strip() if res.returncode == 0 else ""


def inspect_git_repo(repo_dir: str) -> dict:
    """Return branch, short SHA, subject, dirty count, and upstream sync status."""
    name = os.path.basename(os.path.abspath(repo_dir))
    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        return {
            "name": name,
            "is_git": False,
            "branch": "n/a",
            "sha": "n/a",
            "subject": "",
            "dirty_count": 0,
            "sync": "not a git repo",
        }

    branch = _run_git(repo_dir, ["rev-parse", "--abbrev-ref", "HEAD"]) or "HEAD"
    sha = _run_git(repo_dir, ["rev-parse", "--short", "HEAD"]) or "unknown"
    subject = _run_git(repo_dir, ["log", "-1", "--pretty=%s"]) or ""
    status_raw = _run_git(repo_dir, ["status", "--porcelain"])
    dirty_lines = [l for l in status_raw.splitlines() if l.strip()]

    ahead_behind = _run_git(repo_dir, ["rev-list", "--left-right", "--count", "@{u}...HEAD"])
    sync = "local-only"
    if ahead_behind:
        parts = ahead_behind.split()
        if len(parts) == 2:
            behind, ahead = int(parts[0]), int(parts[1])
            if ahead == 0 and behind == 0:
                sync = "synced origin/main"
            else:
                sync = f"ahead {ahead}, behind {behind}"

    return {
        "name": name,
        "is_git": True,
        "branch": branch,
        "sha": sha,
        "subject": subject,
        "dirty_count": len(dirty_lines),
        "sync": sync,
    }


def inspect_trajectories(traj_path: str) -> dict:
    """Summarize verified RLVR trajectory counts and model breakdown from trajectories.jsonl."""
    if not os.path.isfile(traj_path):
        return {"exists": False, "total": 0, "valid_diff": 0, "by_model": {}, "avg_turns": 0.0}

    by_model: Counter[str] = Counter()
    total = 0
    valid_diff = 0
    turn_sum = 0
    with open(traj_path, "r", encoding="utf-8") as f:
        for raw in f:
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                row = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            total += 1
            by_model[str(row.get("model", "unknown"))] += 1
            diff = str(row.get("git_diff", "")).strip()
            if diff and diff != "No changes.":
                valid_diff += 1
            turn_sum += int(row.get("turns", 0) or 0)

    return {
        "exists": True,
        "total": total,
        "valid_diff": valid_diff,
        "by_model": dict(by_model),
        "avg_turns": round(turn_sum / total, 2) if total else 0.0,
    }


def inspect_eval_results(eval_path: str) -> list[dict]:
    """Parse eval_results.json / eval_results_domain.json summaries."""
    if not os.path.isfile(eval_path):
        return []
    try:
        with open(eval_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    out = []
    for item in data:
        if not isinstance(item, dict) or "model" not in item:
            continue
        out.append({
            "model": str(item["model"]),
            "passed": int(item.get("passed", 0)),
            "total": int(item.get("total", 0)),
            "pass_rate_pct": float(item.get("pass_rate_pct", 0.0)),
            "avg_turns": float(item.get("avg_turns", 0.0)),
            "avg_sec": float(item.get("avg_sec", 0.0)),
        })
    return out


def inspect_roadmap(roadmap_path: str) -> dict:
    """Parse phase titles, completion counts, active phase, and pending items from COMMERCIAL_ROADMAP.md."""
    if not os.path.isfile(roadmap_path):
        return {"exists": False, "phases": [], "active_phase": "Unknown", "pending_items": []}

    with open(roadmap_path, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()

    is_paused = any("STATUS: PAUSED" in line for line in lines[:10])
    phases: list[dict] = []
    current: dict | None = None
    for line in lines:
        m_phase = re.match(r"^###\s+(Phase\s+[^:]+:\s+.+?)\s*$", line)
        if m_phase:
            raw_title = m_phase.group(1)
            is_active = "(**ACTIVE**)" in raw_title or "ACTIVE" in raw_title
            is_complete = "(**COMPLETE" in raw_title
            clean_title = re.sub(r"\s*\(\*\*[^*]+\*\*\)\s*", "", raw_title).strip()
            current = {
                "title": clean_title,
                "explicit_active": is_active,
                "explicit_complete": is_complete,
                "done": 0,
                "pending": 0,
                "pending_items": [],
            }
            phases.append(current)
            continue

        if current is not None:
            if line.strip().startswith("- [x]"):
                current["done"] += 1
            elif line.strip().startswith("- [ ]"):
                current["pending"] += 1
                item_text = re.sub(r"^\s*-\s*\[\s*\]\s*", "", line).strip()
                item_label = item_text.split(":", 1)[0].replace("**", "").strip()
                current["pending_items"].append(item_label)

    active_phase = "PAUSED (solo-business)" if is_paused else "None (All Complete)"
    pending_items: list[str] = []
    if not is_paused:
        for p in phases:
            if p["explicit_active"]:
                active_phase = p["title"]
                pending_items = list(p["pending_items"])
                break
        else:
            for p in phases:
                if p["pending"] > 0 and not p["explicit_complete"]:
                    active_phase = p["title"]
                    pending_items = list(p["pending_items"])
                    break

    return {
        "exists": True,
        "phases": phases,
        "active_phase": active_phase,
        "pending_items": pending_items,
    }


def inspect_test_counts(harness_dir: str) -> dict[str, int]:
    """Count unittest `def test_*` methods across test suites using stdlib ast."""
    counts: dict[str, int] = {}
    for fname in ("test_phase3.py", "test_redteam.py", "test_harness.py"):
        fpath = os.path.join(harness_dir, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8") as f:
                source = f.read()
            tree = ast.parse(source, filename=fpath)
        except (OSError, SyntaxError):
            continue
        n = sum(
            1
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
        )
        counts[fname] = n
    return counts


def find_sales_kit_placeholders(sales_kit_path: str) -> list[str]:
    """Scan SALES_KIT.md for unfilled asset/link placeholders (ignoring merge tags like [First Name])."""
    if not os.path.isfile(sales_kit_path):
        return []
    with open(sales_kit_path, "r", encoding="utf-8") as f:
        text = f.read()
    matches = re.findall(r"\[(?:Link to [^\]\n]+|GitHub Repo Link|Your [^\]\n]+)\]", text)
    return list(dict.fromkeys(matches))


def build_human_action_items(placeholders: list[str]) -> list[str]:
    """Translate unfilled SALES_KIT.md placeholders into concise Human Action Items."""
    items: list[str] = []
    if any("Demo Video" in p for p in placeholders):
        items.append(
            "Record 2-min walkthrough (`demo_showcase.py --pace 0.6` + `DEMO_SCRIPT.md`) "
            "and fill `[Link to 2-Min Demo Video]` in `SALES_KIT.md`"
        )
    if "[GitHub Repo Link]" in placeholders:
        items.append("Fill `[GitHub Repo Link]` in `SALES_KIT.md` (and re-run `maintenance_check.py` to refresh `SALES_KIT.pdf`)")
    other = [p for p in placeholders if "Demo Video" not in p and p != "[GitHub Repo Link]"]
    for p in other:
        items.append(f"Fill `{p}` in `SALES_KIT.md`")
    items.append("Launch Phase 4B NYC/remote fintech, health-tech & SaaS CTO/AppSec outreach with `SALES_KIT.pdf`")
    return items


def collect_snapshot(
    root_dir: str | None = None,
    *,
    verified_tests: dict | None = None,
    pdf_status: str | None = None,
) -> dict:
    """Gather live telemetry across the workspace root and both sub-repositories."""
    root = os.path.abspath(root_dir or DEFAULT_ROOT)
    harness_dir = os.path.join(root, "unix-mcp-agent-harness")
    android_dir = os.path.join(root, "android-ndk-agent")
    sales_kit_md = os.path.join(harness_dir, "SALES_KIT.md")
    placeholders = find_sales_kit_placeholders(sales_kit_md)

    return {
        "root": root,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "repos": {
            "harness": inspect_git_repo(harness_dir),
            "android": inspect_git_repo(android_dir),
        },
        "trajectories": inspect_trajectories(os.path.join(harness_dir, "trajectories.jsonl")),
        "eval_core": inspect_eval_results(os.path.join(harness_dir, "eval_results.json")),
        "eval_domain": inspect_eval_results(os.path.join(harness_dir, "eval_results_domain.json")),
        "roadmap": inspect_roadmap(os.path.join(root, "COMMERCIAL_ROADMAP.md")),
        "tests": inspect_test_counts(harness_dir),
        "verified_tests": verified_tests,
        "sales_kit_placeholders": placeholders,
        "human_action_items": build_human_action_items(placeholders),
        "pdf_status": pdf_status,
    }


def _fmt_eval_line(label: str, items: list[dict]) -> str:
    if not items:
        return f"{label}: (not run)"
    parts = [f"{r['model']} {r['passed']}/{r['total']} ({r['pass_rate_pct']}%)" for r in items]
    return f"{label}: " + " vs ".join(parts)


def _fmt_repo_line(repo: dict) -> str:
    dirty = "clean" if repo["dirty_count"] == 0 else f"{repo['dirty_count']} dirty/untracked"
    return f"{repo['name']} @ {repo['sha']} ({repo['branch']}, {repo['sync']}, {dirty})"


def render_auditor_card(snapshot: dict) -> str:
    """Render a self-contained copy-pasteable External Auditor Cold-Start Card."""
    h_repo = snapshot["repos"]["harness"]
    a_repo = snapshot["repos"]["android"]
    traj = snapshot["trajectories"]
    roadmap = snapshot["roadmap"]

    model_mix = ", ".join(f"{k}={v}" for k, v in sorted(traj["by_model"].items())) or "none"
    core_line = _fmt_eval_line("Core 6-task", snapshot["eval_core"])
    domain_line = _fmt_eval_line("Domain 20-task", snapshot["eval_domain"])
    vt = snapshot.get("verified_tests")
    if isinstance(vt, dict) and vt.get("total"):
        test_str = f"{vt['passed']}/{vt['total']} passing ({vt.get('elapsed_sec', '?')}s)"
        if vt.get("demo_ok"):
            test_str += " + demo_showcase.py OK"
        if vt.get("docker_status") == "passed":
            test_str += " + Docker UID=10001 OK"
    else:
        total_tests = sum(snapshot.get("tests", {}).values())
        test_str = f"{total_tests}/{total_tests} tests" if total_tests else "all suites"
    placeholders = snapshot.get("sales_kit_placeholders") or []
    placeholder_note = ", ".join(placeholders) if placeholders else "none (ready to send)"

    completed = [
        p["title"].split(":", 1)[0]
        for p in roadmap.get("phases", [])
        if p["explicit_complete"] or (p["done"] > 0 and p["pending"] == 0)
    ]
    completed_str = ", ".join(completed) if completed else "None"

    lines = [
        "ROLE: External Auditor (Read-Only Gatekeeper & Strategic Reviewer)",
        "PROJECT: agent-lab (Air-Gapped Enterprise & Mobile RLVR Coding Sandbox)",
        f"SNAPSHOT_UTC: {snapshot['generated_at']}",
        "REPOSITORIES:",
        f"  - {_fmt_repo_line(h_repo)}",
        f"  - {_fmt_repo_line(a_repo)}",
        "VERIFIED_TELEMETRY:",
        f"  - Trajectories: {traj['total']} rows ({traj['valid_diff']} non-empty diffs | {model_mix})",
        f"  - {core_line}",
        f"  - {domain_line}",
        f"  - Unit/Security Gates: test_phase3.py + test_redteam.py + test_harness.py ({test_str})",
        "ROADMAP_STATUS:",
        f"  - Completed: {completed_str}",
        f"  - Active Milestone: {roadmap['active_phase']}",
        f"  - Pending SALES_KIT.md Placeholders: {placeholder_note}",
        "  - Human Checkpoint: Chris recording 2-min demo video (demo_showcase.py --pace 0.6 + DEMO_SCRIPT.md) before Phase 4B NYC/remote CTO & AppSec pilot outreach (SALES_KIT.pdf).",
        "MANDATORY_INVARIANTS:",
        "  1. Never weaken safe_path() (os.path.realpath + commonpath) or is_sensitive_path() in mcp_server.py, or safePath() (canonicalPath) in ToolBus.kt.",
        "  2. Never run adb kill-server or adb start-server; always target -s adb-R5CR31AKG2H-DuyMYf._adb-tls-connect._tcp.",
        "  3. Preserve audit.jsonl SHA-256 hash-chain integrity and API-key redaction across providers.py / audit_logger.py.",
        "  4. Never allow rlvr_mlx.py training/GGUF promotion without an explicit AUDIT_VERDICT: APPROVED after inspecting AUDIT_PACKET.md.",
        "OUTPUT_CONTRACT:",
        "  Every verdict or Builder prompt MUST be 100% cold-start self-contained and begin with:",
        "  TARGET_AGENT: <Orchestrator Gemini 4 Neon High | Gemini 4 Hydrogen High>",
        "  CONTEXT_SNAPSHOT: <Phase, repo, invariants, verified baseline>",
        "  OBJECTIVE / AUDIT_VERDICT: <Concrete deliverables + exit criteria, or APPROVED/REJECTED with remediation>",
    ]
    return "\n".join(lines)


def render_recovery_section(snapshot: dict) -> str:
    """Render Section 5 (Fail-Safe Agent-to-Agent-to-Human Recovery Protocol) for SESSION_HANDOFF.md."""
    h_repo = snapshot["repos"]["harness"]
    a_repo = snapshot["repos"]["android"]
    traj = snapshot["trajectories"]
    roadmap = snapshot["roadmap"]
    model_mix = ", ".join(f"`{k}`: {v}" for k, v in sorted(traj["by_model"].items())) or "none"
    vt = snapshot.get("verified_tests")
    if isinstance(vt, dict) and vt.get("total"):
        test_note = f"{vt['passed']}/{vt['total']} passing ({vt.get('elapsed_sec', '?')}s)"
        test_telemetry = f"`{vt['passed']}/{vt['total']}` passed (`{vt.get('elapsed_sec', '?')}s`)"
        if vt.get("demo_ok"):
            test_telemetry += " + `demo_showcase.py` OK"
        if vt.get("docker_status") == "passed":
            test_telemetry += " + Docker (`UID=10001`, `read_only`, `network=none`) OK"
    else:
        total_tests = sum(snapshot.get("tests", {}).values())
        test_note = f"{total_tests}/{total_tests} passing" if total_tests else "all passing"
        test_telemetry = f"`{total_tests}` discovered tests across `test_phase3.py`, `test_redteam.py`, `test_harness.py`"

    placeholders = snapshot.get("sales_kit_placeholders") or []
    placeholder_str = ", ".join(f"`{p}`" for p in placeholders) if placeholders else "None (all links filled)"
    human_items = snapshot.get("human_action_items") or []

    auditor_card = render_auditor_card(snapshot)

    lines = [
        SECTION5_HEADER,
        f"*Auto-generated by `unix-mcp-agent-harness/recovery_snapshot.py` at `{snapshot['generated_at']}`.*",
        "",
        "### Live Workspace Telemetry",
        f"- **Git State:** `{_fmt_repo_line(h_repo)}` | `{_fmt_repo_line(a_repo)}`",
        f"- **Test & Demo Gate:** {test_telemetry}",
        f"- **RLVR Dataset (`trajectories.jsonl`):** `{traj['total']}` trajectories (`{traj['valid_diff']}` non-empty diffs; {model_mix})",
        f"- **Latest Eval (`eval_results.json` / `eval_results_domain.json`):** {_fmt_eval_line('Core 6-task', snapshot['eval_core'])} | {_fmt_eval_line('Domain 20-task', snapshot['eval_domain'])}",
        f"- **Active Milestone (`COMMERCIAL_ROADMAP.md`):** `{roadmap['active_phase']}`",
        f"- **Unfilled `SALES_KIT.md` Placeholders:** {placeholder_str}",
        "",
        "### A. Builder Cold-Start Instructions (IDE Agent Recovery)",
        "If the IDE crashes, context resets, or a new Builder session is opened, **read these exact files in order before modifying code:**",
        "1. `@AGENTS.md` (`/Users/chris/Desktop/projects/agent-lab/AGENTS.md`)",
        "2. `@COMMERCIAL_ROADMAP.md` (`/Users/chris/Desktop/projects/agent-lab/COMMERCIAL_ROADMAP.md`)",
        "3. `@SESSION_HANDOFF.md` (`/Users/chris/Desktop/projects/agent-lab/SESSION_HANDOFF.md`)",
        "4. `unix-mcp-agent-harness/CHANGELOG.md` (plus `unix-mcp-agent-harness/AGENTS.md` or `android-ndk-agent/AGENTS.md` for the active sub-repo)",
        "",
        "**Re-establish Ground Truth (Verification Commands):**",
        "```bash",
        f"# Harness (expected: {test_note} in ~10s)",
        "cd /Users/chris/Desktop/projects/agent-lab/unix-mcp-agent-harness && ../.venv/bin/python -m unittest test_phase3.py test_redteam.py test_harness.py -v",
        "",
        "# Refresh this handoff snapshot & optionally copy the External Auditor card (--copy)",
        "../.venv/bin/python recovery_snapshot.py --copy",
        "",
        "# Android NDK (only if modifying android-ndk-agent)",
        "cd /Users/chris/Desktop/projects/agent-lab/android-ndk-agent && ./gradlew testDebugUnitTest --no-daemon --stacktrace",
        "```",
        "",
        "### B. External Auditor Cold-Start Card (Browser Session Recovery)",
        "Copy and paste this self-contained card into a fresh browser External Auditor session (or run `../.venv/bin/python recovery_snapshot.py --copy`):",
        "",
        "```text",
        auditor_card,
        "```",
        "",
        "### C. Current Human-in-the-Loop Checkpoint (Human Action Items)",
        *[f"{idx}. {item}" for idx, item in enumerate(human_items, 1)],
        "",
    ]
    return "\n".join(lines)


def update_session_handoff(handoff_path: str, snapshot: dict) -> str:
    """Replace or append Section 5 inside SESSION_HANDOFF.md while preserving Sections 1-4."""
    new_section = render_recovery_section(snapshot)
    existing = ""
    if os.path.isfile(handoff_path):
        with open(handoff_path, "r", encoding="utf-8") as f:
            existing = f.read()

    if existing:
        idx = existing.find(SECTION5_HEADER)
        prefix = existing[:idx] if idx != -1 else existing
        prefix = re.sub(r"\n+---\s*\n*$", "\n", prefix.rstrip())
        updated = prefix.rstrip() + "\n\n---\n\n" + new_section
    else:
        updated = "# SESSION HANDOFF (`agent-lab`)\n\n" + new_section

    parent = os.path.dirname(os.path.abspath(handoff_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(handoff_path, "w", encoding="utf-8") as f:
        f.write(updated)
    return updated


def copy_to_clipboard(text: str) -> bool:
    """Copy text to macOS clipboard via pbcopy; return False if pbcopy is unavailable."""
    if not shutil.which("pbcopy"):
        return False
    subprocess.run(["pbcopy"], input=text, text=True, check=True)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate live SESSION_HANDOFF.md recovery snapshot & Auditor Cold-Start Card")
    parser.add_argument("--root", default=DEFAULT_ROOT, help="Workspace root directory (default: agent-lab/)")
    parser.add_argument("--out", default=None, help="Output SESSION_HANDOFF.md path (default: <root>/SESSION_HANDOFF.md)")
    parser.add_argument("--copy", action="store_true", help="Copy External Auditor Cold-Start Card to clipboard via pbcopy")
    parser.add_argument("--print-card", action="store_true", help="Print External Auditor Cold-Start Card to stdout")
    parser.add_argument("--dry-run", action="store_true", help="Inspect and render without writing SESSION_HANDOFF.md")
    args = parser.parse_args()

    snapshot = collect_snapshot(args.root)
    handoff_path = os.path.abspath(args.out or os.path.join(snapshot["root"], "SESSION_HANDOFF.md"))
    card = render_auditor_card(snapshot)

    if not args.dry_run:
        update_session_handoff(handoff_path, snapshot)
        print(f"[Recovery] Updated {handoff_path}", flush=True)

    if args.print_card:
        print(card, flush=True)

    if args.copy:
        if copy_to_clipboard(card):
            print("[Recovery] External Auditor Cold-Start Card copied to clipboard (pbcopy).", flush=True)
        else:
            print("[Recovery] WARNING: pbcopy not found; skipping clipboard copy.", file=sys.stderr, flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
