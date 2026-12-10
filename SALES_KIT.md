# Enterprise Technical Brief & Pilot Sales Kit
**`unix-mcp-agent-harness` — Unblock Claude Code, Cursor & Enterprise AI Agents on Regulated Android & Mobile Repos**

> **WITHDRAWN 2026-12-10 — not for distribution.** Several claims were found inaccurate by an external audit; see README "Known Limitations".

---

## 1. The Challenge & Container-Isolated Solution

### The Enterprise Challenge
Fintech, banking, and health-tech engineering leaders want to adopt **Claude Code, Cursor, Windsurf, or internal Bedrock/Vertex coding agents** across Android, Kotlin/NDK, and backend repos—but CISOs and AppSec teams block rollouts for four reasons:
1. **Unrestricted Host Shell Access:** Handing an agent raw host `bash` turns any poisoned Gradle script or dependency into arbitrary host code execution.
2. **Android & Repo Secret Exposure:** Injected payloads or curious agents can read `gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, `.env`, `~/.ssh/id_rsa`, or signing keystores.
3. **Cloud Code Egress:** Regulated mobile banking and health-tech teams require VPC-contained inference and network-isolated builds.
4. **No Compliance Trail:** "The agent said tests passed" fails deterministic CI gates, JUnit verification, and SOC2/PCI post-incident AppSec audits.

### The Zero-Trust Guardrail Solution
`unix-mcp-agent-harness` puts **protocol-enforced MCP tool boundaries + ephemeral rootless `--network=none` build containers** in front of your existing coding agents—led by an architect with **10 years of Tier-1 banking Android experience (Capital One, JPMorgan Chase)**:
* **Hardened MCP `stdio` Server (`mcp_server.py` — Primary Wedge):** Drops into Claude Code, Cursor, Windsurf, or internal agents via `.mcp.json`. Provides no direct shell tool; note that `compile_and_test` executes repository/agent code and requires an external sandbox (`--sandbox docker --require-sandbox` with `UID 10001`, `--read-only`, `cap_drop: [ALL]`, `--network=none`). Enforces canonical `safe_path()` jails and secret exclusions (`gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, keystores).
* **Deterministic Verification & `--worktree` Patching (`orchestrator.py`):** Patches never land in place unverified; `compile_and_test` enforces `EXIT_CODE: 0` + Gradle JUnit XML checks (`--worktree` outputs clean `.patch` artifacts). Note: the shipped `deploy/Dockerfile` includes JDK 21 and C/C++/CMake only (no Gradle distribution or Android SDK), and `deploy/docker-compose.yml` uses `network_mode: none` (offline self-test only).
* **Model Sovereignty & Keyed Audit Trail (`providers.py`, `audit_logger.py`):** Routes Bedrock, Vertex, Azure, vLLM, or Ollama via OpenAI-compatible proxies/tokens with key redaction, logging locked SHA-256 / HMAC-SHA256 (`AUDIT_HMAC_KEY`) chains verified offline via `audit_logger.py --verify`.

---

## 2. Modular Product Options

`unix-mcp-agent-harness` is structured into two decoupled layers so platform and AppSec teams can adopt protocol-level containment immediately or deploy the full autonomous triage worker:

* **Product 1 — Hardened MCP Server (`mcp_server.py`):** Drop-in JSON-RPC 2.0 `stdio` tool server for existing MCP hosts (**Claude Code, Cursor, Windsurf, Cline**, or internal agents). Enforces `safe_path()` jailing, Android/mobile secret blocking (`is_sensitive_path()`), isolated `--sandbox docker` `--network=none` builds, and hash-chained `audit.jsonl` logging.
* **Product 2 — Turnkey Dual-Agent Sandbox (`orchestrator.py` + `deploy/`):** Self-hosted autonomous bug-triage worker with `UID 10001`, `read_only: true`, `cap_drop: [ALL]`, `--worktree` patch isolation, separate inference bridge (`docker-compose.vpc.yml`) vs. `--network=none` builds, and `providers.py` routing.

### Deployment Options Comparison

| Dimension | Option A: Hardened MCP Server Only (`mcp_server.py`) | Option B: Full Autonomous Sandbox (`orchestrator.py` + `deploy/`) |
| :--- | :--- | :--- |
| **Target Buyer / Team** | Regulated Android/systems teams with existing MCP clients or internal agents | Platform, AppSec & Dev teams wanting a self-hosted autonomous triage & patch appliance |
| **Core Runtime** | Standalone JSON-RPC 2.0 `stdio` server + `audit_logger.py` | Coder + fresh-context Critic + `--worktree` + `providers.py` + `mcp_server.py` |
| **Security Boundary** | `safe_path()`, `is_sensitive_path()`, `compile_and_test` (`--sandbox docker` `--network=none`) | Option A + `UID 10001`, `read_only: true`, `cap_drop: [ALL]`, VPC inference separation |
| **Verification & Audit** | Deterministic `compile_and_test` + `git_diff` + SHA-256/HMAC `audit.jsonl` | Option A + independent Critic gate + token metering + verified `.patch` output |
| **LLM Routing** | Driven by your existing MCP host/IDE client | `providers.py` (`CLI > env > YAML`) across Ollama, vLLM, Bedrock, Vertex, Azure, OpenRouter |

---

## 3. Enterprise Security & Readiness Matrix

| Capability Pillar | Technical Control & Implementation | Verifiable Proof |
| :--- | :--- | :--- |
| **Hard Containment** | Canonical `safe_path()` (`realpath` + `commonpath`), `is_sensitive_path()` (`.env*`, `.git`, `.ssh`, `.aws`, `gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, keystores + `MCP_EXTRA_BLOCKED_PATHS`), rootless `UID 10001`, `--read-only`, `cap_drop: [ALL]`, `no-new-privileges:true`, `--network=none` per-build isolation | `test_redteam.py`, `test_phase3.py` (`test_05`) |
| **Model Sovereignty** | `providers.py` + `config.example.yaml` across Ollama, vLLM, Bedrock, Vertex AI, Azure, OpenRouter; `ProviderAPIError`, `audit_logger.py`, and `log_trajectory()` scrub `LLM_API_KEY` and secrets | `test_phase3.py` (`test_02`, `test_03`) |
| **Deterministic Verification** | Dual-agent Coder + fresh-context `run_critic` (`temperature=0.0`); `compile_and_test` across Gradle/JUnit XML, CMake/CTest, Cargo, Go, npm, pytest/unittest, Makefile, `kotlinc`, `g++`, `gcc`; `--worktree` non-mutating `.patch` output | `test_harness.py`, `eval.py` |
| **Compliance & Auditability** | Process-safe (`fcntl.flock`) SHA-256 / optional HMAC-SHA256 (`AUDIT_HMAC_KEY`) hash-chained `audit.jsonl` logging `session_start`, `tool_call`, `security_block`, `compile_and_test`, `git_diff_sha256`, token usage, and `session_end` | `audit_logger.py --verify`, `test_phase3.py` (`test_04`) |
| **Boundary Resilience** | Enforced blocking of traversal (`../`, `%2e`, `\x00`), symlinks, prefix collisions, `rg --` injection, and malformed tool JSON across `mcp_server.py` + `orchestrator.py`; no direct shell tool (`compile_and_test` executes repository/agent code and requires an external sandbox; static build-file checks are defense-in-depth telemetry only) | `eval.py --security-gate`, `demo_showcase.py --docker` |

---

## 4. Two-Week Fixed-Fee Android/VPC Guardrail Pilot (**$5,000–$8,500**)

Sized for discretionary VP Engineering / AppSec budgets so regulated mobile and systems teams unblock **Claude Code, Cursor, or VPC Bedrock/Vertex agents** in 10 business days—backed by **10 years of Tier-1 banking Android architecture experience (Capital One, JPMorgan Chase)**. Optional **$2,500–$4,000/mo** ongoing AppSec & AI enablement retainer post-pilot.

### Delivery Schedule
* **Days 1–3 — MCP Guardrail & Container Hardening**
  * Deploy `mcp_server.py --require-sandbox` (`--network=none`, `UID 10001`, `--read-only`) + `.mcp.json` / VPC runner (`deploy/QUICKSTART.md`) wired to Claude Code, Cursor, or your approved Bedrock / Vertex / Azure / vLLM endpoint.
  * Lock down Android & cloud secret policies (`gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, keystores, `MCP_EXTRA_BLOCKED_PATHS`) and enable `AUDIT_HMAC_KEY` signing.
* **Days 4–7 — Android/Gradle & Repo Gate Integration**
  * Mount 1–2 pilot repos (`--worktree` read-safe isolation -> `.patch` artifacts), enforcing Gradle JUnit XML / CTest deterministic verification and `AGENTS.md` architecture rules.
* **Days 8–10 — Red-Team Audit & AppSec Handoff**
  * Execute `test_redteam.py` + `test_phase3.py`, deliver HMAC-verified `audit.jsonl` compliance proof (`audit_logger.py --verify`), and hand off SecOps/DevOps runbooks.
* **Business-Hours Async Support (`Mon–Fri, 9 AM–6 PM ET`):** Sanitized offline diagnostics via `audit_logger.py --export-diag`—zero live VPC access or on-call pager required.

---

## 5. Ready-to-Send Outreach Templates

### Template A — Cold Email (VP Engineering / Head of Mobile / AppSec Lead)
> **Subject:** Unblocking Claude Code / Cursor on Android repos safely (2-min scripted-playback demo)
>
> Hi [First Name],
>
> Mobile engineering teams at regulated fintech and health-tech companies want to use **Claude Code, Cursor, or Bedrock/Vertex coding agents**, but AppSec blocks rollouts because one untrusted file or permissive bash tool risks exposing `gradle.properties`, `google-services.json`, signing keystores, or `.env` secrets.
>
> Drawing on **10 years of Tier-1 banking Android architecture (Capital One, JPMorgan Chase)**, I built **`unix-mcp-agent-harness`**—a drop-in Zero-Trust MCP Guardrail Kit that lets your devs keep using Claude Code / Cursor / VPC models safely:
> - **Android Secret & Path Jail:** Canonical `safe_path()` isolation blocking `gradle.properties`, `local.properties`, `google-services.json`, `GoogleService-Info.plist`, and `.keystore` files across all tools.
> - **Rootless `--network=none` Gradle/C++ Execution:** `compile_and_test` runs inside ephemeral `UID 10001`, `--read-only`, `cap_drop=ALL` containers (with `--worktree` `.patch` isolation).
> - **HMAC-Signed Audit Trail:** Every tool call, blocked request, and verified diff hash logs to a tamper-evident `audit.jsonl` (`audit_logger.py --verify`).
>
> Here is a 2-minute scripted-playback demo walkthrough (C concurrency fix, 4 blocked paths, 1-byte tamper catch): **[Link to 2-Min Demo Video]**
>
> Code & MCP config: **[GitHub Repo Link]**
>
> Open to a 15-minute call this week to see if a **$5k–$8.5k 2-week Android/VPC guardrail pilot** would help unblock AI tooling for your mobile team?
>
> Best,  
> Chris

### Template B — LinkedIn DM (VP Mobile / CTO / AppSec)
> Hi [First Name] — after 10 yrs building Tier-1 banking Android apps (Capital One, JPMorgan Chase), I saw the exact same bottleneck everywhere: devs want Claude Code / Cursor, and AppSec blocks it over keystore/`gradle.properties`/shell risk.
>
> I built an open-architecture Zero-Trust Android MCP Guardrail Kit (`unix-mcp-agent-harness`): drops into Claude Code/Cursor, blocks `gradle.properties`/`google-services.json`/keystores, runs builds inside rootless `--network=none` containers, and outputs HMAC-signed `audit.jsonl` logs.
>
> 2-min scripted-playback demo: **[Link to 2-Min Demo Video]** | Repo: **[GitHub Repo Link]**
>
> Happy to share our 2-page brief on running a $5k–$8.5k 2-week VPC pilot if unblocking Android AI coding is on your Q1 AppSec roadmap.
